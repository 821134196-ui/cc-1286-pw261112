"""应用差异包恢复稀疏镜像（支持断点续恢复与崩溃注入）。

恢复流水线
----------
1. 打开差异包并解析清单；计算包 SHA-256；
2. 检查基底指纹三元组（长度 / 数据散列 / 空洞分布）与清单 ``base``
   完全一致，不一致立即抛 :class:`BaseMismatchError`，且不创建任何
   输出文件 —— 差异包只适用于生成时的基底版本；
3. 所有写入发生在暂存文件 ``<out>.part``，进度写入
   ``<out>.journal.json``（每个 op 数据 fsync 后原子更新日志，
   日志内携带累计字节记账）；成功后做全量内容 + 布局校验，
   再 ``rename`` 暂存文件为最终输出并删除日志；
4. 再次调用时若日志存在则续恢复：已完成 op 先回读校验散列，
   校验通过才跳过；崩溃在“数据落盘后、日志提交前”的 op 会被重放
   （``pwrite`` 幂等），不会产生重复或遗漏；
5. ``--inject-crash after-data:<n>`` / ``after-journal:<n>`` 用于
   确定性模拟断电（对自身发 SIGKILL，不留 Python 清理机会）。

记账
----
每个数据面 op 按类型计入 :class:`~sparsedelta.io_stats.IoStats` 的
``segment_copy``（整段复制：读差异包载荷 + 写镜像）或
``block_reuse``（块复用：读基底 + 写镜像），读/写字节分别累计，
并随日志持久化，因此跨崩溃的最终统计是整个恢复过程的累计值。
"""

from __future__ import annotations

import json
import os
import signal
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from . import CAT_BLOCK_REUSE, CAT_SEGMENT_COPY, IO_CHUNK
from .errors import (
    BaseMismatchError,
    JournalError,
    RestoreVerificationError,
)
from .extents import (
    hash_fd_range,
    hash_logical_file,
    layout_of_fd,
    read_layout,
    sha256_file,
)
from .io_stats import IoStats
from .package import open_package, payload_absolute_offset
from .manifest import utc_now

JOURNAL_FORMAT = "sparsedelta-journal/1"


@dataclass
class CrashPoint:
    point: str  # "after-data" | "after-journal"
    ordinal: int


def parse_crash_spec(spec: Optional[str]) -> Optional[CrashPoint]:
    if not spec:
        return None
    text = spec.strip()
    aliases = {
        "after-op": "after-journal",
        "crash-after-op": "after-journal",
        "after-data": "after-data",
        "crash-after-data": "after-data",
        "after-journal": "after-journal",
    }
    if ":" not in text:
        raise ValueError(
            f"非法 --inject-crash 值 {spec!r}，应为 after-data:<序号> 或 after-journal:<序号>"
        )
    name, num = text.split(":", 1)
    point = aliases.get(name.strip())
    if point is None:
        raise ValueError(f"未知崩溃点 {name!r}；支持 after-data / after-journal")
    try:
        ordinal = int(num)
    except ValueError as exc:
        raise ValueError(f"崩溃序号必须是整数: {num!r}") from exc
    if ordinal < 0:
        raise ValueError("崩溃序号不能为负")
    return CrashPoint(point=point, ordinal=ordinal)


def _hard_crash() -> None:
    """模拟断电：SIGKILL 自身；兜底 _exit。"""
    try:
        os.kill(os.getpid(), signal.SIGKILL)
    except Exception:
        pass
    os._exit(137)  # pragma: no cover


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _stream_transfer(
    src_fd: int,
    src_offset: int,
    dst_fd: int,
    dst_offset: int,
    length: int,
    category: str,
    expected_sha: str,
    stats: IoStats,
) -> str:
    """从 src 定位读取 length 字节写入 dst 固定偏移，分类记账并校验散列。"""
    import hashlib

    h = hashlib.sha256()
    done = 0
    while done < length:
        n = min(IO_CHUNK, length - done)
        buf = os.pread(src_fd, n, src_offset + done)
        if not buf:
            raise RestoreVerificationError(
                f"源区间在偏移 {src_offset + done} 处提前 EOF（需要 {length} 字节）"
            )
        h.update(buf)
        stats.add(category, read_bytes=len(buf))

        view = buf
        written = 0
        while written < len(view):
            w = os.pwrite(dst_fd, view[written:], dst_offset + done + written)
            if w <= 0:
                raise OSError(5, "pwrite 返回 0")
            written += w
        stats.add(category, write_bytes=len(buf))
        done += len(buf)

    digest = h.hexdigest()
    if digest != expected_sha:
        raise RestoreVerificationError(
            f"区间 [{dst_offset},{dst_offset + length}) 内容散列校验失败: "
            f"期望 {expected_sha}，实际 {digest}"
        )
    return digest


def _check_base(manifest: dict, base_path: str, stats: IoStats) -> dict:
    """把实际基底与清单绑定的基底三元组逐项核对。"""
    pinned = manifest["base"]
    layout = read_layout(base_path)
    actual_hash = hash_logical_file(
        base_path, layout.length, stats, category="base_fingerprint"
    )
    actual_holes = [list(e) for e in layout.holes]

    mismatches = {}
    if layout.length != int(pinned["length"]):
        mismatches["length"] = {
            "pinned": pinned["length"],
            "actual": layout.length,
        }
    if actual_hash != pinned["content_sha256"]:
        mismatches["content_sha256"] = {
            "pinned": pinned["content_sha256"],
            "actual": actual_hash,
        }
    if actual_holes != pinned["holes"]:
        mismatches["holes"] = {
            "pinned": pinned["holes"],
            "actual": actual_holes,
        }
    if mismatches:
        raise BaseMismatchError(
            "基底镜像与差异包生成时绑定的基底版本不一致，拒绝应用差异包",
            details={
                "base_path": os.path.abspath(base_path),
                "pinned_fingerprint": pinned["fingerprint"],
                "mismatches": mismatches,
            },
        )
    return {
        "length": layout.length,
        "content_sha256": actual_hash,
        "holes": actual_holes,
        "allocated_512_sectors": layout.allocated_512_sectors,
        "fingerprint": pinned["fingerprint"],
    }


def _write_stats_atomic(stats_path: str, payload: dict) -> None:
    parent = os.path.dirname(os.path.abspath(stats_path))
    os.makedirs(parent, exist_ok=True)
    tmp = stats_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, stats_path)


def apply_delta(
    delta_path: str,
    base_path: str,
    out_path: str,
    stats_path: Optional[str] = None,
    resume: bool = True,
    inject_crash: Optional[str] = None,
    logger=print,
) -> Dict[str, Any]:
    """应用差异包。返回最终统计字典（同时在 ``stats_path`` 落盘）。"""
    crash = parse_crash_spec(inject_crash)
    delta_path = os.path.abspath(delta_path)
    base_path = os.path.abspath(base_path)
    out_path = os.path.abspath(out_path)
    staging = out_path + ".part"
    journal_path = out_path + ".journal.json"
    out_dir = os.path.dirname(out_path) or "."

    if not resume:
        for p in (staging, journal_path, journal_path + ".tmp"):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass

    with open_package(delta_path) as (manifest, pkg_fd, payload_start):
        package_sha = sha256_file(delta_path)
        target = manifest["target"]
        target_len = int(target["length"])
        ops = manifest["operations"]

        # 1) 基底绑定校验（在触碰任何输出文件之前完成）。
        stats = IoStats()
        base_info = _check_base(manifest, base_path, stats)
        logger(
            f"基底校验通过: {base_path} fingerprint={base_info['fingerprint'][:16]}…"
        )

        # 2) 日志 / 暂存状态恢复。
        journal: Optional[dict] = None
        resumed = False
        if os.path.exists(journal_path):
            try:
                with open(journal_path, "r", encoding="utf-8") as f:
                    journal = json.load(f)
            except (json.JSONDecodeError, OSError) as exc:
                raise JournalError(f"断点日志无法读取: {journal_path}: {exc}") from exc
            if journal.get("package_sha256") != package_sha:
                raise JournalError(
                    "断点日志对应的差异包与当前包不一致（SHA-256 不同），"
                    "请使用 --no-resume 重新恢复"
                )
            stats = IoStats.from_dict(journal.get("io", {}))
            resumed = True
            logger(f"发现断点日志，续恢复：已完成 {len(journal.get('completed', []))} 个操作")
        elif os.path.exists(staging):
            # 没有日志的孤儿暂存（例如首个 op 数据落盘前断电）：丢弃重来。
            logger(f"发现无日志暂存文件 {staging}，丢弃并重新开始")
            os.unlink(staging)

        # 提交点之后崩溃：最终输出已就位，只做核验与收尾。
        if journal is not None and not os.path.exists(staging) and os.path.exists(out_path):
            final_layout = read_layout(out_path)
            final_hash = hash_logical_file(out_path, target_len, stats,
                                           category="final_verify")
            if (final_hash == target["content_sha256"]
                    and [list(e) for e in final_layout.holes] == target["holes"]
                    and final_layout.length == target_len):
                os.unlink(journal_path)
                report = _build_report(manifest, stats, base_info, package_sha,
                                      delta_path, base_path, out_path,
                                      resumed=True, already_complete=True,
                                      journal_path=journal_path)
                if stats_path:
                    _write_stats_atomic(stats_path, report)
                logger("检测到上次已完成提交，输出镜像校验通过，直接收尾")
                return report
            raise RestoreVerificationError(
                "最终输出存在但与目标清单不符，且缺少暂存/日志，无法续恢复"
            )

        if journal is None:
            sfd = os.open(staging, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
            os.ftruncate(sfd, target_len)  # 建立稀疏文件：未写区间天然是空洞
            journal = {
                "format": JOURNAL_FORMAT,
                "created_utc": utc_now(),
                "updated_utc": utc_now(),
                "delta": delta_path,
                "package_sha256": package_sha,
                "out": out_path,
                "staging": staging,
                "target_length": target_len,
                "completed": [],
                # 计划快照，供 status 命令在不打开包时展示待拉取区间。
                "plan": [
                    {"id": op["id"], "kind": op["kind"],
                     "off": op["off"], "length": op["length"]}
                    for op in ops
                ],
                "io": stats.as_dict(),
            }
            _save_journal(journal, journal_path, stats)
        else:
            try:
                sfd = os.open(staging, os.O_RDWR)
            except OSError as exc:
                raise JournalError(f"暂存文件缺失或无法打开: {staging}: {exc}") from exc

        completed = set(journal.get("completed", []))

        def save_progress() -> None:
            journal["completed"] = sorted(completed)
            journal["io"] = stats.as_dict()
            journal["updated_utc"] = utc_now()
            _save_journal(journal, journal_path, stats)

        base_fd = os.open(base_path, os.O_RDONLY)
        try:
            for ordinal, op in enumerate(ops):
                oid = op["id"]
                kind = op["kind"]
                off = int(op["off"])
                length = int(op["length"])
                expected_sha = op["sha256"]

                if oid in completed:
                    # 已落盘的 op：回读校验，确认断电后数据完好。
                    digest = hash_fd_range(
                        sfd, off, length, stats, category="resume_verify"
                    )
                    if digest == expected_sha:
                        continue
                    logger(f"op {oid} 回读散列不符，重新执行")
                    completed.discard(oid)

                if kind == "hole":
                    # 空洞操作不写任何字节：暂存文件由 ftruncate 建立，
                    # 该区间在我们的流水线中从未被写入，保持文件系统空洞。
                    stats.add("hole_ops", operations=1)
                elif kind == CAT_SEGMENT_COPY or kind == "copy":
                    _stream_transfer(
                        pkg_fd,
                        payload_absolute_offset(payload_start, op),
                        sfd, off, length,
                        CAT_SEGMENT_COPY, expected_sha, stats,
                    )
                    stats.add(CAT_SEGMENT_COPY, operations=1)
                    logger(
                        f"  [{ordinal + 1}/{len(ops)}] 整段复制 op={oid} "
                        f"[{off},{off + length}) {length} B"
                    )
                elif kind == CAT_BLOCK_REUSE or kind == "reuse":
                    base_off = int(op.get("base_off", off))
                    _stream_transfer(
                        base_fd, base_off, sfd, off, length,
                        CAT_BLOCK_REUSE, expected_sha, stats,
                    )
                    stats.add(CAT_BLOCK_REUSE, operations=1)
                    logger(
                        f"  [{ordinal + 1}/{len(ops)}] 块复用 op={oid} "
                        f"base[{base_off},{base_off + length}) -> "
                        f"img[{off},{off + length}) {length} B"
                    )
                else:  # pragma: no cover
                    raise JournalError(f"未知 op 类型: {kind}")

                os.fsync(sfd)  # 数据先落盘（持久化）

                if crash and crash.point == "after-data" and crash.ordinal == ordinal:
                    logger(f"[故障注入] op {ordinal} 数据已落盘，断电（日志尚未提交）")
                    _hard_crash()

                completed.add(oid)
                save_progress()  # 日志原子提交，累计记账持久化

                if crash and crash.point == "after-journal" and crash.ordinal == ordinal:
                    logger(f"[故障注入] op {ordinal} 已提交日志，断电")
                    _hard_crash()
        finally:
            os.close(base_fd)
            os.close(sfd)

        # 3) 恢复后全量核对：内容散列 + 空洞布局，缺一不可。
        final_layout = read_layout(staging)
        final_hash = hash_logical_file(
            staging, target_len, stats, category="final_verify"
        )
        layout_ok = (
            final_layout.length == target_len
            and [list(e) for e in final_layout.holes] == target["holes"]
        )
        if final_hash != target["content_sha256"] or not layout_ok:
            raise RestoreVerificationError(
                "恢复结果核对失败",
                details={
                    "expected_content_sha256": target["content_sha256"],
                    "actual_content_sha256": final_hash,
                    "expected_holes": target["holes"],
                    "actual_holes": [list(e) for e in final_layout.holes],
                    "staging": staging,
                },
            )

        # 4) 提交：暂存文件原子改名为最终镜像，删除日志。
        os.replace(staging, out_path)
        _fsync_dir(out_dir)
        try:
            os.unlink(journal_path)
        except FileNotFoundError:
            pass

        report = _build_report(
            manifest, stats, base_info, package_sha, delta_path, base_path,
            out_path, resumed=resumed, already_complete=False,
            journal_path=journal_path,
            final_layout=final_layout, final_hash=final_hash,
        )
        if stats_path:
            _write_stats_atomic(stats_path, report)
        logger(
            f"恢复完成: {out_path} "
            f"({target_len} B, 内容散列 {final_hash[:16]}…, "
            f"空洞 {len(target['holes'])} 段)"
        )
        return report


def _save_journal(journal: dict, journal_path: str, stats: IoStats) -> None:
    tmp = journal_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(journal, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, journal_path)
    _fsync_dir(os.path.dirname(os.path.abspath(journal_path)))


def _build_report(manifest: dict, stats: IoStats, base_info: dict,
                  package_sha: str, delta_path: str, base_path: str,
                  out_path: str, resumed: bool, already_complete: bool,
                  journal_path: str, final_layout: Optional[Any] = None,
                  final_hash: Optional[str] = None) -> Dict[str, Any]:
    target = manifest["target"]
    report = {
        "tool": "sparsedelta",
        "command": "apply",
        "ok": True,
        "generated_utc": utc_now(),
        "resumed": resumed,
        "already_complete": already_complete,
        "delta": {
            "path": delta_path,
            "sha256": package_sha,
            "format": manifest["format"],
        },
        "base": {
            "path": base_path,
            "fingerprint": base_info["fingerprint"],
            "length": base_info["length"],
            "content_sha256": base_info["content_sha256"],
            "holes": base_info["holes"],
            "allocated_512_sectors": base_info.get("allocated_512_sectors"),
        },
        "output": {
            "path": out_path,
            "length": target["length"],
            "content_sha256": final_hash or target["content_sha256"],
            "holes": target["holes"],
            "data_extents": target["data_extents"],
        },
        "journal_path": journal_path,
        "io_accounting": stats.as_dict()["io_accounting"],
        "io": stats.as_dict(),
    }
    if final_layout is not None:
        report["output"]["observed_holes"] = [list(e) for e in final_layout.holes]
        report["output"]["observed_data_extents"] = [
            list(e) for e in final_layout.data_extents
        ]
        report["output"]["allocated_512_sectors"] = final_layout.allocated_512_sectors
    return report
