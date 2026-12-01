"""三类规定场景的端到端验证与证据记录。

场景 A —— 失配基底：用错误基底应用差异包，必须以退出码 3 被拒绝，
           且不得创建输出 / 暂存 / 日志；正确基底的对照应用成功。
场景 B —— 落盘数据后断电：在“数据已 fsync、日志未提交”和“日志已提交”
           两个确定性故障点 SIGKILL，再续恢复；核对内容与布局，并核对
           累计的整段复制 / 块复用读写字节。
场景 C —— 中段被零覆盖：目标中段是**显式写零的已分配数据块**，另有一个
           真正的空洞；恢复后布局必须保留“零段是 data extent、另一段是
           hole”，并与“把零误判为空洞”的朴素做法形成对照（后者必须被
           verify 抓出布局不一致）。

运行：``python3 -m sparsedelta demo [--workdir DIR] [--report FILE]``
"""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .extents import (
    pick_sparse_workdir,
    punch_hole,
    read_layout,
    sha256_zeros,
)
from .package import open_package, payload_absolute_offset
from .verify import compare_images, verify_against_manifest

REPO_ROOT = Path(__file__).resolve().parent.parent
BLOCK = 4096
KIB = 1024
MIB = 1024 * 1024


# ---------------------------------------------------------------------------
# 夹具构造（确定性）
# ---------------------------------------------------------------------------

def _write_pattern_blocks(fd: int, start: int, end: int, seed: int) -> None:
    """按绝对块号生成确定性伪随机块；同一 (seed, 块号) 任意子区间可复现。"""
    first = start // BLOCK
    last = (end + BLOCK - 1) // BLOCK
    for block in range(first, last):
        rnd = random.Random(
            (int(seed) * 2654435761) ^ (block * 40503) ^ 0x9E3779B9
        )
        os.pwrite(fd, rnd.randbytes(BLOCK), block * BLOCK)


def build_image(path: Path, length: int, writers) -> None:
    """writers: 可调用列表 ``writer(fd)``；文件先 ftruncate 到 length。"""
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.ftruncate(fd, length)
        for writer in writers:
            writer(fd)
        os.fsync(fd)
    finally:
        os.close(fd)


def pattern_region(start: int, end: int, seed: int):
    def _w(fd: int) -> None:
        _write_pattern_blocks(fd, start, end, seed)
    return _w


def zero_region(start: int, end: int):
    def _w(fd: int) -> None:
        buf = b"\x00" * min(1 << 20, end - start)
        done = 0
        while start + done < end:
            n = min(len(buf), end - start - done)
            os.pwrite(fd, buf[:n], start + done)
            done += n
        os.fsync(fd)
    return _w


def punch_region(start: int, end: int):
    def _w(fd: int) -> None:
        ok = punch_hole(fd, start, end - start)
        if not ok:
            raise RuntimeError(
                f"当前文件系统不支持 punch-hole，无法构造空洞 [{start},{end})"
            )
        os.fsync(fd)
    return _w


# ---------------------------------------------------------------------------
# CLI 子进程封装
# ---------------------------------------------------------------------------

def run_cli(args: List[str], timeout: int = 180) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    return subprocess.run(
        [sys.executable, "-m", "sparsedelta", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def extract_json_object(text: str) -> Optional[dict]:
    """从混合输出中提取第一个 JSON 对象（CLI 错误详情）。"""
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    return None
    return None


class Scenario:
    def __init__(self, name: str, title: str):
        self.name = name
        self.title = title
        self.checks: List[Dict[str, Any]] = []
        self.evidence: Dict[str, Any] = {}

    def check(self, label: str, condition: bool, detail: Any = None) -> bool:
        self.checks.append({
            "name": label,
            "ok": bool(condition),
            "detail": detail,
        })
        if not condition:
            print(f"    ✗ 断言失败: {label} | {detail}")
        return bool(condition)

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "status": "passed" if all(c["ok"] for c in self.checks) else "failed",
            "checks": self.checks,
            "evidence": self.evidence,
        }


def planned_accounting(manifest: dict) -> Dict[str, Dict[str, int]]:
    out = {
        "segment_copy": {"bytes": 0, "operations": 0},
        "block_reuse": {"bytes": 0, "operations": 0},
        "hole": {"bytes": 0, "operations": 0},
    }
    for op in manifest["operations"]:
        if op["kind"] == "copy":
            out["segment_copy"]["bytes"] += op["length"]
            out["segment_copy"]["operations"] += 1
        elif op["kind"] == "reuse":
            out["block_reuse"]["bytes"] += op["length"]
            out["block_reuse"]["operations"] += 1
        else:
            out["hole"]["bytes"] += op["length"]
            out["hole"]["operations"] += 1
    return out


# ---------------------------------------------------------------------------
# 场景 A：失配基底
# ---------------------------------------------------------------------------

def scenario_a(root: Path) -> Scenario:
    sc = Scenario("A_mismatched_base", "失配基底必须被拒绝，差异包只认生成时基底")
    d = root / "A-mismatched-base"
    d.mkdir(parents=True, exist_ok=True)

    base_a = d / "base-a.img"
    target_a = d / "target-a.img"
    delta_a = d / "delta-a.sdp"
    base_v2 = d / "base-v2-different-content.img"
    base_v2_len = d / "base-v2-different-length.img"

    build_image(base_a, 1 * MIB, [pattern_region(0, 1 * MIB, 11)])
    build_image(target_a, 1 * MIB, [
        pattern_region(0, 1 * MIB, 11),
        pattern_region(256 * KIB, 320 * KIB, 12),   # 中段变化
        punch_region(512 * KIB, 640 * KIB),          # 目标真实空洞
    ])
    build_image(base_v2, 1 * MIB, [pattern_region(0, 1 * MIB, 99)])
    build_image(base_v2_len, 2 * MIB, [pattern_region(0, 2 * MIB, 77)])

    r = run_cli(["create", "--base", str(base_a), "--target", str(target_a),
                 "--out", str(delta_a),
                 "--stats", str(d / "create-a-stats.json")])
    sc.check("create 退出码 0", r.returncode == 0, r.stderr[-500:])
    if r.returncode != 0:
        sc.evidence["create_stderr"] = r.stderr
        return sc

    with open_package(str(delta_a)) as (manifest, _fd, _start):
        pinned_fp = manifest["base"]["fingerprint"]
        pinned = manifest["base"]
    sc.evidence["pinned_base"] = {
        "path": str(base_a), "fingerprint": pinned_fp,
        "length": pinned["length"], "content_sha256": pinned["content_sha256"],
        "holes": pinned["holes"],
    }

    # 两种错误基底：同长度不同内容、不同长度。
    wrong_cases = []
    for tag, wrong_base in (("different_content", base_v2),
                            ("different_length", base_v2_len)):
        out_bad = d / f"restored-with-{tag}.img"
        rr = run_cli(["apply", "--delta", str(delta_a),
                      "--base", str(wrong_base), "--out", str(out_bad)])
        details = extract_json_object(rr.stderr)
        blocked = (
            rr.returncode == 3
            and "不一致" in rr.stderr
            and not out_bad.exists()
            and not Path(str(out_bad) + ".part").exists()
            and not Path(str(out_bad) + ".journal.json").exists()
        )
        sc.check(f"错误基底({tag}) 被拒绝且不落任何输出", blocked, {
            "returncode": rr.returncode,
            "stderr_tail": rr.stderr[-600:],
            "details": details,
            "output_exists": out_bad.exists(),
        })
        wrong_cases.append({
            "case": tag, "base": str(wrong_base),
            "cli_returncode": rr.returncode,
            "blocked_before_output": blocked,
            # CLI 把 BaseMismatchError.details 直接作为 JSON 打印到 stderr
            "mismatch_details": (details or {}).get("mismatches"),
        })
    sc.evidence["wrong_base_cases"] = wrong_cases

    # 对照：使用正确基底应成功且核对通过。
    out_ok = d / "restored-with-correct-base.img"
    ro = run_cli(["apply", "--delta", str(delta_a),
                  "--base", str(base_a), "--out", str(out_ok),
                  "--stats", str(d / "stats-a-ok.json")])
    sc.check("正确基底对照应用成功", ro.returncode == 0, ro.stderr[-500:])
    rv = run_cli(["verify", "--image", str(out_ok), "--delta", str(delta_a),
                  "--json"])
    vr = extract_json_object(rv.stdout) or {}
    sc.check("正确基底恢复后 verify 通过", rv.returncode == 0 and vr.get("ok") is True,
             rv.stdout[-800:])
    sc.evidence["control_verify"] = {"returncode": rv.returncode, "report": vr}
    return sc


# ---------------------------------------------------------------------------
# 场景 B：断电恢复 + 字节记账
# ---------------------------------------------------------------------------

B_PLANNED = {
    "length": 4 * MIB,
    # (off, end, seed-or-None-for-hole)
    "base_regions": [
        (0, 256 * KIB, 101),
        (384 * KIB, 1 * MIB, 102),
        (1280 * KIB, 4 * MIB, 103),
    ],
    "target_regions": [
        (0, 128 * KIB, 101),
        (128 * KIB, 192 * KIB, 201),
        (192 * KIB, 256 * KIB, 101),
        (384 * KIB, 768 * KIB, 102),
        (768 * KIB, 1 * MIB, 202),
        (1280 * KIB, 2 * MIB, 103),
        (2 * MIB, 2304 * KIB, 203),
        (2304 * KIB, 4 * MIB, 103),
    ],
    "target_holes": [(256 * KIB, 384 * KIB), (1 * MIB, 1280 * KIB)],
}


def _build_b_images(d: Path) -> Tuple[Path, Path, Path]:
    base_b = d / "base-b.img"
    target_b = d / "target-b.img"
    delta_b = d / "delta-b.sdp"
    build_image(base_b, B_PLANNED["length"],
                [pattern_region(s, e, seed) for s, e, seed in B_PLANNED["base_regions"]])
    writers = [pattern_region(s, e, seed) for s, e, seed in B_PLANNED["target_regions"]]
    build_image(target_b, B_PLANNED["length"], writers)
    r = run_cli(["create", "--base", str(base_b), "--target", str(target_b),
                 "--out", str(delta_b), "--stats", str(d / "create-b-stats.json")])
    if r.returncode != 0:
        raise RuntimeError(f"场景 B create 失败: {r.stderr}")
    return base_b, target_b, delta_b


def _resume_and_check_b(sc: Scenario, d: Path, tag: str, crash_spec: str,
                        crash_ordinal: int, expected_completed: List[int],
                        expected_resume_verify: int, planned: dict,
                        base_b: Path, target_b: Path, delta_b: Path) -> Dict[str, Any]:
    out = d / f"restored-b-{tag}.img"
    stats_path = d / f"stats-b-{tag}.json"
    journal_path = Path(str(out) + ".journal.json")

    crash = run_cli(["apply", "--delta", str(delta_b), "--base", str(base_b),
                     "--out", str(out), "--inject-crash", crash_spec], timeout=120)
    # SIGKILL 自身 => 子进程 returncode = -9。
    sc.check(f"{tag}: 故障注入进程被 SIGKILL（rc=-9）", crash.returncode == -9,
             {"returncode": crash.returncode, "stderr": crash.stderr[-400:]})

    journal = load_json(journal_path) if journal_path.exists() else None
    completed = journal.get("completed", []) if journal else []
    sc.check(f"{tag}: 断电点前日志恰好提交 op {expected_completed}",
             completed == expected_completed,
             {"completed": completed, "expected": expected_completed})

    # status 子命令读取待拉取区间。
    rst = run_cli(["status", "--out", str(out), "--json"])
    status_report = extract_json_object(rst.stdout) or {}
    pending = status_report.get("pending", [])
    sc.check(f"{tag}: status 报告未拉取区间数量正确",
             len(pending) == 10 - len(expected_completed),
             {"pending_count": len(pending)})

    evidence_run = {
        "crash_spec": crash_spec,
        "crash_returncode": crash.returncode,
        "journal_completed_before_crash": completed,
        "pending_ops_after_crash": pending,
        "staging_exists_after_crash": Path(str(out) + ".part").exists(),
    }

    # 续恢复（不带注入）。
    resume = run_cli(["apply", "--delta", str(delta_b), "--base", str(base_b),
                      "--out", str(out), "--stats", str(stats_path)], timeout=180)
    sc.check(f"{tag}: 续恢复退出码 0", resume.returncode == 0, resume.stderr[-800:])
    if resume.returncode != 0:
        evidence_run["resume_stderr"] = resume.stderr
        return evidence_run

    stats = load_json(stats_path)
    acc = stats["io_accounting"]
    cp = planned["segment_copy"]
    br = planned["block_reuse"]
    sc.check(f"{tag}: 整段复制读/写字节与规划一致",
             acc["segment_copy"]["read_bytes"] == cp["bytes"]
             and acc["segment_copy"]["write_bytes"] == cp["bytes"]
             and acc["segment_copy"]["operations"] == cp["operations"],
             {"actual": acc["segment_copy"], "planned": cp})
    sc.check(f"{tag}: 块复用读/写字节与规划一致",
             acc["block_reuse"]["read_bytes"] == br["bytes"]
             and acc["block_reuse"]["write_bytes"] == br["bytes"]
             and acc["block_reuse"]["operations"] == br["operations"],
             {"actual": acc["block_reuse"], "planned": br})
    aux = stats["io"]["categories"]
    sc.check(f"{tag}: 断点回读校验字节数正确",
             aux.get("resume_verify", {}).get("read_bytes", 0) == expected_resume_verify,
             {"actual": aux.get("resume_verify"), "expected": expected_resume_verify})

    # 内容 + 布局核对（CLI verify 与库 compare 双路）。
    rv = run_cli(["verify", "--image", str(out), "--delta", str(delta_b), "--json"])
    vr = extract_json_object(rv.stdout) or {}
    sc.check(f"{tag}: verify 内容与布局全部通过",
             rv.returncode == 0 and vr.get("ok") is True, rv.stdout[-800:])

    cmp = compare_images(str(out), str(target_b))
    sc.check(f"{tag}: 与目标镜像逐字节+布局一致", cmp["ok"],
             {"same_content": cmp["same_content"], "same_layout": cmp["same_layout"],
              "a_holes": cmp["a"]["holes"], "b_holes": cmp["b"]["holes"]})

    layout = read_layout(str(out))
    sc.check(f"{tag}: 恢复后空洞分布 == 目标",
             [list(e) for e in layout.holes] == [list(h) for h in B_PLANNED["target_holes"]],
             {"observed": [list(e) for e in layout.holes],
              "expected": [list(h) for h in B_PLANNED["target_holes"]]})

    evidence_run.update({
        "resume_returncode": resume.returncode,
        "stats": stats,
        "verify_report": vr,
        "compare": {"same_content": cmp["same_content"],
                    "same_layout": cmp["same_layout"]},
        "restored_layout": {"holes": [list(e) for e in layout.holes],
                           "data_extents": [list(e) for e in layout.data_extents],
                           "allocated_512_sectors": layout.allocated_512_sectors},
        "journal_removed_after_commit": not journal_path.exists(),
    })
    sc.check(f"{tag}: 成功提交后日志已清理", not journal_path.exists())
    return evidence_run


def scenario_b(root: Path) -> Scenario:
    sc = Scenario("B_power_loss_recovery", "数据落盘后断电：断点续恢复 + 累计字节记账")
    d = root / "B-power-loss"
    d.mkdir(parents=True, exist_ok=True)
    base_b, target_b, delta_b = _build_b_images(d)

    with open_package(str(delta_b)) as (manifest, _fd, _start):
        planned = planned_accounting(manifest)
    sc.evidence["planned_accounting"] = planned
    sc.check("规划记账总量闭合到镜像长度",
             planned["segment_copy"]["bytes"] + planned["block_reuse"]["bytes"]
             + planned["hole"]["bytes"] == B_PLANNED["length"], planned)

    # B1：op 序号 2（块复用段）数据 fsync 后、日志提交前断电。
    run1 = _resume_and_check_b(
        sc, d, "data-window", "after-data:2", 2,
        expected_completed=[0, 1],
        expected_resume_verify=131072 + 65536,  # op0 + op1
        planned=planned, base_b=base_b, target_b=target_b, delta_b=delta_b,
    )
    # B2：op 序号 4（复用段）日志提交后断电。
    run2 = _resume_and_check_b(
        sc, d, "journal-commit", "after-journal:4", 4,
        expected_completed=[0, 1, 2, 3, 4],
        expected_resume_verify=131072 + 65536 + 65536 + 131072 + 393216,
        planned=planned, base_b=base_b, target_b=target_b, delta_b=delta_b,
    )
    sc.evidence["crash_runs"] = [run1, run2]
    return sc


# ---------------------------------------------------------------------------
# 场景 C：中段被零覆盖（显式零 vs 空洞）
# ---------------------------------------------------------------------------

def scenario_c(root: Path) -> Scenario:
    sc = Scenario("C_middle_zero_overwrite", "中段显式写零必须还原为已分配数据块，不能当成空洞")
    d = root / "C-middle-zero"
    d.mkdir(parents=True, exist_ok=True)

    N = 2 * MIB
    hole_range = (128 * KIB, 256 * KIB)
    zero_range = (768 * KIB, 1 * MIB)
    base_c = d / "base-c.img"
    target_c = d / "target-c.img"
    delta_c = d / "delta-c.sdp"
    restored_c = d / "restored-c.img"
    stats_c = d / "stats-c.json"

    build_image(base_c, N, [pattern_region(0, N, 7)])
    build_image(target_c, N, [
        pattern_region(0, N, 7),          # 与基底相同的满图案
        punch_region(*hole_range),         # 中段偏前：真正的空洞
        zero_region(*zero_range),          # 中段：显式写零覆盖
    ])

    r = run_cli(["create", "--base", str(base_c), "--target", str(target_c),
                 "--out", str(delta_c), "--stats", str(d / "create-c-stats.json")])
    sc.check("create 退出码 0", r.returncode == 0, r.stderr[-500:])
    if r.returncode != 0:
        return sc

    with open_package(str(delta_c)) as (manifest, pkg_fd, payload_start):
        planned = planned_accounting(manifest)
        copy_ops = [op for op in manifest["operations"] if op["kind"] == "copy"]
        zero_op = next((op for op in copy_ops
                        if op["off"] == zero_range[0] and op["length"] == zero_range[1] - zero_range[0]),
                       None)
        hole_ops = [op for op in manifest["operations"] if op["kind"] == "hole"]
        # 直接从包容器读出该 copy 段载荷，确认确实是零字节。
        payload_all_zero = False
        payload_sha = None
        if zero_op is not None:
            abs_off = payload_absolute_offset(payload_start, zero_op)
            buf = b""
            remaining = zero_op["length"]
            pos = abs_off
            while remaining > 0:
                chunk = os.pread(pkg_fd, min(1 << 20, remaining), pos)
                if not chunk:
                    break
                buf += chunk
                pos += len(chunk)
                remaining -= len(chunk)
            payload_all_zero = len(buf) == zero_range[1] - zero_range[0] and not any(buf)
            payload_sha = zero_op["sha256"]
            expected_zero_sha = sha256_zeros(zero_range[1] - zero_range[0])
            sc.check("零覆盖段以 copy 载荷入包且载荷全为零、散列匹配",
                     payload_all_zero and payload_sha == expected_zero_sha,
                     {"op": zero_op, "payload_sha": payload_sha,
                      "expected_zero_sha": expected_zero_sha,
                      "payload_len": len(buf)})

    sc.evidence["planned_accounting"] = planned
    sc.evidence["zero_range"] = {"start": zero_range[0], "end": zero_range[1],
                                 "length": zero_range[1] - zero_range[0]}
    sc.evidence["hole_range"] = {"start": hole_range[0], "end": hole_range[1]}
    sc.check("清单中唯一 hole 操作对应真实空洞区间",
             len(hole_ops) == 1 and hole_ops[0]["off"] == hole_range[0]
             and hole_ops[0]["length"] == hole_range[1] - hole_range[0],
             hole_ops)
    sc.check("零覆盖区间没有被错误标记为 hole",
             not any(op["kind"] == "hole"
                     and op["off"] <= zero_range[0]
                     and op["off"] + op["length"] >= zero_range[1]
                     for op in manifest["operations"]))

    # 目标自身布局证据：零段是 data extent，空洞段是 hole。
    target_layout = read_layout(str(target_c))
    zero_is_data_target = any(s <= zero_range[0] and e >= zero_range[1]
                             for s, e in target_layout.data_extents)
    hole_is_hole_target = any(s == hole_range[0] and e == hole_range[1]
                              for s, e in target_layout.holes)
    sc.check("目标镜像：零覆盖区位于 data extent（显式零已分配）", zero_is_data_target,
             target_layout.data_extents)
    sc.check("目标镜像：另一中段是真正空洞", hole_is_hole_target, target_layout.holes)

    ra = run_cli(["apply", "--delta", str(delta_c), "--base", str(base_c),
                  "--out", str(restored_c), "--stats", str(stats_c)])
    sc.check("场景 C apply 退出码 0", ra.returncode == 0, ra.stderr[-800:])
    if ra.returncode != 0:
        return sc

    stats = load_json(stats_c)
    acc = stats["io_accounting"]
    sc.check("场景 C 记账：整段复制 256KiB（零载荷）",
             acc["segment_copy"]["read_bytes"] == zero_range[1] - zero_range[0]
             and acc["segment_copy"]["write_bytes"] == zero_range[1] - zero_range[0],
             acc["segment_copy"])
    sc.check("场景 C 记账：块复用 1664KiB",
             acc["block_reuse"]["read_bytes"] == 1703936
             and acc["block_reuse"]["write_bytes"] == 1703936,
             acc["block_reuse"])

    restored_layout = read_layout(str(restored_c))
    zero_is_data_restored = any(s <= zero_range[0] and e >= zero_range[1]
                                for s, e in restored_layout.data_extents)
    hole_is_hole_restored = any(s == hole_range[0] and e == hole_range[1]
                               for s, e in restored_layout.holes)
    sc.check("恢复镜像：零覆盖区仍为已分配 data extent", zero_is_data_restored,
             restored_layout.data_extents)
    sc.check("恢复镜像：真实空洞保持为 hole", hole_is_hole_restored,
             restored_layout.holes)

    cmp = compare_images(str(restored_c), str(target_c))
    sc.check("恢复镜像与目标内容+布局完全一致", cmp["ok"],
             {"same_content": cmp["same_content"], "same_layout": cmp["same_layout"],
              "restored_holes": cmp["a"]["holes"],
              "target_holes": cmp["b"]["holes"]})

    rv = run_cli(["verify", "--image", str(restored_c), "--delta", str(delta_c), "--json"])
    vr = extract_json_object(rv.stdout) or {}
    sc.check("verify 对场景 C 恢复结果判定通过",
             rv.returncode == 0 and vr.get("ok") is True, rv.stdout[-800:])

    # 朴素错误做法对照：把显式零段当成空洞打洞（内容仍为零，散列不变）。
    naive = d / "naive-zero-treated-as-hole.img"
    shutil.copyfile(str(restored_c), str(naive))
    nfd = os.open(str(naive), os.O_RDWR)
    try:
        ok_punch = punch_hole(nfd, zero_range[0], zero_range[1] - zero_range[0])
        os.fsync(nfd)
    finally:
        os.close(nfd)
    sc.check("对照夹具可构造（对零段打洞成功）", ok_punch)
    rn = run_cli(["verify", "--image", str(naive), "--delta", str(delta_c), "--json"])
    nrep = extract_json_object(rn.stdout) or {}
    fields_failed = {m["field"] for m in nrep.get("mismatches", [])}
    content_still_matches = nrep.get("checks", {}).get("content_sha256", {}).get("ok")
    layout_detected = ("holes" in fields_failed) and rn.returncode == 5
    sc.check("朴素“零即空洞”恢复被 verify 以布局不一致抓出", layout_detected,
             {"returncode": rn.returncode, "mismatch_fields": sorted(fields_failed),
              "content_sha_still_matches": content_still_matches,
              "report": nrep})

    sc.evidence.update({
        "restored_stats_accounting": acc,
        "restored_layout": {
            "holes": [list(e) for e in restored_layout.holes],
            "data_extents": [list(e) for e in restored_layout.data_extents],
            "allocated_512_sectors": restored_layout.allocated_512_sectors,
        },
        "target_layout": {
            "holes": [list(e) for e in target_layout.holes],
            "data_extents": [list(e) for e in target_layout.data_extents],
            "allocated_512_sectors": target_layout.allocated_512_sectors,
        },
        "naive_control": {
            "image": str(naive),
            "verify_returncode": rn.returncode,
            "mismatch_fields": sorted(fields_failed),
            "content_sha_unchanged_but_layout_wrong": content_still_matches,
        },
    })
    return sc


# ---------------------------------------------------------------------------
# 总入口
# ---------------------------------------------------------------------------

def run_demo(workdir: Optional[str] = None,
             report_path: Optional[str] = None) -> Dict[str, Any]:
    started = time.time()
    if workdir:
        root = Path(workdir).resolve()
        sparse_ok, sparse_reason = sparse_capable_safe(str(root))
        fs_source = "explicit --workdir"
    else:
        chosen, sparse_ok, sparse_reason = pick_sparse_workdir(None)
        root = Path(chosen) / "sparsedelta-demo"
        fs_source = "auto-selected sparse-capable directory"

    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)

    print(f"[demo] 工作目录: {root}")
    print(f"[demo] 稀疏文件系统: capable={sparse_ok} ({sparse_reason})")
    if not sparse_ok:
        print("[demo] 警告: 该文件系统不暴露稀疏布局，布局类断言可能失败；"
              "建议在 /tmp 或 ext4 上运行")

    report: Dict[str, Any] = {
        "tool": "sparsedelta",
        "tool_version": __version__,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "workdir": str(root),
        "filesystem": {"source": fs_source, "sparse_capable": sparse_ok,
                       "probe_reason": sparse_reason},
        "scenarios": {},
    }

    for builder in (scenario_a, scenario_b, scenario_c):
        print(f"\n[demo] === {builder.__name__} ===")
        try:
            sc = builder(root)
        except Exception as exc:  # 场景级异常也要进报告
            import traceback
            sc = Scenario(builder.__name__, builder.__doc__ or "")
            sc.check("场景未抛异常", False, f"{type(exc).__name__}: {exc}")
            sc.evidence["traceback"] = traceback.format_exc()
        report["scenarios"][sc.name] = sc.to_dict()
        print(f"[demo] {sc.name}: {report['scenarios'][sc.name]['status']} "
              f"({sum(1 for c in sc.checks if c['ok'])}/{len(sc.checks)} 断言)")

    all_passed = all(s["status"] == "passed" for s in report["scenarios"].values())
    report["all_passed"] = all_passed
    report["elapsed_seconds"] = round(time.time() - started, 2)

    # 汇总三类场景中成功恢复的核心记账，便于外部核对。
    accounting_evidence = []
    b_ev = report["scenarios"].get("B_power_loss_recovery", {}).get("evidence", {})
    for run in b_ev.get("crash_runs", []):
        stats = run.get("stats", {})
        acc = stats.get("io_accounting")
        if acc:
            accounting_evidence.append({
                "scenario": "B", "run": run.get("crash_spec"),
                "segment_copy": acc["segment_copy"],
                "block_reuse": acc["block_reuse"],
            })
    c_ev = report["scenarios"].get("C_middle_zero_overwrite", {}).get("evidence", {})
    if "restored_stats_accounting" in c_ev:
        accounting_evidence.append({
            "scenario": "C", "run": "clean-apply",
            "segment_copy": c_ev["restored_stats_accounting"]["segment_copy"],
            "block_reuse": c_ev["restored_stats_accounting"]["block_reuse"],
        })
    report["byte_accounting_evidence"] = accounting_evidence

    out_report = Path(report_path).resolve() if report_path else Path.cwd() / "verification-report.json"
    out_report.parent.mkdir(parents=True, exist_ok=True)
    with open(out_report, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
        f.write("\n")
    report["report_path"] = str(out_report)
    print(f"\n[demo] 报告已写入: {out_report}")
    print(f"[demo] 总体结果: {'ALL PASSED' if all_passed else 'FAILED'}")
    return report


def sparse_capable_safe(path: str) -> Tuple[bool, str]:
    from .extents import sparse_capable
    try:
        os.makedirs(path, exist_ok=True)
        return sparse_capable(path)
    except OSError as exc:
        return False, f"cannot probe {path}: {exc}"
