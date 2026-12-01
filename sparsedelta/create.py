"""生成增量差异包。

规划算法
--------
1. 读取基底 / 目标的布局与逻辑内容散列，构造基底指纹；
2. 按目标镜像的布局把 ``[0, target.length)`` 切成有序段：
   目标 hole extent → ``hole`` 操作（不携带字节，恢复时保持空洞）；
   目标 data extent → 以 ``block_size`` 为粒度逐块与基底同偏移比较：
   - 字节完全相同且基底覆盖该块 → ``reuse``（块复用，恢复时从基底读）；
   - 否则 → ``copy``（整段复制，目标字节作为载荷进入差异包，
     全零块也照常携带——这是“显式写零”与“空洞”的关键区别）；
3. 相邻同处置的块合并为一个操作；每个操作记录其区间逻辑字节的 SHA-256；
4. copy 段载荷按操作顺序拼接进包容器，写入清单。

产出的包只对清单 ``base.fingerprint`` 绑定的基底版本有效。
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import (
    DEFAULT_BLOCK_SIZE,
    IO_CHUNK,
)
from .extents import (
    ImageLayout,
    hash_logical_file,
    read_layout,
    sha256_zeros,
)
from .io_stats import IoStats
from .manifest import (
    build_base_section,
    build_manifest,
    build_target_section,
    make_op,
)
from .package import write_package_file


@dataclass
class CreateResult:
    package_path: str
    manifest: Dict[str, Any]
    package_sha256: str
    stats: Dict[str, Any] = field(default_factory=dict)


def _append_chunk_hasher(hasher: Optional[hashlib._Hash], buf: bytes):
    if hasher is None:
        return hashlib.sha256(buf)
    hasher.update(buf)
    return hasher


def build_operations(
    base_layout: ImageLayout,
    target_layout: ImageLayout,
    base_fd: int,
    target_fd: int,
    block_size: int = DEFAULT_BLOCK_SIZE,
    stats: Optional[IoStats] = None,
) -> List[Dict[str, Any]]:
    """生成有序、全覆盖的操作列表（尚未分配 payload_rel_off）。"""
    operations: List[Dict[str, Any]] = []
    op_id = 0
    target_len = target_layout.length

    # 先把目标布局展开为有序的 (kind, start, end) 区间序列。
    segments: List[tuple] = []
    cursor = 0
    for ds, de in target_layout.data_extents:
        if ds > cursor:
            segments.append(("hole", cursor, ds))
        segments.append(("data", ds, de))
        cursor = de
    if cursor < target_len:
        segments.append(("hole", cursor, target_len))

    for seg_kind, seg_start, seg_end in segments:
        if seg_kind == "hole":
            operations.append(make_op(
                op_id, "hole", seg_start, seg_end - seg_start,
                sha256_zeros(seg_end - seg_start),
            ))
            op_id += 1
            continue

        # data extent：逐块比对，聚合同处置的连续块。
        run_kind: Optional[str] = None
        run_start = seg_start
        run_len = 0
        run_hasher = None

        def flush_run():
            nonlocal op_id, run_kind, run_start, run_len, run_hasher
            if run_kind is None:
                return
            sha = run_hasher.hexdigest() if run_hasher is not None else sha256_zeros(run_len)
            if run_kind == "copy":
                operations.append(make_op(
                    op_id, "copy", run_start, run_len, sha,
                ))
            else:
                operations.append(make_op(
                    op_id, "reuse", run_start, run_len, sha,
                    base_off=run_start,
                ))
            op_id += 1
            run_kind = None
            run_start = seg_start
            run_len = 0
            run_hasher = None

        o = seg_start
        while o < seg_end:
            length = min(block_size, seg_end - o)
            target_buf = os.pread(target_fd, length, o)
            if len(target_buf) != length:
                raise OSError(5, f"short read target image at offset {o}")
            if stats is not None:
                stats.add("create_target_read", read_bytes=len(target_buf))

            same_as_base = False
            if base_layout.length >= o + length:
                base_buf = os.pread(base_fd, length, o)
                if len(base_buf) == length:
                    if stats is not None:
                        stats.add("create_base_read", read_bytes=len(base_buf))
                    same_as_base = base_buf == target_buf

            kind = "reuse" if same_as_base else "copy"
            if run_kind is None:
                run_kind = kind
                run_start = o
                run_hasher = hashlib.sha256(target_buf)
                run_len = length
            elif kind == run_kind:
                run_hasher.update(target_buf)
                run_len += length
            else:
                flush_run()
                run_kind = kind
                run_start = o
                run_hasher = hashlib.sha256(target_buf)
                run_len = length
            o += length
        flush_run()

    return operations


def create_delta(
    base_path: str,
    target_path: str,
    package_path: str,
    block_size: int = DEFAULT_BLOCK_SIZE,
    stats: Optional[IoStats] = None,
) -> CreateResult:
    """从 ``base_path`` → ``target_path`` 生成差异包到 ``package_path``。"""
    if stats is None:
        stats = IoStats()

    base_layout = read_layout(base_path)
    target_layout = read_layout(target_path)
    base_hash = hash_logical_file(base_path, base_layout.length, stats,
                                  category="base_fingerprint")
    target_hash = hash_logical_file(target_path, target_layout.length, stats,
                                   category="target_fingerprint")

    base_fd = os.open(base_path, os.O_RDONLY)
    target_fd = os.open(target_path, os.O_RDONLY)
    try:
        operations = build_operations(
            base_layout, target_layout, base_fd, target_fd,
            block_size=block_size, stats=stats,
        )

        # 为 copy 段分配连续的载荷相对偏移。
        payload_total = 0
        for op in operations:
            if op["kind"] == "copy":
                op["payload_rel_off"] = payload_total
                payload_total += op["length"]

        manifest = build_manifest(
            build_base_section(base_layout, base_hash),
            build_target_section(target_layout, target_hash),
            operations,
            block_size=block_size,
            payload_total=payload_total,
        )

        copy_ops = [op for op in operations if op["kind"] == "copy"]

        def payload_writer(pkg_fd: int) -> None:
            for op in copy_ops:
                remaining = op["length"]
                src_off = op["off"]
                written = 0
                h = hashlib.sha256()
                while remaining > 0:
                    n = min(IO_CHUNK, remaining)
                    buf = os.pread(target_fd, n, src_off + written)
                    if not buf:
                        raise OSError(5, f"payload source short read at {src_off + written}")
                    h.update(buf)
                    os.write(pkg_fd, buf)
                    stats.add("package_write", write_bytes=len(buf))
                    written += len(buf)
                    remaining -= len(buf)
                if h.hexdigest() != op["sha256"]:
                    raise ValueError(
                        f"copy op {op['id']} 载荷重算散列与规划散列不一致"
                    )

        write_package_file(package_path, manifest, payload_writer)
    finally:
        os.close(base_fd)
        os.close(target_fd)

    package_sha = _hash_file(package_path)
    stats.add("package_file", read_bytes=os.path.getsize(package_path))
    return CreateResult(
        package_path=package_path,
        manifest=manifest,
        package_sha256=package_sha,
        stats=stats.as_dict(),
    )


def _hash_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            buf = f.read(IO_CHUNK)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()
