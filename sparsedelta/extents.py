"""稀疏镜像的布局探测与逻辑散列。

布局信息通过 Linux 的 ``lseek(SEEK_DATA/SEEK_HOLE)`` 获取：

* data extent —— 文件中已分配（或文件系统报告为数据）的区间；
* hole extent —— 数据区间之间 / 首尾的空洞，读为零但通常不占块。

注意：某些文件系统（典型如 WSL 的 9p/drvfs 挂载）不暴露稀疏语义，
会把整个文件报告为单个 data extent 且 ``fallocate(PUNCH_HOLE)``
返回 EOPNOTSUPP。:func:`sparse_capable` 会在运行场景前探测目标目录。
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import tempfile
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence, Tuple

from . import IO_CHUNK

try:  # Linux 上这些常量必然存在，保留兜底以便在其他平台导入。
    SEEK_DATA = os.SEEK_DATA  # type: ignore[attr-defined]
    SEEK_HOLE = os.SEEK_HOLE  # type: ignore[attr-defined]
except AttributeError:  # pragma: no cover
    SEEK_DATA = 3
    SEEK_HOLE = 4

Extent = Tuple[int, int]  # 半开区间 [start, end)


@dataclass
class ImageLayout:
    """镜像的长度与布局（data / hole 区间均按偏移升序、互不重叠）。"""

    length: int
    data_extents: List[Extent] = field(default_factory=list)
    holes: List[Extent] = field(default_factory=list)
    allocated_512_sectors: int = 0

    def to_manifest(self) -> dict:
        return {
            "length": self.length,
            "data_extents": [list(e) for e in self.data_extents],
            "holes": [list(e) for e in self.holes],
            "allocated_512_sectors": self.allocated_512_sectors,
        }


def merge_extents(extents: Iterable[Extent]) -> List[Extent]:
    """合并相邻 / 重叠区间并按起点排序。"""
    ordered = sorted((int(s), int(e)) for s, e in extents if e > s)
    merged: List[Extent] = []
    for s, e in ordered:
        if merged and s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    return merged


def holes_from_data(length: int, data_extents: Sequence[Extent]) -> List[Extent]:
    """由 data extents 求补集得到空洞分布。"""
    holes: List[Extent] = []
    cursor = 0
    for s, e in merge_extents(data_extents):
        if s > cursor:
            holes.append((cursor, s))
        if e > cursor:
            cursor = e
    if cursor < length:
        holes.append((cursor, length))
    return holes


def enumerate_data_extents(fd: int) -> List[Extent]:
    """枚举已打开文件描述符的全部 data extent。

    全空洞文件第一次 ``SEEK_DATA`` 即返回 ``ENXIO``，此时返回空列表。
    """
    length = os.fstat(fd).st_size
    data: List[Extent] = []
    try:
        off = os.lseek(fd, 0, SEEK_DATA)
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            return []
        raise

    guard = 0
    while off < length:
        guard += 1
        if guard > length + 2:  # 防御畸形文件系统导致的死循环
            raise OSError(errno.EIO, "SEEK_DATA/HOLE enumeration did not advance")
        try:
            hole = os.lseek(fd, off, SEEK_HOLE)
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                hole = length
            else:
                raise
        if hole <= off:  # 异常实现：强制前进
            hole = min(length, off + 1)
        data.append((off, min(hole, length)))
        try:
            nxt = os.lseek(fd, hole, SEEK_DATA)
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                break
            raise
        if nxt <= hole:
            nxt = hole
        off = nxt
    return merge_extents(data)


def read_layout(path: str) -> ImageLayout:
    """读取路径对应镜像的完整布局。"""
    fd = os.open(path, os.O_RDONLY)
    try:
        st = os.fstat(fd)
        data = enumerate_data_extents(fd)
        sectors = st.st_blocks
    finally:
        os.close(fd)
    length = st.st_size
    return ImageLayout(
        length=length,
        data_extents=data,
        holes=holes_from_data(length, data),
        allocated_512_sectors=sectors,
    )


def layout_of_fd(fd: int) -> ImageLayout:
    """对已打开（任意读写模式）的 fd 读取布局，不依赖路径。"""
    st = os.fstat(fd)
    data = enumerate_data_extents(fd)
    length = st.st_size
    return ImageLayout(
        length=length,
        data_extents=data,
        holes=holes_from_data(length, data),
        allocated_512_sectors=st.st_blocks,
    )


def canonical_extents(extents: Sequence[Extent]) -> bytes:
    """空洞分布的规范化字节表示（用于散列 / 指纹）。"""
    import json

    return json.dumps(
        [[int(s), int(e)] for s, e in extents],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def layout_hash(holes: Sequence[Extent]) -> str:
    return hashlib.sha256(canonical_extents(holes)).hexdigest()


def sha256_zeros(length: int, chunk: int = IO_CHUNK) -> str:
    """计算 ``length`` 个零字节的 SHA-256（不一次性分配）。"""
    h = hashlib.sha256()
    zero_block = b"\x00" * min(chunk, max(1, length))
    remaining = length
    while remaining > 0:
        n = min(len(zero_block), remaining)
        h.update(zero_block[:n])
        remaining -= n
    return h.hexdigest()


def hash_logical_file(
    path: str,
    length: Optional[int] = None,
    stats=None,
    category: str = "base_fingerprint",
) -> str:
    """计算镜像**逻辑字节流**（空洞读为零）的 SHA-256。

    这是清单中的“数据散列”。它只描述内容；布局差异由空洞分布单独承载。
    """
    fd = os.open(path, os.O_RDONLY)
    try:
        if length is None:
            length = os.fstat(fd).st_size
        h = hashlib.sha256()
        done = 0
        while done < length:
            buf = os.read(fd, min(IO_CHUNK, length - done))
            if not buf:
                break
            h.update(buf)
            if stats is not None:
                stats.add(category, read_bytes=len(buf))
            done += len(buf)
        if done != length:
            raise OSError(errno.EIO, f"short read while hashing {path}: {done}/{length}")
        return h.hexdigest()
    finally:
        os.close(fd)


def hash_fd_range(fd: int, offset: int, length: int, stats=None,
                  category: str = "resume_verify") -> str:
    """对 fd 的 ``[offset, offset+length)`` 区间计算 SHA-256（带记账）。"""
    h = hashlib.sha256()
    done = 0
    while done < length:
        n = min(IO_CHUNK, length - done)
        buf = os.pread(fd, n, offset + done)
        if not buf:
            raise OSError(errno.EIO, f"short read at offset {offset + done}")
        h.update(buf)
        if stats is not None:
            stats.add(category, read_bytes=len(buf))
        done += len(buf)
    return h.hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            buf = f.read(IO_CHUNK)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


_LIBC = ctypes.CDLL(None, use_errno=True)
FALLOC_FL_PUNCH_HOLE = 0x02
FALLOC_FL_KEEP_SIZE = 0x01


def punch_hole(fd: int, offset: int, length: int) -> bool:
    """对已打开 fd 打洞。

    返回 True 表示成功；False 表示文件系统不支持（调用方需知晓布局可能
    无法按空洞呈现）。其他错误抛出 OSError。
    """
    if length <= 0:
        return True
    rc = _LIBC.fallocate(
        fd,
        FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
        ctypes.c_uint64(offset),
        ctypes.c_uint64(length),
    )
    if rc == 0:
        return True
    err = ctypes.get_errno()
    if err in (errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL):
        return False
    raise OSError(err, os.strerror(err))


def sparse_capable(dirpath: str) -> Tuple[bool, str]:
    """探测目录所在文件系统能否真实呈现空洞与显式零的布局差异。

    构造 1 MiB 文件：ftruncate 后在 0 和 512 KiB 各写 4 KiB。
    支持稀疏的文件系统应在中间报告 ``[4096, 524288)`` 空洞，且
    显式写入块出现在 data extents 中。
    """
    probe_path = None
    try:
        fd, probe_path = tempfile.mkstemp(prefix=".sd-sparse-probe-", dir=dirpath)
        os.close(fd)
        fd = os.open(probe_path, os.O_RDWR)
        try:
            os.ftruncate(fd, 1 << 20)
            os.pwrite(fd, b"\x5a" * 4096, 0)
            os.pwrite(fd, b"\xa5" * 4096, 512 * 1024)
            os.fsync(fd)
            layout = layout_of_fd(fd)
        finally:
            os.close(fd)
        gap_ok = any(s <= 4096 and e >= 524288 for s, e in layout.holes)
        data_ok = any(s == 0 and e >= 4096 for s, e in layout.data_extents) and \
            any(s <= 512 * 1024 < e for s, e in layout.data_extents)
        if gap_ok and data_ok:
            return True, "SEEK_DATA/SEEK_HOLE reports real holes"
        return False, (
            f"layout reported data_extents={layout.data_extents[:4]} "
            f"holes={layout.holes[:4]}; filesystem hides sparse layout"
        )
    except OSError as exc:
        return False, f"probe failed: {exc}"
    finally:
        if probe_path and os.path.exists(probe_path):
            try:
                os.unlink(probe_path)
            except OSError:
                pass


def pick_sparse_workdir(preferred: Optional[str] = None) -> Tuple[str, bool, str]:
    """挑选一个支持稀疏语义的工作目录。

    优先级：显式 ``preferred`` → ``$SPARSEDELTA_WORKDIR`` →
    ``$TMPDIR`` → ``/tmp`` → ``/var/tmp`` → 当前目录。
    返回 ``(目录, 是否稀疏可用, 说明)``。目录会被创建。
    """
    candidates = []
    if preferred:
        candidates.append(preferred)
    env_dir = os.environ.get("SPARSEDELTA_WORKDIR")
    if env_dir:
        candidates.append(env_dir)
    for key in ("TMPDIR",):
        if os.environ.get(key):
            candidates.append(os.environ[key])
    candidates.extend(["/tmp", "/var/tmp", os.getcwd()])

    last_reason = "no candidates"
    for cand in candidates:
        try:
            os.makedirs(cand, exist_ok=True)
        except OSError as exc:
            last_reason = f"cannot create {cand}: {exc}"
            continue
        ok, reason = sparse_capable(cand)
        if ok:
            return cand, True, reason
        last_reason = f"{cand}: {reason}"
    # 全部不支持：退回第一个可创建目录，调用方据此降级为“仅内容校验”。
    fallback = candidates[-1]
    os.makedirs(fallback, exist_ok=True)
    return fallback, False, last_reason
