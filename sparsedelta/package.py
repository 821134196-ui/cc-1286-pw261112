"""差异包单文件容器。

布局::

    +--------------------------+
    | MAGIC (固定字节)          |  ``SPARSE-DELTA-PKG-V1\\n``
    +--------------------------+
    | uint32 BE header length  |
    +--------------------------+
    | manifest JSON (UTF-8)    |
    +--------------------------+
    | payload 区                |  所有 copy 段按 operations 顺序首尾拼接，
    |                          |  段内偏移由 op.payload_rel_off 给出
    +--------------------------+

容器本身不压缩（增量性来自“只携带变化段 + 基底复用引用”），每段载荷的
SHA-256 记录在清单 op 中，恢复时流式校验。
"""

from __future__ import annotations

import json
import os
import struct
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Tuple

from .errors import PackageFormatError
from .manifest import validate_manifest

MAGIC = b"SPARSE-DELTA-PKG-V1\n"
MAGIC_LEN = len(MAGIC)
_U32 = struct.Struct(">I")

#: 清单头部（magic + 长度前缀）的固定开销。
HEADER_PREFIX_LEN = MAGIC_LEN + _U32.size


def serialize_header(manifest: Dict[str, Any]) -> bytes:
    body = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=False).encode("utf-8")
    return MAGIC + _U32.pack(len(body)) + body


def header_length_of(manifest_bytes: bytes) -> int:
    return len(manifest_bytes)


def write_package_file(path: str, manifest: Dict[str, Any],
                       payload_writer) -> None:
    """写出完整差异包。

    ``payload_writer(pkg_fd)`` 负责按 ``manifest["operations"]`` 中 copy 段
    的顺序把载荷写入当前文件偏移；调用前头部已写完，写入位置即 payload 区起点。
    写入先落到 ``path + ".tmp"`` 再原子改名，避免半成品包被当作有效包。
    """
    validate_manifest(manifest)
    header = serialize_header(manifest)
    tmp_path = path + ".tmp"
    fd = os.open(tmp_path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, header)
        # 头部之后即 payload 区起点（copy 段按清单顺序首尾拼接）。
        payload_start = os.lseek(fd, 0, os.SEEK_CUR)
        if payload_start != len(header):
            raise PackageFormatError("payload 起点计算异常")
        payload_writer(fd)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, path)


@contextmanager
def open_package(path: str) -> Iterator[Tuple[Dict[str, Any], int, int]]:
    """打开差异包，产出 ``(manifest, pkg_fd, payload_start)``。

    读取方应通过 ``os.pread(pkg_fd, n, payload_start + rel_off)`` 访问载荷。
    """
    fd = os.open(path, os.O_RDONLY)
    try:
        magic = os.read(fd, MAGIC_LEN)
        if magic != MAGIC:
            raise PackageFormatError(
                f"不是 sparsedelta 差异包（magic 不匹配）: {path}"
            )
        len_buf = b""
        while len(len_buf) < _U32.size:
            chunk = os.read(fd, _U32.size - len(len_buf))
            if not chunk:
                raise PackageFormatError("差异包头部被截断")
            len_buf += chunk
        (header_len,) = _U32.unpack(len_buf)
        if header_len <= 0 or header_len > (512 << 20):
            raise PackageFormatError(f"非法 manifest 长度: {header_len}")
        header = b""
        while len(header) < header_len:
            chunk = os.read(fd, min(1 << 20, header_len - len(header)))
            if not chunk:
                raise PackageFormatError("manifest 被截断")
            header += chunk
        try:
            manifest = json.loads(header.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PackageFormatError(f"manifest JSON 解析失败: {exc}") from exc
        validate_manifest(manifest)
        payload_start = os.lseek(fd, 0, os.SEEK_CUR)
        yield manifest, fd, payload_start
    finally:
        os.close(fd)


def payload_absolute_offset(payload_start: int, op: Dict[str, Any]) -> int:
    return payload_start + int(op["payload_rel_off"])
