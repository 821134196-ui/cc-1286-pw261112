"""清单（manifest）数据模型与基底指纹。

清单是差异包的头部 JSON，记录：

* ``base``：生成时基底版本的三元组 —— 最终长度无关，这里是基底的
  ``length`` + 逻辑内容散列 ``content_sha256`` + 空洞分布 ``holes``，
  外加三者的组合指纹 ``fingerprint``。差异包只能应用于该基底；
* ``target``：目标镜像的 ``length``、数据散列、空洞分布、data extents；
* ``operations``：有序、互不重叠且完整覆盖 ``[0, target.length)`` 的
  恢复操作（``hole`` / ``copy`` / ``reuse``）。
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from . import FORMAT, FORMAT_VERSION, __version__
from .errors import PackageFormatError
from .extents import Extent, layout_hash


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def base_fingerprint(length: int, content_sha256: str,
                     holes: Sequence[Extent]) -> str:
    """基底版本指纹：长度 + 数据散列 + 空洞分布的组合散列。"""
    import hashlib

    payload = {
        "length": int(length),
        "content_sha256": content_sha256,
        "holes": [[int(s), int(e)] for s, e in holes],
    }
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def build_base_section(layout, content_sha: str) -> Dict[str, Any]:
    return {
        "length": layout.length,
        "content_sha256": content_sha,
        "holes": [list(e) for e in layout.holes],
        "layout_sha256": layout_hash(layout.holes),
        "fingerprint": base_fingerprint(layout.length, content_sha, layout.holes),
    }


def build_target_section(layout, content_sha: str) -> Dict[str, Any]:
    return {
        "length": layout.length,
        "content_sha256": content_sha,
        "holes": [list(e) for e in layout.holes],
        "data_extents": [list(e) for e in layout.data_extents],
        "layout_sha256": layout_hash(layout.holes),
        "allocated_512_sectors": layout.allocated_512_sectors,
    }


def make_op(op_id: int, kind: str, off: int, length: int, sha256: str,
            payload_rel_off: Optional[int] = None,
            base_off: Optional[int] = None) -> Dict[str, Any]:
    if kind not in ("hole", "copy", "reuse"):
        raise ValueError(f"unknown op kind: {kind}")
    op: Dict[str, Any] = {
        "id": int(op_id),
        "kind": kind,
        "off": int(off),
        "length": int(length),
        "sha256": sha256,
    }
    if kind == "copy":
        if payload_rel_off is not None:
            op["payload_rel_off"] = int(payload_rel_off)
        # payload_rel_off 可在规划后统一分配，validate_manifest 会强制检查。
    if kind == "reuse":
        op["base_off"] = int(off if base_off is None else base_off)
    return op


def build_manifest(base_section: dict, target_section: dict,
                   operations: List[dict], block_size: int,
                   payload_total: int) -> Dict[str, Any]:
    manifest = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "tool": "sparsedelta",
        "tool_version": __version__,
        "created_utc": utc_now(),
        "block_size": int(block_size),
        "base": base_section,
        "target": target_section,
        "operations": operations,
        "payload": {"total_length": int(payload_total)},
    }
    validate_manifest(manifest)
    return manifest


def validate_manifest(m: Any) -> None:
    """结构与覆盖关系校验；失败抛 :class:`PackageFormatError`。"""
    if not isinstance(m, dict):
        raise PackageFormatError("manifest 不是 JSON 对象")
    if m.get("format") != FORMAT:
        raise PackageFormatError(f"不支持的包格式: {m.get('format')!r}")
    for section, required in (
        ("base", ("length", "content_sha256", "holes", "fingerprint")),
        ("target", ("length", "content_sha256", "holes")),
    ):
        sec = m.get(section)
        if not isinstance(sec, dict):
            raise PackageFormatError(f"manifest 缺少 {section} 段")
        for key in required:
            if key not in sec:
                raise PackageFormatError(f"manifest.{section} 缺少字段 {key}")
        if not isinstance(sec["holes"], list):
            raise PackageFormatError(f"manifest.{section}.holes 必须是数组")
    target_len = int(m["target"]["length"])
    ops = m.get("operations")
    if not isinstance(ops, list) or not ops:
        raise PackageFormatError("manifest.operations 必须是非空数组")

    # 操作区间必须有序、互不重叠且完整覆盖 [0, target.length)。
    cursor = 0
    seen_ids = set()
    payload_total = int(m.get("payload", {}).get("total_length", -1))
    payload_seen = 0
    for op in ops:
        if not isinstance(op, dict):
            raise PackageFormatError("operation 必须是对象")
        oid = op.get("id")
        if oid in seen_ids:
            raise PackageFormatError(f"operation id 重复: {oid}")
        seen_ids.add(oid)
        kind = op.get("kind")
        off = int(op.get("off", -1))
        length = int(op.get("length", -1))
        if kind not in ("hole", "copy", "reuse"):
            raise PackageFormatError(f"非法 operation kind: {kind!r}")
        if length <= 0:
            raise PackageFormatError(f"op {oid} 长度必须为正")
        if off != cursor:
            raise PackageFormatError(
                f"op {oid} 区间 [{off},{off + length}) 与覆盖游标 {cursor} 不衔接"
            )
        if off + length > target_len:
            raise PackageFormatError(f"op {oid} 超出目标长度 {target_len}")
        if not isinstance(op.get("sha256"), str) or len(op["sha256"]) != 64:
            raise PackageFormatError(f"op {oid} 缺少合法 sha256")
        if kind == "copy":
            rel = op.get("payload_rel_off")
            if not isinstance(rel, int) or rel < 0:
                raise PackageFormatError(f"copy op {oid} 缺少 payload_rel_off")
            if rel != payload_seen:
                raise PackageFormatError(
                    f"copy op {oid} 的 payload 偏移 {rel} 与连续载荷游标 "
                    f"{payload_seen} 不一致"
                )
            payload_seen += length
        if kind == "reuse" and not isinstance(op.get("base_off"), int):
            raise PackageFormatError(f"reuse op {oid} 缺少 base_off")
        cursor = off + length
    if cursor != target_len:
        raise PackageFormatError(
            f"operations 覆盖到 {cursor}，但目标长度为 {target_len}（存在未覆盖区间）"
        )
    if payload_total >= 0 and payload_total != payload_seen:
        raise PackageFormatError(
            f"payload.total_length={payload_total} 与 copy 段总长度 {payload_seen} 不一致"
        )

    # 基底指纹必须与三元组自洽。
    base = m["base"]
    expected_fp = base_fingerprint(
        int(base["length"]), base["content_sha256"],
        [tuple(h) for h in base["holes"]],
    )
    if base["fingerprint"] != expected_fp:
        raise PackageFormatError("base.fingerprint 与 length/content_sha256/holes 不自洽")
