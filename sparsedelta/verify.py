"""恢复结果核对：内容散列 + 稀疏布局双重比对。"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from .extents import hash_logical_file, read_layout


def verify_against_manifest(image_path: str, manifest: dict,
                            stats=None) -> Dict[str, Any]:
    """核对镜像是否与清单 target 段描述的内容和布局一致。"""
    target = manifest["target"]
    expected_len = int(target["length"])
    expected_hash = target["content_sha256"]
    expected_holes: List[list] = [list(h) for h in target["holes"]]

    checks: Dict[str, Any] = {}
    if not os.path.exists(image_path):
        return {
            "ok": False,
            "image": image_path,
            "checks": {"exists": False},
            "mismatches": [{"field": "exists", "expected": True, "actual": False}],
        }

    layout = read_layout(image_path)
    actual_hash = hash_logical_file(image_path, expected_len, stats,
                                    category="final_verify")

    checks["exists"] = True
    checks["length"] = {
        "ok": layout.length == expected_len,
        "expected": expected_len,
        "actual": layout.length,
    }
    checks["content_sha256"] = {
        "ok": actual_hash == expected_hash,
        "expected": expected_hash,
        "actual": actual_hash,
    }
    actual_holes = [list(h) for h in layout.holes]
    checks["holes"] = {
        "ok": actual_holes == expected_holes,
        "expected": expected_holes,
        "actual": actual_holes,
    }

    mismatches = []
    for field, check in checks.items():
        if isinstance(check, dict) and check.get("ok") is False:
            mismatches.append({"field": field,
                               "expected": check.get("expected"),
                               "actual": check.get("actual")})

    return {
        "ok": not mismatches,
        "image": image_path,
        "checks": checks,
        "mismatches": mismatches,
        "observed": {
            "data_extents": [list(e) for e in layout.data_extents],
            "holes": actual_holes,
            "allocated_512_sectors": layout.allocated_512_sectors,
        },
    }


def compare_images(path_a: str, path_b: str) -> Dict[str, Any]:
    """逐字节逻辑内容 + 空洞布局比较两个镜像。"""
    layout_a = read_layout(path_a)
    layout_b = read_layout(path_b)
    hash_a = hash_logical_file(path_a, layout_a.length)
    hash_b = hash_logical_file(path_b, layout_b.length)

    same_content = hash_a == hash_b and layout_a.length == layout_b.length
    same_layout = (
        [list(e) for e in layout_a.holes] == [list(e) for e in layout_b.holes]
        and [list(e) for e in layout_a.data_extents]
        == [list(e) for e in layout_b.data_extents]
    )
    return {
        "ok": same_content and same_layout,
        "a": {
            "path": path_a, "length": layout_a.length,
            "content_sha256": hash_a,
            "holes": [list(e) for e in layout_a.holes],
            "data_extents": [list(e) for e in layout_a.data_extents],
            "allocated_512_sectors": layout_a.allocated_512_sectors,
        },
        "b": {
            "path": path_b, "length": layout_b.length,
            "content_sha256": hash_b,
            "holes": [list(e) for e in layout_b.holes],
            "data_extents": [list(e) for e in layout_b.data_extents],
            "allocated_512_sectors": layout_b.allocated_512_sectors,
        },
        "same_content": same_content,
        "same_layout": same_layout,
    }
