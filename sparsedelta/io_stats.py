"""I/O 字节记账。

所有经过工具的数据面读写都通过 :class:`IoStats` 计数，按交付机制分类：

* ``segment_copy``（整段复制）：从差异包读取目标段载荷并写入暂存镜像；
* ``block_reuse``（块复用）：从基底镜像按相同偏移读取未变化块并写入暂存镜像。

另外记录校验、指纹、日志等辅助 I/O，便于审计，但要求的两项核心记账
始终以 ``segment_copy`` / ``block_reuse`` 两个键原样输出。
"""

from __future__ import annotations

import copy
from typing import Dict, Optional

from . import CATEGORY_LABELS_ZH


class IoStats:
    """累计的读/写字节与操作数。"""

    def __init__(self, data: Optional[dict] = None):
        self.categories: Dict[str, Dict[str, int]] = {}
        if data:
            loaded = data.get("categories", data)
            if isinstance(loaded, dict):
                for key, val in loaded.items():
                    if isinstance(val, dict):
                        self.categories[key] = {
                            "read_bytes": int(val.get("read_bytes", 0)),
                            "write_bytes": int(val.get("write_bytes", 0)),
                            "operations": int(val.get("operations", 0)),
                        }

    def add(self, category: str, read_bytes: int = 0, write_bytes: int = 0,
            operations: int = 0) -> None:
        cat = self.categories.setdefault(
            category,
            {"read_bytes": 0, "write_bytes": 0, "operations": 0},
        )
        cat["read_bytes"] += int(read_bytes)
        cat["write_bytes"] += int(write_bytes)
        cat["operations"] += int(operations)

    def as_dict(self) -> dict:
        cats = {k: dict(v) for k, v in self.categories.items()}
        totals = {
            "read_bytes": sum(c["read_bytes"] for c in cats.values()),
            "write_bytes": sum(c["write_bytes"] for c in cats.values()),
            "operations": sum(c["operations"] for c in cats.values()),
        }
        # 顶层显式给出题目要求的两项记账，键名稳定，便于外部核对。
        accounting = {}
        for key in ("segment_copy", "block_reuse"):
            c = cats.get(key, {"read_bytes": 0, "write_bytes": 0, "operations": 0})
            accounting[key] = {
                "label_zh": CATEGORY_LABELS_ZH[key],
                "read_bytes": c["read_bytes"],
                "write_bytes": c["write_bytes"],
                "operations": c["operations"],
            }
        return {"categories": cats, "io_accounting": accounting, "totals": totals}

    @classmethod
    def from_dict(cls, data: dict) -> "IoStats":
        return cls(copy.deepcopy(data))
