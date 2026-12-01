"""sparsedelta —— 稀疏镜像增量交付工具。

核心概念
--------
恢复稀疏镜像时必须区分三种区间状态：

1. ``hole``（空洞）：文件系统中未分配的数据块，读为零但不占块。
   目标清单的 ``holes`` 记录其分布，恢复时只 ``ftruncate`` / 保持空洞，
   绝不向其中写零（写零会把空洞变成显式零块）。
2. ``explicit-zero``（显式写零）：被真正写入过的全零数据块，属于
   ``data extent``，在清单中随 ``copy`` 段携带零载荷，恢复时正常
    ``pwrite``，落盘后依然是已分配的数据块。
3. ``pending``（尚未拉取）：断点恢复日志中还未完成的操作区间，既不是
   空洞也不是显式零，而是等待从差异包载荷或基底镜像读取的工作单元。

差异包通过清单中的基底指纹（长度 + 逻辑内容散列 + 空洞分布）与生成时的
基底版本强绑定；基底不匹配时拒绝恢复。
"""

__version__ = "1.0.0"
FORMAT = "sparsedelta/1"
FORMAT_VERSION = 1

#: 比对 / 块复用的默认块粒度（与常见文件系统块大小一致）。
DEFAULT_BLOCK_SIZE = 4096

#: 流式 I/O 的分块大小（1 MiB），与镜像块粒度无关。
IO_CHUNK = 1 << 20

#: 统计类别：整段复制（差异包内的整段目标数据载荷）。
CAT_SEGMENT_COPY = "segment_copy"
#: 统计类别：块复用（从基底镜像按偏移复用的块）。
CAT_BLOCK_REUSE = "block_reuse"

CATEGORY_LABELS_ZH = {
    CAT_SEGMENT_COPY: "整段复制",
    CAT_BLOCK_REUSE: "块复用",
    "hole_ops": "空洞区间（无字节 I/O）",
    "resume_verify": "断点后回读校验",
    "final_verify": "恢复后全量校验",
    "base_fingerprint": "基底指纹散列读取",
    "package_read": "差异包读取（清单/容器）",
    "journal_io": "断点日志读写",
}
