# sparsedelta —— 稀疏镜像增量交付工具

恢复稀疏镜像时必须区分三种本质不同的区间：

| 状态 | 含义 | 文件系统表现 | 工具处理 |
|---|---|---|---|
| **空洞 hole** | 从未写入 / 被 `PUNCH_HOLE` 释放的区间，读为零但不占块 | `SEEK_HOLE` 覆盖、`st_blocks` 不计 | 清单记录 `holes`；恢复时只 `ftruncate`，**不写零**，保持空洞 |
| **显式写零 explicit-zero** | 真正 `pwrite` 过的全零块 | 属于 `SEEK_DATA` 的 data extent，占用块 | 作为 `copy` 段把**零字节载荷**打进差异包，恢复时正常写盘，布局仍是已分配数据块 |
| **尚未拉取 pending** | 断电 / 中断时还没完成的操作区间 | 断点日志中状态为 `pending` | 日志记录每个 op 的完成状态与累计记账；续恢复时回读校验已完成段、重放未完成段 |

工具用 Python 3 标准库实现（无第三方依赖），提供 `create / apply / verify / compare / inspect / status / demo` 七个子命令，并自带 10 个 unittest 与一个三场景端到端验证器。

## 快速开始

```bash
# 一键运行全部测试 + 三类规定场景核对（产出 verification-report.json）
bash scripts/run_verification.sh

# 或只跑场景验证
python3 -m sparsedelta demo --report verification-report.json

# 也可以用仓库根目录的可执行包装器
./sparse-delta create --base base.img --target target.img --out delta.sdp
```

场景工作目录默认自动选择**支持稀疏语义的文件系统**（探测 `SEEK_DATA/SEEK_HOLE`）：
优先 `--workdir` / `$SPARSEDELTA_WORKDIR` / `$TMPDIR` / `/tmp` / `/var/tmp` / 当前目录。
本容器中 `/workspace` 是 9p/drvfs 挂载（不暴露空洞、`PUNCH_HOLE` 返回 EOPNOTSUPP），
而 `/tmp` 是 overlay（ext4 语义），因此验证夹具与证据自动落在 `/tmp/sparsedelta-demo/`。

## 典型用法

```bash
# 1) 生成差异包（清单内含基底绑定、数据散列、空洞分布、最终长度）
python3 -m sparsedelta create \
    --base base.img --target target.img --out delta.sdp \
    --stats create-stats.json

# 2) 在与生成时完全相同的基底上恢复（基底不符直接退出码 3，不写任何输出）
python3 -m sparsedelta apply \
    --delta delta.sdp --base base.img --out restored.img \
    --stats restore-stats.json

# 3) 核对恢复结果的内容（SHA-256）与布局（空洞分布）
python3 -m sparsedelta verify --image restored.img --delta delta.sdp --json
python3 -m sparsedelta compare --a restored.img --b target.img

# 4) 查看清单 / 断点进度
python3 -m sparsedelta inspect --delta delta.sdp
python3 -m sparsedelta status --out restored.img --json
```

断电模拟与续恢复：

```bash
# 在“第 2 个 op 数据已 fsync、日志尚未提交”时 SIGKILL 自身（模拟落盘后断电）
python3 -m sparsedelta apply --delta delta.sdp --base base.img \
    --out restored.img --inject-crash after-data:2
# 再次执行同一命令即自动续恢复（也可显式 --resume；--no-resume 从头重来）
python3 -m sparsedelta apply --delta delta.sdp --base base.img \
    --out restored.img --stats restore-stats.json
```

崩溃点语法：`after-data:<序号>`（数据落盘后、日志提交前）与
`after-journal:<序号>`（日志原子提交后）；序号按清单 `operations` 的 0 基顺序。

## 清单与差异包格式

差异包是单文件容器（魔数 `SPARSE-DELTA-PKG-V1\n` + uint32 BE 清单长度 +
UTF-8 JSON 清单 + 按 `operations` 顺序拼接的 copy 载荷）。清单关键字段：

```jsonc
{
  "format": "sparsedelta/1",
  "base": {                       // 生成时的基底版本（绑定依据）
    "length": 4194304,
    "content_sha256": "...",      // 基底逻辑字节流 SHA-256（空洞按零读）
    "holes": [[262144, 393216]],  // 基底空洞分布
    "layout_sha256": "...",
    "fingerprint": "<sha256 of 规范化 {length,content_sha256,holes}>"
  },
  "target": {
    "length": 4194304,            // 最终长度
    "content_sha256": "...",      // 目标数据散列
    "holes": [[262144, 393216], [1048576, 1310720]],  // 空洞分布
    "data_extents": [[0, 262144], ...],
    "allocated_512_sectors": 7424
  },
  "block_size": 4096,
  "operations": [ /* 有序、互不重叠、无缝覆盖 [0,target.length) */ ],
  "payload": {"total_length": 589824}
}
```

操作类型：

- `{"kind":"hole","off","length","sha256"}`：目标空洞，不携带字节；
- `{"kind":"copy","off","length","sha256","payload_rel_off"}`：整段复制，
  载荷是目标区间的原始字节（**全零段也原样携带**，以保留显式零的已分配布局）；
- `{"kind":"reuse","off","length","sha256","base_off"}`：块复用，
  恢复时从基底同偏移读取相同字节写入输出。

`apply` 第一步就重算实际基底的 `(length, content_sha256, holes)` 并与
`base` 三元组逐项比对；任一不符抛 `BaseMismatchError`（退出码 3）并打印
逐字段差异，且在创建暂存文件之前拒绝。因此**差异包只适用于生成时的基底版本**——
即使两个基底内容相同但空洞布局不同（例如“零是空洞”与“零是显式写块”），
也视为不同基底。

退出码：`0` 成功；`2` 用法/IO 错误；`3` 基底失配；`4` 包/清单非法；
`5` 恢复后核对失败；`6` 断点日志不一致。

## 崩溃一致性与字节记账

- 恢复写入 `<out>.part` 暂存文件；进度写入 `<out>.journal.json`
  （每个 op：`pwrite` → `fsync(镜像)` → 原子替换日志 + fsync 目录）。
- 日志记录已完成 op、差异包 SHA-256、计划快照和**累计 I/O 记账**。
- 续恢复时对已完成 op 回读区间重算 SHA-256：一致才跳过，不一致则重放
  （`pwrite` 幂等）；崩溃在数据窗口内未提交日志的 op 会被安全重放。
- 全部 op 完成后做全量内容散列 + 空洞布局核对，通过后才 `rename` 为最终
  镜像并删除日志；若发现 rename 后、删日志前崩溃，重跑会核验既有输出并直接收尾。
- `--stats` 输出的 `io_accounting` 是题目要求的两项核心记账（跨崩溃进程累计）：

```json
"io_accounting": {
  "segment_copy": {"label_zh": "整段复制", "read_bytes": 589824,
                   "write_bytes": 589824, "operations": 3},
  "block_reuse":  {"label_zh": "块复用",   "read_bytes": 3211264,
                   "write_bytes": 3211264, "operations": 5}
}
```

读字节分别来自差异包载荷 / 基底镜像，写字节均为写入恢复镜像的逻辑字节；
另有 `resume_verify`（断点回读校验）、`final_verify`（全量核对）、
`base_fingerprint` 等辅助类别单独列账。

## 规定场景的核对结果（本次实跑）

证据报告：[`verification-report.json`](verification-report.json)
（43/43 断言通过；测试套件 10/10 通过）。夹具与中间产物在
`/tmp/sparsedelta-demo/`（自动选择的稀疏文件系统）。

### A. 失配基底（`A-mismatched-base/`，1 MiB 镜像，包 67,551 B）

| 错误基底 | CLI 退出码 | 结果 |
|---|---|---|
| 同长度、内容不同（seed 99 vs 绑定 seed 11） | 3 | 拒绝；`content_sha256` 逐字段失配；无 `restored.img` / `.part` / `.journal.json` |
| 不同长度（2 MiB） | 3 | 拒绝；`length` 与 `content_sha256` 均失配 |
| 正确基底（对照） | 0 | 恢复成功，`verify --json` 判定内容+布局一致 |

### B. 落盘数据后断电（`B-power-loss/`，4 MiB 镜像，包 593,057 B）

目标布局：空洞 `[256KiB,384KiB)`、`[1MiB,1280KiB)`；变化段 3 处；
其余与基底相同。规划记账闭合：整段复制 589,824 B（576 KiB，3 段）、
块复用 3,211,264 B（3,136 KiB，5 段）、空洞 393,216 B（384 KiB，2 段）。

| 故障注入 | 崩溃进程 | 崩溃时日志 | 续恢复回读校验 | 最终记账（读=写） | 核对 |
|---|---|---|---|---|---|
| `after-data:2`（op2 数据 fsync 后、日志前） | rc=-9 (SIGKILL) | completed `[0,1]`，8 个区间 pending（`status` 可见） | 196,608 B（op0+op1） | 复制 589,824 B / 复用 3,211,264 B | verify + compare 全通过；空洞精确为两段 |
| `after-journal:4`（op4 日志提交后） | rc=-9 | completed `[0..4]` | 786,432 B（op0–op4 区间） | 同上，跨进程累计完全一致 | 同上；提交后日志已清理 |

### C. 中段被零覆盖（`C-middle-zero/`，2 MiB 镜像，包 264,164 B）

- 目标同时包含：真实空洞 `[128KiB,256KiB)`（punch）与中段显式零覆盖
  `[768KiB,1MiB)`（256 KiB 全零 `pwrite`，已分配）。
- 差异包操作：复用 3 段共 1,703,936 B；**整段复制 1 段 262,144 B，
  载荷经容器直读确认全零且 SHA-256 = `sha256(262144 个 0)`**；空洞 1 段。
- 恢复后布局：`holes=[[131072,262144]]`，
  `data_extents=[[0,131072],[262144,2097152]]`（零中段与相邻数据合并为
  已分配大 extent），`allocated_512_sectors=3840`（=1920 KiB，恰为总长减空洞），
  与目标 `compare` 完全一致。
- **对照实验**：把正确恢复镜像的零中段 `PUNCH_HOLE`（即“零即空洞”的朴素做法），
  其逻辑内容散列仍然正确（空洞读零），但 `verify` 以退出码 5 报
  `mismatch_fields=["holes"]`——证明只比数据散列不够，空洞分布必须入清单并核对。

## 项目结构

```
sparsedelta/
  __init__.py      常量与类别标签
  errors.py        错误类型与退出码
  extents.py       SEEK_DATA/HOLE 布局枚举、逻辑散列、稀疏能力探测、punch
  io_stats.py      分类读/写字节记账
  manifest.py      清单模型、基底指纹、覆盖关系校验
  package.py       .sdp 单文件容器读写
  create.py        差异规划（目标布局扫洞 + 块比对 + 段合并）与打包
  apply.py         基底校验、断点日志、崩溃注入、续恢复、双校验、记账
  verify.py        清单核对与双镜像 content+layout 比较
  cli.py           argparse 命令行
  demo.py          三场景端到端验证器与 JSON 报告
tests/test_sparsedelta.py   10 个 unittest（含子进程崩溃用例）
scripts/run_verification.sh 一键测试+场景
verification-report.json    本次实跑的完整证据（43 项断言 + 记账）
sparse-delta                可执行入口包装器
```

## 设计要点与边界

- 比对粒度默认 4096 B（可用 `create --block-size` 调整）；段在同处置相邻块上合并，
  操作区间按偏移有序且无缝全覆盖，清单校验会拒绝任何不闭合 / 重叠 / 越界的操作序列。
- 数据散列是**逻辑字节流** SHA-256（空洞按零读）；布局身份由空洞分布（含其规范化散列
  与组合指纹）独立承载，二者缺一不可。
- 工具不依赖 reflink / 特定文件系统克隆能力，块复用通过“从基底定位读 + 写暂存”
  实现并如实记账，因此在 ext4/xfs/tmpfs/overlay 等支持 SEEK 的文件系统上行为一致；
  在不暴露稀疏布局的文件系统上，工具仍保证字节级正确，但布局区分能力取决于内核/FS
  上报（`demo` 会先探测并自动选择可用目录）。
