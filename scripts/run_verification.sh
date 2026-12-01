#!/usr/bin/env bash
# 一键验证：单元/集成测试 + 题目要求的三类场景端到端核对。
# 产出：
#   verification-report.json   三类场景的断言结果与字节记账证据
# 场景工作目录默认自动选择支持稀疏语义的文件系统（通常是 /tmp/sparsedelta-demo）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> [1/2] 运行 unittest 测试套件"
python3 -m unittest discover -s tests -v

echo
echo "==> [2/2] 运行失配基底 / 断电恢复 / 中段零覆盖 三场景"
python3 -m sparsedelta demo --report "$ROOT/verification-report.json"

echo
echo "全部完成，证据报告: $ROOT/verification-report.json"
