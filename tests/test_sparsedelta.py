"""sparsedelta 测试：布局区分、端到端恢复、基底绑定、崩溃续恢复、零覆盖。

运行：``python3 -m unittest discover -s tests -v``
崩溃类用例通过子进程运行 CLI（故障注入会 SIGKILL 自身，不能在测试进程内触发）。
"""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from sparsedelta import CAT_BLOCK_REUSE, CAT_SEGMENT_COPY  # noqa: E402
from sparsedelta.apply import apply_delta, parse_crash_spec  # noqa: E402
from sparsedelta.create import create_delta  # noqa: E402
from sparsedelta.errors import BaseMismatchError  # noqa: E402
from sparsedelta.extents import (  # noqa: E402
    punch_hole,
    read_layout,
    sparse_capable,
    sha256_zeros,
    sha256_file,
)
from sparsedelta.package import open_package, payload_absolute_offset  # noqa: E402
from sparsedelta.verify import verify_against_manifest  # noqa: E402

BLOCK = 4096
KIB = 1024


def pattern_write(fd, start, end, seed):
    for block in range(start // BLOCK, (end + BLOCK - 1) // BLOCK):
        rnd = random.Random((seed * 2654435761) ^ (block * 40503) ^ 0x9E3779B9)
        os.pwrite(fd, rnd.randbytes(BLOCK), block * BLOCK)


def make_image(path: Path, length: int, build) -> None:
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.ftruncate(fd, length)
        build(fd)
        os.fsync(fd)
    finally:
        os.close(fd)


def run_cli(args, timeout=120):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "sparsedelta", *args],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=timeout,
    )


class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sd-test-layout-"))
        ok, reason = sparse_capable(str(self.tmp))
        if not ok:
            self.skipTest(f"当前文件系统不支持稀疏布局探测: {reason}")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_hole_vs_explicit_zero_vs_data(self):
        p = self.tmp / "layout.img"
        n = 4 * 1024 * KIB  # 4 MiB
        def build(fd):
            os.pwrite(fd, b"A" * BLOCK, 0)
            os.pwrite(fd, b"\x00" * BLOCK, 128 * KIB)       # 显式写零
            pattern_write(fd, 200 * KIB, 260 * KIB, 3)      # 已分配数据 run
            punch_hole(fd, 256 * KIB, BLOCK)                # 在 run 内打洞
        make_image(p, n, build)
        layout = read_layout(str(p))
        # 显式零块仍在 data extent 中（不会被当成空洞）
        self.assertTrue(any(s <= 128 * KIB and e >= 132 * KIB for s, e in layout.data_extents))
        # 未写间隙与 punch 产生的洞都被报告为 hole（punch 洞与尾洞合并）
        self.assertIn((4 * KIB, 128 * KIB), layout.holes)
        self.assertIn((132 * KIB, 200 * KIB), layout.holes)
        self.assertIn((256 * KIB, n), layout.holes)
        # punch 前的数据 run 剩余部分仍是 data extent
        self.assertIn((200 * KIB, 256 * KIB), layout.data_extents)


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sd-test-e2e-"))
        ok, reason = sparse_capable(str(self.tmp))
        if not ok:
            self.skipTest(f"稀疏布局不可用: {reason}")
        self.N = 512 * KIB
        self.base = self.tmp / "base.img"
        self.target = self.tmp / "target.img"
        self.delta = self.tmp / "delta.sdp"
        self.out = self.tmp / "restored.img"
        self.stats = self.tmp / "stats.json"
        # base: 满图案 seed 1
        make_image(self.base, self.N, lambda fd: pattern_write(fd, 0, self.N, 1))
        # target: 改 [64K,128K)；洞 [256K,320K)；零覆盖 [384K,448K)
        def target_build(fd):
            pattern_write(fd, 0, self.N, 1)
            pattern_write(fd, 64 * KIB, 128 * KIB, 2)
            punch_hole(fd, 256 * KIB, 64 * KIB)
            os.pwrite(fd, b"\x00" * (64 * KIB), 384 * KIB)
        make_image(self.target, self.N, target_build)
        self.result = create_delta(str(self.base), str(self.target), str(self.delta))
        self.manifest = self.result.manifest

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_manifest_pins_base_and_covers_length(self):
        b, t = self.manifest["base"], self.manifest["target"]
        self.assertEqual(t["length"], self.N)
        self.assertEqual(b["length"], self.N)
        self.assertEqual(t["holes"], [[256 * KIB, 320 * KIB]])
        # 零覆盖段是 copy 且散列为零串散列
        zero_ops = [op for op in self.manifest["operations"]
                    if op["kind"] == "copy" and op["off"] == 384 * KIB]
        self.assertEqual(len(zero_ops), 1)
        self.assertEqual(zero_ops[0]["sha256"], sha256_zeros(64 * KIB))
        # 操作无缝覆盖
        cursor = 0
        for op in self.manifest["operations"]:
            self.assertEqual(op["off"], cursor)
            cursor += op["length"]
        self.assertEqual(cursor, self.N)

    def test_apply_content_layout_and_accounting(self):
        report = apply_delta(str(self.delta), str(self.base), str(self.out),
                            stats_path=str(self.stats))
        verify = verify_against_manifest(str(self.out), self.manifest)
        self.assertTrue(verify["ok"], verify["mismatches"])
        layout = read_layout(str(self.out))
        self.assertEqual([list(h) for h in layout.holes], [[256 * KIB, 320 * KIB]])
        # 零中段仍是 data extent
        self.assertTrue(any(s <= 384 * KIB and e >= 448 * KIB for s, e in layout.data_extents))

        planned_copy = sum(op["length"] for op in self.manifest["operations"] if op["kind"] == "copy")
        planned_reuse = sum(op["length"] for op in self.manifest["operations"] if op["kind"] == "reuse")
        stats = json.loads(self.stats.read_text())
        acc = stats["io_accounting"]
        self.assertEqual(acc[CAT_SEGMENT_COPY]["read_bytes"], planned_copy)
        self.assertEqual(acc[CAT_SEGMENT_COPY]["write_bytes"], planned_copy)
        self.assertEqual(acc[CAT_BLOCK_REUSE]["read_bytes"], planned_reuse)
        self.assertEqual(acc[CAT_BLOCK_REUSE]["write_bytes"], planned_reuse)
        self.assertEqual(report["io_accounting"][CAT_SEGMENT_COPY]["operations"],
                         sum(1 for op in self.manifest["operations"] if op["kind"] == "copy"))

    def test_wrong_base_raises_and_writes_nothing(self):
        wrong = self.tmp / "wrong-base.img"
        make_image(wrong, self.N, lambda fd: pattern_write(fd, 0, self.N, 999))
        with self.assertRaises(BaseMismatchError) as ctx:
            apply_delta(str(self.delta), str(wrong), str(self.out))
        self.assertIn("mismatches", ctx.exception.details)
        self.assertFalse(self.out.exists())
        self.assertFalse(Path(str(self.out) + ".part").exists())
        self.assertFalse(Path(str(self.out) + ".journal.json").exists())

    def test_cli_mismatch_exit_code(self):
        wrong = self.tmp / "wrong-base.img"
        make_image(wrong, self.N, lambda fd: pattern_write(fd, 0, self.N, 999))
        r = run_cli(["apply", "--delta", str(self.delta), "--base", str(wrong),
                     "--out", str(self.out)])
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertFalse(self.out.exists())

    def test_crash_after_data_then_resume(self):
        crash_out = self.tmp / "crash.img"
        r = run_cli(["apply", "--delta", str(self.delta), "--base", str(self.base),
                     "--out", str(crash_out), "--inject-crash", "after-data:0"])
        self.assertEqual(r.returncode, -9)
        journal = Path(str(crash_out) + ".journal.json")
        self.assertTrue(journal.exists())
        j = json.loads(journal.read_text())
        # op0 是 reuse[0,64K?) 取决于合并；after-data:0 在第一个 op 数据后、日志前
        self.assertEqual(j["completed"], [])
        self.assertTrue(Path(str(crash_out) + ".part").exists())
        # 续恢复
        r2 = run_cli(["apply", "--delta", str(self.delta), "--base", str(self.base),
                      "--out", str(crash_out),
                      "--stats", str(self.tmp / "crash-stats.json")])
        self.assertEqual(r2.returncode, 0, r2.stderr)
        with open_package(str(self.delta)) as (m, _fd, _s):
            vr = verify_against_manifest(str(crash_out), m)
        self.assertTrue(vr["ok"], vr["mismatches"])
        self.assertFalse(journal.exists())  # 提交后日志清理

    def test_crash_after_journal_then_resume_verify_counts(self):
        crash_out = self.tmp / "crash2.img"
        r = run_cli(["apply", "--delta", str(self.delta), "--base", str(self.base),
                     "--out", str(crash_out), "--inject-crash", "after-journal:1"])
        self.assertEqual(r.returncode, -9)
        journal = Path(str(crash_out) + ".journal.json")
        j = json.loads(journal.read_text())
        self.assertEqual(j["completed"], [0, 1])
        r2 = run_cli(["apply", "--delta", str(self.delta), "--base", str(self.base),
                      "--out", str(crash_out),
                      "--stats", str(self.tmp / "crash2-stats.json")])
        self.assertEqual(r2.returncode, 0, r2.stderr)
        stats = json.loads((self.tmp / "crash2-stats.json").read_text())
        # 续跑时回读校验已提交的 op0/op1 区间
        completed_len = sum(op["length"] for op in self.manifest["operations"]
                            if op["id"] in (0, 1))
        self.assertEqual(stats["io"]["categories"]["resume_verify"]["read_bytes"],
                         completed_len)
        with open_package(str(self.delta)) as (m, _fd, _s):
            self.assertTrue(verify_against_manifest(str(crash_out), m)["ok"])

    def test_parse_crash_spec(self):
        self.assertEqual(parse_crash_spec("after-data:3").point, "after-data")
        self.assertEqual(parse_crash_spec("after-journal:9").ordinal, 9)
        self.assertIsNone(parse_crash_spec(None))
        with self.assertRaises(ValueError):
            parse_crash_spec("bogus:1")

    def test_crash_after_commit_rename_is_detected_complete(self):
        # 先正常恢复出最终镜像（成功后日志本应删除）。
        apply_delta(str(self.delta), str(self.base), str(self.out))
        self.assertTrue(self.out.exists())
        journal_path = Path(str(self.out) + ".journal.json")
        # 模拟“rename 已完成、日志尚未清理”时刻断电后重启：
        journal_path.write_text(json.dumps({
            "format": "sparsedelta-journal/1",
            "package_sha256": sha256_file(str(self.delta)),
            "completed": [op["id"] for op in self.manifest["operations"]],
            "plan": [{"id": op["id"], "kind": op["kind"],
                      "off": op["off"], "length": op["length"]}
                     for op in self.manifest["operations"]],
            "io": {},
        }), encoding="utf-8")
        self.assertFalse(Path(str(self.out) + ".part").exists())
        report = apply_delta(str(self.delta), str(self.base), str(self.out))
        self.assertTrue(report["already_complete"])
        self.assertFalse(journal_path.exists())  # 核验通过后清理残留日志


class BasePinLayoutTests(unittest.TestCase):
    """基底指纹包含空洞分布：同内容、不同布局的基底也算失配。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sd-test-pin-"))
        ok, reason = sparse_capable(str(self.tmp))
        if not ok:
            self.skipTest(f"稀疏布局不可用: {reason}")
        self.N = 256 * KIB
        self.hole_range = (128 * KIB, 192 * KIB)  # 64 KiB 空洞（逻辑读零）
        self.base_hole = self.tmp / "base-hole.img"
        self.base_zero = self.tmp / "base-explicit-zeros.img"
        self.target = self.tmp / "target.img"
        self.delta = self.tmp / "delta.sdp"
        self.out = self.tmp / "out.img"

        # 绑定基底：[0,128K) 与 [192K,256K) 是 pattern，中段是真实空洞。
        def hole_base_build(fd):
            pattern_write(fd, 0, self.hole_range[0], 3)
            pattern_write(fd, self.hole_range[1], self.N, 3)
            punch_hole(fd, self.hole_range[0], self.hole_range[1] - self.hole_range[0])
        make_image(self.base_hole, self.N, hole_base_build)

        # 伪基底：逻辑字节完全相同（空洞读零），但中段是显式写零的已分配块。
        def zero_base_build(fd):
            pattern_write(fd, 0, self.hole_range[0], 3)
            pattern_write(fd, self.hole_range[1], self.N, 3)
            os.pwrite(fd, b"\x00" * (self.hole_range[1] - self.hole_range[0]),
                      self.hole_range[0])
        make_image(self.base_zero, self.N, zero_base_build)

        # 目标：在绑定基底基础上改动末尾 4K（其余布局保持）。
        def target_build(fd):
            pattern_write(fd, 0, self.hole_range[0], 3)
            pattern_write(fd, self.hole_range[1], self.N, 3)
            punch_hole(fd, self.hole_range[0], self.hole_range[1] - self.hole_range[0])
            pattern_write(fd, self.N - BLOCK, self.N, 44)
        make_image(self.target, self.N, target_build)
        create_delta(str(self.base_hole), str(self.target), str(self.delta))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_same_content_different_layout_base_rejected(self):
        h1 = read_layout(str(self.base_hole))
        h2 = read_layout(str(self.base_zero))
        # 前置条件：两者逻辑内容散列相同、长度相同，但空洞分布不同。
        from sparsedelta.extents import hash_logical_file
        self.assertEqual(hash_logical_file(str(self.base_hole), self.N),
                         hash_logical_file(str(self.base_zero), self.N))
        self.assertEqual(h1.holes, [self.hole_range])
        self.assertEqual(h2.holes, [])  # 显式零块是 data extent
        with self.assertRaises(BaseMismatchError) as ctx:
            apply_delta(str(self.delta), str(self.base_zero), str(self.out))
        fields = ctx.exception.details["mismatches"]
        self.assertIn("holes", fields)
        self.assertNotIn("content_sha256", fields)
        self.assertNotIn("length", fields)
        self.assertFalse(self.out.exists())

    def test_pinned_base_applies(self):
        report = apply_delta(str(self.delta), str(self.base_hole), str(self.out))
        with open_package(str(self.delta)) as (m, _fd, _s):
            self.assertTrue(verify_against_manifest(str(self.out), m)["ok"])
        layout = read_layout(str(self.out))
        self.assertEqual(layout.holes, [self.hole_range])
        self.assertGreater(report["io_accounting"]["segment_copy"]["write_bytes"], 0)


class TruncateExtendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sd-test-len-"))
        ok, _ = sparse_capable(str(self.tmp))
        if not ok:
            self.skipTest("稀疏布局不可用")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_target_shorter_and_longer_than_base(self):
        base = self.tmp / "base.img"
        short_t = self.tmp / "short.img"
        long_t = self.tmp / "long.img"
        d_short = self.tmp / "short.sdp"
        d_long = self.tmp / "long.sdp"
        out_short = self.tmp / "out-short.img"
        out_long = self.tmp / "out-long.img"
        make_image(base, 256 * KIB, lambda fd: pattern_write(fd, 0, 256 * KIB, 5))
        make_image(short_t, 64 * KIB, lambda fd: pattern_write(fd, 0, 64 * KIB, 5))
        make_image(long_t, 512 * KIB, lambda fd: (
            pattern_write(fd, 0, 256 * KIB, 5),
            pattern_write(fd, 256 * KIB, 512 * KIB, 6),
        ))
        create_delta(str(base), str(short_t), str(d_short))
        create_delta(str(base), str(long_t), str(d_long))
        r1 = apply_delta(str(d_short), str(base), str(out_short))
        r2 = apply_delta(str(d_long), str(base), str(out_long))
        with open_package(str(d_short)) as (m1, *_):
            self.assertTrue(verify_against_manifest(str(out_short), m1)["ok"])
        with open_package(str(d_long)) as (m2, *_):
            rep = verify_against_manifest(str(out_long), m2)
            self.assertTrue(rep["ok"], rep["mismatches"])
        self.assertEqual(read_layout(str(out_short)).length, 64 * KIB)
        self.assertEqual(read_layout(str(out_long)).length, 512 * KIB)
        # 扩展段必须走整段复制
        acc = r2["io_accounting"][CAT_SEGMENT_COPY]
        self.assertEqual(acc["write_bytes"], 256 * KIB)


if __name__ == "__main__":
    unittest.main(verbosity=2)
