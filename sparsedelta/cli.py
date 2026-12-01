"""``sparse-delta`` 命令行入口。

子命令：

* ``create``  由基底镜像与目标镜像生成增量差异包；
* ``apply``   把差异包应用到（绑定的）基底，恢复稀疏镜像；
* ``verify``  按差异包内嵌的目标清单核对镜像内容与布局；
* ``compare`` 直接比较两个镜像的内容与空洞布局；
* ``inspect`` 查看差异包清单（基底绑定、散列、空洞、操作）；
* ``status``  查看中断恢复的日志与待拉取区间；
* ``demo``    运行三类规定场景的端到端核对并产出 JSON 报告。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .apply import apply_delta
from .create import create_delta
from .errors import SparseDeltaError
from .package import open_package
from .verify import compare_images, verify_against_manifest


def _print_json(obj) -> None:
    json.dump(obj, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def _cmd_create(args) -> int:
    result = create_delta(
        base_path=args.base,
        target_path=args.target,
        package_path=args.out,
        block_size=args.block_size,
    )
    m = result.manifest
    n_copy = sum(1 for op in m["operations"] if op["kind"] == "copy")
    n_reuse = sum(1 for op in m["operations"] if op["kind"] == "reuse")
    n_hole = sum(1 for op in m["operations"] if op["kind"] == "hole")
    print(f"已生成差异包: {result.package_path}")
    print(f"  包 SHA-256 : {result.package_sha256}")
    print(f"  包大小     : {os.path.getsize(result.package_path)} B")
    print(f"  基底指纹   : {m['base']['fingerprint']}")
    print(f"  目标长度   : {m['target']['length']} B")
    print(f"  目标散列   : {m['target']['content_sha256']}")
    print(f"  空洞分布   : {len(m['target']['holes'])} 段 {m['target']['holes']}")
    print(f"  操作       : 整段复制 {n_copy} 段 / 块复用 {n_reuse} 段 / "
          f"空洞 {n_hole} 段；载荷 {m['payload']['total_length']} B")
    if args.stats:
        with open(args.stats, "w", encoding="utf-8") as f:
            json.dump(result.stats, f, ensure_ascii=False, indent=2)
            f.write("\n")
        print(f"  创建记账   : {args.stats}")
    return 0


def _cmd_apply(args) -> int:
    report = apply_delta(
        delta_path=args.delta,
        base_path=args.base,
        out_path=args.out,
        stats_path=args.stats,
        resume=not args.no_resume,
        inject_crash=args.inject_crash,
    )
    acc = report["io_accounting"]
    print("I/O 记账（恢复全过程累计）:")
    for key in ("segment_copy", "block_reuse"):
        a = acc[key]
        print(
            f"  {a['label_zh']:<6} {key}: 读 {a['read_bytes']} B / "
            f"写 {a['write_bytes']} B / {a['operations']} 段"
        )
    aux = report["io"]["categories"]
    for key in ("resume_verify", "final_verify"):
        if key in aux:
            print(f"  辅助 {key}: 读 {aux[key]['read_bytes']} B")
    print(f"统计报告: {args.stats or '(未指定 --stats)'}")
    return 0


def _cmd_verify(args) -> int:
    with open_package(args.delta) as (manifest, _fd, _start):
        report = verify_against_manifest(args.image, manifest)
    if args.json:
        _print_json(report)
    else:
        print(f"镜像: {args.image}")
        for field, check in report["checks"].items():
            if isinstance(check, dict) and "ok" in check:
                mark = "PASS" if check["ok"] else "FAIL"
                print(f"  [{mark}] {field}")
                if not check["ok"]:
                    print(f"         expected={check.get('expected')}")
                    print(f"         actual  ={check.get('actual')}")
        print("结果:", "全部一致（内容与布局）" if report["ok"] else "核对失败")
    return 0 if report["ok"] else 5


def _cmd_compare(args) -> int:
    report = compare_images(args.a, args.b)
    if args.json:
        _print_json(report)
    else:
        print(f"A: {args.a}")
        print(f"   length={report['a']['length']} sha256={report['a']['content_sha256']}")
        print(f"   holes={report['a']['holes']}")
        print(f"B: {args.b}")
        print(f"   length={report['b']['length']} sha256={report['b']['content_sha256']}")
        print(f"   holes={report['b']['holes']}")
        print(f"内容一致: {report['same_content']}；布局一致: {report['same_layout']}")
    return 0 if report["ok"] else 5


def _cmd_inspect(args) -> int:
    with open_package(args.delta) as (manifest, _fd, _start):
        if args.json:
            _print_json(manifest)
            return 0
        b, t = manifest["base"], manifest["target"]
        print(f"格式         : {manifest['format']} v{manifest['format_version']}")
        print(f"生成时间     : {manifest['created_utc']}")
        print(f"块粒度       : {manifest['block_size']} B")
        print("基底（绑定版本）:")
        print(f"  length        : {b['length']}")
        print(f"  content_sha256: {b['content_sha256']}")
        print(f"  holes         : {b['holes']}")
        print(f"  fingerprint   : {b['fingerprint']}")
        print("目标:")
        print(f"  length        : {t['length']}")
        print(f"  content_sha256: {t['content_sha256']}")
        print(f"  holes         : {t['holes']}")
        print(f"  data_extents  : {t['data_extents']}")
        print(f"  alloc sectors : {t.get('allocated_512_sectors')}")
        print(f"载荷总长      : {manifest['payload']['total_length']} B")
        print("操作序列:")
        for op in manifest["operations"]:
            extra = ""
            if op["kind"] == "copy":
                extra = f" payload_rel={op['payload_rel_off']}"
            elif op["kind"] == "reuse":
                extra = f" base_off={op['base_off']}"
            print(
                f"  #{op['id']:>2} {op['kind']:<7} "
                f"[{op['off']:>10},{op['off'] + op['length']:>10}) "
                f"{op['length']:>10} B sha={op['sha256'][:12]}…{extra}"
            )
    return 0


def _cmd_status(args) -> int:
    journal_path = args.out + ".journal.json"
    staging = args.out + ".part"
    if not os.path.exists(journal_path):
        print(f"没有找到断点日志: {journal_path}")
        if os.path.exists(staging):
            print(f"但存在孤儿暂存文件: {staging}（下次 apply 将丢弃重建）")
        return 0
    with open(journal_path, "r", encoding="utf-8") as f:
        journal = json.load(f)
    completed = set(journal.get("completed", []))
    plan = journal.get("plan", [])
    state_zh = {
        "hole": "空洞（保持稀疏，不拉取）",
        "copy": "整段复制（差异包载荷）",
        "reuse": "块复用（基底读取）",
    }
    if args.json:
        _print_json({
            "journal": journal_path,
            "staging": staging,
            "staging_exists": os.path.exists(staging),
            "completed": sorted(completed),
            "pending": [op for op in plan if op["id"] not in completed],
        })
        return 0
    print(f"断点日志: {journal_path}")
    print(f"暂存文件: {staging}（存在={os.path.exists(staging)}）")
    print(f"已完成 {len(completed)}/{len(plan)} 个操作")
    for op in plan:
        done = op["id"] in completed
        mark = "已落盘 " if done else "未拉取 "
        print(
            f"  [{mark}] #{op['id']:>2} {op['kind']:<7} "
            f"[{op['off']},{op['off'] + op['length']}) {op['length']} B "
            f"— {state_zh.get(op['kind'], op['kind'])}"
        )
    io = journal.get("io", {}).get("io_accounting", {})
    for key in ("segment_copy", "block_reuse"):
        if key in io:
            a = io[key]
            print(f"累计记账 {a['label_zh']}: 读 {a['read_bytes']} B / "
                  f"写 {a['write_bytes']} B")
    return 0


def _cmd_demo(args) -> int:
    from .demo import run_demo

    report = run_demo(workdir=args.workdir, report_path=args.report)
    print("\n" + "=" * 72)
    if report["all_passed"]:
        print("三类场景全部通过 ✅  报告: " + str(args.report or report.get("report_path")))
        return 0
    print("存在失败场景 ❌  报告: " + str(args.report or report.get("report_path")))
    for name, sc in report["scenarios"].items():
        if sc.get("status") != "passed":
            print(f"  - {name}: {sc.get('error', 'assertion failed')}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sparse-delta",
        description="稀疏镜像增量差异包工具：区分空洞/显式写零/未拉取区间，"
                    "基底绑定、崩溃可续恢复并记录复制与复用字节记账。",
    )
    parser.add_argument("--version", action="version", version=f"sparsedelta {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="由基底+目标生成差异包")
    p_create.add_argument("--base", required=True, help="生成时的基底镜像")
    p_create.add_argument("--target", required=True, help="目标镜像")
    p_create.add_argument("--out", required=True, help="输出差异包路径（.sdp）")
    p_create.add_argument("--block-size", type=int, default=4096,
                         help="块复用比对粒度（默认 4096）")
    p_create.add_argument("--stats", help="把创建期 I/O 记账写入该 JSON")
    p_create.set_defaults(func=_cmd_create)

    p_apply = sub.add_parser("apply", help="应用差异包恢复镜像")
    p_apply.add_argument("--delta", required=True, help="差异包路径")
    p_apply.add_argument("--base", required=True, help="与生成时一致的基底镜像")
    p_apply.add_argument("--out", required=True, help="恢复输出镜像路径")
    p_apply.add_argument("--stats", help="把恢复 I/O 记账写入该 JSON")
    p_apply.add_argument("--no-resume", action="store_true",
                         help="忽略已有断点日志，从头恢复")
    p_apply.add_argument("--inject-crash",
                         help="故障注入：after-data:<序号> 或 after-journal:<序号>")
    p_apply.set_defaults(func=_cmd_apply)

    p_verify = sub.add_parser("verify", help="按差异包清单核对镜像内容与布局")
    p_verify.add_argument("--image", required=True)
    p_verify.add_argument("--delta", required=True)
    p_verify.add_argument("--json", action="store_true")
    p_verify.set_defaults(func=_cmd_verify)

    p_compare = sub.add_parser("compare", help="比较两个镜像的内容与稀疏布局")
    p_compare.add_argument("--a", required=True)
    p_compare.add_argument("--b", required=True)
    p_compare.add_argument("--json", action="store_true")
    p_compare.set_defaults(func=_cmd_compare)

    p_inspect = sub.add_parser("inspect", help="查看差异包清单")
    p_inspect.add_argument("--delta", required=True)
    p_inspect.add_argument("--json", action="store_true")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_status = sub.add_parser("status", help="查看恢复断点与待拉取区间")
    p_status.add_argument("--out", required=True, help="恢复输出镜像路径（对应 .journal.json）")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=_cmd_status)

    p_demo = sub.add_parser("demo", help="运行三类规定场景的端到端核对")
    p_demo.add_argument("--workdir", default=None, help="场景工作目录（默认自动选择稀疏文件系统）")
    p_demo.add_argument("--report", default=None, help="JSON 报告输出路径")
    p_demo.set_defaults(func=_cmd_demo)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SparseDeltaError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        details = getattr(exc, "details", None)
        if details:
            print(json.dumps(details, ensure_ascii=False, indent=2), file=sys.stderr)
        return exc.exit_code
    except (OSError, ValueError) as exc:
        print(f"错误: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
