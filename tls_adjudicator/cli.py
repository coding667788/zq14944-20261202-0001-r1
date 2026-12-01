"""命令行：回放单个用例或批量回放 cases 目录并写出 JSON/Markdown 报告。

用法：
    python run_replay.py replay cases/01_xxx.json --out reports/01.json --md reports/01.md
    python run_replay.py all --cases-dir cases --out-dir reports
    python run_replay.py selftest
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import ReplayEngine
from .model import AdjudicatorError
from .report import render_markdown, to_json


def replay_file(case_path: Path) -> dict:
    with case_path.open("r", encoding="utf-8") as fh:
        case = json.load(fh)
    return ReplayEngine(case).run()


def _write_report(report: dict, out_json: Path | None, out_md: Path | None) -> None:
    if out_json:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(to_json(report) + "\n", encoding="utf-8")
    if out_md:
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(render_markdown(report), encoding="utf-8")


def _print_console_summary(report: dict) -> None:
    s = report["summary"]
    print(f"[case] {report['case_id']} — {report.get('case_description', '')}")
    for c in report["connections"]:
        ff = c["first_failure"]
        ff_txt = f" first_failure={ff['code']}@seq{ff['seq']}" if ff else " first_failure=-"
        print(f"  - {c['connection_id']}: {c['state']}{ff_txt}")
    print(f"  summary: ED total/delivered/isolated/discarded = "
          f"{s['early_data_items_total']}/{s['early_data_delivered']}/"
          f"{s['early_data_isolated']}/{s['early_data_discarded']}; "
          f"consistent_updates={s['consistent_result_updates']}; "
          f"consumed={s['tickets_consumed']}")


def cmd_replay(args: argparse.Namespace) -> int:
    case_path = Path(args.case)
    try:
        report = replay_file(case_path)
    except (AdjudicatorError, json.JSONDecodeError, OSError) as exc:
        print(f"[ERROR] 用例回放失败: {exc}", file=sys.stderr)
        return 2
    out_json = Path(args.out) if args.out else None
    out_md = Path(args.md) if args.md else None
    _write_report(report, out_json, out_md)
    if not args.quiet:
        _print_console_summary(report)
    if args.stdout_json:
        print(to_json(report))
    return 0


def cmd_all(args: argparse.Namespace) -> int:
    cases_dir = Path(args.cases_dir)
    out_dir = Path(args.out_dir)
    if not cases_dir.is_dir():
        print(f"[ERROR] cases 目录不存在: {cases_dir}", file=sys.stderr)
        return 2
    case_files = sorted(cases_dir.glob("*.json"))
    if not case_files:
        print(f"[ERROR] {cases_dir} 下没有 *.json 用例", file=sys.stderr)
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_lines = ["# 批量回放汇总", "",
                     "| 用例 | 连接终态 | 首个失败 | ED 交付/隔离 | 一致更新 |",
                     "| --- | --- | --- | --- | --- |"]
    failures = 0
    bundled: list[dict] = []
    for cf in case_files:
        try:
            report = replay_file(cf)
        except (AdjudicatorError, json.JSONDecodeError) as exc:
            print(f"[ERROR] {cf.name}: {exc}", file=sys.stderr)
            failures += 1
            continue
        bundled.append(report)
        stem = cf.stem
        (out_dir / f"{stem}.report.json").write_text(to_json(report) + "\n", encoding="utf-8")
        (out_dir / f"{stem}.report.md").write_text(render_markdown(report), encoding="utf-8")
        _print_console_summary(report)
        states = "; ".join(f"{c['connection_id']}={c['state']}" for c in report["connections"])
        firsts = "; ".join(
            f"{c['connection_id']}:{c['first_failure']['code']}@seq{c['first_failure']['seq']}"
            for c in report["connections"] if c["first_failure"]) or "无"
        s = report["summary"]
        summary_lines.append(
            f"| `{cf.name}` | {states} | {firsts} | "
            f"{s['early_data_delivered']}/{s['early_data_isolated']} | "
            f"{s['consistent_result_updates']} |")
    (out_dir / "SUMMARY.md").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
    (out_dir / "all_reports.json").write_text(
        json.dumps({"tool": "tls-resume-handshake-adjudicator",
                    "version": "1.0.0", "case_count": len(bundled),
                    "reports": bundled}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    print(f"\n[done] {len(case_files) - failures}/{len(case_files)} 用例回放成功；报告目录 {out_dir}")
    return 2 if failures else 0


def cmd_selftest(_args: argparse.Namespace) -> int:
    """内置冒烟：摘要函数自洽。"""
    from .policy import canonical_digest_payload
    d1 = canonical_digest_payload("TLS1.3", "TLS_AES_256_GCM_SHA384")
    d2 = canonical_digest_payload("TLS1.3", "TLS_AES_256_GCM_SHA384")
    d3 = canonical_digest_payload("TLS1.2", "TLS_AES_256_GCM_SHA384")
    assert d1 == d2 and d1 != d3, "digest 确定性/敏感性检查失败"
    print(f"[selftest] ok; sample digest={d1}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tls-adjudicator",
        description="加密通道恢复握手记录的离线安全判定器（符号化回放）")
    sub = p.add_subparsers(dest="command", required=True)

    pr = sub.add_parser("replay", help="回放单个用例 JSON")
    pr.add_argument("case", help="用例 JSON 路径")
    pr.add_argument("--out", help="写出 JSON 报告路径")
    pr.add_argument("--md", help="写出 Markdown 报告路径")
    pr.add_argument("--stdout-json", action="store_true", help="同时向标准输出打印 JSON 报告")
    pr.add_argument("--quiet", action="store_true", help="不打印控制台摘要")
    pr.set_defaults(func=cmd_replay)

    pa = sub.add_parser("all", help="批量回放目录下全部用例")
    pa.add_argument("--cases-dir", default="cases")
    pa.add_argument("--out-dir", default="reports")
    pa.set_defaults(func=cmd_all)

    ps = sub.add_parser("selftest", help="内置冒烟检查")
    ps.set_defaults(func=cmd_selftest)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
