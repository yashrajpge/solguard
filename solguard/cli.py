"""Command line interface for solguard."""

from __future__ import annotations

import argparse
import json
import sys

from .rules import RULES
from .scanner import SEVERITY_ORDER, scan_paths, summarize

SEVERITY_FILTER = {"none": 0, "low": 1, "medium": 2, "high": 3}


def _print_report(report, minimum: int) -> None:
    shown = [finding for finding in report.findings if SEVERITY_ORDER[finding.severity] >= minimum]
    if not shown:
        print(f"{report.path}  score {report.score}  no findings at this severity")
        return
    print(f"{report.path}  score {report.score}")
    for finding in shown:
        print(f"  {finding.rule_id}  {finding.severity.upper():6}  line {finding.line}  {finding.title} ({finding.swc})")
        print(f"      in {finding.function}: {finding.message}")
        if finding.snippet:
            print(f"      > {finding.snippet}")


def _cmd_scan(args: argparse.Namespace) -> int:
    reports = scan_paths(args.paths)
    if not reports:
        print("error: no .sol files found", file=sys.stderr)
        return 2
    if args.json:
        payload = {
            "summary": summarize(reports),
            "files": [report.as_dict() for report in reports],
        }
        print(json.dumps(payload, indent=2))
    else:
        minimum = SEVERITY_FILTER[args.min_severity]
        for report in reports:
            _print_report(report, minimum)
        summary = summarize(reports)
        print(
            f"\n{summary['files']} files, {summary['findings']} findings "
            f"({summary['counts']['high']} high, {summary['counts']['medium']} medium, "
            f"{summary['counts']['low']} low), mean score {summary['mean_score']}"
        )
    if args.fail_on != "none":
        threshold = SEVERITY_FILTER[args.fail_on]
        if any(SEVERITY_ORDER[finding.severity] >= threshold for report in reports for finding in report.findings):
            return 1
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "rule": rule.rule_id,
                        "title": rule.title,
                        "severity": rule.severity,
                        "swc": rule.swc,
                        "description": rule.description,
                    }
                    for rule in RULES
                ],
                indent=2,
            )
        )
        return 0
    for rule in RULES:
        print(f"{rule.rule_id}  {rule.severity.upper():6}  {rule.swc:8}  {rule.title}")
        print(f"    {rule.description}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="solguard",
        description="Static risk scan for Solidity sources: eight explainable rules, no compiler needed.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan files or directories")
    scan.add_argument("paths", nargs="+")
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--min-severity", choices=list(SEVERITY_FILTER), default="low")
    scan.add_argument("--fail-on", choices=list(SEVERITY_FILTER), default="none")
    scan.set_defaults(func=_cmd_scan)

    rules = subparsers.add_parser("rules", help="list the rules")
    rules.add_argument("--json", action="store_true")
    rules.set_defaults(func=_cmd_rules)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
