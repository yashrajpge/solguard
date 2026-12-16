"""Scanning, scoring and summarising."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .rules import RULES, SEVERITY_WEIGHT, Finding, Rule, run_rules
from .source import Contract, parse

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}


@dataclass
class FileReport:
    path: str
    contract_name: str
    findings: list[Finding] = field(default_factory=list)
    score: int = 0

    @property
    def rule_ids(self) -> list[str]:
        return sorted({finding.rule_id for finding in self.findings})

    def counts(self) -> dict[str, int]:
        counts = {"high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "contract": self.contract_name,
            "score": self.score,
            "counts": self.counts(),
            "rules": self.rule_ids,
            "findings": [finding.as_dict() for finding in self.findings],
        }


def risk_score(findings: Iterable[Finding]) -> int:
    """0 to 100. Each rule counts once per file at its severity weight."""
    per_rule: dict[str, int] = {}
    for finding in findings:
        weight = SEVERITY_WEIGHT[finding.severity]
        per_rule[finding.rule_id] = max(per_rule.get(finding.rule_id, 0), weight)
    return min(100, sum(per_rule.values()))


def scan_text(path: str, text: str, rules: Sequence[Rule] = RULES) -> FileReport:
    contract: Contract = parse(path, text)
    findings = run_rules(contract, rules)
    return FileReport(path=path, contract_name=contract.name, findings=findings, score=risk_score(findings))


def scan_file(path: str | Path, rules: Sequence[Rule] = RULES) -> FileReport:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return scan_text(str(path), text, rules)


def iter_solidity_files(paths: Iterable[str | Path]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        candidate = Path(path)
        if candidate.is_dir():
            found.extend(sorted(candidate.rglob("*.sol")))
        elif candidate.suffix == ".sol":
            found.append(candidate)
    return found


def scan_paths(paths: Iterable[str | Path], rules: Sequence[Rule] = RULES) -> list[FileReport]:
    return [scan_file(path, rules) for path in iter_solidity_files(paths)]


def summarize(reports: Sequence[FileReport]) -> dict:
    findings = [finding for report in reports for finding in report.findings]
    per_rule: dict[str, int] = {}
    for finding in findings:
        per_rule[finding.rule_id] = per_rule.get(finding.rule_id, 0) + 1
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return {
        "files": len(reports),
        "findings": len(findings),
        "files_with_findings": sum(1 for report in reports if report.findings),
        "counts": counts,
        "per_rule": dict(sorted(per_rule.items())),
        "mean_score": round(sum(report.score for report in reports) / len(reports), 1) if reports else 0.0,
    }
