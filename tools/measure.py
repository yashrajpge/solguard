"""Measure solguard's rules against the labelled corpus.

Reports, for each rule, how many files it was expected on, how many it fired
on, and the resulting precision, recall and F1. A rule counts as fired on a
file if it produced at least one finding there: the unit of measurement is the
file, not the individual line.

Usage:
    python3 tools/measure.py            # table
    python3 tools/measure.py --json     # machine-readable
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from solguard.rules import RULES  # noqa: E402
from solguard.scanner import scan_file  # noqa: E402


def load_labels(path: Path) -> dict[str, list[str]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {name: sorted(set(rules)) for name, rules in payload["files"].items()}


def measure(labels: dict[str, list[str]]) -> dict:
    rule_ids = [rule.rule_id for rule in RULES]
    stats = {rule_id: {"tp": 0, "fp": 0, "fn": 0} for rule_id in rule_ids}
    files: list[dict] = []
    exact = 0
    for relative, expected in sorted(labels.items()):
        report = scan_file(ROOT / relative)
        predicted = report.rule_ids
        expected_set, predicted_set = set(expected), set(predicted)
        for rule_id in rule_ids:
            if rule_id in expected_set and rule_id in predicted_set:
                stats[rule_id]["tp"] += 1
            elif rule_id in predicted_set:
                stats[rule_id]["fp"] += 1
            elif rule_id in expected_set:
                stats[rule_id]["fn"] += 1
        if expected_set == predicted_set:
            exact += 1
        files.append(
            {
                "file": relative,
                "expected": sorted(expected_set),
                "predicted": sorted(predicted_set),
                "missing": sorted(expected_set - predicted_set),
                "extra": sorted(predicted_set - expected_set),
                "score": report.score,
            }
        )
    rows = []
    for rule_id in rule_ids:
        counts = stats[rule_id]
        tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        rows.append(
            {
                "rule": rule_id,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": round(precision, 3),
                "recall": round(recall, 3),
                "f1": round(f1, 3),
            }
        )
    total_tp = sum(row["tp"] for row in rows)
    total_fp = sum(row["fp"] for row in rows)
    total_fn = sum(row["fn"] for row in rows)
    micro_precision = total_tp / (total_tp + total_fp) if total_tp + total_fp else 0.0
    micro_recall = total_tp / (total_tp + total_fn) if total_tp + total_fn else 0.0
    micro_f1 = (
        2 * micro_precision * micro_recall / (micro_precision + micro_recall)
        if micro_precision + micro_recall
        else 0.0
    )
    return {
        "files": len(labels),
        "exact_matches": exact,
        "exact_accuracy": round(exact / len(labels), 3) if labels else 0.0,
        "micro": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "precision": round(micro_precision, 3),
            "recall": round(micro_recall, 3),
            "f1": round(micro_f1, 3),
        },
        "per_rule": rows,
        "per_file": files,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", default=str(ROOT / "corpus" / "labels.json"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = measure(load_labels(Path(args.labels)))
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(f"files: {result['files']}   exact rule-set match: {result['exact_matches']} ({result['exact_accuracy']:.1%})")
    print()
    print("rule     tp  fp  fn  precision  recall    f1")
    for row in result["per_rule"]:
        print(
            f"{row['rule']}  {row['tp']:>2}  {row['fp']:>2}  {row['fn']:>2}      "
            f"{row['precision']:.3f}   {row['recall']:.3f}  {row['f1']:.3f}"
        )
    micro = result["micro"]
    print()
    print(
        f"micro    {micro['tp']:>2}  {micro['fp']:>2}  {micro['fn']:>2}      "
        f"{micro['precision']:.3f}   {micro['recall']:.3f}  {micro['f1']:.3f}"
    )
    for entry in result["per_file"]:
        if entry["missing"] or entry["extra"]:
            print(f"  {entry['file']}: missing {entry['missing']} extra {entry['extra']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
