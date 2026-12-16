"""Evaluate solguard against SmartBugs Curated, a public labelled corpus.

The corpus in ``corpus/`` was written alongside the rules, so a perfect score
there means nothing. SmartBugs Curated is 143 contracts collected from real
incidents and public write-ups, labelled with a vulnerability category, and
written by other people. That is the number worth having.

    python3 tools/smartbugs_eval.py

The dataset is downloaded once into ``.cache/`` and pinned by commit in the
results file. Only the categories a rule actually claims are scored: a scanner
with no arithmetic rule is not wrong for missing an overflow, it just does not
cover it, and the report says so instead of averaging it away.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import tarfile
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from solguard.scanner import scan_file

DATASET_TARBALL = "https://github.com/smartbugs/smartbugs-curated/archive/refs/heads/main.tar.gz"
DATASET_COMMIT = "https://api.github.com/repos/smartbugs/smartbugs-curated/commits/main"
USER_AGENT = "solguard/2.0 (+https://github.com/yashrajpge/solguard)"

# Which rules claim which SmartBugs category. Anything not listed here is
# reported as uncovered rather than scored as a miss.
CATEGORY_RULES = {
    "reentrancy": {"SG-103"},
    "unchecked_low_level_calls": {"SG-102"},
    "bad_randomness": {"SG-105"},
    "access_control": {"SG-101", "SG-104", "SG-107", "SG-109", "SG-110"},
    "time_manipulation": {"SG-105"},
}

CATEGORY_LABEL = {
    "reentrancy": "Reentrancy",
    "unchecked_low_level_calls": "Unchecked low-level calls",
    "bad_randomness": "Bad randomness",
    "access_control": "Access control",
    "time_manipulation": "Time manipulation",
    "arithmetic": "Arithmetic",
    "short_addresses": "Short addresses",
    "denial_of_service": "Denial of service",
    "front_running": "Front running",
    "other": "Other",
}


def fetch(cache: Path) -> tuple[Path, str]:
    """Download and unpack the dataset once; return its root and commit."""
    cache.mkdir(parents=True, exist_ok=True)
    marker = cache / "commit.txt"
    roots = sorted(path for path in cache.glob("smartbugs-curated-*") if path.is_dir())
    if roots and marker.exists():
        return roots[0], marker.read_text().strip()
    request = urllib.request.Request(DATASET_TARBALL, headers={"User-Agent": USER_AGENT})
    archive = cache / "dataset.tar.gz"
    with urllib.request.urlopen(request, timeout=120) as response:
        archive.write_bytes(response.read())
    with tarfile.open(archive) as tar:
        tar.extractall(cache)
    try:
        api = urllib.request.Request(DATASET_COMMIT, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(api, timeout=30) as response:
            commit = json.loads(response.read().decode("utf-8"))["sha"]
    except Exception:
        commit = "unknown"
    marker.write_text(commit)
    roots = sorted(path for path in cache.glob("smartbugs-curated-*") if path.is_dir())
    return roots[0], commit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score solguard on SmartBugs Curated.")
    parser.add_argument("--cache", default=".cache/smartbugs")
    parser.add_argument("--out", default="corpus/smartbugs_results.json")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--window", type=int, default=5, help="line distance that counts as the same issue")
    args = parser.parse_args(argv)

    root, commit = fetch(Path(args.cache))
    labels = json.loads((root / "vulnerabilities.json").read_text(encoding="utf-8"))

    per_file = []
    for entry in labels:
        path = root / entry["path"]
        categories = sorted({item["category"] for item in entry["vulnerabilities"]})
        labelled_lines: dict[str, list[int]] = defaultdict(list)
        for vulnerability in entry["vulnerabilities"]:
            labelled_lines[vulnerability["category"]].extend(vulnerability.get("lines") or [])
        report = scan_file(path)
        per_file.append(
            {
                "file": entry["name"],
                "categories": categories,
                "labelled_lines": {category: sorted(set(lines)) for category, lines in labelled_lines.items()},
                "rules": report.rule_ids,
                "high": report.counts()["high"],
                "score": report.score,
                "findings": [
                    {"rule": finding.rule_id, "line": finding.line, "function": finding.function}
                    for finding in report.findings
                ],
            }
        )

    category_totals: Counter = Counter()
    category_caught: Counter = Counter()
    matrix: dict[str, Counter] = defaultdict(Counter)
    for item in per_file:
        rules = set(item["rules"])
        for category in item["categories"]:
            category_totals[category] += 1
            claimed = CATEGORY_RULES.get(category, set())
            if claimed & rules:
                category_caught[category] += 1
            for rule in item["rules"]:
                matrix[rule][category] += 1

    # Line-level scoring. A contract-level hit says a file has a bug and the
    # scanner said something about the file; this says whether the finding
    # landed where the labelled issue is. The window is generous because a
    # labelled line is often the external call while the state write the rule
    # reports is a few lines later.
    window = args.window
    line_scores = {}
    for category, rules in CATEGORY_RULES.items():
        labels_total = 0
        labels_matched = 0
        true_positives = 0
        false_positives = 0
        misses = []
        for item in per_file:
            if category not in item["categories"]:
                continue
            labelled = item["labelled_lines"].get(category, [])
            labels_total += len(labelled)
            hits = [finding for finding in item["findings"] if finding["rule"] in rules]
            for finding in hits:
                if any(abs(finding["line"] - line) <= window for line in labelled):
                    true_positives += 1
                else:
                    false_positives += 1
            for line in labelled:
                if any(abs(finding["line"] - line) <= window for finding in hits):
                    labels_matched += 1
                else:
                    misses.append({"file": item["file"], "line": line})
        precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) else 0.0
        line_scores[category] = {
            "labelled_lines": labels_total,
            "matched_lines": labels_matched,
            "line_recall": round(labels_matched / labels_total, 3) if labels_total else 0.0,
            "findings": true_positives + false_positives,
            "true_positives": true_positives,
            "false_positives": false_positives,
            "precision": round(precision, 3),
            "misses": misses,
        }

    all_rules = sorted({rule for item in per_file for rule in item["rules"]})
    categories = sorted(category_totals)
    summary = {
        "dataset": "smartbugs-curated",
        "commit": commit,
        "evaluated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": len(per_file),
        "files_with_findings": sum(1 for item in per_file if item["rules"]),
        "files_with_high": sum(1 for item in per_file if item["high"]),
        "categories": {
            category: {
                "contracts": category_totals[category],
                "caught": category_caught[category],
                "recall": round(category_caught[category] / category_totals[category], 3),
                "claimed_by": sorted(CATEGORY_RULES.get(category, set())),
                "covered": category in CATEGORY_RULES,
            }
            for category in categories
        },
        "matrix": {rule: dict(sorted(matrix[rule].items())) for rule in all_rules},
        "line_level": line_scores,
        "per_file": per_file,
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=1), encoding="utf-8")

    if not args.quiet:
        print(f"SmartBugs Curated ({commit[:12] if commit != 'unknown' else commit}): {len(per_file)} contracts")
        print("")
        print("| Category | Contracts | Caught by the claiming rules | Recall | Rules that claim it |")
        print("| --- | --- | --- | --- | --- |")
        for category in categories:
            row = summary["categories"][category]
            claimed = ", ".join(row["claimed_by"]) if row["claimed_by"] else "not covered"
            print(
                f"| {CATEGORY_LABEL.get(category, category)} | {row['contracts']} | {row['caught']} |"
                f" {row['recall']:.1%} | {claimed} |"
            )
        print("")
        print("Line level: does the finding land where the label is? (window "
              f"{args.window} lines)")
        print("")
        print("| Category | Labelled lines | Matched | Line recall | Findings | Precision |")
        print("| --- | --- | --- | --- | --- | --- |")
        for category, row in line_scores.items():
            if not row["labelled_lines"]:
                continue
            print(
                f"| {CATEGORY_LABEL.get(category, category)} | {row['labelled_lines']} | {row['matched_lines']} |"
                f" {row['line_recall']:.1%} | {row['findings']} | {row['precision']:.1%} |"
            )
        print("")
        print("| Rule | " + " | ".join(CATEGORY_LABEL.get(c, c) for c in categories) + " |")
        print("| --- | " + " | ".join("---" for _ in categories) + " |")
        for rule in all_rules:
            cells = [str(matrix[rule].get(category, 0)) for category in categories]
            print(f"| {rule} | " + " | ".join(cells) + " |")
        print("")
        print(f"files with any finding: {summary['files_with_findings']} of {len(per_file)}")
        print(f"files with a high finding: {summary['files_with_high']} of {len(per_file)}")
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
