"""Read ten real contracts from public repositories and report what the rules say.

The files are fetched at run time and cached outside the repository; nothing is
vendored. ``--json`` prints the same data for scripting.

Usage:
    python3 tools/external_check.py
    python3 tools/external_check.py --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from solguard.scanner import scan_text  # noqa: E402

CACHE = Path(tempfile.gettempdir()) / "solguard-external"
USER_AGENT = "solguard-external-check/1.0"


def fetch(url: str) -> str:
    CACHE.mkdir(parents=True, exist_ok=True)
    name = hashlib.sha256(url.encode()).hexdigest()[:16] + ".sol"
    path = CACHE / name
    if path.exists():
        return path.read_text(encoding="utf-8")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        text = response.read().decode("utf-8")
    path.write_text(text, encoding="utf-8")
    return text


def run(manifest: Path) -> dict:
    entries = json.loads(manifest.read_text(encoding="utf-8"))["files"]
    results = []
    for entry in entries:
        source = fetch(entry["url"])
        report = scan_text(entry["name"] + ".sol", source)
        found = [finding.rule_id for finding in report.findings]
        high_medium = [finding.rule_id for finding in report.findings if finding.severity in ("high", "medium")]
        expected = set(entry["expected"])
        hit = expected.issubset(set(high_medium))
        results.append(
            {
                "name": entry["name"],
                "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest()[:16],
                "expected": sorted(expected),
                "high_medium_found": sorted(set(high_medium)),
                "all_found": sorted(set(found)),
                "score": report.score,
                "hit": hit,
                "note": entry["note"],
                "origin": entry["origin"],
                "url": entry["url"],
            }
        )
    expected_total = sum(len(set(entry["expected"])) for entry in entries)
    hits = sum(len(set(result["expected"])) for result in results if result["hit"])
    library = [result for result in results if result["name"].startswith("oz_")]
    return {
        "files": len(results),
        "expected_high_medium": expected_total,
        "expected_high_medium_found": hits,
        "library_files": len(library),
        "library_false_positives": sum(
            1 for result in library if result["high_medium_found"]
        ),
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(ROOT / "corpus" / "external.json"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    payload = run(Path(args.manifest))
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    width = max(len(result["name"]) for result in payload["results"])
    print(f"{'file'.ljust(width)}  score  expected        high/medium found   verdict")
    for result in payload["results"]:
        verdict = "hit" if result["hit"] else ("MISS" if result["expected"] else "no finding")
        print(
            f"{result['name'].ljust(width)}  {result['score']:>5}  "
            f"{','.join(result['expected']) or '-':15}  "
            f"{','.join(result['high_medium_found']) or '-':18}  {verdict}"
        )
    print()
    print(
        f"{payload['expected_high_medium_found']} of {payload['expected_high_medium']} expected high/medium findings on real "
        f"vulnerable code; {payload['library_false_positives']} of {payload['library_files']} production library files "
        f"produced a high or medium finding."
    )
    print("\nnotes:")
    for result in payload["results"]:
        print(f"  {result['name']}: {result['note']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
