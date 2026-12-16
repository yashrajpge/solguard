"""Measure false positives on audited production code.

Recall on a vulnerable corpus says half the story. The other half is what the
scanner says about code that is not vulnerable. This fetches a pinned set of
OpenZeppelin Contracts files - the library most of the ecosystem builds on,
audited and in production - and reports every high or medium finding on them.

A high finding here is a false positive unless it is a real bug in OpenZeppelin,
so each one is printed in full and has to be argued for in the README.

    python3 tools/clean_set_eval.py
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from solguard.scanner import scan_text

TAG = "v5.0.2"
BASE = f"https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/{TAG}/contracts/"
FILES = [
    "token/ERC20/ERC20.sol",
    "token/ERC20/extensions/ERC20Permit.sol",
    "token/ERC20/extensions/ERC20Burnable.sol",
    "token/ERC20/extensions/ERC4626.sol",
    "token/ERC721/ERC721.sol",
    "token/ERC1155/ERC1155.sol",
    "access/Ownable.sol",
    "access/Ownable2Step.sol",
    "access/AccessControl.sol",
    "utils/ReentrancyGuard.sol",
    "utils/Pausable.sol",
    "utils/cryptography/EIP712.sol",
    "proxy/ERC1967/ERC1967Proxy.sol",
    "proxy/utils/UUPSUpgradeable.sol",
    "governance/Governor.sol",
    "finance/VestingWallet.sol",
]
USER_AGENT = "solguard/2.0 (+https://github.com/yashrajpge/solguard)"


def fetch(relative: str, cache: Path) -> str:
    target = cache / relative.replace("/", "__")
    if target.exists():
        return target.read_text(encoding="utf-8")
    request = urllib.request.Request(BASE + relative, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        text = response.read().decode("utf-8", "replace")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="False-positive check on OpenZeppelin Contracts.")
    parser.add_argument("--cache", default=".cache/openzeppelin")
    parser.add_argument("--out", default="corpus/clean_set_results.json")
    args = parser.parse_args(argv)

    cache = Path(args.cache)
    cache.mkdir(parents=True, exist_ok=True)
    results = []
    for relative in FILES:
        text = fetch(relative, cache)
        report = scan_text(relative, text)
        results.append(
            {
                "file": relative,
                "score": report.score,
                "counts": report.counts(),
                "rules": report.rule_ids,
                "findings": [finding.as_dict() for finding in report.findings],
            }
        )

    high = [finding for item in results for finding in item["findings"] if finding["severity"] == "high"]
    medium = [finding for item in results for finding in item["findings"] if finding["severity"] == "medium"]
    low = [finding for item in results for finding in item["findings"] if finding["severity"] == "low"]

    summary = {
        "dataset": "openzeppelin-contracts",
        "tag": TAG,
        "evaluated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": len(results),
        "findings": {"high": len(high), "medium": len(medium), "low": len(low)},
        "files_with_high": sorted({finding["path"] for finding in high}),
        "high_findings": high,
        "medium_findings": medium,
        "low_findings": low,
        "per_file": results,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=1), encoding="utf-8")

    print(f"OpenZeppelin Contracts {TAG}: {len(results)} files")
    print(f"  high findings:   {len(high)}")
    print(f"  medium findings: {len(medium)}")
    print(f"  low findings:    {len(low)}")
    for finding in high + medium:
        print(f"  {finding['rule']} {finding['severity'].upper():6} {finding['path']}:{finding['line']} {finding['message']}")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
