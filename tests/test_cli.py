"""CLI tests."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from solguard.cli import main  # noqa: E402

VULNERABLE = """pragma solidity ^0.8.0;

contract Bad {
    function mint(address to, uint256 amount) external {
        amount;
    }
}
"""

CLEAN = """pragma solidity 0.8.24;

contract Good {
    address public owner;

    constructor() {
        owner = msg.sender;
    }
}
"""


class CliTests(unittest.TestCase):
    def _run(self, argv: list[str]) -> tuple[int, str]:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_scan_reports_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.sol"
            path.write_text(VULNERABLE, encoding="utf-8")
            code, output = self._run(["scan", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("SG-107", output)
        self.assertIn("SG-108", output)

    def test_scan_json_has_a_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.sol"
            path.write_text(VULNERABLE, encoding="utf-8")
            code, output = self._run(["scan", str(path), "--json"])
        payload = json.loads(output)
        self.assertEqual(code, 0)
        self.assertEqual(payload["summary"]["files"], 1)
        self.assertGreaterEqual(payload["summary"]["findings"], 1)
        self.assertEqual(payload["files"][0]["contract"], "Bad")

    def test_fail_on_high_sets_the_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.sol"
            path.write_text(VULNERABLE, encoding="utf-8")
            code, _ = self._run(["scan", str(path), "--fail-on", "high"])
        self.assertEqual(code, 1)

    def test_clean_file_has_no_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "good.sol"
            path.write_text(CLEAN, encoding="utf-8")
            code, output = self._run(["scan", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("no findings", output)

    def test_rules_listing(self):
        code, output = self._run(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("SG-101", output)
        self.assertIn("SWC-115", output)

    def test_missing_directory_is_an_error(self):
        code, _ = self._run(["scan", "/tmp/definitely-not-here-solguard"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
