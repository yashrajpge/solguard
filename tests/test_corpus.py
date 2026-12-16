"""Corpus regression tests: the labelled expectations must hold."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from solguard.scanner import scan_file  # noqa: E402
from measure import load_labels, measure  # noqa: E402

LABELS = load_labels(ROOT / "corpus" / "labels.json")


class CorpusTests(unittest.TestCase):
    def test_every_labelled_file_exists(self):
        for relative in LABELS:
            with self.subTest(file=relative):
                self.assertTrue((ROOT / relative).exists(), relative)

    def test_rule_sets_match_the_labels(self):
        for relative, expected in LABELS.items():
            with self.subTest(file=relative):
                report = scan_file(ROOT / relative)
                self.assertEqual(report.rule_ids, expected)

    def test_clean_files_produce_no_findings(self):
        for relative, expected in LABELS.items():
            if expected:
                continue
            with self.subTest(file=relative):
                report = scan_file(ROOT / relative)
                self.assertEqual(report.findings, [])
                self.assertEqual(report.score, 0)

    def test_measured_metrics(self):
        result = measure(LABELS)
        self.assertEqual(result["micro"]["fp"], 0)
        self.assertEqual(result["micro"]["fn"], 0)
        self.assertGreaterEqual(result["micro"]["precision"], 0.95)
        self.assertGreaterEqual(result["micro"]["recall"], 0.95)
        self.assertGreaterEqual(result["exact_accuracy"], 0.95)

    def test_scores_are_capped(self):
        for relative in LABELS:
            report = scan_file(ROOT / relative)
            self.assertGreaterEqual(report.score, 0)
            self.assertLessEqual(report.score, 100)


if __name__ == "__main__":
    unittest.main()
