"""solguard: a small, explainable static risk scanner for Solidity."""

from .callgraph import CallGraph, Path
from .rules import RULES, Finding, Rule
from .scanner import FileReport, iter_solidity_files, risk_score, scan_file, scan_paths, scan_text, summarize
from .source import Contract, Function, mask, parse

__all__ = [
    "RULES",
    "CallGraph",
    "Path",
    "Finding",
    "Rule",
    "FileReport",
    "iter_solidity_files",
    "risk_score",
    "scan_file",
    "scan_paths",
    "scan_text",
    "summarize",
    "Contract",
    "Function",
    "mask",
    "parse",
]

__version__ = "2.0.0"
