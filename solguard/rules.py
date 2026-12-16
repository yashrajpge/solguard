"""Risk rules for Solidity sources.

Each rule is a small, explainable heuristic over masked source text, mapped to
the Smart Contract Weakness Classification (SWC) registry where one applies.
Heuristics are deliberately simple: they can be read, argued with and extended.
The cost of that simplicity is false positives, which the corpus measurement in
``tools/measure.py`` reports rule by rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .source import Contract, Function

SEVERITY_WEIGHT = {"high": 30, "medium": 15, "low": 5}

ACCESS_MODIFIERS = {
    "onlyOwner",
    "onlyAdmin",
    "onlyMinter",
    "onlyRole",
    "onlyGovernance",
    "onlyOperator",
    "onlyController",
    "onlyKeeper",
    "onlyDAO",
    "auth",
    "requiresAuth",
}

PRIVILEGED_FUNCTION = re.compile(
    r"^(mint|burn|burnFrom|setOwner|transferOwnership|renounceOwnership|withdraw|withdrawAll|"
    r"emergencyWithdraw|sweep|pause|unpause|setFee|setFees|setRouter|setImplementation|"
    r"upgradeTo|upgradeToAndCall|setAdmin|setTreasury)$"
)

CALL_PATTERN = re.compile(r"\.(call|delegatecall|staticcall|send)\s*[\({]")
LOW_LEVEL_CALL = re.compile(r"\.(call|delegatecall|staticcall|send)\b")

STATE_WRITE = re.compile(r"^\s*(?:this\.)?([A-Za-z_$][\w$]*)\s*(?:\[[^\]]*\]|\.\w+)?\s*(?:=|\+=|-=|\*=|/=)(?!=)")


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    swc: str
    path: str
    line: int
    function: str
    message: str
    snippet: str

    def as_dict(self) -> dict:
        return {
            "rule": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "swc": self.swc,
            "path": self.path,
            "line": self.line,
            "function": self.function,
            "message": self.message,
            "snippet": self.snippet,
        }


@dataclass
class Rule:
    rule_id: str
    title: str
    severity: str
    swc: str
    description: str
    check: Callable[[Contract], list[Finding]]
    tags: tuple[str, ...] = field(default_factory=tuple)


def _finding(rule: Rule, contract: Contract, line: int, function: str, message: str) -> Finding:
    snippet = contract.raw_line(line).strip()
    if len(snippet) > 140:
        snippet = snippet[:137] + "..."
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        swc=rule.swc,
        path=contract.path,
        line=line,
        function=function,
        message=message,
        snippet=snippet,
    )


def _has_access_control(function: Function) -> bool:
    if any(modifier in ACCESS_MODIFIERS for modifier in function.modifiers):
        return True
    body = function.body
    return bool(
        re.search(r"msg\.sender", body)
        and re.search(r"(require\s*\(|if\s*\(|_checkOwner|_checkRole)", body)
    )


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def check_tx_origin(contract: Contract) -> list[Finding]:
    findings = []
    rule = RULES_BY_ID["SG-101"]
    for function in contract.functions:
        for line_number, line in function.lines():
            if "tx.origin" in line:
                findings.append(
                    _finding(
                        rule,
                        contract,
                        line_number,
                        function.name,
                        "tx.origin is used here. If it gates access, a phishing contract can relay the call and pass the check.",
                    )
                )
    return findings


def check_unchecked_call(contract: Contract) -> list[Finding]:
    findings = []
    rule = RULES_BY_ID["SG-102"]
    for function in contract.functions:
        for line_number, line in function.lines():
            match = CALL_PATTERN.search(line)
            if not match:
                continue
            prefix = line[: match.start()]
            if re.search(r"(=|require\s*\(|if\s*\(|return\b|assert\s*\()", prefix):
                continue
            if re.search(r"(require\s*\(|if\s*\(|assert\s*\()", line[match.end() :]):
                continue
            findings.append(
                _finding(
                    rule,
                    contract,
                    line_number,
                    function.name,
                    f"the return value of .{match.group(1)}() is not checked; a failed call would be ignored.",
                )
            )
    return findings


def _writes_state(line: str, state_variables: Iterable[str]) -> bool:
    match = STATE_WRITE.match(line)
    if not match:
        return False
    return match.group(1) in set(state_variables)


def check_reentrancy(contract: Contract) -> list[Finding]:
    findings = []
    rule = RULES_BY_ID["SG-103"]
    for function in contract.functions:
        if "nonReentrant" in function.modifiers:
            continue
        lines = list(function.lines())
        first_call = None
        for index, (_, line) in enumerate(lines):
            if CALL_PATTERN.search(line) or re.search(r"\.transfer\s*\(", line):
                first_call = index
                break
        if first_call is None:
            continue
        for line_number, line in lines[first_call + 1 :]:
            if _writes_state(line, contract.state_variables):
                findings.append(
                    _finding(
                        rule,
                        contract,
                        line_number,
                        function.name,
                        "state is written after an external call and the function is not nonReentrant; "
                        "the callee can re-enter before this write lands.",
                    )
                )
                break
    return findings


def check_selfdestruct(contract: Contract) -> list[Finding]:
    findings = []
    rule = RULES_BY_ID["SG-104"]
    for function in contract.functions:
        if "selfdestruct" not in function.body and "suicide" not in function.body:
            continue
        if _has_access_control(function):
            continue
        line_number = next(
            (number for number, line in function.lines() if "selfdestruct" in line or "suicide" in line),
            function.start_line,
        )
        findings.append(
            _finding(
                rule,
                contract,
                line_number,
                function.name,
                "selfdestruct is reachable without an access check; anyone can destroy the contract.",
            )
        )
    return findings


def check_weak_randomness(contract: Contract) -> list[Finding]:
    findings = []
    rule = RULES_BY_ID["SG-105"]
    sources = ("block.timestamp", "blockhash", "block.difficulty", "block.prevrandao", "block.number", "now")
    for function in contract.functions:
        for line_number, line in function.lines():
            if not any(source in line for source in sources):
                continue
            if "keccak256" in line or "sha256" in line or "%" in line:
                findings.append(
                    _finding(
                        rule,
                        contract,
                        line_number,
                        function.name,
                        "a block value is hashed or reduced with modulo; validators can influence it, so it is not a safe randomness source.",
                    )
                )
    return findings


def check_delegatecall(contract: Contract) -> list[Finding]:
    findings = []
    rule = RULES_BY_ID["SG-106"]
    for function in contract.functions:
        if "delegatecall" not in function.body:
            continue
        for line_number, line in function.lines():
            if "delegatecall" not in line:
                continue
            target = line.split(".delegatecall")[0].strip()
            target_name = re.findall(r"[A-Za-z_$][\w$]*", target)
            last = target_name[-1] if target_name else ""
            local_from_param = any(
                re.search(rf"\b{re.escape(param)}\s*=\s*", function.body) and re.search(rf"\b{re.escape(last)}\b", line)
                for param in function.params
            )
            if last in function.params or local_from_param:
                findings.append(
                    _finding(
                        rule,
                        contract,
                        line_number,
                        function.name,
                        "delegatecall target comes from a parameter; the callee runs in this contract's storage and can take it over.",
                    )
                )
    return findings


def check_missing_access_control(contract: Contract) -> list[Finding]:
    findings = []
    rule = RULES_BY_ID["SG-107"]
    for function in contract.functions:
        if function.kind != "function":
            continue
        if not PRIVILEGED_FUNCTION.match(function.name):
            continue
        if function.visibility not in ("public", "external"):
            continue
        if _has_access_control(function):
            continue
        findings.append(
            _finding(
                rule,
                contract,
                function.start_line,
                function.name,
                f"{function.name} is {function.visibility} with no access check; anyone can call it.",
            )
        )
    return findings


def check_floating_pragma(contract: Contract) -> list[Finding]:
    findings = []
    rule = RULES_BY_ID["SG-108"]
    for pragma in contract.pragmas:
        if "^" in pragma or ">=" in pragma or ">" in pragma:
            line_number = next(
                (
                    index + 1
                    for index, line in enumerate(contract.masked_lines)
                    if "pragma solidity" in line
                ),
                1,
            )
            findings.append(
                _finding(
                    rule,
                    contract,
                    line_number,
                    "<file>",
                    f"pragma {pragma} floats across compiler versions; pin one so the bytecode that was audited is the bytecode that ships.",
                )
            )
    return findings


RULES: tuple[Rule, ...] = (
    Rule(
        "SG-101",
        "tx.origin used for authorization",
        "high",
        "SWC-115",
        "Access checks built on tx.origin can be satisfied by any contract that calls through to the victim.",
        check_tx_origin,
    ),
    Rule(
        "SG-102",
        "Unchecked low-level call return value",
        "high",
        "SWC-104",
        "A failed call returns false instead of reverting; ignoring it lets execution continue as if it succeeded.",
        check_unchecked_call,
    ),
    Rule(
        "SG-103",
        "State write after an external call",
        "high",
        "SWC-107",
        "Writing state after handing control to another contract is the classic reentrancy shape.",
        check_reentrancy,
    ),
    Rule(
        "SG-104",
        "Unprotected selfdestruct",
        "high",
        "SWC-106",
        "Anyone who can reach selfdestruct can destroy the contract and its balance.",
        check_selfdestruct,
    ),
    Rule(
        "SG-105",
        "Block value used as randomness",
        "medium",
        "SWC-120",
        "Block timestamps, numbers and hashes are visible before execution and can be nudged by block producers.",
        check_weak_randomness,
    ),
    Rule(
        "SG-106",
        "delegatecall to a caller-supplied target",
        "high",
        "SWC-112",
        "delegatecall runs foreign code against this contract's storage; a caller-chosen target can rewrite ownership.",
        check_delegatecall,
    ),
    Rule(
        "SG-107",
        "Privileged function without access control",
        "high",
        "SWC-105",
        "Functions that move value or change ownership need a guard, or the contract has no owner model at all.",
        check_missing_access_control,
    ),
    Rule(
        "SG-108",
        "Floating pragma",
        "low",
        "SWC-103",
        "An unpinned pragma lets a different compiler version build the contract than the one reviewed.",
        check_floating_pragma,
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in RULES}


def run_rules(contract: Contract, rules: Iterable[Rule] = RULES) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        findings.extend(rule.check(contract))
    findings.sort(key=lambda finding: (finding.path, finding.line, finding.rule_id))
    return findings
