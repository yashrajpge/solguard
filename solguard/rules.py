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

from .callgraph import CallGraph, external_call_sites, state_write_lines, state_write_sites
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
    "onlyProxy",
    "onlyPendingOwner",
    "restricted",
}

# Privileged operations that are worth following across functions. Supply and
# ownership changes are here; ``_burn`` and ``_withdraw`` are not, because a
# public function burning the caller's own balance is ordinary, not a bug.
# Ownership and implementation changes: reaching one of these from an unguarded
# entry point is a takeover, whatever else the function does.
OWNERSHIP_CALLEE = re.compile(
    r"^(_transferOwnership|_setOwner|_upgradeTo|_upgradeToAndCall|_authorizeUpgrade|_setImplementation)$"
)

# Supply changes are only suspicious when nothing of value comes in. Minting
# shares to a depositor is how every vault works, so an entry point that is
# payable or that pulls tokens is not reported for reaching _mint.
SUPPLY_CALLEE = re.compile(r"^(_mint|_safeMint|_mintTo|_issue)$")

VALUE_INFLOW = re.compile(r"\b(transferFrom|safeTransferFrom|_spendAllowance|transferFromAndCall)\s*\(")

# State that decides who controls the contract. A public function that writes
# one of these without a guard is handing out control.
OWNERSHIP_STATE = re.compile(
    r"^(_?owner|_?owners|_?admin|_?governance|_?operator|_?pendingOwner|_?implementation)$"
)

INITIALIZER_NAME = re.compile(r"^(initialize|init|setup)([A-Z_0-9].*)?$", re.IGNORECASE)

INITIALIZER_GUARD = re.compile(
    r"(initialized|initializer|_disableInitializers|onlyOwner|onlyAdmin|onlyRole|_checkOwner|"
    r"_checkRole|msg\.sender\s*==)"
)

PRIVILEGED_FUNCTION = re.compile(
    r"^(mint|burn|burnFrom|setOwner|transferOwnership|renounceOwnership|withdraw|withdrawAll|"
    r"emergencyWithdraw|sweep|pause|unpause|setFee|setFees|setRouter|setImplementation|"
    r"upgradeTo|upgradeToAndCall|setAdmin|setTreasury)$"
)

CALL_PATTERN = re.compile(
    r"\.(call|delegatecall|staticcall|send)(\s*\.\s*(value|gas)\s*\([^)]*\))*\s*[\{\(]"
)
LOW_LEVEL_CALL = re.compile(r"\.(call|delegatecall|staticcall|send)\b")

STATE_WRITE = re.compile(
    r"^\s*(?:this\.)?([A-Za-z_$][\w$]*)\s*(?:(?:\[[^\]]*\]|\.\w+))*\s*(?:=|\+=|-=|\*=|/=)(?!=)"
)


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


# Entry points whose whole purpose is to be called by a specific party, with the
# check living inside the function they call: the two-step ownership handshake.
HANDSHAKE_ENTRY = {"acceptOwnership", "acceptAdmin", "claimOwnership"}

# An allowance-gated burn or mint moves the caller's own assets or an approved
# amount, which is what every vault and every burnable token does.
ALLOWANCE_CHECK = re.compile(
    r"(_spendAllowance|allowance\s*\(|_approve\s*\(|(safe)?[Tt]ransferFrom\s*\()"
)


def _has_access_control(function: Function) -> bool:
    if any(modifier in ACCESS_MODIFIERS for modifier in function.modifiers):
        return True
    # By convention a modifier named onlyX is an access check, including the
    # ones this list has never heard of (onlymanyowners, onlyHolderOf).
    if any(modifier.lower().startswith("only") for modifier in function.modifiers):
        return True
    body = function.body
    # UUPS puts the check in an abstract hook the subclass must restrict.
    if "_authorizeUpgrade" in body:
        return True
    return bool(
        re.search(r"msg\.sender", body)
        and re.search(r"(require\s*\(|if\s*\(|_checkOwner|_checkRole)", body)
    )


def _allowance_gated(function: Function, graph: "CallGraph", depth: int = 0) -> bool:
    """True when the function or something it calls checks an allowance."""
    if ALLOWANCE_CHECK.search(function.body):
        return True
    if depth >= 3:
        return False
    for callee_name in graph.callees(function.name):
        callee = graph.first(callee_name)
        if callee is not None and _allowance_gated(callee, graph, depth + 1):
            return True
    return False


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


def _ordered_events(contract: Contract, function: Function, graph: CallGraph) -> list[tuple[int, str, str]]:
    """Everything a reentrancy walk needs to know, in line order.

    kind is "call" (hands control to another contract), "write" (writes state)
    or "internal" (calls a function defined in this file, payload is its name).
    """
    events: list[tuple[int, str, str]] = []
    for line, _kind in external_call_sites(function):
        events.append((line, "call", ""))
    for line in state_write_lines(function, contract.state_variables):
        events.append((line, "write", ""))
    for site in graph.calls_from(function.name):
        events.append((site.line, "internal", site.callee))
    events.sort()
    return events


def _walk_after_call(
    contract: Contract,
    graph: CallGraph,
    name: str,
    after_call: bool,
    trail: tuple[str, ...],
    seen: set[tuple[str, bool]],
    depth: int = 0,
) -> tuple[tuple[int, tuple[str, ...]] | None, bool]:
    """Follow a function in line order; return the first dangerous write and
    whether control was handed out anywhere in this function or below it.

    The second half of the return value is what makes the walk interprocedural
    in both directions: a helper that makes the external call puts the caller
    into the "after a call" state for the lines that follow the helper, which
    is the shape of every reentrancy bug that hides the call one level down.
    """
    if depth > 6:
        return None, after_call
    key = (name, after_call)
    if key in seen:
        return None, after_call
    seen.add(key)
    function = graph.first(name)
    if function is None:
        return None, after_call
    handed_out = after_call
    for line, kind, payload in _ordered_events(contract, function, graph):
        if kind == "call":
            after_call = True
            handed_out = True
        elif kind == "write" and after_call:
            return (line, trail), True
        elif kind == "internal":
            callee = graph.first(payload)
            if callee is not None and "nonReentrant" in callee.modifiers:
                continue
            hit, callee_handed_out = _walk_after_call(
                contract, graph, payload, after_call, trail + (payload,), seen, depth + 1
            )
            if hit is not None:
                return hit, True
            if callee_handed_out:
                after_call = True
                handed_out = True
    return None, handed_out


def check_reentrancy(contract: Contract) -> list[Finding]:
    """SG-103, across functions.

    The single-function version of this rule misses the common shape where the
    external call is in one function and the state write it endangers is in a
    helper called afterwards. The walk follows internal calls, so it reports
    the path as well as the line.
    """
    findings = []
    rule = RULES_BY_ID["SG-103"]
    graph = CallGraph(contract)
    for entry in graph.entry_points():
        if "nonReentrant" in entry.modifiers:
            continue
        hit, _ = _walk_after_call(contract, graph, entry.name, False, (entry.name,), set())
        if hit is None:
            continue
        line, trail = hit
        where = " -> ".join(trail)
        findings.append(
            _finding(
                rule,
                contract,
                line,
                where.split(" -> ")[-1],
                "state is written after control has been handed to another contract"
                + (f" (path: {where})" if len(trail) > 1 else "")
                + ", and nothing on the path is nonReentrant; the callee can re-enter before this write lands.",
            )
        )
    return findings


def check_selfdestruct(contract: Contract) -> list[Finding]:
    """SG-104, following calls.

    selfdestruct is often in a private helper. The question is whether an
    unguarded public function can reach it, so the rule asks the call graph.
    """
    findings = []
    rule = RULES_BY_ID["SG-104"]
    graph = CallGraph(contract)
    for function in contract.functions:
        if "selfdestruct" not in function.body and "suicide" not in function.body:
            continue
        line_number = next(
            (number for number, line in function.lines() if "selfdestruct" in line or "suicide" in line),
            function.start_line,
        )
        if graph.is_entry_point(function) and not _has_access_control(function):
            findings.append(
                _finding(
                    rule,
                    contract,
                    line_number,
                    function.name,
                    "selfdestruct is reachable without an access check; anyone can destroy the contract.",
                )
            )
            continue
        if graph.is_entry_point(function):
            continue  # guarded at the door
        paths = [
            path
            for path in graph.paths_to(function.name, guarded=_has_access_control)
            if not _has_access_control(graph.first(path.names[0]))
        ]
        if not paths:
            continue
        path = min(paths, key=lambda item: item.depth)
        findings.append(
            _finding(
                rule,
                contract,
                line_number,
                function.name,
                f"selfdestruct sits in {function.name}, which an unguarded entry point reaches: {path}.",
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


TAINT_SOURCES = ("msg.data", "abi.decode", "calldata", "tx.origin", "msg.sender")


def _tainted_names(function: Function, contract: Contract) -> set[str]:
    """Locals that carry caller-controlled data, to a fixed point.

    A name is tainted if it is a parameter, if it is assigned from something
    tainted or from a caller-controlled source, or if it is read out of a
    tainted array. Two passes are enough for the assignments these rules see;
    the loop makes that explicit rather than accidental.
    """
    tainted = set(function.params)
    assignment = re.compile(r"\b([A-Za-z_$][\w$]*)\s*(?:\[[^\]]*\])?\s*=\s*([^;]+)")
    for _ in range(3):
        before = len(tainted)
        for _line_number, line in function.lines():
            for match in assignment.finditer(line):
                name, expression = match.group(1), match.group(2)
                if name in contract.state_variables:
                    continue
                if any(source in expression for source in TAINT_SOURCES):
                    tainted.add(name)
                    continue
                identifiers = set(re.findall(r"[A-Za-z_$][\w$]*", expression))
                if identifiers & tainted:
                    tainted.add(name)
        if len(tainted) == before:
            break
    return tainted


def _state_variables_from_callers(contract: Contract) -> set[str]:
    """State variables that some function assigns from a parameter.

    This is the cross-function half of the taint: an implementation address
    stored by one function and delegatecalled by another is still the caller's
    choice if the setter took it from a parameter without a guard.
    """
    tainted: set[str] = set()
    assignment = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*=\s*([^;]+)")
    for function in contract.functions:
        if _has_access_control(function):
            continue
        for _line_number, line in function.lines():
            match = assignment.match(line)
            if not match:
                continue
            name, expression = match.group(1), match.group(2)
            if name not in contract.state_variables:
                continue
            if any(re.search(rf"\b{re.escape(param)}\b", expression) for param in function.params) or any(
                source in expression for source in TAINT_SOURCES
            ):
                tainted.add(name)
    return tainted


def check_delegatecall(contract: Contract) -> list[Finding]:
    """SG-106, with taint.

    The target of a delegatecall matters, not the fact that it is a
    delegatecall. A target that comes from a parameter, from a caller-supplied
    array, from abi.decode, or from a state variable that some unguarded
    function filled from a parameter, is the caller's choice.
    """
    findings = []
    rule = RULES_BY_ID["SG-106"]
    state_tainted = _state_variables_from_callers(contract)
    for function in contract.functions:
        if "delegatecall" not in function.body:
            continue
        tainted = _tainted_names(function, contract) | state_tainted
        for line_number, line in function.lines():
            if "delegatecall" not in line:
                continue
            target = line.split(".delegatecall")[0]
            identifiers = set(re.findall(r"[A-Za-z_$][\w$]*", target))
            hit = identifiers & tainted
            if not hit:
                continue
            findings.append(
                _finding(
                    rule,
                    contract,
                    line_number,
                    function.name,
                    "delegatecall target comes from caller-controlled data ("
                    + ", ".join(sorted(hit))
                    + "); the callee runs in this contract's storage and can take it over.",
                )
            )
    return findings


def check_missing_access_control(contract: Contract) -> list[Finding]:
    """SG-107, by name and by reach.

    Two shapes: a privileged function that is itself public with no guard, and
    an ordinary public function that reaches a supply or ownership operation
    through internal calls. The second is the one a name-based scan misses,
    and it is how a token ends up with a public ``buy()`` that mints.
    """
    findings = []
    rule = RULES_BY_ID["SG-107"]
    graph = CallGraph(contract)
    reported: set[tuple[str, str]] = set()
    for function in contract.functions:
        if function.kind != "function":
            continue
        if not PRIVILEGED_FUNCTION.match(function.name):
            continue
        if function.effective_visibility not in ("public", "external"):
            continue
        if _has_access_control(function):
            continue
        if function.name in ("burn", "burnFrom"):
            # Burning your own balance is the point of a burn function. It is
            # only a bug when the caller can burn someone else's, so the
            # finding needs an address parameter and no allowance check.
            takes_address = any(
                "address" in part for part in re.findall(r"\(([^)]*)\)", function.header)
            )
            if not takes_address or _allowance_gated(function, graph):
                continue
        if function.name in ("mint", "withdraw") and _allowance_gated(function, graph):
            continue
        findings.append(
            _finding(
                rule,
                contract,
                function.start_line,
                function.name,
                f"{function.name} is {function.effective_visibility} with no access check; anyone can call it.",
            )
        )
        reported.add((function.name, function.name))

    for entry in graph.entry_points():
        if entry.kind != "function" or _has_access_control(entry):
            continue
        if entry.name in HANDSHAKE_ENTRY:
            continue
        trails = list(graph.reachable_from(entry.name))
        paid = "payable" in entry.header
        pulls_value = any(
            VALUE_INFLOW.search(graph.first(trail[-1]).body or "")
            for trail in trails
            if graph.first(trail[-1]) is not None
        )
        for trail in trails:
            if len(trail) < 2:
                continue
            callee_name = trail[-1]
            ownership = OWNERSHIP_CALLEE.match(callee_name)
            supply = SUPPLY_CALLEE.match(callee_name)
            if not ownership and not supply:
                continue
            if supply and (paid or pulls_value):
                continue
            callee = graph.first(callee_name)
            if callee is None or _has_access_control(callee):
                continue
            key = (entry.name, callee_name)
            if key in reported:
                continue
            reported.add(key)
            findings.append(
                _finding(
                    rule,
                    contract,
                    entry.start_line,
                    entry.name,
                    f"{entry.name} is callable by anyone and reaches {callee_name} "
                    f"({' -> '.join(trail)}), so the operation it guards is not guarded.",
                )
            )
    return findings


def check_unprotected_initializer(contract: Contract) -> list[Finding]:
    """SG-109: an initializer anyone can call.

    Proxy contracts cannot use a constructor, so they set their owner and
    implementation in an ``initialize`` function. If that function has no
    initializer guard and no owner check, the first caller becomes the owner -
    or takes the contract back by calling it again.
    """
    findings = []
    rule = RULES_BY_ID["SG-109"]
    for function in contract.functions:
        if function.kind != "function":
            continue
        if not INITIALIZER_NAME.match(function.name):
            continue
        if function.effective_visibility not in ("public", "external"):
            continue
        if any(modifier in ACCESS_MODIFIERS for modifier in function.modifiers):
            continue
        if any("initializer" in modifier.lower() for modifier in function.modifiers):
            continue
        if INITIALIZER_GUARD.search(function.body):
            continue
        sites = state_write_sites(function, contract.state_variables)
        if not sites:
            continue
        written = sorted({name for _line, name in sites})
        findings.append(
            _finding(
                rule,
                contract,
                function.start_line,
                function.name,
                f"{function.name} is {function.effective_visibility}, writes {', '.join(written)} and has no"
                " initializer guard or owner check; the first caller sets the contract up, and can call it again.",
            )
        )
    return findings


def _name_distance(left: str, right: str) -> float:
    from difflib import SequenceMatcher

    return SequenceMatcher(None, left.lower(), right.lower()).ratio()


def check_unguarded_ownership_write(contract: Contract) -> list[Finding]:
    """SG-110: ownership state written by a function anyone can call.

    Two bugs, one shape. Before Solidity 0.5 the constructor was a function
    named after the contract, so a typo turned it into an ordinary public
    function that runs for anyone - the bug behind the Rubixi and Parity
    losses. And any public setter for ``owner``, ``owners`` or ``admin`` is
    the same bug written on purpose. A function whose name is close to the
    contract's, but not equal to it, is called out as the first kind.
    """
    findings = []
    rule = RULES_BY_ID["SG-110"]
    for function in contract.functions:
        if function.kind != "function":
            continue
        if function.effective_visibility not in ("public", "external"):
            continue
        if function.name in HANDSHAKE_ENTRY:
            continue
        if function.name.lower() == contract.name.lower():
            continue  # the pre-0.5 constructor itself
        if _has_access_control(function):
            continue
        written = sorted(
            {
                name
                for _line, name in state_write_sites(function, contract.state_variables)
                if OWNERSHIP_STATE.match(name)
            }
        )
        if not written:
            continue
        near = _name_distance(function.name, contract.name)
        hint = ""
        if near >= 0.6:
            hint = (
                f" The name is {near:.0%} of the way to the contract name {contract.name},"
                " which is what a constructor looked like before Solidity 0.5."
            )
        findings.append(
            _finding(
                rule,
                contract,
                function.start_line,
                function.name,
                f"{function.name} is {function.effective_visibility} with no access check and writes"
                f" {', '.join(written)}; anyone can take control of the contract.{hint}",
            )
        )
    return findings


LOOP_BOUND_BY_LENGTH = re.compile(r"for\s*\([^;]*;[^;]*?\b([A-Za-z_]\w*)\s*\.\s*length\b")
DYNAMIC_STATE_ARRAY = re.compile(
    r"\b[A-Za-z_][\w\.]*\s*\[\s*\]\s*(?:public|private|internal|constant)?\s*([A-Za-z_]\w*)\s*(?:=[^;]*)?;"
)
PUSH_INTO = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*push\s*\(")


def check_unbounded_loop(contract: Contract) -> list[Finding]:
    """SG-111, a loop whose length anyone can grow.

    A function that iterates a storage array up to its length is only safe while
    the array is small. If an unguarded function pushes onto that array, callers
    can grow it until the loop no longer fits in a block, and every call to the
    loop then fails: the array is frozen and the funds in it are stuck. This is
    the shape behind SWC-128, and it is a denial of service that needs no bug in
    the loop itself.
    """
    findings: list[Finding] = []
    rule = RULES_BY_ID["SG-111"]
    arrays = {
        name
        for name in DYNAMIC_STATE_ARRAY.findall(contract.masked)
        if name in contract.state_variables
    }
    if not arrays:
        return findings
    # Which function grows which array, and is that function guarded?
    growers: dict[str, str] = {}
    for function in contract.functions:
        if function.kind != "function":
            continue
        if function.effective_visibility not in ("public", "external"):
            continue
        if _has_access_control(function):
            continue
        for _, line in function.lines():
            for name in PUSH_INTO.findall(line):
                if name in arrays:
                    growers.setdefault(name, function.name)
    if not growers:
        return findings
    for function in contract.functions:
        if function.kind != "function":
            continue
        if _has_access_control(function):
            continue
        for lineno, line in function.lines():
            for name in LOOP_BOUND_BY_LENGTH.findall(line):
                if name not in growers:
                    continue
                findings.append(
                    _finding(
                        rule,
                        contract,
                        lineno,
                        function.name,
                        f"{function.name} loops over {name}.length, and {growers[name]}() pushes onto "
                        f"{name} with no access check: the array can be grown until this loop cannot run.",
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
        "SG-110",
        "Ownership written by an unguarded function",
        "high",
        "SWC-105",
        "A public function that writes owner, admin or implementation state lets anyone take the contract, including a constructor whose name no longer matches.",
        check_unguarded_ownership_write,
    ),
    Rule(
        "SG-109",
        "Unprotected initializer",
        "high",
        "SWC-105",
        "An initialize function without an initializer modifier or owner check hands ownership to whoever calls it first.",
        check_unprotected_initializer,
    ),
    Rule(
        "SG-111",
        "Unbounded loop over a growable array",
        "medium",
        "SWC-128",
        "A loop bounded by a storage array's length stops working once anyone can push onto that array.",
        check_unbounded_loop,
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
