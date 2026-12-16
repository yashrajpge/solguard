"""Calling relationships between the functions of one file.

A single-function pattern match cannot answer the questions that matter most:
does an external call in one function precede a state write in another, is a
``selfdestruct`` in a private helper reachable from an unguarded public
function, does a public entry point reach a privileged operation two calls
deep. Those need a call graph.

This is still not a compiler. Calls are resolved by name against the functions
defined in the same file, which is right for the code these rules care about
and wrong for calls that leave the file (a base contract, a library). The graph
records what it could not resolve instead of pretending those edges are absent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Iterator, Optional

from .source import Contract, Function

NOT_CALLEES = {
    "if",
    "for",
    "while",
    "return",
    "require",
    "assert",
    "revert",
    "emit",
    "new",
    "delete",
    "catch",
    "try",
    "assembly",
    "unchecked",
    "type",
}

CALL_NAME = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(")
SELF_CALL = re.compile(r"\bthis\s*\.\s*([A-Za-z_$][\w$]*)\s*\(")

# Solidity 0.4 wrote a value transfer as msg.sender.call.value(x)() and a gas
# limit as .call.gas(g)(); both hand control to another contract, so both have
# to count, or every pre-0.5 reentrancy looks like an ordinary function.
EXTERNAL_CALL = re.compile(
    r"\.(call|delegatecall|staticcall|send)(\s*\.\s*(value|gas)\s*\([^)]*\))*\s*[\{\(]"
)
VALUE_TRANSFER = re.compile(r"\.transfer\s*\(")


@dataclass(frozen=True)
class CallSite:
    caller: str
    callee: str
    line: int


@dataclass
class Path:
    """A chain of functions from an entry point to a site of interest."""

    names: tuple[str, ...]

    def __str__(self) -> str:
        return " -> ".join(self.names)

    @property
    def depth(self) -> int:
        return len(self.names)


class CallGraph:
    """Functions by name, the internal calls between them, and reachability."""

    def __init__(self, contract: Contract):
        self.contract = contract
        self.by_name: dict[str, list[Function]] = {}
        for function in contract.functions:
            if function.kind in ("function", "constructor", "fallback", "receive"):
                self.by_name.setdefault(function.name, []).append(function)
        self._calls: dict[str, list[CallSite]] = {}
        self.unresolved: set[str] = set()
        self._build()

    # -- construction -----------------------------------------------------

    def _build(self) -> None:
        for name, functions in self.by_name.items():
            for function in functions:
                sites: list[CallSite] = []
                for line_number, line in function.lines():
                    for match in SELF_CALL.finditer(line):
                        callee = match.group(1)
                        if callee in self.by_name:
                            sites.append(CallSite(name, callee, line_number))
                        else:
                            self.unresolved.add(callee)
                    for match in CALL_NAME.finditer(line):
                        callee = match.group(1)
                        if callee in NOT_CALLEES or callee == name:
                            continue
                        if callee in self.by_name:
                            sites.append(CallSite(name, callee, line_number))
                        elif callee[:1].isupper() or callee in ("super",):
                            # A cast or a base-class call: not ours to resolve.
                            self.unresolved.add(callee)
                sites.sort(key=lambda site: site.line)
                self._calls.setdefault(name, []).extend(sites)

    # -- queries ----------------------------------------------------------

    def functions(self) -> list[Function]:
        return list(self.contract.functions)

    def calls_from(self, name: str) -> list[CallSite]:
        return list(self._calls.get(name, []))

    def callees(self, name: str) -> list[str]:
        seen: list[str] = []
        for site in self._calls.get(name, []):
            if site.callee not in seen:
                seen.append(site.callee)
        return seen

    def callers(self, name: str) -> list[str]:
        return [caller for caller, sites in self._calls.items() if any(site.callee == name for site in sites)]

    def is_entry_point(self, function: Function) -> bool:
        if function.kind in ("fallback", "receive"):
            return True
        return function.effective_visibility in ("public", "external")

    def entry_points(self) -> list[Function]:
        return [function for function in self.contract.functions if self.is_entry_point(function)]

    def paths_to(self, target: str, max_depth: int = 6, guarded=None) -> list[Path]:
        """Every call chain from an entry point to ``target``.

        ``guarded`` is an optional predicate; when it returns True for a
        function, paths through it are not followed, which is how a rule says
        "an access check here stops the chain".
        """
        found: list[Path] = []
        for entry in self.entry_points():
            if guarded is not None and guarded(entry):
                continue
            if entry.name == target:
                found.append(Path((entry.name,)))
                continue
            stack: list[tuple[str, tuple[str, ...]]] = [(entry.name, (entry.name,))]
            seen: set[tuple[str, ...]] = set()
            while stack:
                current, trail = stack.pop()
                if trail in seen or len(trail) > max_depth:
                    continue
                seen.add(trail)
                for callee in self.callees(current):
                    if guarded is not None:
                        target_function = self.first(callee)
                        if target_function is not None and guarded(target_function):
                            continue
                    if callee == target:
                        found.append(Path(trail + (callee,)))
                        continue
                    stack.append((callee, trail + (callee,)))
        return found

    def first(self, name: str) -> Optional[Function]:
        functions = self.by_name.get(name)
        return functions[0] if functions else None

    def reachable_from(self, name: str, max_depth: int = 6) -> Iterator[tuple[str, ...]]:
        """Yield trails (name, ...) reachable from ``name``, breadth first."""
        queue: list[tuple[str, ...]] = [(name,)]
        seen: set[tuple[str, ...]] = set()
        while queue:
            trail = queue.pop(0)
            if trail in seen or len(trail) > max_depth:
                continue
            seen.add(trail)
            yield trail
            for callee in self.callees(trail[-1]):
                queue.append(trail + (callee,))


def external_call_sites(function: Function) -> list[tuple[int, str]]:
    """Line numbers where the function hands control to another contract."""
    sites: list[tuple[int, str]] = []
    for line_number, line in function.lines():
        if EXTERNAL_CALL.search(line):
            sites.append((line_number, "low-level call"))
        elif VALUE_TRANSFER.search(line):
            sites.append((line_number, "value transfer"))
    return sites


ALIAS = re.compile(r"^\s*(?:var\s+)?([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*[\[(]")


def state_aliases(function: Function, state_variables: Iterable[str]) -> dict[str, str]:
    """Locals that point at state: ``var acc = Acc[msg.sender]`` aliases ``Acc``.

    Solidity 0.4 code writes through these pointers constantly, and a rule that
    only looks for the state variable's own name sees nothing. A local assigned
    from a state array or mapping is treated as that state.
    """
    names = set(state_variables)
    aliases: dict[str, str] = {}
    for _line_number, line in function.lines():
        match = ALIAS.match(line)
        if match and match.group(2) in names:
            aliases[match.group(1)] = match.group(2)
    return aliases


def state_write_sites(function: Function, state_variables: Iterable[str]) -> list[tuple[int, str]]:
    """(line, variable) for every assignment to a state variable in the body."""
    from .rules import STATE_WRITE

    names = set(state_variables)
    aliases = state_aliases(function, state_variables)
    sites: list[tuple[int, str]] = []
    for line_number, line in function.lines():
        for match in STATE_WRITE.finditer(line):
            name = match.group(1)
            if name in names:
                sites.append((line_number, name))
            elif name in aliases:
                sites.append((line_number, aliases[name]))
    return sites


def state_write_lines(function: Function, state_variables: Iterable[str]) -> list[int]:
    return [line for line, _name in state_write_sites(function, state_variables)]
