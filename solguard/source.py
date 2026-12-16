"""Reading Solidity source without a compiler.

This is a small scanner, not a parser: it masks comments and string literals so
that rules cannot fire on prose, tracks brace depth to tell contract-level
declarations from function bodies, and extracts functions with their
visibility, modifiers and parameter names. It does not build an AST, resolve
types or follow calls.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator

KEYWORDS = {
    "public",
    "external",
    "internal",
    "private",
    "payable",
    "view",
    "pure",
    "virtual",
    "override",
    "constant",
    "returns",
    "memory",
    "calldata",
    "storage",
}

FUNCTION_START = re.compile(r"\b(function|constructor|fallback|receive|modifier)\b\s*(\w*)\s*\(")
PRAGMA = re.compile(r"pragma\s+solidity\s+([^;]+);")
CONTRACT_NAME = re.compile(r"\b(contract|library|interface)\s+(\w+)")

DECLARATION = re.compile(
    r"^\s*(?:mapping\s*\(.*?\)|[A-Za-z_$][\w$.]*(?:\[\s*\d*\s*\])?)"
    r"\s+(?:(?:public|private|internal|constant|immutable|override)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:=|;)"
)


def mask(source: str) -> str:
    """Blank out comments and string literals, keeping every newline.

    The result has the same length and line structure as ``source``, so line
    numbers found in the masked text are valid in the original.
    """
    out: list[str] = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        following = source[index + 1] if index + 1 < length else ""
        if char == "/" and following == "/":
            while index < length and source[index] != "\n":
                out.append(" ")
                index += 1
        elif char == "/" and following == "*":
            out.append("  ")
            index += 2
            while index < length and not (source[index] == "*" and index + 1 < length and source[index + 1] == "/"):
                out.append("\n" if source[index] == "\n" else " ")
                index += 1
            if index < length:
                out.append("  ")
                index += 2
        elif char in "\"'":
            quote = char
            out.append(quote)
            index += 1
            while index < length and source[index] != quote:
                if source[index] == "\\" and index + 1 < length:
                    out.append("  ")
                    index += 2
                    continue
                out.append("\n" if source[index] == "\n" else " ")
                index += 1
            if index < length:
                out.append(quote)
                index += 1
        else:
            out.append(char)
            index += 1
    return "".join(out)


def _match(text: str, start: int, opening: str, closing: str) -> int:
    depth = 0
    for index in range(start, len(text)):
        if text[index] == opening:
            depth += 1
        elif text[index] == closing:
            depth -= 1
            if depth == 0:
                return index
    return -1


@dataclass
class Function:
    name: str
    header: str
    body: str
    params: list[str]
    visibility: str
    modifiers: list[str]
    returns: str
    start_line: int
    body_start_line: int
    kind: str = "function"

    def lines(self) -> Iterator[tuple[int, str]]:
        """Yield (line number, masked text) for each line of the body."""
        for offset, line in enumerate(self.body.split("\n")):
            yield self.body_start_line + offset, line

    @property
    def signature(self) -> str:
        return f"{self.name}({','.join(self.params)})"

    @property
    def effective_visibility(self) -> str:
        """Visibility, with the pre-0.5 default made explicit.

        Before Solidity 0.5 a function with no visibility keyword was public.
        Old contracts are full of them, and treating them as internal hides
        every entry point in the file.
        """
        return self.visibility or "public"


@dataclass
class Contract:
    path: str
    source: str
    masked: str
    names: list[str] = field(default_factory=list)
    pragmas: list[str] = field(default_factory=list)
    functions: list[Function] = field(default_factory=list)
    state_variables: list[str] = field(default_factory=list)
    constants: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.names[0] if self.names else "Unknown"

    @property
    def lines(self) -> list[str]:
        return self.source.split("\n")

    @property
    def masked_lines(self) -> list[str]:
        return self.masked.split("\n")

    def raw_line(self, lineno: int) -> str:
        lines = self.lines
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1]
        return ""


def _parameter_names(params_text: str) -> list[str]:
    names: list[str] = []
    depth = 0
    current: list[str] = []
    parts: list[str] = []
    for char in params_text:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    for part in parts:
        tokens = re.findall(r"[A-Za-z_$][\w$]*", part)
        if not tokens:
            continue
        # The last identifier is the parameter name when there are two or more
        # tokens and the parameter is not a bare type.
        if len(tokens) >= 2 and tokens[-1] not in KEYWORDS:
            names.append(tokens[-1])
    return names


def _split_header(remainder: str) -> tuple[str, list[str], str]:
    returns = ""
    returns_match = re.search(r"\breturns\s*\(", remainder)
    if returns_match:
        close = _match(remainder, returns_match.end() - 1, "(", ")")
        if close != -1:
            returns = remainder[returns_match.end() : close]
            remainder = remainder[: returns_match.start()] + remainder[close + 1 :]
    tokens = re.findall(r"[A-Za-z_$][\w$]*", remainder)
    visibility = ""
    for keyword in ("public", "external", "internal", "private"):
        if keyword in tokens:
            visibility = keyword
            break
    modifiers = [token for token in tokens if token not in KEYWORDS]
    return visibility, modifiers, returns.strip()


def parse(path: str, source: str) -> Contract:
    masked = mask(source)
    contract = Contract(path=path, source=source, masked=masked)
    contract.names = [match.group(2) for match in CONTRACT_NAME.finditer(masked)]
    contract.pragmas = [match.group(1).strip() for match in PRAGMA.finditer(masked)]

    # Brace depth at the start of each line, used to find contract-level
    # declarations (depth 1 inside a single contract).
    depths: list[int] = []
    depth = 0
    for line in masked.split("\n"):
        depths.append(depth)
        depth += line.count("{") - line.count("}")

    for match in FUNCTION_START.finditer(masked):
        kind, name = match.group(1), match.group(2) or match.group(1)
        open_paren = match.end() - 1
        close_paren = _match(masked, open_paren, "(", ")")
        if close_paren == -1:
            continue
        params_text = masked[open_paren + 1 : close_paren]
        body_open = -1
        for index in range(close_paren + 1, len(masked)):
            if masked[index] == "{":
                body_open = index
                break
            if masked[index] == ";":
                break
        if body_open == -1:
            continue
        body_close = _match(masked, body_open, "{", "}")
        if body_close == -1:
            continue
        header = masked[match.start() : body_open]
        visibility, modifiers, returns = _split_header(masked[close_paren + 1 : body_open])
        start_line = masked.count("\n", 0, match.start()) + 1
        body_start_line = masked.count("\n", 0, body_open) + 1
        contract.functions.append(
            Function(
                name=name,
                header=header,
                body=masked[body_open + 1 : body_close],
                params=_parameter_names(params_text),
                visibility=visibility,
                modifiers=modifiers,
                returns=returns,
                start_line=start_line,
                body_start_line=body_start_line,
                kind=kind,
            )
        )

    # Contract-level state declarations: lines at depth 1 that are not
    # functions, modifiers, events, structs or imports.
    masked_lines = masked.split("\n")
    skip = re.compile(
        r"^\s*(function|modifier|constructor|event|struct|enum|using|import|pragma|error|"
        r"receive|fallback|contract|library|interface|abstract|\}|//)"
    )
    for index, line in enumerate(masked_lines):
        if depths[index] != 1:
            continue
        stripped = line.strip()
        if not stripped or skip.match(line):
            continue
        match = DECLARATION.match(line)
        if match:
            name = match.group(1)
            if name in ("return", "emit", "require", "if", "for", "while", "delete"):
                continue
            contract.state_variables.append(name)
            if "constant" in line or "immutable" in line:
                contract.constants.append(name)
    contract.state_variables = sorted(set(contract.state_variables))
    contract.constants = sorted(set(contract.constants))
    return contract
