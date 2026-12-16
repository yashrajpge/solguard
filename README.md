# solguard

A static risk scanner for Solidity contracts. Eight rules, each mapped to the Smart Contract Weakness Classification, each readable in one screen. Pure Python, no compiler, no npm, no network.

Most contract scanners are large enough that you cannot tell why they fired. These rules are heuristics you can read, argue with and replace, and every claim below is a number you can reproduce with the scripts in this repository.

## The rules

| Rule | What it looks for | Severity | SWC |
| --- | --- | --- | --- |
| SG-101 | `tx.origin` used in a function (phishable authorization) | high | SWC-115 |
| SG-102 | Return value of `.call` / `.send` / `.delegatecall` / `.staticcall` ignored | high | SWC-104 |
| SG-103 | State written after an external call, with no `nonReentrant` | high | SWC-107 |
| SG-104 | `selfdestruct` reachable without an access check | high | SWC-106 |
| SG-105 | Block timestamp, number, difficulty or hash used as entropy | medium | SWC-120 |
| SG-106 | `delegatecall` to a caller-supplied target | high | SWC-112 |
| SG-107 | `mint`, `burn`, `withdraw`, `setOwner` and similar, public with no guard | high | SWC-105 |
| SG-108 | Floating pragma (`^0.8.0`, `>=0.7.0`) | low | SWC-103 |

Each finding carries the file, line, function, rule, severity, SWC id and the offending line. Files get a 0 to 100 score: each rule counts once per file at its severity weight (high 30, medium 15, low 5), capped at 100.

## What is measured

**45 unit tests pass.** They cover the source reader (masking, function extraction, declarations), every rule against both a vulnerable and a safe variant, the corpus expectations, and the CLI.

**On the labelled corpus: 17 files, 24 rule applications, precision 1.000, recall 1.000, F1 1.000, and 17 of 17 files with an exact rule-set match.**

| Rule | True positives | False positives | False negatives | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| SG-101 | 2 | 0 | 0 | 1.000 | 1.000 |
| SG-102 | 2 | 0 | 0 | 1.000 | 1.000 |
| SG-103 | 2 | 0 | 0 | 1.000 | 1.000 |
| SG-104 | 1 | 0 | 0 | 1.000 | 1.000 |
| SG-105 | 2 | 0 | 0 | 1.000 | 1.000 |
| SG-106 | 1 | 0 | 0 | 1.000 | 1.000 |
| SG-107 | 5 | 0 | 0 | 1.000 | 1.000 |
| SG-108 | 9 | 0 | 0 | 1.000 | 1.000 |

Read that number for what it is. The corpus and the rules were written together, so a perfect score here means the rules do what they were written to do; it says nothing about how they generalise. The measurement that does say something is the next one.

**On real code: 10 files fetched from public repositories, never vendored.** Seven are OpenZeppelin Ethernaut levels, which are deliberately vulnerable; three are production OpenZeppelin files. `python3 tools/external_check.py` reproduces this.

| File | Expected | Found (high/medium) | Verdict |
| --- | --- | --- | --- |
| ethernaut_Telephone | SG-101 | SG-101 | hit |
| ethernaut_Reentrance | SG-103 | SG-103 | hit |
| ethernaut_King | SG-103 | SG-103 | hit |
| ethernaut_Preservation | SG-102 | SG-102 | hit |
| ethernaut_CoinFlip | SG-105 | - | missed |
| ethernaut_Delegation | - | - | missed |
| ethernaut_Fallback | - | - | missed |
| oz_Ownable | - | - | no finding |
| oz_ReentrancyGuard | - | - | no finding |
| oz_ERC1967Proxy | - | - | no finding |

4 of the 5 expected high or medium findings on real vulnerable code were caught. None of the three production library files produced a high or medium finding. Of the 15 findings across all ten files, 10 were the low-severity pragma rule, which fires on the floating pragmas those projects use on purpose: on real code that rule is mostly noise, and it is kept low severity for that reason.

The three misses are worth naming, because they are the honest boundary of this tool:

- **Delegation**: `delegatecall` with caller-supplied calldata to a fixed address. SG-106 only looks at caller-supplied targets, not caller-supplied data.
- **CoinFlip**: `blockhash(block.number - 1)` used directly as entropy. SG-105 only matches block values that are hashed or reduced with modulo.
- **Fallback**: ownership reassigned inside `receive()` with no check. No rule looks at ownership assignment in a fallback or receive function.

## What it does not do

- **No AST and no data flow.** It masks comments and string literals, tracks brace depth and extracts functions, then matches patterns. Anything that needs to know what a variable holds is out of reach, which is exactly why Preservation's storage-slot bug and Fallback's ownership takeover are missed.
- **The access-control heuristic is generous.** SG-107 treats any `msg.sender` check in the function body as a guard, so a function that only reads `msg.sender` to credit a balance will be treated as protected.
- **Line-based brace tracking.** Depth is counted per line, so a whole contract written on one line will not have its state variables detected.
- **Not an audit.** It does not replace Slither, a fuzzer or a human reviewer, and it does not model economics, oracle failure or governance risk. It is a first pass that explains itself.

## Use

```
# scan files or a directory
python3 -m solguard scan corpus/vulnerable

# machine-readable
python3 -m solguard scan contracts/ --json

# fail a CI step on high severity findings
python3 -m solguard scan contracts/ --fail-on high

# list the rules
python3 -m solguard rules

# reproduce the corpus measurement
python3 tools/measure.py

# read ten real contracts from public repositories
python3 tools/external_check.py
```

A scan of the reentrancy example:

```
corpus/vulnerable/v03_reentrancy_bank.sol  score 35
  SG-108  LOW     line 2  Floating pragma (SWC-103)
      in <file>: pragma ^0.8.0 floats across compiler versions; pin one so the bytecode that was audited is the bytecode that ships.
      > pragma solidity ^0.8.0;
  SG-103  HIGH    line 16  State write after an external call (SWC-107)
      in withdraw: state is written after an external call and the function is not nonReentrant; the callee can re-enter before this write lands.
      > balances[msg.sender] = 0;
```

As a library:

```python
from solguard import scan_text

report = scan_text("Token.sol", source)
for finding in report.findings:
    print(finding.rule_id, finding.line, finding.title)
print(report.score)
```

## Layout

```
solguard/source.py    comment and string masking, function extraction, declarations
solguard/rules.py     the eight rules, each a function over a parsed contract
solguard/scanner.py   scoring and summaries
solguard/cli.py       scan and rules commands
corpus/vulnerable/    nine contracts with known weaknesses
corpus/clean/         eight lookalikes that must stay silent
corpus/labels.json    the expected rule set for every corpus file
corpus/external.json  the ten real files, their URLs and what was expected
tools/measure.py      per-rule precision and recall on the corpus
tools/external_check.py  the same reading on real code
tests/                45 tests
```

## Why this exists

Security tooling for a small team should be legible. Every rule here is a function of about twenty lines, and every one carries the weakness class it stands for, so a finding can be discussed rather than obeyed. Where the tool is blind, the README says so with the file that proved it.

MIT licensed.
