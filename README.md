# solguard

A static risk scanner for Solidity. Eleven rules, each mapped to the Smart Contract Weakness Classification, each readable in one screen. Pure Python: no compiler, no npm, no network.

Most contract scanners are large enough that you cannot tell why they fired. These rules are heuristics you can read, argue with and replace, and every claim below is a number you can reproduce with the scripts in this repository.

## The rules

| Rule | What it looks for | Severity | SWC |
| --- | --- | --- | --- |
| SG-101 | `tx.origin` used in a function (phishable authorization) | high | SWC-115 |
| SG-102 | Return value of `.call` / `.send` / `.delegatecall` / `.staticcall` ignored | high | SWC-104 |
| SG-103 | State written after control is handed to another contract, following internal calls | high | SWC-107 |
| SG-104 | `selfdestruct` reachable from an unguarded entry point, through helpers | high | SWC-106 |
| SG-105 | Block timestamp, number, difficulty or hash used as entropy | medium | SWC-120 |
| SG-106 | `delegatecall` to a target that is caller-controlled, by taint | high | SWC-112 |
| SG-107 | Privileged operation reachable from an unguarded public function | high | SWC-105 |
| SG-108 | Floating pragma (`^0.8.0`, `>=0.7.0`) | low | SWC-103 |
| SG-109 | `initialize` with no initializer guard and no owner check | high | SWC-105 |
| SG-110 | Ownership state written by a function anyone can call, including a constructor whose name no longer matches | high | SWC-105 |
| SG-111 | Loop bounded by a storage array's length that an unguarded function can push onto | medium | SWC-128 |

Each finding carries the file, line, function, rule, severity, SWC id, the offending line and, where the bug spans functions, the call path. Files get a 0 to 100 score: each rule counts once per file at its severity weight (high 30, medium 15, low 5), capped at 100.

## What is measured

Three numbers, each answering a different question.

### 1. Does it work at all? The hand-built corpus

**68 unit tests pass.** They cover the source reader, the call graph, every rule against a vulnerable and a safe variant, the corpus expectations and the CLI.

On the labelled corpus: 17 files, 27 rule applications, precision 1.000, recall 1.000, F1 1.000, and 17 of 17 files with an exact rule-set match.

Read that for what it is. The corpus and the rules were written together, so a perfect score means the rules do what they were written to do. It says nothing about whether they generalise. The next two measurements do.

### 2. Does it generalise? SmartBugs Curated, 143 contracts

SmartBugs Curated is a public corpus of contracts from real incidents and write-ups, each labelled with a category. `python3 tools/smartbugs_eval.py` downloads it, pins the commit, and scores the scanner against the labels. Only categories a rule actually claims are scored: a scanner with no arithmetic rule is not wrong for missing an overflow, it does not cover it.

Contract level, by category:

| Category | Contracts | Caught | Recall | Rules that claim it |
| --- | --- | --- | --- | --- |
| Reentrancy | 31 | 29 | 93.5% | SG-103 |
| Unchecked low-level calls | 52 | 52 | 100% | SG-102 |
| Bad randomness | 8 | 5 | 62.5% | SG-105 |
| Access control | 18 | 9 | 50% | SG-101, SG-104, SG-107, SG-109, SG-110 |
| Time manipulation | 5 | 2 | 40% | SG-105 |
| Arithmetic | 15 | 0 | - | not covered |
| Denial of service | 6 | 0 | - | not covered |
| Front running | 4 | 0 | - | not covered |
| Short addresses | 1 | 0 | - | not covered |
| Other | 3 | 0 | - | not covered |

Contract level is a weak test: a file can contain a bug and the scanner can say something unrelated about it. The corpus labels individual lines, so the same run also reports whether the finding landed where the labelled issue is, within 5 lines:

| Category | Labelled lines | Matched | Line recall | Findings | Precision |
| --- | --- | --- | --- | --- | --- |
| Reentrancy | 32 | 29 | 90.6% | 29 | 100% |
| Unchecked low-level calls | 75 | 71 | 94.7% | 71 | 100% |
| Bad randomness | 34 | 9 | 26.5% | 7 | 71.4% |
| Access control | 24 | 9 | 37.5% | 12 | 66.7% |
| Time manipulation | 7 | 3 | 42.9% | 2 | 100% |

That is the shape of the tool: on the two shapes it models properly, a finding on real labelled code is almost always right and almost always in the right place. On access control and randomness it is a first pass that a person has to check.

### 3. Does it cry wolf? OpenZeppelin Contracts, audited and in production

Recall without precision is a nuisance. `python3 tools/clean_set_eval.py` runs the scanner over 16 files of OpenZeppelin Contracts v5.0.2 - the library most of the ecosystem builds on - and reports every high and medium finding.

**1 high finding, 0 medium, 16 low** (all 16 low are the pragma rule, which fires on the floating pragmas that libraries use on purpose).

The one high finding is worth arguing rather than hiding:

```
SG-103 HIGH  token/ERC20/extensions/ERC4626.sol:79  state is written after control has been handed to another contract
```

That line is in the ERC4626 constructor, not in `_deposit`. Line 78 calls `_tryGetAssetDecimals(asset_)`, which does a `staticcall` to the asset's `decimals()`, and line 79 writes `_underlyingDecimals`. The rule sees a state write after control has been handed to another contract, which is the shape it looks for. But a `staticcall` cannot change state, so there is nothing here for an attacker to reenter, and the constructor runs once at deployment. This one is a false positive, counted as one rather than tuned away.

Getting to one took four real fixes, each of which removed a class of false positive rather than a single line: allowance-gated burns and vault deposits, the two-step ownership handshake, the UUPS `_authorizeUpgrade` hook, and treating any modifier named `only*` as an access check.

### The misses, named

- **3 of 32 labelled reentrancy lines are still missed.** One puts the external call in a *modifier* (`supportsToken()` calls another contract before the body runs); the call graph does not model modifiers. The others write state through `delete` or through a struct field the write pattern does not read as state.
- **Bad randomness is the weakest rule (26.5% line recall).** It only fires when a block value is hashed or reduced with modulo. Most of the corpus uses `block.blockhash` in a comparison, which is just as predictable and which this rule does not model.
- **Access control at 37.5%.** The misses are storage-collision proxies, wallet signature-confusion bugs and arbitrary-storage-write bugs. Those need a storage layout, not a pattern.
- **Arithmetic, denial of service, front running and short addresses are not covered at all.** There is no overflow rule, no gas-griefing model and no ordering model. Saying so is cheaper than pretending a 0 there is a score.
- **Precision on the access-control category is 66.7%.** Three of the four findings counted as false positives are the same bug reported at the function it exposes rather than at the labelled line (a misnamed constructor, and its unguarded `withdraw`).

## What the analysis actually does

Two things separate this from a grep.

**A call graph, in both directions.** Calls are resolved by name against the functions defined in the file, and the reentrancy walk carries two facts through it: whether control has already been handed out, and whether anything below this point hands it out. That is what catches the two shapes a single-function rule cannot see - the external call in a helper with the write back in the caller, and the write in a helper with the call before it. `SG-104` and `SG-107` ask the same graph whether an unguarded public function can *reach* a `selfdestruct` or a supply or ownership operation, and report the path:

```
SG-103 HIGH line 16 in _settle
  state is written after control has been handed to another contract
  (path: withdraw -> _settle), and nothing on the path is nonReentrant
```

**Taint, for the rule that needs it.** A `delegatecall` target is caller-controlled if it comes from a parameter, from `abi.decode`, from a caller-supplied array, from a local assigned from any of those, or from a state variable that some unguarded function filled from a parameter. A fixed target is not reported, because the bug is the target and not the opcode.

Along the way the scanner also had to learn Solidity as it was actually written: `msg.sender.call.value(x)()` (0.4 syntax, which no `.call(` pattern matches), functions with no visibility keyword (public before 0.5), storage pointers (`var acc = accounts[msg.sender]; acc.balance -= x;`), and `mapping[key].field = value` writes. Each of those came from a specific miss in the corpus, not from a guess.

## What it does not do

- **No AST and no full data flow.** It masks comments and strings, tracks braces, extracts functions and resolves internal calls by name. Anything needing a type checker or a storage layout is out of reach, which is exactly why the proxy and signature-confusion bugs are missed.
- **Modifiers are not inlined.** An external call inside a modifier is invisible to SG-103.
- **The access-control heuristic is generous.** Any `msg.sender` comparison, any `only*` modifier or any `_authorizeUpgrade` hook counts as a guard.
- **Line-based brace tracking.** A whole contract written on one line will not have its state variables detected.
- **Not an audit.** It does not replace Slither, a fuzzer or a human reviewer, and it does not model economics, oracle failure or governance risk. It is a first pass that explains itself, and the numbers above are what it is worth.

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

# reproduce the three measurements
python3 tools/measure.py            # the hand-built corpus
python3 tools/smartbugs_eval.py     # SmartBugs Curated, downloaded and pinned
python3 tools/clean_set_eval.py     # OpenZeppelin Contracts v5.0.2
```

A scan of the reentrancy example:

```
corpus/vulnerable/v03_reentrancy_bank.sol  score 35
  SG-103  HIGH    line 16  State write after an external call (SWC-107)
      in withdraw: state is written after control has been handed to another contract,
      and nothing on the path is nonReentrant; the callee can re-enter before this write lands.
      > balances[msg.sender] = 0;
```

As a library:

```python
from solguard import scan_text

report = scan_text("Token.sol", source)
for finding in report.findings:
    print(finding.rule_id, finding.line, finding.title, finding.message)
print(report.score)
```

## Layout

```
solguard/source.py      comment and string masking, function extraction, declarations
solguard/callgraph.py   internal calls, reachability, paths, storage aliases
solguard/rules.py       the ten rules, each a function over a parsed contract
solguard/scanner.py     scanning, scoring, summarising
solguard/cli.py         the command line
corpus/                 the hand-built labelled corpus and the recorded results of both external runs
tools/measure.py        in-sample measurement
tools/smartbugs_eval.py SmartBugs Curated, contract level and line level
tools/clean_set_eval.py false positives on OpenZeppelin Contracts
```

`corpus/smartbugs_results.json` and `corpus/clean_set_results.json` are committed with the dataset commit, so the numbers in this README can be checked without trusting the run.

## License

MIT. See `LICENSE`.
