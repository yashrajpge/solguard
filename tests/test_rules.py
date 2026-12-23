"""Rule tests: every rule must fire on its pattern and stay quiet on a safe variant."""

from __future__ import annotations

import unittest

from solguard.rules import RULES_BY_ID, run_rules
from solguard.source import parse

HEADER = "pragma solidity 0.8.24;\n\ncontract T {\n"
FOOTER = "\n}\n"


def scan(body: str, extra_state: str = "") -> list[str]:
    source = HEADER + extra_state + body + FOOTER
    return [finding.rule_id for finding in run_rules(parse("t.sol", source))]


class TxOriginTests(unittest.TestCase):
    def test_flags_tx_origin(self):
        body = "    function f() external { require(tx.origin == msg.sender); }"
        self.assertIn("SG-101", scan(body))

    def test_quiet_on_msg_sender(self):
        body = "    function f() external { require(msg.sender == address(1)); }"
        self.assertNotIn("SG-101", scan(body))

    def test_quiet_when_tx_origin_only_appears_in_a_comment(self):
        body = "    // tx.origin is bad\n    function f() external { require(msg.sender == address(1)); }"
        self.assertNotIn("SG-101", scan(body))


class UncheckedCallTests(unittest.TestCase):
    def test_flags_a_bare_send(self):
        body = "    function f() external { payable(msg.sender).send(1); }"
        self.assertIn("SG-102", scan(body))

    def test_quiet_when_the_result_is_assigned(self):
        body = "    function f() external { (bool ok, ) = msg.sender.call{value: 1}(\"\"); require(ok); }"
        self.assertNotIn("SG-102", scan(body))

    def test_quiet_when_wrapped_in_require(self):
        body = "    function f() external { require(payable(msg.sender).send(1), \"send\"); }"
        self.assertNotIn("SG-102", scan(body))


class ReentrancyTests(unittest.TestCase):
    def test_flags_state_write_after_call(self):
        body = (
            "    function f() external {\n"
            "        (bool ok, ) = msg.sender.call{value: 1}(\"\");\n"
            "        require(ok);\n"
            "        balances[msg.sender] = 0;\n"
            "    }"
        )
        self.assertIn("SG-103", scan(body, "    mapping(address => uint256) public balances;\n"))

    def test_quiet_with_checks_effects_interactions(self):
        body = (
            "    function f() external {\n"
            "        balances[msg.sender] = 0;\n"
            "        (bool ok, ) = msg.sender.call{value: 1}(\"\");\n"
            "        require(ok);\n"
            "    }"
        )
        self.assertNotIn("SG-103", scan(body, "    mapping(address => uint256) public balances;\n"))

    def test_quiet_when_non_reentrant(self):
        body = (
            "    function f() external nonReentrant {\n"
            "        (bool ok, ) = msg.sender.call{value: 1}(\"\");\n"
            "        require(ok);\n"
            "        balances[msg.sender] = 0;\n"
            "    }"
        )
        self.assertNotIn("SG-103", scan(body, "    mapping(address => uint256) public balances;\n"))


class SelfdestructTests(unittest.TestCase):
    def test_flags_unguarded_selfdestruct(self):
        body = "    function kill() external { selfdestruct(payable(msg.sender)); }"
        self.assertIn("SG-104", scan(body))

    def test_quiet_with_a_guard(self):
        body = (
            "    function kill() external {\n"
            "        require(msg.sender == owner, \"owner\");\n"
            "        selfdestruct(payable(owner));\n"
            "    }"
        )
        self.assertNotIn("SG-104", scan(body, "    address public owner;\n"))


class RandomnessTests(unittest.TestCase):
    def test_flags_timestamp_hash(self):
        body = "    function f() external view returns (uint256) { return uint256(keccak256(abi.encodePacked(block.timestamp))) % 10; }"
        self.assertIn("SG-105", scan(body))

    def test_quiet_on_a_deadline_check(self):
        body = "    function f(uint256 deadline) external view { require(block.timestamp <= deadline, \"expired\"); }"
        self.assertNotIn("SG-105", scan(body))


class DelegatecallTests(unittest.TestCase):
    def test_flags_caller_supplied_target(self):
        body = "    function f(address target, bytes calldata data) external { target.delegatecall(data); }"
        self.assertIn("SG-106", scan(body))

    def test_quiet_on_a_fixed_implementation(self):
        body = (
            "    function f() external {\n"
            "        address target = implementation;\n"
            "        (bool ok, ) = target.delegatecall(msg.data);\n"
            "        require(ok);\n"
            "    }"
        )
        self.assertNotIn("SG-106", scan(body, "    address public implementation;\n"))


class AccessControlTests(unittest.TestCase):
    def test_flags_unguarded_mint(self):
        body = "    function mint(address to, uint256 amount) external { totalSupply += amount; }"
        self.assertIn("SG-107", scan(body, "    uint256 public totalSupply;\n"))

    def test_quiet_with_only_owner(self):
        body = (
            "    modifier onlyOwner() { require(msg.sender == owner, \"owner\"); _; }\n"
            "    function mint(address to, uint256 amount) external onlyOwner { totalSupply += amount; }"
        )
        self.assertNotIn("SG-107", scan(body, "    uint256 public totalSupply;\n    address public owner;\n"))

    def test_quiet_when_not_privileged(self):
        body = "    function poke() external { totalSupply += 1; }"
        self.assertNotIn("SG-107", scan(body, "    uint256 public totalSupply;\n"))


class PragmaTests(unittest.TestCase):
    def test_flags_a_caret_pragma(self):
        findings = run_rules(parse("t.sol", "pragma solidity ^0.8.0;\ncontract T {}"))
        self.assertEqual([finding.rule_id for finding in findings], ["SG-108"])

    def test_quiet_on_a_pinned_pragma(self):
        findings = run_rules(parse("t.sol", "pragma solidity 0.8.24;\ncontract T {}"))
        self.assertEqual(findings, [])


class RuleCatalogueTests(unittest.TestCase):
    def test_every_rule_has_an_swc_mapping_and_severity(self):
        for rule in RULES_BY_ID.values():
            self.assertTrue(rule.swc.startswith("SWC-"))
            self.assertIn(rule.severity, ("low", "medium", "high"))
            self.assertTrue(rule.description)

    def test_rule_ids_are_unique(self):
        self.assertEqual(len(RULES_BY_ID), len(set(RULES_BY_ID)))


if __name__ == "__main__":
    unittest.main()


class UnboundedLoopTests(unittest.TestCase):
    """SG-111: a loop over an array anyone can grow."""

    PUSH = "    function join() public { queue.push(msg.sender); }\n"
    LOOP = "    function drain() public {\n        for (uint256 i = 0; i < queue.length; i++) {\n            delete queue[i];\n        }\n    }\n"

    def test_flags_a_growable_array_in_a_loop(self):
        found = scan(self.PUSH + self.LOOP, extra_state="    address[] private queue;\n")
        self.assertIn("SG-111", found)

    def test_quiet_when_the_growth_is_guarded(self):
        push = "    function join() public onlyOwner { queue.push(msg.sender); }\n"
        found = scan(push + self.LOOP, extra_state="    address[] private queue;\n")
        self.assertNotIn("SG-111", found)

    def test_quiet_when_nothing_can_grow_the_array(self):
        found = scan(self.LOOP, extra_state="    address[] private queue;\n")
        self.assertNotIn("SG-111", found)

    def test_quiet_for_a_fixed_size_or_memory_array(self):
        loop = (
            "    function drain(address[] memory items) public {\n"
            "        for (uint256 i = 0; i < items.length; i++) {\n"
            "            delete items[i];\n"
            "        }\n"
            "    }\n"
        )
        found = scan(self.PUSH + loop, extra_state="    address[] private queue;\n")
        self.assertNotIn("SG-111", found)

    def test_carries_the_swc_id_and_both_functions(self):
        findings = run_rules(parse("t.sol", HEADER + "    address[] private queue;\n" + self.PUSH + self.LOOP + FOOTER))
        finding = [f for f in findings if f.rule_id == "SG-111"][0]
        self.assertEqual(finding.swc, "SWC-128")
        self.assertEqual(finding.severity, "medium")
        self.assertIn("join", finding.message)
