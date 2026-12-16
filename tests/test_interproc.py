"""Tests for the analysis that needs more than one function."""

from __future__ import annotations

import unittest

from solguard.callgraph import CallGraph, state_write_sites
from solguard.rules import RULES_BY_ID, run_rules
from solguard.scanner import scan_text
from solguard.source import parse


def rules_fired(source: str) -> set[str]:
    return {finding.rule_id for finding in scan_text("T.sol", source).findings}


class CallGraphTests(unittest.TestCase):
    def test_internal_calls_are_resolved(self):
        contract = parse(
            "T.sol",
            """
            pragma solidity 0.8.19;
            contract T {
                function a() public { b(); }
                function b() internal { }
            }
            """,
        )
        graph = CallGraph(contract)
        self.assertEqual(graph.callees("a"), ["b"])
        self.assertEqual(graph.callers("b"), ["a"])
        self.assertEqual([str(path) for path in graph.paths_to("b")], ["a -> b"])

    def test_a_function_without_visibility_is_an_entry_point(self):
        # Pre-0.5 code is full of these; treating them as internal hides every
        # entry point in the file.
        contract = parse(
            "T.sol",
            """
            pragma solidity 0.4.24;
            contract T {
                function a() { }
            }
            """,
        )
        graph = CallGraph(contract)
        self.assertEqual([function.name for function in graph.entry_points()], ["a"])

    def test_guarded_paths_can_be_excluded(self):
        contract = parse(
            "T.sol",
            """
            pragma solidity 0.8.19;
            contract T {
                function open() public { danger(); }
                function shut() public onlyOwner { danger(); }
                function danger() internal { }
            }
            """,
        )
        graph = CallGraph(contract)
        paths = graph.paths_to("danger", guarded=lambda function: "onlyOwner" in function.modifiers)
        self.assertEqual([path.names[0] for path in paths], ["open"])

    def test_storage_pointer_alias_counts_as_a_state_write(self):
        contract = parse(
            "T.sol",
            """
            pragma solidity 0.4.24;
            contract T {
                struct Account { uint balance; }
                mapping(address => Account) accounts;
                function take(uint amount) public {
                    var acc = accounts[msg.sender];
                    acc.balance -= amount;
                }
            }
            """,
        )
        function = [item for item in contract.functions if item.name == "take"][0]
        self.assertEqual(state_write_sites(function, contract.state_variables), [(8, "accounts")])


class ReentrancyTests(unittest.TestCase):
    def test_write_in_a_helper_after_the_call(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                mapping(address => uint256) public balances;
                function withdraw() public {
                    (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
                    require(ok);
                    _settle(msg.sender);
                }
                function _settle(address who) internal { balances[who] = 0; }
            }
            """
        )
        self.assertIn("SG-103", fired)

    def test_call_in_a_helper_before_the_write_in_the_caller(self):
        # The call is one level down and the write is above it in the caller:
        # the shape a single-function rule cannot see.
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                mapping(address => uint256) public balances;
                mapping(address => bool) public claimed;
                function claim() public {
                    require(!claimed[msg.sender]);
                    _payout(msg.sender);
                    claimed[msg.sender] = true;
                }
                function _payout(address to) internal {
                    (bool ok, ) = to.call{value: 1 ether}("");
                    require(ok);
                }
            }
            """
        )
        self.assertIn("SG-103", fired)

    def test_pre_0_5_call_value_syntax_is_an_external_call(self):
        fired = rules_fired(
            """
            pragma solidity 0.4.24;
            contract T {
                mapping(address => uint256) public credit;
                function withdrawAll() public {
                    uint256 amount = credit[msg.sender];
                    if (!msg.sender.call.value(amount)()) throw;
                    credit[msg.sender] = 0;
                }
            }
            """
        )
        self.assertIn("SG-103", fired)

    def test_nonreentrant_on_the_path_is_respected(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                mapping(address => uint256) public balances;
                function withdraw() public nonReentrant {
                    (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
                    require(ok);
                    balances[msg.sender] = 0;
                }
            }
            """
        )
        self.assertNotIn("SG-103", fired)


class SelfdestructTests(unittest.TestCase):
    def test_reachable_from_an_unguarded_entry_point(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                function poke() public { _destroy(); }
                function _destroy() internal { selfdestruct(payable(msg.sender)); }
            }
            """
        )
        self.assertIn("SG-104", fired)

    def test_not_reachable_from_a_guarded_one(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                function poke() public onlyOwner { _destroy(); }
                function _destroy() internal { selfdestruct(payable(msg.sender)); }
            }
            """
        )
        self.assertNotIn("SG-104", fired)

    def test_a_modifier_we_have_never_heard_of_still_counts_as_a_guard(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                modifier onlymanyowners(bytes32) { _; }
                function kill() external onlymanyowners(keccak256(msg.data)) {
                    selfdestruct(payable(msg.sender));
                }
            }
            """
        )
        self.assertNotIn("SG-104", fired)


class PrivilegedReachTests(unittest.TestCase):
    def test_a_public_function_that_mints_for_free(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                mapping(address => uint256) public balanceOf;
                uint256 public totalSupply;
                function mint() public { _mint(msg.sender, 1000); }
                function _mint(address to, uint256 amount) internal {
                    totalSupply += amount;
                    balanceOf[to] += amount;
                }
            }
            """
        )
        self.assertIn("SG-107", fired)

    def test_a_deposit_that_pulls_assets_then_mints_is_not_a_finding(self):
        # The vault pattern: an asset pull before the mint is what every
        # ERC-4626 implementation does.
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                mapping(address => uint256) public balanceOf;
                function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
                    token.transferFrom(msg.sender, address(this), assets);
                    shares = assets;
                    _mint(receiver, shares);
                }
                function _mint(address to, uint256 amount) internal { balanceOf[to] += amount; }
            }
            """
        )
        self.assertNotIn("SG-107", fired)

    def test_public_function_reaching_ownership_transfer(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                address public owner;
                function take(address next) public { _setOwner(next); }
                function _setOwner(address next) internal { owner = next; }
            }
            """
        )
        self.assertIn("SG-107", fired)


class TaintTests(unittest.TestCase):
    def test_target_decoded_from_calldata(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                function run(bytes calldata data) public {
                    address target = abi.decode(data, (address));
                    target.delegatecall(data);
                }
            }
            """
        )
        self.assertIn("SG-106", fired)

    def test_target_from_a_storage_variable_someone_else_set(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                address public impl;
                function setImpl(address next) public { impl = next; }
                function run(bytes calldata data) public { impl.delegatecall(data); }
            }
            """
        )
        self.assertIn("SG-106", fired)

    def test_a_fixed_target_is_not_caller_controlled(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                address constant IMPL = 0x1111111111111111111111111111111111111111;
                function run(bytes calldata data) public { IMPL.delegatecall(data); }
            }
            """
        )
        self.assertNotIn("SG-106", fired)


class InitializerTests(unittest.TestCase):
    def test_unprotected_initialize(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                address public owner;
                function initialize(address next) public { owner = next; }
            }
            """
        )
        self.assertIn("SG-109", fired)

    def test_initialize_with_the_initializer_modifier(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                address public owner;
                bool private _initialized;
                modifier initializer() { require(!_initialized); _initialized = true; _; }
                function initialize(address next) public initializer { owner = next; }
            }
            """
        )
        self.assertNotIn("SG-109", fired)


class OwnershipWriteTests(unittest.TestCase):
    def test_a_misnamed_constructor(self):
        fired = rules_fired(
            """
            pragma solidity 0.4.24;
            contract Missing {
                address private owner;
                function IamMissing() public { owner = msg.sender; }
            }
            """
        )
        self.assertIn("SG-110", fired)

    def test_the_real_constructor_is_not_a_finding(self):
        fired = rules_fired(
            """
            pragma solidity 0.4.24;
            contract Missing {
                address private owner;
                function Missing() public { owner = msg.sender; }
            }
            """
        )
        self.assertNotIn("SG-110", fired)

    def test_an_unguarded_owner_setter(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                address public owner;
                function setOwner(address next) public { owner = next; }
            }
            """
        )
        self.assertIn("SG-110", fired)

    def test_a_guarded_owner_setter(self):
        fired = rules_fired(
            """
            pragma solidity 0.8.19;
            contract T {
                address public owner;
                function setOwner(address next) public onlyOwner { owner = next; }
            }
            """
        )
        self.assertNotIn("SG-110", fired)


if __name__ == "__main__":
    unittest.main()
