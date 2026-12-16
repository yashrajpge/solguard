"""Source reader tests: masking, function extraction, declarations."""

from __future__ import annotations

import unittest

from solguard.source import mask, parse

SAMPLE = """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Sample {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 private constant FEE = 3;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function withdraw(uint256 amount) external onlyOwner returns (bool ok) {
        // a comment mentioning tx.origin should not be seen
        string memory note = "tx.origin inside a string";
        balances[msg.sender] -= amount;
        return true;
    }

    function _internal(uint256 a, address b) internal pure returns (uint256) {
        return a;
    }
}
"""


class MaskTests(unittest.TestCase):
    def test_masking_preserves_length_and_lines(self):
        source = 'contract A {\n  // tx.origin\n  string s = "tx.origin";\n}\n'
        masked = mask(source)
        self.assertEqual(len(masked), len(source))
        self.assertEqual(masked.count("\n"), source.count("\n"))

    def test_masking_removes_comments_and_string_contents(self):
        source = 'a // tx.origin\nb /* delegatecall */ c\nd = "selfdestruct";\n'
        masked = mask(source)
        self.assertNotIn("tx.origin", masked)
        self.assertNotIn("delegatecall", masked)
        self.assertNotIn("selfdestruct", masked)
        self.assertIn("a ", masked)
        self.assertIn("d = ", masked)

    def test_line_comments_do_not_leak(self):
        self.assertNotIn("comment", mask("x; // comment\ny;"))

    def test_multiline_comment_keeps_newlines(self):
        source = "a /* one\n two\n three */ b"
        masked = mask(source)
        self.assertEqual(masked.count("\n"), 2)
        self.assertNotIn("two", masked)


class ParseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract = parse("Sample.sol", SAMPLE)

    def test_contract_name_and_pragma(self):
        self.assertEqual(self.contract.name, "Sample")
        self.assertEqual(self.contract.pragmas, ["0.8.24"])

    def test_state_variables_and_constants(self):
        self.assertIn("balances", self.contract.state_variables)
        self.assertIn("owner", self.contract.state_variables)
        self.assertIn("FEE", self.contract.constants)

    def test_functions_are_extracted(self):
        names = [function.name for function in self.contract.functions]
        self.assertIn("withdraw", names)
        self.assertIn("_internal", names)
        self.assertIn("onlyOwner", names)  # modifiers are captured too

    def test_visibility_modifiers_and_parameters(self):
        withdraw = next(f for f in self.contract.functions if f.name == "withdraw")
        self.assertEqual(withdraw.visibility, "external")
        self.assertIn("onlyOwner", withdraw.modifiers)
        self.assertEqual(withdraw.params, ["amount"])
        self.assertEqual(withdraw.returns, "bool ok")

    def test_body_is_masked(self):
        withdraw = next(f for f in self.contract.functions if f.name == "withdraw")
        self.assertNotIn("tx.origin", withdraw.body)

    def test_line_numbers_point_at_the_function(self):
        withdraw = next(f for f in self.contract.functions if f.name == "withdraw")
        self.assertIn("function withdraw", self.contract.raw_line(withdraw.start_line))

    def test_parameter_names_without_names_are_ignored(self):
        contract = parse("x.sol", "contract X { function f(uint256, address to) public {} }")
        self.assertEqual(contract.functions[0].params, ["to"])

    def test_braces_inside_strings_do_not_break_depth(self):
        source = 'contract X {\n    string s = "}";\n    uint256 public a;\n}\n'
        contract = parse("x.sol", source)
        self.assertIn("a", contract.state_variables)


if __name__ == "__main__":
    unittest.main()
