// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract CommitReveal {
    mapping(address => bytes32) public commitments;
    uint256 public pot;

    function commit(bytes32 commitment) external payable {
        commitments[msg.sender] = commitment;
        pot += msg.value;
    }

    function reveal(uint256 secret) external view returns (bool) {
        bytes32 expected = keccak256(abi.encodePacked(secret, msg.sender));
        return commitments[msg.sender] == expected;
    }
}
