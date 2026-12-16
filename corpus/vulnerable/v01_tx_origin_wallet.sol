// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract OriginWallet {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    function withdrawAll() external {
        require(tx.origin == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
}
