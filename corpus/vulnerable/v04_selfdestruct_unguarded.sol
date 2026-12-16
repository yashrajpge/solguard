// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract OldVault {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function kill() external {
        selfdestruct(payable(msg.sender));
    }

    function setOwner(address next) external {
        owner = next;
    }
}
