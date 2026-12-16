// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract UpgradeProxy {
    address public implementation;
    address public admin;

    constructor(address first) {
        admin = msg.sender;
        implementation = first;
    }

    function setImplementation(address next) external {
        implementation = next;
    }

    function execute(address target, bytes calldata data) external {
        target.delegatecall(data);
    }

    fallback() external payable {
        implementation.delegatecall(msg.data);
    }
}
