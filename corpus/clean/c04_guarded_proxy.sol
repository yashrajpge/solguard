// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract GuardedProxy {
    address public implementation;
    address public owner;

    constructor(address implementation_) {
        implementation = implementation_;
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function upgradeTo(address next) external onlyOwner {
        require(next != address(0), "zero");
        implementation = next;
    }

    fallback() external payable {
        address target = implementation;
        (bool ok, ) = target.delegatecall(msg.data);
        require(ok, "delegatecall failed");
    }
}
