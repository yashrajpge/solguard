// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract BatchPayout {
    address[] public recipients;
    mapping(address => uint256) public owed;

    function addRecipient(address who, uint256 amount) external {
        recipients.push(who);
        owed[who] = amount;
    }

    function payout() external {
        for (uint256 i = 0; i < recipients.length; i++) {
            payable(recipients[i]).send(owed[recipients[i]]);
        }
    }
}
