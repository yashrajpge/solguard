// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Auction {
    address public highestBidder;
    uint256 public highestBid;
    uint256 public endTime;

    function bid() external payable {
        require(block.timestamp < endTime, "ended");
        require(msg.value > highestBid, "too low");
        (bool refunded, ) = highestBidder.call{value: highestBid}("");
        require(refunded, "refund failed");
        highestBidder = msg.sender;
        highestBid = msg.value;
    }

    function winner() external view returns (address) {
        uint256 seed = uint256(keccak256(abi.encodePacked(block.prevrandao, highestBidder))) % 3;
        return seed == 0 ? highestBidder : address(0);
    }
}
