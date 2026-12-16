// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Lottery {
    address[] public players;
    address public winner;

    function enter() external payable {
        require(msg.value == 0.01 ether, "fee");
        players.push(msg.sender);
    }

    function draw() external {
        require(players.length > 0, "no players");
        uint256 index = uint256(
            keccak256(abi.encodePacked(block.timestamp, block.difficulty, players.length))
        ) % players.length;
        winner = players[index];
    }
}
