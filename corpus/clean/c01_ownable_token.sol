// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OwnedToken {
    string public name = "Owned";
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    address public owner;

    event Minted(address indexed to, uint256 amount);

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Minted(to, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
