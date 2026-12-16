// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract MultiSigVault {
    address public owner;
    address public treasury;
    uint256 public fee;

    function withdrawAll() external {
        payable(msg.sender).transfer(address(this).balance);
    }

    function setFee(uint256 next) external {
        fee = next;
    }

    function sweep(address token) external {
        (bool ok, ) = token.call(abi.encodeWithSignature("transfer(address,uint256)", treasury, 1));
        ok;
    }

    function claim() external {
        require(tx.origin == owner, "owner only");
    }
}
