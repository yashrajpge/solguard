// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract DeadlineSwap {
    address public immutable router;
    IERC20 public immutable token;

    constructor(address router_, IERC20 token_) {
        router = router_;
        token = token_;
    }

    function pull(address from, uint256 amount, uint256 deadline) external {
        require(block.timestamp <= deadline, "expired");
        require(token.transferFrom(from, address(this), amount), "transfer failed");
    }
}
