// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ArbitraryEthSend {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // Lỗ hổng: anyone có thể gửi ETH tới bất kỳ địa chỉ nào
    function sendEther(address payable _to, uint256 _amount) public {
        // Không có check nào về quyền hạn hoặc validity
        _to.transfer(_amount);
    }

    // Một hàm nhận ETH vào contract
    receive() external payable {}

    // Hàm an toàn để rút ETH chỉ cho owner
    function withdraw(uint256 _amount) public {
        require(msg.sender == owner, "Not owner");
        payable(owner).transfer(_amount);
    }
}
