// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract TimestampDependency {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // Hàm vulnerable: phụ thuộc vào block.timestamp
    function winLottery() external payable returns (bool) {
        require(msg.value == 0.1 ether, "Must send exactly 0.1 ETH");

        // LỖ HỔNG: Người chơi thắng nếu block.timestamp mod 10 == 0
        // Miner có thể manipulate block timestamp → timestamp dependency vulnerability
        if (block.timestamp % 10 == 0) {
            // Thắng → nhận lại 0.2 ETH
            payable(msg.sender).transfer(0.2 ether);
            return true;
        }
        return false;
    }

    // Nạp tiền vào contract
    function fund() external payable {}

    // Rút tiền cho owner (hàm an toàn)
    function withdraw(uint256 amount) external {
        require(msg.sender == owner, "Not owner");
        payable(owner).transfer(amount);
    }

    receive() external payable {}
}
