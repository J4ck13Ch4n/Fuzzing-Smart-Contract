// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Challenge {
    mapping(address => uint256) public balances;
    bool public locked = true;

    constructor() payable {
        // Nạp chút tiền mồi
        balances[address(this)] = 100 ether;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    // LỖ HỔNG REENTRANCY - NHƯNG CÓ ĐIỀU KIỆN KHÓ
    function withdraw() public {
        // [QUAN TRỌNG] Điều kiện ràng buộc cụ thể
        // Thay vì chỉ cần > 0, giờ cần chính xác 1337 wei
        require(balances[msg.sender] == 1337, "Only elite hackers allowed");
        
        // Interaction
        (bool success, ) = msg.sender.call{value: balances[msg.sender]}("");
        require(success, "Transfer failed");

        // Effect
        balances[msg.sender] = 0;
    }
}