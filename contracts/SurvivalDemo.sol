// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SurvivalDemo {
    mapping(address => uint256) public balances;
    uint256 public meaninglessCounter = 0;

    // [PHẦN 1: MỒI NHỬ - DISTRACTION]
    // Các hàm này rất dễ phủ (cover). Fuzzer truyền thống (gamma=0) 
    // sẽ rất thích chạy vào đây vì nó thấy Coverage tăng lên nhanh chóng.
    // Nó sẽ dành phần lớn thời gian để khám phá các nhánh if/else vô hại này.
    function distraction_A(uint256 x) public {
        if (x < 100) { meaninglessCounter += 1; }
        else if (x < 200) { meaninglessCounter += 2; }
        else { meaninglessCounter += 3; }
    }

    function distraction_B(bool flag) public {
        if (flag) { meaninglessCounter *= 2; }
        else { meaninglessCounter /= 2; }
    }

    // Hàm nạp tiền bình thường
    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    // [PHẦN 2: TỬ HUYỆT - HARD TARGET]
    // Lỗ hổng nằm ở đây, nhưng bị chặn bởi một điều kiện trạng thái "khó".
    function claimBonus() public {
        // ĐIỀU KIỆN SỐNG CÒN:
        // Số dư của contract phải ĐÚNG BẰNG 1,000,000 wei.
        // Xác suất để random ra đúng con số này là cực thấp (1 / 2^256).
        require(address(this).balance == 1000000, "Need exactly 1,000,000 wei to unlock");

        // VULNERABILITY: Ether Leaking
        // Nếu vượt qua được require trên, contract sẽ gửi toàn bộ tiền cho người gọi
        // (mà không trừ balance -> lỗ hổng logic/leaking).
        payable(msg.sender).transfer(address(this).balance);
    }
}