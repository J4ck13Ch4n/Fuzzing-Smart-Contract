// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract ComplexLogic {
    // Biến này lưu trữ trạng thái, Static Analysis biết nó tồn tại
    // nhưng KHÔNG THỂ biết giá trị cụ thể vì nó được set trong constructor.
    uint256 public secretGateKey;
    bool public isUnlocked;

    event VulnerabilityFound(string msg);

    constructor() payable {
        // Giả lập một giá trị động phức tạp mà regex không bắt được.
        // Trong thực tế có thể là block.timestamp, block.number, v.v.
        // Ở đây ta gán cứng nhưng thông qua logic gán để đánh lừa bộ lọc tĩnh.
        uint256 start = 10000;
        secretGateKey = start * 5 + 555; // Giá trị là 50555
    }

    // Hàm này yêu cầu nạp đúng số tiền (msg.value) khớp với secretGateKey
    // Đây là điều kiện "Equality" (==) khó nhằn nhất cho Fuzzer.
    function unlockGate() public payable {
        // Code Coverage guided (gamma=0) sẽ rất khó qua được nhánh này
        // vì xác suất random trúng số 50555 là cực thấp (1/2^256).
        // Directed Fuzzing (gamma=0.7) sẽ dùng hàm fitness: abs(msg.value - secretGateKey)
        // để thu hẹp khoảng cách dần dần.
        if (msg.value == secretGateKey) {
            isUnlocked = true;
        }
    }

    function triggerBug() public {
        // Lỗi chỉ xảy ra khi đã unlock được gate
        if (isUnlocked) {
            emit VulnerabilityFound("CRITICAL: Logic bypassed via Evolutionary Fuzzing!");
            // Giả lập lỗi nghiêm trọng
            payable(msg.sender).transfer(address(this).balance);
        }
    }
    
    // Nạp tiền ban đầu cho contract
    receive() external payable {}
}