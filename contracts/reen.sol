// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SingleFileReentrancy {
    mapping(address => uint256) public balances;
    bool public allowReenter; // Biến cờ để kích hoạt chế độ "bị tấn công"
    uint256 public reenterCount;

    constructor() {
        // Nạp sẵn ít tiền cho contract
        balances[address(this)] = 100 ether;
    }

    // Hàm nạp tiền bình thường
    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    // --- LOGIC LỖI REENTRANCY ---

    // Hàm này chứa lỗi Checks-Effects-Interactions
    function withdraw(uint256 _amount) public {
        require(balances[msg.sender] >= _amount, "Insufficient balance");

        // 1. CHECKS (Đã kiểm tra ở trên)

        // 2. INTERACTIONS (Gửi tiền / Gọi ra ngoài)
        // Thay vì gửi tiền thật (transfer), ta gọi hàm 'fakeExternalCall'
        // thông qua 'this.call' để mô phỏng một cuộc gọi sang contract khác.
        // Điều này tạo ra một ngữ cảnh mới (msg.sender thay đổi hoặc stack mới).
        (bool success, ) = address(this).call(
            abi.encodeWithSignature("fakeExternalCall(address)", msg.sender)
        );
        require(success, "External call failed");

        // 3. EFFECTS (Cập nhật trạng thái - LỖI VÌ NẰM SAU)
        // Nếu reentrancy xảy ra, dòng này sẽ chạy SAU KHI tiền đã bị rút nhiều lần
        balances[msg.sender] -= _amount;
    }

    // --- GIẢ LẬP KẺ TẤN CÔNG (NẰM NGAY TRONG CONTRACT) ---

    // Hàm này đóng vai trò là "Fallback function" của kẻ tấn công
    function fakeExternalCall(address _originalCaller) public {
        // Chỉ cho phép tấn công nếu bật cờ và giới hạn số lần (để tránh hết Gas)
        if (allowReenter && reenterCount < 2) {
            reenterCount++;
            
            // 🔥 RE-ENTRANCY ATTACK: Gọi lại hàm withdraw
            // Hacker đang cố rút tiền lần thứ 2 trước khi số dư bị trừ
            withdraw(1 ether);
        }
    }

    // Hàm Helper để reset test cho dễ
    function attackMe() public {
        allowReenter = true;
        reenterCount = 0;
        balances[msg.sender] = 10 ether; // Cấp vốn cho người gọi
        
        // Bắt đầu quy trình rút tiền -> kích hoạt lỗi
        withdraw(1 ether);
    }
}