// Filename: Suicidal.sol
pragma solidity ^0.8.0;

contract Suicidal {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() payable {
        owner = msg.sender;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    // LỖ HỔNG: SUICIDAL
    // Hàm này thiếu modifier 'onlyOwner'. 
    // Fuzzer cần tìm ra function signature của 'burnEverything()' để kích hoạt.
    function burnEverything() public {
        // Opcode: SELFDESTRUCT (sẽ bị Detector phát hiện)
        selfdestruct(payable(msg.sender));
    }
    
    // Một hàm giả lập logic phức tạp để đánh lừa fuzzer (nếu cần)
    function checkState() public view returns (uint256) {
        return address(this).balance;
    }
}