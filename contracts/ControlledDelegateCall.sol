// Filename: ControlledDelegate.sol
pragma solidity ^0.8.0;

contract Lib {
    address public owner;

    // Hàm này tồn tại trong Lib, nếu gọi được qua delegatecall sẽ chiếm quyền Contract chính
    function pwn() public {
        owner = msg.sender;
    }
}

contract ControlledDelegate {
    address public owner;
    address public lib;

    constructor() {
        owner = msg.sender;
        lib = address(new Lib()); // Địa chỉ Lib là cố định (Trusted?)
    }

    // LỖ HỔNG: Controlled Delegatecall
    // Địa chỉ đích an toàn (là lib), NHƯNG kẻ tấn công kiểm soát data (msg.data)
    // Fuzzer cần tìm ra signature của hàm pwn() (0xdd365b8b...)
    fallback() external payable {
        (bool success, ) = lib.delegatecall(msg.data);
    }
}