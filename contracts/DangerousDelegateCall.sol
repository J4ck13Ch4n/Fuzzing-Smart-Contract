// Filename: DangerousDelegate.sol
pragma solidity ^0.8.0;

contract DangerousDelegate {
    address public owner;
    uint256 public someNumber;

    constructor() {
        owner = msg.sender;
    }

    // LỖ HỔNG: Dangerous Delegatecall
    // Kẻ tấn công có thể truyền address của một contract độc hại vào _target
    function execute(address _target, bytes memory _data) public {
        (bool success, ) = _target.delegatecall(_data);
        require(success, "Delegatecall failed");
    }
    
    // Hàm này để verify fuzzer có thay đổi được state không
    function checkPwned() public view returns (bool) {
        return owner != address(0) && owner != msg.sender; // Logic tượng trưng
    }
}