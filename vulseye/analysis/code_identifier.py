from typing import List, Optional
from ..models import CodeTarget, VulnType, Severity
from slither.core.cfg.node import Node, NodeType# Slither imports
try:
    from slither.slither import Slither
    from slither.core.declarations import Function, Contract
    from slither.core.cfg.node import Node
    from slither.slithir.operations import (
        HighLevelCall, LowLevelCall, Send, Transfer,
        InternalCall, Binary, BinaryType, SolidityCall
    )
    from slither.analyses.data_dependency.data_dependency import is_dependent, is_tainted
    from slither.core.declarations.solidity_variables import SolidityVariableComposed, SolidityVariable
    SLITHER_AVAILABLE = True
except ImportError:
    SLITHER_AVAILABLE = False
    print("⚠️  Slither dependencies not found.")

# Small helper for colorized output (red). Uses colorama on Windows if available,
# otherwise falls back to ANSI escape sequences or plain text.
try:
    import colorama
    colorama.init()
    RED = '\033[91m'
    RESET = '\033[0m'
except Exception:
    # If colorama isn't installed or fails, try ANSI sequences (may work on modern terminals).
    # If even ANSI is unsupported, these will be empty and prints remain normal.
    try:
        RED = '\033[91m'
        RESET = '\033[0m'
    except Exception:
        RED = ''
        RESET = ''


class CodeTargetIdentifier:
    """
    Identifies vulnerable code zones using logic from specialized Slither Detectors.
    Adapts 'plugin' logic to return CodeTarget objects for the Fuzzer.
    """

    def __init__(self):
        pass

    def identify_from_slither(self, slither: 'Slither') -> List[CodeTarget]:
        """Identify code targets using integrated Slither analysis logic"""
        if not SLITHER_AVAILABLE:
            return []

        code_targets = []

        # 1. Analyze Global/Contract level
        for contract in slither.contracts:
            # Locked Ether Detection
            if self._detect_locked_ether(contract):
                code_targets.append(self._create_target(
                    contract, None, VulnType.LOCKED_ETHER, Severity.MEDIUM, 
                    "Contract can receive ether but cannot send it"
                ))

            for function in contract.functions:
                if function.is_constructor or function.view or function.pure:
                    continue
                
                # 2. Analyze Function level
                
                # Reentrancy (Enhanced logic with Modifiers check)
                reentrancy_node = self._detect_reentrancy(function)
                if reentrancy_node:
                    code_targets.append(self._create_target(
                        contract, function, VulnType.REENTRANCY, Severity.CRITICAL,
                        "State write after external call detected (possibly in modifier)", reentrancy_node
                    ))

                # Suicidal Contract
                suicide_node = self._detect_suicidal(function)
                if suicide_node:
                    code_targets.append(self._create_target(
                        contract, function, VulnType.SUICIDAL, Severity.CRITICAL,
                        "Unprotected selfdestruct detected", suicide_node
                    ))

                # Timestamp Dependency
                timestamp_node = self._detect_timestamp_dependency(function)
                if timestamp_node:
                    code_targets.append(self._create_target(
                        contract, function, VulnType.TIMESTAMP_DEPENDENCY, Severity.MEDIUM,
                        "Block timestamp used in critical condition", timestamp_node
                    ))

                # Dangerous Delegatecall
                dangerous_delegate_node = self._detect_dangerous_delegatecall(function)
                if dangerous_delegate_node:
                    code_targets.append(self._create_target(
                        contract, function, VulnType.DANGEROUS_DELEGATECALL, Severity.HIGH,
                        "Unrecommended use of delegatecall detected", dangerous_delegate_node
                    ))
                
                # Controlled Delegatecall
                controlled_delegate_node = self._detect_controlled_delegatecall(function)
                if controlled_delegate_node:
                    code_targets.append(self._create_target(
                        contract, function, VulnType.CONTROLLED_DELEGATECALL, Severity.CRITICAL,
                        "Delegatecall with user-controlled data detected", controlled_delegate_node
                    ))

                # Arbitrary Ether Send (Ether Leaking)
                eth_send_node = self._detect_arbitrary_eth_send(function)
                if eth_send_node:
                    code_targets.append(self._create_target(
                        contract, function, VulnType.ETHER_LEAKING, Severity.HIGH,
                        "Ether sent to arbitrary address", eth_send_node
                    ))
                # === THÊM ĐOẠN NÀY ĐỂ IN RA MÀN HÌNH ===
        if code_targets:
            # Print header and each target in red when possible
            print(RED + f"\n    [DEBUG] Detected {len(code_targets)} targets:" + RESET)
            for target in code_targets:
                print(RED + f"      - [{target.vuln_type.name}] {target.function_name} (Line {target.line_number})" + RESET)
                print(RED + f"        Description: {target.description}" + RESET)
        # =======================================

        return code_targets

    # =========================================================================
    # DETECTOR LOGIC (Enhanced)
    # =========================================================================

    def _detect_reentrancy(self, function: Function) -> Optional[Node]:
        """
        Enhanced logic to detect:
        1. Standard Reentrancy: Call -> Write (same function)
        2. Modifier Reentrancy: Call (in Modifier) -> Write (in Function)
        """
        func_writes = []
        func_calls = []

        # 1. Scan Function Body
        for node in function.nodes:
            if node.state_variables_written:
                func_writes.append(node)
            for ir in node.irs:
                if isinstance(ir, (HighLevelCall, LowLevelCall, Send, Transfer)) and not isinstance(ir, InternalCall):
                    func_calls.append(node)

        # 2. Check Classic Reentrancy (Body Call -> Body Write)
        for call_node in func_calls:
            for write_node in func_writes:
                if write_node.node_id > call_node.node_id:
                    return call_node

        # 3. Check Modifier Reentrancy (Modifier Call -> Body Write)
        # Logic: If modifier makes an external call, and function writes state, it's a risk.
        for modifier in function.modifiers:
            for node in modifier.nodes:
                for ir in node.irs:
                    if isinstance(ir, (HighLevelCall, LowLevelCall, Send, Transfer)) and not isinstance(ir, InternalCall):
                        # Found external call in modifier
                        # If the function body has ANY state write, this is a high risk of reentrancy
                        if func_writes:
                            return node  # Return the risky call node in the modifier

        return None

# Trong class CodeIdentifier, thêm hoặc cập nhật hàm detect_suicidal
    def _detect_suicidal(self, function: Function) -> Optional[Node]:
        for node in function.nodes:
            for ir in node.irs:
                # Kiểm tra opcode SELFDESTRUCT hoặc Solidity call selfdestruct
                if "SELFDESTRUCT" in str(ir).upper() or "SUICIDE" in str(ir).upper():
                    return node
                # Hoặc check IR type nếu dùng Slither objects
                if hasattr(ir, 'function_name') and ir.function_name in ['selfdestruct', 'suicide']:
                    return node
        return None
    
    def _detect_timestamp_dependency(self, function: Function) -> Optional[Node]:
        """Logic ported from timestamp_dependency.py"""
        contract = function.contract
        for node in function.nodes:
            # [FIX] Kiểm tra cả require/assert VÀ câu lệnh IF (Conditional)
            if node.contains_require_or_assert() or node.type == NodeType.IF:
                for var in node.variables_read:
                    # Check dependency on block.timestamp
                    if is_dependent(var, SolidityVariableComposed("block.timestamp"), contract) or \
                       is_dependent(var, SolidityVariable("now"), contract):
                        return node
        return None

    def _detect_dangerous_delegatecall(self, function: Function) -> Optional[Node]:
        """
        Phát hiện khi DESTINATION của delegatecall bị taint (người dùng kiểm soát).
        """
        # Nếu hàm được bảo vệ (onlyOwner), mức độ nguy hiểm thấp hơn, 
        # nhưng với delegatecall tùy ý thì vẫn nên báo (tùy policy của bạn).
        # Tạm thời giữ logic cũ: nếu protected thì bỏ qua để giảm false positive.
        if function.is_protected():
            return None

        for node in function.nodes:
            for ir in node.irs:
                if isinstance(ir, LowLevelCall) and ir.function_name == 'delegatecall':
                    # CHỈ kiểm tra nếu địa chỉ đích (destination) bị taint
                    if is_tainted(ir.destination, function.contract):
                        return node
        return None

    def _detect_controlled_delegatecall(self, function: Function) -> Optional[Node]:
        """
        Phát hiện khi DESTINATION an toàn, nhưng ARGUMENTS (Data) bị taint.
        """
        if function.is_protected():
            return None

        for node in function.nodes:
            for ir in node.irs:
                if isinstance(ir, LowLevelCall) and ir.function_name == 'delegatecall':
                    # Logic: Destination KHÔNG bị taint, nhưng Arguments BỊ taint
                    dest_tainted = is_tainted(ir.destination, function.contract)
                    
                    # Kiểm tra args (thường là memory range chứa calldata)
                    args_tainted = False
                    if ir.arguments:
                        # Slither IR args thường là list các biến
                        args_tainted = any(is_tainted(arg, function.contract) for arg in ir.arguments)
                    
                    if not dest_tainted and args_tainted:
                        return node
        return None

    def _detect_locked_ether(self, contract: Contract) -> bool:
        """Logic ported from lock_ether.py"""
        # Must be able to receive ether
        can_receive = any(f.payable for f in contract.functions) or \
                      (contract.fallback_function and contract.fallback_function.payable) or \
                      (contract.receive_function and contract.receive_function.payable)
        
        if not can_receive:
            return False

        # Must NOT be able to send ether
        can_send = False
        for function in contract.functions:
            for node in function.nodes:
                for ir in node.irs:
                    if isinstance(ir, (Send, Transfer)):
                        can_send = True
                    if isinstance(ir, (HighLevelCall, LowLevelCall)) and ir.call_value:
                        can_send = True
                    if isinstance(ir, SolidityCall) and ir.function.name in ['selfdestruct', 'suicide']:
                        can_send = True
        
        return not can_send

    def _detect_arbitrary_eth_send(self, function: Function) -> Optional[Node]:
        """Logic ported from arbitrary_eth_sent.py"""
        if function.is_protected():
            return None

        for node in function.nodes:
            for ir in node.irs:
                if isinstance(ir, (Send, Transfer)):
                    # Check if destination is tainted (user controlled)
                    if is_tainted(ir.destination, function.contract):
                         return node
        return None

    # =========================================================================
    # HELPER: Create CodeTarget Object
    # =========================================================================

    def _create_target(self, contract, function, vuln_type, severity, description, node=None) -> CodeTarget:
        """
        Creates a formatted CodeTarget object. 
        Extracts source mapping (offset/line) to guide the Fuzzer.
        """
        
        # Default values
        func_name = function.name if function else "contract"
        line_number = 0
        pc_offset = "" 
        source_map = ""

        if node and node.source_mapping:
            line_number = node.source_mapping.lines[0]
            pc_offset = str(node.source_mapping.start)
            source_map = str(node.source_mapping)
        elif function and function.source_mapping:
            line_number = function.source_mapping.lines[0]
            pc_offset = str(function.source_mapping.start)
        


        return CodeTarget(
            pc=pc_offset, 
            vuln_type=vuln_type,
            severity=severity,
            function_name=func_name,
            line_number=line_number,
            pattern_matched=description,
            confidence=0.9, 
            description=f"Detected {vuln_type.name} in {contract.name}.{func_name}",
            source_mapping=source_map
        )