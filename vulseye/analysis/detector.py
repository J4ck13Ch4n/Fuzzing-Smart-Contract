from typing import List, Dict, Optional
from ..models import VulnType, Severity

class RuntimeReport:
    """Báo cáo lỗi phát hiện khi chạy"""
    def __init__(self, vuln_type: VulnType, tx_hash: str, description: str, severity: Severity, affected_pc: str = "N/A"):
        self.vuln_type = vuln_type
        self.tx_hash = tx_hash
        self.description = description
        self.severity = severity
        self.affected_pc = affected_pc

    def __repr__(self):
        return f"[{self.severity.name}] {self.vuln_type.name}: {self.description} (PC: {self.affected_pc})"

class TraceDetector:
    """
    Phân tích Execution Trace từ EVM để phát hiện lỗ hổng.
    """
    def __init__(self, attacker_address: str):
        # Chuẩn hóa địa chỉ attacker
        self.attacker_address = attacker_address.lower() if attacker_address else ""
        # Chuyển sang int để so sánh chính xác với dữ liệu trên stack (dạng int)
        self.attacker_int = int(attacker_address, 16) if attacker_address else 0
        self.balances = {}

    def update_balance(self, address: str, balance: int):
        if address:
            self.balances[address.lower()] = balance

    def detect(self, trace: List[Dict], transaction: Dict) -> List[RuntimeReport]:
        reports = []
        if not trace:
            return reports

        tx_hash = transaction.get('hash', 'unknown')

        # 1. Reentrancy
        if self._check_reentrancy(trace):
            reports.append(RuntimeReport(
                VulnType.REENTRANCY, 
                tx_hash,
                "Detected REENTRANCY pattern (SLOAD -> CALL -> SSTORE)",
                Severity.HIGH,
                affected_pc="Check Logs"
            ))

        # 2. Suicidal
        if self._check_suicidal(trace, transaction):
            reports.append(RuntimeReport(VulnType.SUICIDAL, tx_hash, "Contract executed SELFDESTRUCT", Severity.CRITICAL))

        # 3. Ether Leaking
        if self._check_ether_leaking(trace):
            reports.append(RuntimeReport(VulnType.ETHER_LEAKING, tx_hash, "Contract leaked Ether to attacker", Severity.HIGH))

        # 4. Timestamp Dependency [FIX: Thêm detection cho timestamp]
        if self._check_timestamp_dependency(trace):
            reports.append(RuntimeReport(
                VulnType.TIMESTAMP_DEPENDENCY, 
                tx_hash,
                "Detected TIMESTAMP used in critical condition (potential manipulation)",
                Severity.MEDIUM,
                affected_pc="Check Logs"
            ))

        # Check Dangerous Delegatecall (Target is Attacker)
        dd_pc = self._check_dangerous_delegatecall(trace)
        if dd_pc:
            reports.append(RuntimeReport(
                VulnType.DANGEROUS_DELEGATECALL,
                tx_hash,
                "Critical: Delegatecall to user-controlled address detected!",
                Severity.CRITICAL,
                affected_pc=str(dd_pc)
            ))

        # Check Controlled Delegatecall (Target Safe, Logic Hijacked)
        # Chỉ check nếu không phải là Dangerous (tránh report đè)
        elif self._check_controlled_delegatecall(trace):
            reports.append(RuntimeReport(
                VulnType.CONTROLLED_DELEGATECALL,
                tx_hash,
                "Critical: Storage manipulation via Delegatecall (Proxy Logic Hijack)",
                Severity.HIGH
            ))

        return reports



    # --- LOGIC CHI TIẾT ---

    def _to_int(self, item) -> int:
        """Chuyển đổi an toàn mọi item trong stack sang int"""
        try:
            if isinstance(item, int): return item
            s = str(item)
            if s.startswith('0x'): return int(s, 16)
            return int(s)
        except:
            return 0

    def _normalize_slot(self, raw_slot: str) -> str:
        return str(self._to_int(raw_slot))

    def _check_reentrancy(self, trace: List[Dict]) -> bool:
        """Oracle: SLOAD(x) ... CALL ... SSTORE(x)"""
        sload_slots = set()
        has_external_call = False
        
        CALL_OPS = ['CALL', 'CALLCODE', 'OP_CALL', 'OP_F1', 'OP_0xf1', 'OP_0XF1']
        
        for step in trace:
            op = str(step.get('op')).upper() 
            stack = step.get('stack', [])
            
            if op == 'SLOAD' and stack:
                # SLOAD(key) -> Stack Top là key (-1)
                slot = self._normalize_slot(stack[-1])
                sload_slots.add(slot)
            
            elif op in CALL_OPS:
                has_external_call = True
            
            elif op == 'SSTORE' and has_external_call and len(stack) >= 2:
                # SSTORE(key, value) -> Stack Top là key (-1) hay value?
                # Trong py-evm: Stack là [key, value]. Top (-1) là value, (-2) là key.
                slot = self._normalize_slot(stack[-2])
                if slot in sload_slots:
                    return True
        return False

    def _check_suicidal(self, trace: List[Dict], tx: Dict) -> bool:
        # [FIX] Bỏ đoạn check này đi. 
        # Lỗi Suicidal là lỗi cho phép BẤT KỲ AI gọi hàm hủy, không chỉ riêng Attacker.
        
        # sender = tx.get('from', '').lower()
        # if self.attacker_address and sender != self.attacker_address:
        #    return False 
            
        for step in trace:
            op = str(step.get('op')).upper()
            if op in ['SELFDESTRUCT', 'SUICIDE', 'OP_FF', 'OP_0XFF']:
                return True
        return False

    def _check_ether_leaking(self, trace: List[Dict]) -> bool:
        """
        Kiểm tra xem có lệnh CALL nào chuyển tiền (>0) cho Attacker không.
        """
        CALL_OPS = ['CALL', 'CALLCODE', 'OP_CALL', 'OP_F1', 'OP_0xf1', 'OP_0XF1']
        
        for step in trace:
            op = str(step.get('op')).upper()
            if op in CALL_OPS:
                stack = step.get('stack', [])
                # Stack CALL (7 args): 
                # [..., gas, addr, value, inOffset, inLength, outOffset, outLength]
                # Indices (py-evm stack): -7   -6    -5      -4        -3         -2         -1
                
                if len(stack) >= 7:
                    try:
                        # [FIXED] Lấy đúng vị trí Value (-3) và Address (-2)
                        val = self._to_int(stack[-3])  # Value
                        addr = self._to_int(stack[-2]) # Address (To)
                        
                        # 1. Kiểm tra có chuyển tiền không
                        # 2. Kiểm tra người nhận có phải là Attacker không
                        if val > 0 and addr == self.attacker_int:
                            return True
                    except:
                        pass
        return False

    def _check_arbitrary_eth_send(self, trace: List[Dict], transaction: Dict) -> bool:
        """
        Oracle: Detect arbitrary ether send
        Pattern: CALL với value > 0 tới địa chỉ không phải contract address
        """
        contract_addr = transaction.get('to', '').lower() if transaction.get('to') else ''
        
        for step in trace:
            if step.get('op') == 'CALL':
                stack = step.get('stack', [])
                if len(stack) >= 2:
                    try:
                        # Check recipient
                        recipient = str(stack[-2]).lower().replace('0x', '')
                        
                        # Ignore calls to self or zero address
                        if recipient == '0'*40 or recipient == contract_addr.replace('0x', ''):
                            continue
                            
                        # Check value
                        val = int(str(stack[-3]), 16) if isinstance(stack[-3], str) else stack[-3]
                        
                        # Nếu gửi tiền cho người lạ (không phải contract đang test) -> Suspicious
                        if val > 0:
                            return True
                    except:
                        pass
        return False

    def _check_timestamp_dependency(self, trace: List[Dict]) -> bool:
        """
        [FIX] Cải thiện phát hiện timestamp dependency:
        
        Pattern 1: TIMESTAMP ngay trước comparison/jump (check trực tiếp)
        Pattern 2: TIMESTAMP được dùng trong vòng N bước tiếp theo (có thể qua biến trung gian)
        Pattern 3: TIMESTAMP + MOD/DIV (thường dùng cho random/lottery)
        """
        COMPARISON_OPS = ['LT', 'GT', 'EQ', 'SLT', 'SGT', 'ISZERO']
        ARITHMETIC_OPS = ['MOD', 'DIV', 'MUL', 'ADD', 'SUB']
        CONTROL_OPS = ['JUMPI']
        
        timestamp_indices = []
        
        # Tìm tất cả vị trí có TIMESTAMP
        for i, step in enumerate(trace):
            op = str(step.get('op', '')).upper()
            if op == 'TIMESTAMP':
                timestamp_indices.append(i)
        
        if not timestamp_indices:
            return False
        
        # Kiểm tra các pattern sau mỗi TIMESTAMP
        LOOKAHEAD = 10  # Kiểm tra 10 bước tiếp theo
        
        for ts_idx in timestamp_indices:
            # Kiểm tra các bước tiếp theo
            for j in range(ts_idx + 1, min(ts_idx + LOOKAHEAD, len(trace))):
                next_op = str(trace[j].get('op', '')).upper()
                
                # Pattern 1: TIMESTAMP → Comparison → JUMPI (điều kiện)
                if next_op in COMPARISON_OPS:
                    # Kiểm tra tiếp có JUMPI không
                    for k in range(j + 1, min(j + 5, len(trace))):
                        if str(trace[k].get('op', '')).upper() in CONTROL_OPS:
                            return True
                
                # Pattern 2: TIMESTAMP → MOD/DIV (thường dùng cho random)
                if next_op in ['MOD', 'DIV']:
                    return True
                
                # Pattern 3: TIMESTAMP trực tiếp dùng trong JUMPI
                if next_op == 'JUMPI':
                    return True
        
        return False

# --- [FIXED] LOGIC CHO DELEGATECALL ---

    def _check_dangerous_delegatecall(self, trace: List[Dict]) -> Optional[int]:
        """
        Phát hiện: DELEGATECALL tới địa chỉ của Attacker.
        Stack đúng: [..., argsOffset, address, gas] (Top is end)
        Nên Address là stack[-2]
        """
        for step in trace:
            op = str(step.get('op')).upper()
            if op == 'DELEGATECALL':
                stack = step.get('stack', [])
                # Stack tối thiểu phải có gas và address
                if len(stack) >= 2:
                    try:
                        # [FIX] Lấy stack[-2] thay vì stack[-5]
                        target_addr = self._to_int(stack[-2]) 
                        
                        # Debug logic nếu cần
                        # print(f"DEBUG: Delegatecall to {hex(target_addr)} vs Attacker {hex(self.attacker_int)}")

                        if target_addr == self.attacker_int and self.attacker_int != 0:
                            return step.get('pc', 0)
                    except: pass
        return None

    def _check_controlled_delegatecall(self, trace: List[Dict]) -> bool:
        """
        Phát hiện: DELEGATECALL xảy ra, và sau đó có hành động ghi đè Storage 
        bằng địa chỉ Attacker (Chiếm quyền).
        """
        has_delegate = False
        
        for step in trace:
            op = str(step.get('op')).upper()
            stack = step.get('stack', [])
            
            if op == 'DELEGATECALL':
                has_delegate = True
            
            # Check pattern: SSTORE(slot, attacker_address) sau khi delegate
            if has_delegate and op == 'SSTORE':
                if len(stack) >= 2:
                    try:
                        value_written = self._to_int(stack[-1]) # Value ở Top (-1)
                        
                        # [Condition] Ghi địa chỉ attacker vào storage
                        if value_written == self.attacker_int and self.attacker_int != 0:
                            return True
                    except: pass
        return False