import z3
from typing import List, Dict, Set, Tuple, Optional, Any
from ..models import CodeTarget, StateTarget, StateConstraint, VulnType, Z3_AVAILABLE

# [FIX] 1. Khởi tạo trước để tránh NameError
SLITHER_AVAILABLE = False
Binary = None
Balance = None
Condition = None
Assignment = None
Constant = None
TemporaryVariable = None

# [FIX] 2. Import an toàn với nhiều lớp bảo vệ
try:
    # Core imports
    from slither.slither import Slither
    from slither.core.declarations import Function
    from slither.slithir.variables import Constant, TemporaryVariable
    
    # Operations imports (Thường hay bị lỗi đường dẫn)
    try:
        from slither.slithir.operations import Binary, Balance, Condition, Assignment
    except ImportError:
        # Fallback: Thử import từ từng file riêng lẻ (cấu trúc cũ/khác của Slither)
        try:
            from slither.slithir.operations.binary import Binary
        except: pass
        try:
            from slither.slithir.operations.balance import Balance
        except: pass
        try:
            from slither.slithir.operations.condition import Condition
        except: pass
        try:
            from slither.slithir.operations.assignment import Assignment
        except: pass

    SLITHER_AVAILABLE = True
except ImportError:
    print("⚠️  Slither libraries not fully available. Using fallback mode.")
    # Vẫn cố gắng import Slither core để chạy được logic cơ bản
    try:
        from slither.slither import Slither
        from slither.core.declarations import Function
        SLITHER_AVAILABLE = True
    except: pass

class StateTargetIdentifier:
    """Identifies vulnerable states using backward analysis"""
    
    def __init__(self, slither: Optional['Slither'] = None):
        self.slither = slither
    
    def identify(self, code_target: CodeTarget) -> StateTarget:
        constraints = []
        required_sequence = []
        exploit_conditions = {}
        func_name = code_target.function_name
        
        if not SLITHER_AVAILABLE or not self.slither:
            return StateTarget(code_target_pc=code_target.pc, function_name=func_name)
        
        target_function = None
        for contract in self.slither.contracts:
            for function in contract.functions:
                if function.name == code_target.function_name:
                    target_function = function
                    break
        
        if not target_function:
            return StateTarget(code_target_pc=code_target.pc, function_name=func_name)

        print(f"    [STATE] Analyzing constraints for function: {func_name} ({code_target.vuln_type.name})")
        constraints = self._scan_for_conditions(target_function)

        if code_target.vuln_type == VulnType.REENTRANCY:
            required_sequence = ["1. Call", "2. Re-enter"]
        elif code_target.vuln_type in [VulnType.ETHER_LEAKING, VulnType.ARBITRARY_ETH_SEND]:
            required_sequence = ["Drain Ether"]
            if not constraints:
                constraints.append(StateConstraint("contract_balance", ">", 0))
            
        return StateTarget(
            code_target_pc=code_target.pc,
            function_name=func_name,
            constraints=constraints,
            required_sequence=required_sequence,
            exploit_conditions=exploit_conditions
        )
    
    def _scan_for_conditions(self, function: 'Function') -> List[StateConstraint]:
        """
        Quét điều kiện với cơ chế 'String Matching' và Duck Typing.
        """
        constraints = []
        var_map = {}

        for node in function.nodes:
            for ir in node.irs:
                ir_str = str(ir).upper()
                
                # 1. BẮT LỆNH BALANCE
                # Kiểm tra class nếu có, hoặc check string
                is_balance = False
                if Balance and isinstance(ir, Balance): is_balance = True
                elif "BALANCE" in ir_str: is_balance = True
                
                if is_balance and hasattr(ir, 'lvalue'):
                    if ir.lvalue:
                        var_name = str(ir.lvalue)
                        var_map[var_name] = "contract_balance"

                # 2. BẮT LỆNH GÁN (Assignment)
                # [FIX] Kiểm tra Assignment an toàn (tránh NameError)
                is_assignment = False
                if Assignment and isinstance(ir, Assignment): 
                    is_assignment = True
                # Fallback: Duck typing (nếu có lvalue và rvalue thì coi là gán)
                elif hasattr(ir, 'lvalue') and hasattr(ir, 'rvalue'):
                    is_assignment = True
                
                if is_assignment:
                    l_name = str(ir.lvalue)
                    r_name = str(ir.rvalue)
                    if r_name in var_map:
                        var_map[l_name] = var_map[r_name]
                
                # 3. BẮT ĐIỀU KIỆN SO SÁNH (BINARY)
                is_binary = False
                if Binary and isinstance(ir, Binary): is_binary = True
                # Fallback: Kiểm tra type_str (đặc trưng của Binary op trong Slither)
                elif hasattr(ir, 'variable_left') and hasattr(ir, 'variable_right') and hasattr(ir, 'type_str'):
                    is_binary = True

                if is_binary:
                    val = None
                    op = str(ir.type_str)
                    var_l = str(ir.variable_left)
                    var_r = str(ir.variable_right)
                    
                    target_var = None

                    # Check Constant bằng class hoặc check attribute
                    is_const_right = (Constant and isinstance(ir.variable_right, Constant)) or hasattr(ir.variable_right, 'value')
                    is_const_left = (Constant and isinstance(ir.variable_left, Constant)) or hasattr(ir.variable_left, 'value')

                    if is_const_right:
                        # Duck typing để lấy value
                        try: val = ir.variable_right.value
                        except: pass
                        target_var = var_l
                    elif is_const_left:
                        try: val = ir.variable_left.value
                        except: pass
                        target_var = var_r
                    
                    if val is not None and target_var:
                        real_name = var_map.get(target_var, target_var)
                        
                        if "BALANCE" in str(target_var).upper():
                            real_name = "contract_balance"

                        constraints.append(StateConstraint(
                            variable=real_name,
                            operator=op,
                            value=val,
                            description=f"Line {node.source_mapping.lines[0]}" if node.source_mapping else ""
                        ))
                        print(f"      [!!!] CONSTRAINT FOUND: {real_name} ({target_var}) {op} {val}")

        return constraints

    def solve_constraints(self, state_target: StateTarget) -> Optional[Dict]:
        if not Z3_AVAILABLE or not state_target.constraints: return None
        solver = z3.Solver()
        z3_vars = {}
        for constraint in state_target.constraints:
            z3_constraint = constraint.to_z3(z3_vars)
            if z3_constraint is not None: solver.add(z3_constraint)
        if solver.check() == z3.sat:
            model = solver.model()
            solution = {}
            for var_name, var in z3_vars.items():
                try:
                    val = model[var]
                    if val is not None: solution[var_name] = val.as_long()
                except: pass
            return solution
        return None