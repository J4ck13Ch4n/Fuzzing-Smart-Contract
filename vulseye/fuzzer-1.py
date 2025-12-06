import random
import math
import collections
import re # [FIX] Import re module
from typing import List, Dict, Set, Tuple, Optional, Any
from hexbytes import HexBytes 

# Import Detector
from .analysis.detector import TraceDetector 
from .models import CodeTarget, StateTarget, FuzzingSeed
from .evm import WEB3_AVAILABLE 

# Helper for color output
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'

class DirectedFuzzer:
    """
    Directed fuzzing using fitness-guided genetic algorithm 
    (Fully aligned with Vulseye Paper Logic + Enhanced UI)
    """
    
    def __init__(self, code_targets: List[CodeTarget], 
                 state_targets: List[StateTarget],
                 contract_abi: Optional[List[Dict]] = None,
                 alpha: float = 0.5, beta: float = 0.1, gamma: float = 0.7,
                 cfg_edges: Optional[Set[Tuple[Any, Any]]] = None,
                 total_instructions: Optional[Set[int]] = None, 
                 evm_executor: Any = None): 
        
        self.code_targets = code_targets
        self.state_targets = state_targets
        self.contract_abi = contract_abi or []
        
        # Parameters
        self.alpha = alpha 
        self.beta = beta    
        self.gamma = gamma  
        
        self.seed_pool: List[FuzzingSeed] = []
        self.evm_executor = evm_executor 
        
        # --- TÍCH HỢP DETECTOR ---
        self.detector = None
        if self.evm_executor:
            attacker = getattr(self.evm_executor, 'attacker_account', None)
            if not attacker: 
                attacker = getattr(self.evm_executor, 'default_account', '')
            self.detector = TraceDetector(attacker_address=attacker)
            print(f"    [+] TraceDetector initialized for attacker: {attacker}")

        # Coverage tracking
        self.total_branches = set(cfg_edges) if cfg_edges else set()
        self.covered_branches: Set[Tuple[Any, Any]] = set()  
        self.branch_coverage: Set[Tuple[Any, Any]] = set()
        self.coverage_percentage = 0.0
        
        # Code Coverage tracking
        self.total_instructions = total_instructions or set() 
        self.covered_instructions: Set[int] = set()           
        self.instruction_coverage_pct = 0.0                   

        # Static Distance Map
        self.static_distance_map: Dict[int, float] = {}
        self._precompute_static_distances(cfg_edges)

        self.found_vulnerabilities = set()
        
        # Mutation Pool Logic
        self.interesting_values = set()
        self.mutation_pool: Set[bytes] = set()
        self._extract_constants_from_targets() # [FIXED LOGIC INSIDE]
        self._init_mutation_pool()

    def _precompute_static_distances(self, edges: Set[Tuple[int, int]]):
        if not edges or not self.code_targets:
            return

        reverse_graph = collections.defaultdict(list)
        for u, v in edges:
            try:
                reverse_graph[int(v)].append(int(u))
            except: pass
        
        target_pcs = set()
        for t in self.code_targets:
            try: target_pcs.add(int(t.pc))
            except: pass
        
        queue = collections.deque()
        for pc in target_pcs:
            self.static_distance_map[pc] = 0.0
            queue.append(pc)
            
        visited = set(target_pcs)
        
        while queue:
            current_pc = queue.popleft()
            current_dist = self.static_distance_map[current_pc]
            
            for parent in reverse_graph.get(current_pc, []):
                if parent not in visited:
                    visited.add(parent)
                    self.static_distance_map[parent] = current_dist + 1.0
                    queue.append(parent)
        
        print(f"    [+] Precomputed static distances for {len(self.static_distance_map)} basic blocks.")

    def _extract_constants_from_targets(self):
        """
        [FIXED] Sử dụng re.findall để bắt TẤT CẢ các số trong constraint,
        tránh bị lừa bởi tên biến như TMP_3.
        """
        for target in self.state_targets:
            for constraint in target.constraints:
                # 1. Lấy trực tiếp từ thuộc tính value (An toàn nhất)
                try:
                    if hasattr(constraint, 'value'):
                        val = constraint.value
                        if isinstance(val, int): 
                            self.interesting_values.add(val)
                        elif isinstance(val, str) and val.isdigit():
                            self.interesting_values.add(int(val))
                except: pass
                
                # 2. Quét chuỗi bằng Regex (findall thay vì search)
                # Bắt tất cả chuỗi số
                found_numbers = re.findall(r'\b(\d+)\b', str(constraint))
                for num_str in found_numbers:
                    try:
                        val = int(num_str)
                        # [Heuristic] Lọc bớt số rác quá nhỏ (thường là index biến temp)
                        # Trừ khi nó là 0 hoặc 1 (đã có trong pool mặc định)
                        # Ở đây ta cứ thêm vào hết, thừa còn hơn thiếu.
                        self.interesting_values.add(val)
                    except: pass
        
        if self.interesting_values:
            print(f"    [DEBUG] Interesting Values Found: {list(self.interesting_values)}")

    def _init_mutation_pool(self):
        common_values = [0, 1, 2, 32, 128, 255, 256, 10**18, (2**256)-1]
        for v in common_values:
            try: self.mutation_pool.add(v.to_bytes(32, 'big'))
            except: pass

        if self.interesting_values:
            for val in self.interesting_values:
                try:
                    self.mutation_pool.add(int(val).to_bytes(32, 'big'))
                except: pass
    

    #Num of seeds
    def initialize_seeds(self, num_seeds: int = 10) -> List[FuzzingSeed]:
        seeds = []
        if self.contract_abi:
            for func in self.contract_abi:
                if func.get('type') == 'function':
                    # 1. Seed thường
                    seeds.append(self._create_seed_from_function(func, 'normal'))
                    
                    # 2. Seed biên (QUAN TRỌNG: Nếu có interesting values, tạo seed cho MỌI hàm)
                    if self.interesting_values:
                        # Tạo nhiều seed biên hơn cho hàm payable để tăng cơ hội nạp đúng tiền
                        seeds.append(self._create_seed_from_function(func, 'boundary'))
                        
                        is_payable = func.get('stateMutability') == 'payable' or func.get('payable') is True
                        if is_payable:
                            # [FIX] Force tạo thêm seed nạp đúng số tiền quan trọng
                            for val in list(self.interesting_values)[:3]: # Thử top 3 giá trị
                                s = self._create_seed_from_function(func, 'boundary')
                                s.msg_value = val
                                seeds.append(s)
                    else:
                        seeds.append(self._create_seed_from_function(func, 'normal'))

        # Fill cho đủ số lượng
        while len(seeds) < num_seeds:
             seeds.append(self._create_random_seed())
             
        self.seed_pool = seeds
        return seeds
    
    def _create_random_seed(self) -> FuzzingSeed:
        return FuzzingSeed(
            function_selector=self._random_function_selector(),
            calldata=self._random_calldata(),
            msg_value=random.randint(0, 10**18),
            msg_sender=self._random_address(),
            gas_limit=random.randint(100000, 8000000)
        )

    def _create_seed_from_function(self, func: Dict, seed_type: str = 'normal') -> FuzzingSeed:
        function_name = func.get('name', 'unknown')
        inputs = func.get('inputs', [])
        param_types = ','.join([inp.get('type', 'uint256') for inp in inputs])
        signature = f"{function_name}({param_types})"
        
        function_selector = '0x00000000'
        try:
            if WEB3_AVAILABLE:
                from web3 import Web3
                selector_hash = Web3.keccak(text=signature)
                function_selector = '0x' + selector_hash[:4].hex()
            else:
                selector_hash = hashlib.sha256(signature.encode()).digest()
                function_selector = '0x' + selector_hash[:4].hex()
        except Exception: pass
        
        calldata = self._generate_calldata_for_params(inputs, seed_type)
        
        state_mutability = func.get('stateMutability', 'nonpayable').lower()
        is_payable = (state_mutability == 'payable') or (func.get('payable', False) is True)
        
        msg_value = 0
        if is_payable:
            if seed_type == 'edge_case': msg_value = 0
            elif seed_type == 'boundary':
                if self.interesting_values:
                    msg_value = random.choice(list(self.interesting_values))
                else:
                    msg_value = 10**18
            else: 
                msg_value = random.randint(10**16, 10**19)
        
        gas_limit = 500000 if seed_type == 'edge_case' else random.randint(500000, 10000000)
        
        return FuzzingSeed(
            function_selector=function_selector,
            calldata=calldata,
            msg_value=msg_value,
            msg_sender=self._random_address(),
            gas_limit=gas_limit
        )
    
    def _generate_calldata_for_params(self, inputs: List[Dict], seed_type: str = 'normal') -> bytes:
        if not inputs: return b''
        parts = []
        for param in inputs:
            ptype = param.get('type', 'uint256')
            parts.append(self._generate_param_data(ptype, seed_type))
        return b''.join(parts)
    
    def _generate_param_data(self, param_type: str, seed_type: str = 'normal') -> bytes:
        if param_type.startswith('uint') or param_type.startswith('int'):
            if seed_type == 'boundary' and self.interesting_values:
                val = random.choice(list(self.interesting_values))
                return val.to_bytes(32, 'big')
            return random.randbytes(32)
        elif param_type == 'address':
            return b'\x00'*12 + random.randbytes(20)
        elif param_type == 'bool':
            return int(random.choice([0, 1])).to_bytes(32, 'big')
        else:
            return random.randbytes(32)

    def calculate_fitness(self, seed: FuzzingSeed, execution_result: Dict) -> float:
        execution_trace = execution_result.get('trace', [])
        current_state = execution_result.get('state', {})
        branches_hit = execution_result.get('branches', set())
        
        pc_trace = []
        if execution_trace and isinstance(execution_trace[0], dict):
            pc_trace = [step.get('pc', 0) for step in execution_trace]
        else:
            pc_trace = execution_trace

        code_distance = self._calculate_code_distance(pc_trace)
        state_distance = self._calculate_state_distance(current_state)
        
        norm_code = code_distance / (code_distance + 1.0)
        norm_state = state_distance / (state_distance + 1.0)
        
        D = self.alpha * norm_code + (1 - self.alpha) * norm_state
        SC_bug = 1.0 / (D + self.beta)
        
        new_branches = branches_hit - self.covered_branches
        SC_branch = len(new_branches) * 1.0 
        
        self.branch_coverage.update(branches_hit)
        self.covered_branches.update(branches_hit)
        if len(self.total_branches) > 0:
            actually_covered_br = len(self.covered_branches.intersection(self.total_branches))
            self.coverage_percentage = (actually_covered_br / len(self.total_branches)) * 100.0

        SC_dep = self._analyze_dependencies(execution_trace)
        exploration_score = SC_branch + (SC_dep * 0.1) 
        
        fitness = (self.gamma * SC_bug) + ((1 - self.gamma) * exploration_score)
        
        if pc_trace:
            unique_pcs = set(pc_trace)
            self.covered_instructions.update(unique_pcs)
            if len(self.total_instructions) > 0:
                actually_covered_inst = len(self.covered_instructions.intersection(self.total_instructions))
                self.instruction_coverage_pct = (actually_covered_inst / len(self.total_instructions)) * 100.0
        
        return fitness

    def _calculate_code_distance(self, execution_trace: List[int]) -> float:
        if not self.static_distance_map or not execution_trace:
            return float('inf')

        distances = []
        visited_pcs = set(execution_trace)
        
        for pc in visited_pcs:
            if pc in self.static_distance_map:
                distances.append(self.static_distance_map[pc])
        
        if not distances:
            return 100.0 

        distances.sort()
        n = max(1, int(len(distances) * 0.1)) 
        n = min(n, 5)
        if len(distances) < n:
            n = len(distances)
            
        top_n_distances = distances[:n]
        avg_dist = sum(top_n_distances) / len(top_n_distances)
        return avg_dist

    def _analyze_dependencies(self, trace: List[Dict]) -> float:
        write_count = 0
        if not trace: return 0.0
        if isinstance(trace[0], int): return 0.0
        
        for step in trace:
            op = step.get('op', '')
            if op == 'SSTORE':
                write_count += 1
        return float(write_count)

    def _calculate_state_distance(self, current_state: Dict) -> float:
        if not self.state_targets: return 0.0
        min_distance = float('inf')
        for target in self.state_targets:
            dist = self._calculate_distance_to_state_target(current_state, target)
            if dist < min_distance: min_distance = dist
        return min_distance

    def _calculate_distance_to_state_target(self, current_state: Dict, state_target: StateTarget) -> float:
        total_dist = 0.0
        for constraint in state_target.constraints:
            actual_val = 0
            var_name = constraint.variable.lower()
            
            if 'balance' in var_name:
                if 'msg.sender' in var_name or 'caller' in var_name:
                    actual_val = current_state.get('caller_balance', 0)
                elif 'this' in var_name or 'contract' in var_name:
                    actual_val = current_state.get('contract_balance', 0)
            elif 'storage' in var_name:
                actual_val = current_state.get(var_name, 0)
            
            target_val = 0
            try: target_val = int(constraint.value)
            except: pass
                
            dist = 0.0
            op = constraint.operator
            diff = actual_val - target_val
            
            if op == '>': dist = 0 if diff > 0 else float(abs(diff) + 1)
            elif op == '>=': dist = 0 if diff >= 0 else float(abs(diff))
            elif op == '<': dist = 0 if diff < 0 else float(abs(diff) + 1)
            elif op == '<=': dist = 0 if diff <= 0 else float(abs(diff))
            elif op == '==': dist = float(abs(diff))
            elif op == '!=': dist = 0 if diff != 0 else 1.0
            
            total_dist += dist
        return total_dist

    def _crossover(self, seed1: FuzzingSeed, seed2: FuzzingSeed) -> FuzzingSeed:
        mid = min(len(seed1.calldata), len(seed2.calldata)) // 2
        new_calldata = seed1.calldata[:mid] + seed2.calldata[mid:]
        return FuzzingSeed(
            function_selector=random.choice([seed1.function_selector, seed2.function_selector]),
            calldata=new_calldata,
            msg_value=(seed1.msg_value + seed2.msg_value) // 2,
            msg_sender=seed1.msg_sender,
            gas_limit=seed1.gas_limit
        )

    def _random_function_selector(self) -> str:
        return '0x' + ''.join(random.choices('0123456789abcdef', k=8))
    
    def _random_calldata(self, max_length: int = 128) -> bytes:
        return bytes(random.randint(0, 255) for _ in range(random.randint(4, max_length)))
    
    def _random_address(self) -> str:
        return '0x' + ''.join(random.choices('0123456789abcdef', k=40))

    def _simulate_execution(self, seed: FuzzingSeed, use_persistent_state: bool = False) -> Dict:
        evm = self.evm_executor
        if not evm or not getattr(evm, 'contract', None):
            return {'trace': [], 'state': {}, 'branches': set(), 'success': False}

        sender = seed.msg_sender if seed.msg_sender in evm.accounts else evm.default_account
        value = int(seed.msg_value)
        try:
            selector_bytes = HexBytes(seed.function_selector)
            full_calldata = selector_bytes + seed.calldata
        except:
            full_calldata = b''

        result = {
            'trace': [], 'state': {}, 'branches': set(), 'success': False,
            'tx_hash': None, 'gas_used': 0, 'reverted': False
        }

        snapshot_id = None
        try:
            snapshot_id = evm.snapshot()
            tx_res = evm.send_transaction(
                sender=sender, value=value, gas=seed.gas_limit, data=full_calldata
            )

            result['success'] = tx_res.get('success', False)
            result['tx_hash'] = tx_res.get('tx_hash')
            result['trace'] = tx_res.get('trace', [])
            result['gas_used'] = tx_res.get('gas_used', 0)
            
            trace = result['trace']
            pcs = []
            if trace and isinstance(trace[0], dict):
                pcs = [step.get('pc', 0) for step in trace]
            elif trace and isinstance(trace[0], int):
                pcs = trace
            
            if len(pcs) >= 2:
                result['branches'] = set(zip(pcs, pcs[1:]))

            result['state'] = self._capture_state_snapshot(evm, sender)

        except Exception as e:
            print(YELLOW + f"    [!] Sim Exception: {e}" + RESET)
            result['success'] = False
        
        finally:
            if use_persistent_state:
                if result['success']: pass 
                else:
                    if snapshot_id: evm.revert(snapshot_id)
                    result['reverted'] = True
            else:
                if snapshot_id: evm.revert(snapshot_id)
                result['reverted'] = True

        return result

    def _capture_state_snapshot(self, evm, sender_address: str) -> Dict:
        state = {}
        try:
            state['contract_balance'] = evm.get_balance(evm.contract_address)
            state['caller_balance'] = evm.get_balance(sender_address)
            for i in range(3): 
                val = evm.get_storage(i) 
                state[f'storage_{i}'] = int(val, 16) if val else 0
        except: pass
        return state

    #Num of generations + seeds
    def evolve(self, generations: int = 30, num_seeds: int = 10) -> List[FuzzingSeed]:
        if not self.seed_pool and num_seeds > 0:
            print(f"\n[*] Initializing with {num_seeds} seeds...")
            self.initialize_seeds(num_seeds)
        
        print(f"\n[*] Starting STATEFUL Directed Fuzzing (Vulseye Model):")
        print(f"    - Generations: {generations}")
        print(f"    - Strategy: Persistent State + Directed Mutation + Fitness(Eq.8)")
        
        if self.evm_executor:
            root_snapshot = self.evm_executor.snapshot()
        
        best_fitness_overall = float('-inf')
        
        if self.interesting_values:
            self.seed_pool.sort(key=lambda s: s.msg_value in self.interesting_values, reverse=True)

        for generation in range(generations):
            print(f"\n--- Generation {generation} ---")
            
            if self.evm_executor and generation % 5 == 0 and generation > 0:
                print(YELLOW + "    [!] Periodic Reset to Root Snapshot..." + RESET)
                self.evm_executor.revert(root_snapshot)
                root_snapshot = self.evm_executor.snapshot()

            current_gen_best_fitness = float('-inf')

            # 1. EXECUTION & FITNESS
            for i, seed in enumerate(self.seed_pool):
                execution_result = self._simulate_execution(seed, use_persistent_state=True)
                seed.fitness = self.calculate_fitness(seed, execution_result)
                current_gen_best_fitness = max(current_gen_best_fitness, seed.fitness)
                # --- [DEBUG START] IN RA TRACE ĐỂ KIỂM TRA ---
                # Chỉ in cho Generation 0 và Seed 0 (hoặc Seed nạp tiền) để tránh ngập màn hình
                if True : 
                    print(f"\n{YELLOW}[DEBUG] >>> INSPECTING TRACE FOR SEED {i} <<<{RESET}")
                    trace = execution_result.get('trace', [])
                    
                    # In toàn bộ trace nếu ngắn, hoặc lọc các lệnh quan trọng
                    found_critical = False
                    for step in trace:
                        op = str(step.get('op')).upper()
                        # Chỉ in các lệnh quan trọng liên quan đến lỗi chúng ta đang tìm
                        if op in ['CALL', 'SSTORE', 'SLOAD', 'JUMPI', 'STOP', 'RETURN']:
                            print(f"  PC: {step.get('pc'):<5} | OP: {op:<10} | Stack (Top is End): {step.get('stack')}")
                            found_critical = True
                    
                    if not found_critical:
                        print("  (No critical opcodes found in this trace)")
                    print(f"{YELLOW}[DEBUG] >>> END TRACE <<<{RESET}\n")
                # --- [DEBUG END] ---
                # Detect Vulnerabilities
                if self.detector:
                    trace = execution_result.get('trace', [])
                    if trace:
                        tx_info = {
                            'hash': execution_result.get('tx_hash', '0x'),
                            'from': seed.msg_sender, 'to': getattr(self.evm_executor, 'contract_address', ''),
                            'value': seed.msg_value, 'input': seed.calldata.hex()
                        }
                        if execution_result['success']:
                            self.detector.update_balance(tx_info['to'], execution_result['state'].get('contract_balance', 0))

                        reports = self.detector.detect(trace, tx_info)
                        for r in reports:
                            key = f"{r.vuln_type}_{r.description}"
                            if key not in self.found_vulnerabilities:
                                self.found_vulnerabilities.add(key)
                                print(RED + f"\n[!!!] VULNERABILITY FOUND (Seed {i}):" + RESET)
                                print(RED + f"      Type: {r.vuln_type.name}" + RESET)
                                print(RED + f"      Desc: {r.description}" + RESET)
                
                if i < 3 or execution_result['success'] or seed.fitness > 1.0: 
                    status_color = GREEN if execution_result['success'] else YELLOW
                    status_text = "KEEP" if execution_result['success'] else "REVERT"
                    print(f"  Seed {i}: Fit={seed.fitness:.4f} | {status_color}{status_text}{RESET}")

            best_fitness_overall = max(best_fitness_overall, current_gen_best_fitness)
            print(f"  > Stats: BestFit={best_fitness_overall:.2f} | Cov={self.coverage_percentage:.1f}% | Vulns={len(self.found_vulnerabilities)}")

            # 2. SELECTION
            valid_seeds = [s for s in self.seed_pool if math.isfinite(s.fitness)]
            if not valid_seeds: valid_seeds = self.seed_pool
            min_fit = min(s.fitness for s in valid_seeds)
            weights = [s.fitness - min_fit + 0.01 for s in valid_seeds]
            
            try: parents = random.choices(valid_seeds, weights=weights, k=num_seeds)
            except: parents = random.choices(valid_seeds, k=num_seeds)

            # 3. EVOLUTION
            next_gen = []
            elite_count = max(1, int(num_seeds * 0.1))
            sorted_pool = sorted(valid_seeds, key=lambda x: x.fitness, reverse=True)
            next_gen.extend(sorted_pool[:elite_count]) 

            while len(next_gen) < num_seeds:
                p1 = random.choice(parents)
                p2 = random.choice(parents)
                child = self._crossover(p1, p2)
                child = child.mutate(self.mutation_pool)
                next_gen.append(child)
            
            self.seed_pool = next_gen[:num_seeds]

        # --- FINAL REPORT ---
        print(f"\n" + "="*60)
        print(f"[+] FUZZING COMPLETED")
        print(f"="*60)
        
        print(f"    Total Vulnerabilities: {len(self.found_vulnerabilities)}")
        if self.found_vulnerabilities:
            for v in self.found_vulnerabilities:
                print(RED + f"      - {v}" + RESET)
        else:
            print(GREEN + "      No vulnerabilities found." + RESET)

        print(GREEN + f"    Best Fitness:          {best_fitness_overall:.4f}" + RESET)
        print(GREEN + f"    Branch Coverage:       {self.coverage_percentage:.2f}% ({len(self.covered_branches)}/{len(self.total_branches)})" + RESET)
        print(GREEN + f"    Code Coverage:         {self.instruction_coverage_pct:.2f}%" + RESET)
        print(f"="*60 + "\n")
        
        return sorted(self.seed_pool, key=lambda s: s.fitness, reverse=True)[:10]