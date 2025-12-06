import os
import json
import solcx
import solcx.install 
import re 
from pathlib import Path
from typing import List, Dict, Set, Tuple, Optional, Any

from .compiler import compile_contract_for_evm, setup_solc_version
from .evm import SimpleEVMExecutor, WEB3_AVAILABLE
from .models import CodeTarget, StateTarget, Severity, FuzzingSeed
from .analysis.code_identifier import CodeTargetIdentifier, SLITHER_AVAILABLE
from .analysis.state_identifier import StateTargetIdentifier, Z3_AVAILABLE
from .fuzzer import DirectedFuzzer

if SLITHER_AVAILABLE:
    from slither.slither import Slither
    from slither.core.declarations import Function
    from slither.core.cfg.node import Node

class VulseyeAnalyzer:
    """Main Vulseye analyzer orchestrating all components"""
    
    def __init__(self, contract_path: str):
        self.contract_path = contract_path
        self.slither: Optional['Slither'] = None
        self.code_targets: List[CodeTarget] = []
        self.state_targets: List[StateTarget] = []
        self.z3_solutions: List[Tuple[CodeTarget, Dict]] = [] 
        self.fuzzing_results: Dict = {}
        self.compiled_abi: Optional[List[Dict]] = None
        self.compiled_bytecode: Optional[str] = None

    def analyze(self) -> Dict:
        print("="*70)
        print("VULSEYE - Stateful Directed Graybox Fuzzer")
        print("="*70)
        print(f"\n[*] Analyzing contract: {self.contract_path}")
        
        print("\n[0] Setting up Solidity compiler version...")
        solc_version_used = None
        solc_executable_path = None
        try:
            solc_version_used = setup_solc_version(self.contract_path)
            solc_executable_path = solcx.install.get_executable(solc_version_used) 
            print(f"    [+] Active solc version set to: {solc_version_used}")
        except Exception as e:
            print(f"    [!] Failed to set solc version: {e}")
        
        if SLITHER_AVAILABLE:
            try:
                print("\n[1] Loading contract with Slither...")
                clean_contract_path = str(Path(self.contract_path).resolve()).replace("\\", "/")
                clean_remap = "@openzeppelin=node_modules/@openzeppelin" 

                slither_kwargs = { "solc_remaps": [ clean_remap ] }
                if solc_executable_path:
                    slither_kwargs["solc"] = str(solc_executable_path)

                self.slither = Slither(clean_contract_path, **slither_kwargs)
                print(f"    [+] Found {len(self.slither.contracts)} contract(s)")

                try:
                    print("    [*] Extracting ABI/Bytecode from Slither's compilation result...")
                    compilation_unit = self.slither.crytic_compile.compilation_units[0]
                    main_contract_name_by_file = Path(clean_contract_path).stem
                    main_contract_name = None
                    if main_contract_name_by_file in compilation_unit.contracts_names:
                        main_contract_name = main_contract_name_by_file
                    else:
                        main_contract_name = compilation_unit.contracts_names[-1]

                    self.compiled_abi = compilation_unit.abi(main_contract_name)
                    self.compiled_bytecode = compilation_unit.runtime_bytecode(main_contract_name)
                    if not self.compiled_bytecode:
                        self.compiled_bytecode = compilation_unit.bytecode(main_contract_name)
                    if self.compiled_bytecode and not self.compiled_bytecode.startswith('0x'):
                        self.compiled_bytecode = '0x' + self.compiled_bytecode
                        
                    print("    [+] ✅ Successfully extracted ABI and Bytecode from Slither.")
                except Exception as e:
                    print(f"    [!] Warning: Failed to extract artifacts from Slither: {e}")

            except Exception as e:
                print(f"    [!] Error loading contract: {e}")
                return self._generate_report()
        else:
            print("\n[!] Slither not available - using basic analysis")
        
        print("\n[2] Identifying Code Targets (Pattern Matching)...")
        identifier = CodeTargetIdentifier()
        if self.slither:
            self.code_targets = identifier.identify_from_slither(self.slither)
        print(f"    [+] Found {len(self.code_targets)} code target(s)")
        
        print("\n[3] Identifying State Targets (Backward Analysis)...")
        state_identifier = StateTargetIdentifier(self.slither)
        
        for code_target in self.code_targets:
            state_target = state_identifier.identify(code_target)
            self.state_targets.append(state_target)
            
            if Z3_AVAILABLE:
                solution = state_identifier.solve_constraints(state_target)
                if solution:
                    print(f"    [+] Found satisfying state: {solution}")
                    self.z3_solutions.append((code_target, solution))
        
        print(f"    [+] Identified {len(self.state_targets)} state target(s)")
        
        report = self._generate_report()
        print("\n" + "="*70)
        print("ANALYSIS COMPLETE")
        print("="*70)
        return report
    
    def _extract_contract_abi(self) -> List[Dict]:
        if not self.slither or not self.slither.contracts: return []
        abi = []
        contract = self.slither.contracts[0]
        for function in contract.functions_declared:
            if function.is_constructor or function.visibility in ['private', 'internal']: continue
            func_abi = {
                'name': function.name,
                'type': 'function',
                'inputs': [{'name': p.name, 'type': str(p.type)} for p in function.parameters],
                'outputs': [{'name': r.name if r.name else '', 'type': str(r.type)} for r in function.returns],
                'stateMutability': function.state_mutability if hasattr(function, 'state_mutability') else 'nonpayable',
                'payable': function.payable
            }
            abi.append(func_abi)
        return abi

    def _extract_cfg_edges(self) -> Set[Tuple[Any, Any]]:
        edges: Set[Tuple[Any, Any]] = set()
        if not SLITHER_AVAILABLE or not self.slither: return edges
        for contract in self.slither.contracts:
            for function in getattr(contract, 'functions', []):
                nodes = getattr(function, 'nodes', [])
                for node in nodes:
                    from_pc = self._node_identifier(function, node)
                    for successor in getattr(node, 'sons', []):
                        to_pc = self._node_identifier(function, successor)
                        edges.add((from_pc, to_pc))
        return edges

    @staticmethod
    def _node_identifier(function: 'Function', node: 'Node') -> str:
        contract_name = getattr(getattr(function, 'contract', None), 'name', '')
        func_name = getattr(function, 'canonical_name', getattr(function, 'name', 'anonymous'))
        node_id = getattr(node, 'node_id', hash(node))
        return f"{contract_name}.{func_name}:{node_id}"
        
    def _generate_report(self) -> Dict:
        return {
            "contract": self.contract_path,
            "summary": {
                "total_vulnerabilities": len(self.code_targets),
                "critical": sum(1 for t in self.code_targets if t.severity == Severity.CRITICAL),
            },
            "code_targets": [t.to_dict() for t in self.code_targets],
            "state_targets": [t.to_dict() for t in self.state_targets],
            "fuzzing_results": self.fuzzing_results,
        }
    
    # def _get_vuln_breakdown(self) -> Dict[str, int]:
    #     breakdown = {}
    #     for target in self.code_targets:
    #         vuln_type = target.vuln_type.value
    #         breakdown[vuln_type] = breakdown.get(vuln_type, 0) + 1
    #     return breakdown

from .llm.interface import LLMInterface
from .llm.reasoning_bank import ReasoningBank
from .llm.generator import OracleGenerator
from .llm.selector import OracleSelector
import importlib.util
import sys

class VulseyeWithEVM(VulseyeAnalyzer):
    
    def __init__(self, contract_path: str, use_evm: bool = True):
        super().__init__(contract_path)
        self.use_evm = use_evm and WEB3_AVAILABLE
        self.evm_executor = None
        if self.use_evm:
            self._setup_evm()
            
        # [NEW] Initialize LLM Components
        try:
            self.llm_interface = LLMInterface()
            self.reasoning_bank = ReasoningBank()
            self.oracle_generator = OracleGenerator(self.llm_interface, self.reasoning_bank)
            self.oracle_selector = OracleSelector()
            print("[+] Dynamic Oracle System Initialized")
        except Exception as e:
            print(f"[!] Failed to init Dynamic Oracle System: {e}")
            self.oracle_generator = None

    def _extract_cfg_edges(self) -> Set[Tuple[Any, Any]]:
        runtime_edges = self._extract_runtime_cfg_edges()
        if runtime_edges: return runtime_edges[0] if isinstance(runtime_edges, tuple) else runtime_edges
        return super()._extract_cfg_edges()

    def _extract_runtime_cfg_edges(self) -> Tuple[Set[Tuple[int, int]], Set[int]]:
        if not self.evm_executor or not getattr(self.evm_executor, 'contract_address', None):
            return set(), set()
        try:
            code_bytes = bytes(self.evm_executor.w3.eth.get_code(self.evm_executor.contract_address))
        except Exception:
            return set(), set()

        length = len(code_bytes)
        if length == 0: return set(), set()

        edges: Set[Tuple[int, int]] = set()
        valid_pcs: Set[int] = set()
        terminating_opcodes = {0x00, 0xf3, 0xfd, 0xfe, 0xff, 0x56}
        jump_opcodes = {0x56, 0x57}
        jumpdest_op = 0x5B
        jumpdests: Set[int] = set()
        
        scan_pc = 0
        while scan_pc < length:
            op = code_bytes[scan_pc]
            size = 1
            if 0x60 <= op <= 0x7F: size += op - 0x5F
            if op == jumpdest_op: jumpdests.add(scan_pc)
            scan_pc += size

        pc = 0
        pending_push_value: Optional[int] = None

        while pc < length:
            opcode = code_bytes[pc]
            valid_pcs.add(pc)
            size = 1
            if opcode == 0xfe and pc > length - 60: break
            if 0x60 <= opcode <= 0x7F:
                push_len = opcode - 0x5F
                data_start = pc + 1
                data_end = min(length, data_start + push_len)
                push_bytes = code_bytes[data_start:data_end]
                pending_push_value = int.from_bytes(push_bytes, byteorder='big', signed=False) if push_bytes else 0
                size += push_len
            else:
                if opcode in jump_opcodes and pending_push_value is not None:
                    if pending_push_value < length and pending_push_value in jumpdests:
                        edges.add((pc, pending_push_value))
                pending_push_value = None
            next_pc = pc + size
            if opcode not in terminating_opcodes and next_pc < length:
                edges.add((pc, next_pc))
            pc = next_pc
        return edges, valid_pcs
    
    def _setup_evm(self):
        print("\n[*] Setting up EVM environment...")
        try:
            self.evm_executor = SimpleEVMExecutor()
            print("[+] EVM ready for testing")
        except Exception as e:
            print(f"[!] EVM setup failed: {e}")
            self.use_evm = False
            
    def _load_dynamic_oracle(self, oracle_code: str):
        """Hot-load the generated oracle class"""
        try:
            # Create a temporary module
            module_name = "dynamic_oracle_module"
            spec = importlib.util.spec_from_loader(module_name, loader=None)
            module = importlib.util.module_from_spec(spec)
            
            # Execute the code in the module's context
            exec(oracle_code, module.__dict__)
            
            # Instantiate the class
            if hasattr(module, 'CustomOracle'):
                return module.CustomOracle()
            else:
                print("[!] CustomOracle class not found in generated code.")
                return None
        except Exception as e:
            print(f"[!] Failed to load Dynamic Oracle: {e}")
            # Print code for debugging
            # print(oracle_code)
            return None
    
    def analyze(self) -> Dict:
        print("\n" + "="*60)
        print("PHASE 1: Static Analysis")
        print("="*60)
        result = super().analyze()
        
        if not self.use_evm or not self.evm_executor:
            print("\n[!] Running in SIMULATION mode (no real EVM)")
            return result
        
        print("\n" + "="*60)
        print("PHASE 2: EVM Deployment & Testing")
        print("="*60)
        
        try:
            self._deploy_to_evm()
            result['evm_deployed'] = True
            result['contract_address'] = self.evm_executor.contract_address
            evm_results = self._test_on_evm(result)
            result['evm_tests'] = evm_results
        except Exception as e:
            print(f"\n[!] EVM testing error: {e}")
            result['evm_deployed'] = False
            result['evm_error'] = str(e)
            
        if self.code_targets and self.state_targets:
            
            # [NEW] Dynamic Oracle Generation
            custom_oracle = None
            if self.oracle_generator:
                print("\n[3.5] Generating Dynamic Oracle...")
                try:
                    # Read contract source
                    with open(self.contract_path, 'r', encoding='utf-8') as f:
                        source_code = f.read()
                    
                    # Generate candidates
                    candidates = self.oracle_generator.generate(source_code, n_candidates=3)
                    
                    # Select best
                    best_code, confidence = self.oracle_selector.select_best_oracle(candidates)
                    
                    if best_code:
                        print(f"    [+] Best Oracle Selected (Confidence: {confidence:.2f})")
                        custom_oracle = self._load_dynamic_oracle(best_code)
                        if custom_oracle:
                            print("    [+] Dynamic Oracle Hot-Loaded successfully!")
                    else:
                        print("    [!] Failed to generate valid oracle.")
                        
                except Exception as e:
                    print(f"    [!] Error during Oracle Generation: {e}")

            print("\n[4] Running Directed Fuzzing...")
            contract_abi = self._extract_contract_abi()
            cfg_edges, total_pcs = self._extract_runtime_cfg_edges()
            print(f"    [+] Loaded {len(cfg_edges)} Branches and {len(total_pcs)} Instructions")
            
            fuzzer = DirectedFuzzer(
                self.code_targets, 
                self.state_targets, 
                contract_abi, 
                cfg_edges=cfg_edges,
                total_instructions=total_pcs,
                evm_executor=self.evm_executor,
                custom_oracle=custom_oracle # [NEW] Pass Oracle
            )
            
            NUM_SEEDS = 10
            NUM_GENERATIONS = 10
            fuzzer.initialize_seeds(num_seeds=NUM_SEEDS)
            
            # [FIX] LOGIC CROSS-POLLINATION (Rải thảm giá trị)
            print(f"    [*] 💉 Injecting Smart Seeds (Cross-Pollination Mode)...")
            
            all_interesting_values = set()
            for target in self.state_targets:
                for constraint in target.constraints:
                    matches = re.findall(r'\b(\d+)\b', str(constraint))
                    for m in matches:
                        val = int(m)
                        if val > 1 and val < 2**256:
                            all_interesting_values.add(val)
            
            if all_interesting_values:
                print(f"      Found interesting values: {list(all_interesting_values)}")
                payable_funcs = []
                
                # Tìm các hàm có thể nạp tiền
                for func in contract_abi:
                    is_payable = func.get('payable') is True or func.get('stateMutability') == 'payable'
                    if is_payable:
                        payable_funcs.append(func)
                
                # Tìm các hàm mục tiêu (để gọi ngay sau khi nạp)
                target_funcs_abi = []
                target_names = set(t.function_name for t in self.code_targets)
                for func in contract_abi:
                    if func.get('name') in target_names:
                        target_funcs_abi.append(func)

                if payable_funcs:
                    print(f"      Targeting {len(payable_funcs)} payable functions: {[f['name'] for f in payable_funcs]}")
                    
                    count_injected = 0
                    for val in all_interesting_values:
                        for p_func in payable_funcs:
                            # 1. Seed nạp tiền
                            seed_deposit = fuzzer._create_seed_from_function(p_func, seed_type='boundary')
                            seed_deposit.msg_value = val
                            
                            # [CHIẾN THUẬT QUAN TRỌNG] Chèn vào ĐẦU danh sách để chạy ngay
                            fuzzer.seed_pool.insert(0, seed_deposit) 
                            count_injected += 1
                            
                    print(f"      [+] Injected {count_injected} smart seeds at the FRONT.")
            best_seeds, best_fitness_val = fuzzer.evolve(generations=NUM_GENERATIONS)
            actually_covered = len(fuzzer.covered_branches.intersection(fuzzer.total_branches))
            total_br = len(fuzzer.total_branches)
            cov_pct = (actually_covered / total_br * 100.0) if total_br > 0 else 0.0
            # [FIX] Lấy thêm thông tin Code Coverage (Instruction Coverage)
            actually_covered_inst = len(fuzzer.covered_instructions.intersection(fuzzer.total_instructions))
            total_inst = len(fuzzer.total_instructions)
            
            self.fuzzing_results = {
                'total_seeds': NUM_SEEDS,
                'generations': NUM_GENERATIONS,
                'best_fitness': best_fitness_val, # (Biến bạn đã fix ở bước trước)
                
                # Branch Coverage Info
                'total_branches': total_br,
                'covered_branches': actually_covered,
                'branch_coverage_percentage': cov_pct, # Tôi đổi tên key cho rõ ràng hơn (option)
                
                # [NEW] Code Coverage Info (Thêm mới)
                'total_instructions': total_inst,
                'covered_instructions': actually_covered_inst,
                'code_coverage_percentage': fuzzer.instruction_coverage_pct,
                
                'found_vulnerabilities': list(fuzzer.found_vulnerabilities)
            }
            result['fuzzing_results'] = self.fuzzing_results
            
            # [NEW] Learning Loop: Save lessons to Reasoning Bank
            if self.fuzzing_results['found_vulnerabilities']:
                self._learn_from_findings(self.fuzzing_results['found_vulnerabilities'])
                
        return result

    def _learn_from_findings(self, vulnerabilities: List[Any]):
        """
        Synthesize and save lessons from found vulnerabilities.
        """
        if not self.llm_interface or not self.reasoning_bank:
            return

        print("\n[5] Learning from Findings (Reasoning Bank Update)...")
        
        # Read contract source once
        try:
            with open(self.contract_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
        except:
            source_code = ""

        # Deduplicate findings by type
        seen_types = set()
        for vuln in vulnerabilities:
            # Handle both object, dict, and string representations
            if isinstance(vuln, str):
                parts = vuln.split('_', 1)
                v_type = parts[0]
                desc = parts[1] if len(parts) > 1 else "Unknown vulnerability"
            elif isinstance(vuln, dict):
                v_type = vuln.get('vuln_type', 'Unknown')
                desc = vuln.get('description', '')
            else:
                # Fallback for objects
                try:
                    v_type = vuln.vuln_type.name if hasattr(vuln.vuln_type, 'name') else str(vuln.vuln_type)
                    desc = vuln.description
                except AttributeError:
                    # Last resort if it's a string that slipped through or weird object
                    v_type = str(vuln)
                    desc = "Unknown"

            if v_type in seen_types:
                continue
            seen_types.add(v_type)

            print(f"    -> Synthesizing lesson for {v_type}...")
            report_text = f"Type: {v_type}\nDescription: {desc}"
            
            try:
                lesson = self.llm_interface.generate_lesson(report_text, source_code)
                if lesson:
                    clean_lesson = lesson.strip().strip('"')
                    self.reasoning_bank.add_lesson(clean_lesson, source=f"learned_from_{v_type}")
            except Exception as e:
                print(f"    [!] Failed to learn lesson: {e}")

    
    def _deploy_to_evm(self):
        print("\n[*] Deploying contract to EVM...")
        bytecode = self.compiled_bytecode
        abi = self.compiled_abi
        
        if not (bytecode and abi):
            print("[!] No bytecode/ABI from Slither. Attempting direct compilation...")
            try:
                try:
                    compiled_data = compile_contract_for_evm(self.contract_path)
                    bytecode = compiled_data['bytecode']
                    abi = compiled_data['abi']
                except Exception as e_adv:
                    print(f"    [!] Standard compile failed ({e_adv}). Trying Simple Fallback...")
                    compiled = solcx.compile_files(
                        [self.contract_path],
                        output_values=["abi", "bin-runtime", "bin"],
                        solc_version=setup_solc_version(self.contract_path)
                    )
                    contract_key = next(iter(compiled))
                    bytecode = compiled[contract_key]['bin']
                    abi = compiled[contract_key]['abi']
                    print("    [+] Simple Fallback Compile Successful!")
                    
            except Exception as e_final:
                raise Exception(f"All compilation attempts failed: {e_final}")
        
        if not bytecode:
            raise Exception("Bytecode is empty after compilation.")

        constructor_args = []
        try:
            constructor_abi = next((item for item in abi if item.get('type') == 'constructor'), None)
            if constructor_abi and constructor_abi.get('inputs'):
                for inp in constructor_abi.get('inputs', []):
                    ptype = inp.get('type', '')
                    if ptype == 'address': constructor_args.append(self.evm_executor.default_account)
                    elif ptype == 'bool': constructor_args.append(False)
                    elif ptype.startswith('uint') or ptype.startswith('int'): constructor_args.append(0)
                    elif ptype == 'string': constructor_args.append("")
                    elif ptype.startswith('bytes'): constructor_args.append(b"")
                    else: constructor_args.append(0)
        except: pass

        self.compiled_bytecode = bytecode
        self.compiled_abi = abi

        contract_address = self.evm_executor.deploy_contract(bytecode, abi, constructor_args=constructor_args)
        if not contract_address: raise Exception("Deployment returned None")
        print(f"[+] ✅ Contract deployed at: {contract_address}")
    
    def _test_on_evm(self, analysis_result: Dict) -> List[Dict]:
        print("\n[*] Running EVM tests (with Chaining)...")
        test_results = []
        code_targets = analysis_result.get('code_targets', [])
        state_targets = analysis_result.get('state_targets', [])
        
        for target in code_targets:
            if isinstance(target, dict):
                func_name = target.get('function', 'unknown')
                vuln_type = target.get('vulnerability_type', 'unknown')
                target_pc = target.get('pc')
            else:
                func_name = target.function_name
                vuln_type = target.vuln_type.value
                target_pc = target.pc
            
            print(f"\n  Testing: {func_name} ({vuln_type})")
            snapshot = self.evm_executor.snapshot()
            try:
                setup_value = 0
                for st in state_targets:
                    st_pc = st.get('code_target_pc') if isinstance(st, dict) else st.code_target_pc
                    if str(st_pc) == str(target_pc):
                        constraints = st.get('state_constraints', []) if isinstance(st, dict) else st.state_constraints
                        for cons in constraints:
                            match = re.search(r'==\s*(\d+)', str(cons))
                            if match:
                                setup_value = int(match.group(1))
                                break
                
                if setup_value > 0:
                    print(f"    [+] Setup required: Need Value {setup_value}")
                    contract_abi = getattr(self.evm_executor.contract, 'abi', [])
                    deposit_func = None
                    for item in contract_abi:
                        if item.get('type') == 'function' and item.get('name') != func_name:
                            is_payable = item.get('payable') is True or item.get('stateMutability') == 'payable'
                            if is_payable:
                                deposit_func = item.get('name')
                                break
                    if deposit_func:
                        print(f"    [*] 🔗 Chaining TX: Calling '{deposit_func}' with value {setup_value}...")
                        self.evm_executor.send_transaction(deposit_func, args=[], sender=self.evm_executor.default_account, value=setup_value)
                        print("      -> ✅ Setup TX Success")
                    else:
                        print("    [!] No payable setup function found.")

                contract_abi = getattr(self.evm_executor.contract, 'abi', [])
                abi_entry = next((item for item in contract_abi if item.get('name') == func_name and item.get('type') == 'function'), None)
                send_args = []
                if abi_entry:
                    for inp in abi_entry.get('inputs', []):
                        typ = inp.get('type', '')
                        if typ == 'uint256[3]': send_args.append([0, 0, 0])
                        elif typ.endswith(']'): send_args.append([])
                        elif typ.startswith('uint') or typ.startswith('int'): send_args.append(0)
                        elif typ == 'address': send_args.append(self.evm_executor.default_account)
                        elif typ == 'bool': send_args.append(False)
                        elif typ == 'string': send_args.append("")
                        elif typ.startswith('bytes'): send_args.append(b"")
                        else: send_args.append(0)
                
                print(f"    [*] Execution Target: {func_name}({send_args})")
                result = self.evm_executor.send_transaction(func_name, args=send_args, sender=self.evm_executor.default_account)
                test_results.append({'function': func_name, 'vuln_type': vuln_type, 'success': result['success'], 'gas_used': result.get('gas_used', 0)})
                print(f"    Result: {'✅ SUCCESS' if result['success'] else '❌ FAILED'}")
            except Exception as e:
                print(f"    Error: {e}")
                test_results.append({'function': func_name, 'error': str(e)})
            self.evm_executor.revert(snapshot)
        return test_results