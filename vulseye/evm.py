import logging
from typing import List, Dict, Any
import sys
import copy
import inspect

# Try to import dependencies
try:
    from web3 import Web3, EthereumTesterProvider
    from eth_tester import EthereumTester, PyEVMBackend
    
    WEB3_AVAILABLE = True
except ImportError as e:
    WEB3_AVAILABLE = False
    print(f"⚠️  Web3/eth-tester error: {e}")

# Biến toàn cục để lưu trace
GLOBAL_TRACE_BUFFER = []
IS_TRACING_ACTIVE = False
IS_PATCHED_SUCCESSFULLY = False

# Bảng ánh xạ thủ công các Opcode quan trọng
CRITICAL_OPCODES = {
    0x54: 'SLOAD', 0x55: 'SSTORE', 0xF0: 'CREATE', 0xF1: 'CALL',
    0xF2: 'CALLCODE', 0xF4: 'DELEGATECALL', 0xF5: 'CREATE2',
    0xFA: 'STATICCALL', 0xFF: 'SELFDESTRUCT', 0x00: 'STOP',
    0xFD: 'REVERT', 0x30: 'ADDRESS', 0x31: 'BALANCE',
    0x32: 'ORIGIN', 0x33: 'CALLER', 0x34: 'CALLVALUE',
}

class SimpleEVMExecutor:
    def __init__(self):
        if not WEB3_AVAILABLE:
            raise Exception("Missing dependencies! pip install web3 eth-tester py-evm")
        
        self.backend = PyEVMBackend()
        self.eth_tester = EthereumTester(backend=self.backend)
        self.w3 = Web3(EthereumTesterProvider(self.eth_tester))
        
        self.accounts = list(self.w3.eth.accounts)
        self.default_account = self.accounts[0]
        self.contract = None
        self.contract_address = None
        
        print(f"[+] EVM Initialized. Ready for Robust Proxy Patching.")

    def _jit_patch_active_vm(self):
        global IS_PATCHED_SUCCESSFULLY
        if IS_PATCHED_SUCCESSFULLY: return

        print("[*] Installing Robust Proxy Hooks...")
        try:
            chain = getattr(self.backend, 'chain', None) or getattr(self.backend, '_chain', None)
            if not chain:
                print("[!] ❌ Critical: Could not access Chain object.")
                return

            vm = chain.get_vm()
            StateClass = vm.get_state_class()
            ComputationClass = StateClass.computation_class
            self._replace_opcode_table(ComputationClass)
            IS_PATCHED_SUCCESSFULLY = True
        except Exception as e:
            print(f"[!] ❌ Patch Failed: {e}")

    def _replace_opcode_table(self, CompClass):
        if not hasattr(CompClass, 'opcodes'): return

        original_opcodes = CompClass.opcodes
        new_opcodes = {}
        patched_count = 0

        # --- HÀM GHI LOG TRACE (ĐÃ NÂNG CẤP AN TOÀN) ---
        def record_trace(computation, op_name):
            if not IS_TRACING_ACTIVE: return
            
            pc = -1
            safe_stack = []
            
            try:
                # 1. Lấy PC an toàn
                try:
                    if hasattr(computation.code, 'pc'): pc = computation.code.pc
                    elif hasattr(computation.code, 'program_counter'): pc = computation.code.program_counter
                    pc = max(0, pc - 1)
                except: pc = 0

                # 2. Lấy Stack siêu an toàn (Chống crash)
                raw_stack = []
                try:
                    if hasattr(computation, '_stack'): raw_stack = computation._stack.values
                    elif hasattr(computation, 'stack'): raw_stack = computation.stack.values
                except: 
                    safe_stack = ["<STACK_ACCESS_ERR>"]

                # Xử lý từng item trong stack
                for item in raw_stack:
                    try:
                        if isinstance(item, int): safe_stack.append(hex(item))
                        elif isinstance(item, bytes): safe_stack.append('0x' + item.hex())
                        else: safe_stack.append(str(item))
                    except:
                        safe_stack.append("?") # Item lỗi thì để dấu ?

                step = {
                    "pc": pc,
                    "op": op_name,
                    "stack": safe_stack,
                    "gas": 0, # Placeholder để tránh lỗi truy cập gas
                    "depth": 0
                }
                
                # Lấy Gas và Depth (Try/Except riêng)
                try: step["gas"] = computation.get_gas_remaining()
                except: pass
                
                try: step["depth"] = computation.msg.depth
                except: pass

                GLOBAL_TRACE_BUFFER.append(step)

            except Exception as e:
                # [QUAN TRỌNG] In lỗi ra màn hình để debug
                print(f"⚠️ [TRACE ERROR] Failed to log {op_name} at PC {pc}: {e}")
                # Vẫn cố gắng lưu opcode dù thiếu thông tin
                GLOBAL_TRACE_BUFFER.append({"pc": pc, "op": op_name, "stack": [], "error": str(e)})

        # Duyệt và bọc hàm
        for op_val, original_handler in original_opcodes.items():
            op_name = CRITICAL_OPCODES.get(op_val)
            if not op_name:
                if hasattr(original_handler, 'mnemonic'): op_name = original_handler.mnemonic
                elif hasattr(original_handler, '__name__'): op_name = original_handler.__name__
                else: op_name = f"OP_{hex(op_val)}"

            def make_proxy(handler, name):
                def proxy_wrapper(computation):
                    record_trace(computation, name)
                    return handler(computation)
                return proxy_wrapper

            new_opcodes[op_val] = make_proxy(original_handler, op_name)
            patched_count += 1

        CompClass.opcodes = new_opcodes
        print(f"[+] ✅ Robust Patch: Replaced {patched_count} opcodes")

    def deploy_contract(self, bytecode: str, abi: List, deployer: str = None, constructor_args: List = None) -> str:
        if not deployer: deployer = self.default_account
        if not constructor_args: constructor_args = []
        try:
            GLOBAL_TRACE_BUFFER.clear() 
            self._jit_patch_active_vm()
            contract = self.w3.eth.contract(abi=abi, bytecode=bytecode)
            tx_hash = contract.constructor(*constructor_args).transact({'from': deployer, 'gas': 8000000})
            tx_receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
            self.contract_address = tx_receipt.contractAddress
            self.contract = self.w3.eth.contract(address=self.contract_address, abi=abi)
            print(f"[+] Contract deployed at: {self.contract_address}")
            return self.contract_address
        except Exception as e:
            print(f"[!] Deploy failed: {e}")
            return None

    def send_transaction(self, function_name: str = None, args: List = None,
                        sender: str = None, value: int = 0,
                        gas: int = 3000000, data: bytes = None):
        self._jit_patch_active_vm()
        if not self.contract: return {'success': False, 'error': 'No contract'}
        if not sender: sender = self.default_account
        if args is None: args = []

        global GLOBAL_TRACE_BUFFER, IS_TRACING_ACTIVE
        GLOBAL_TRACE_BUFFER.clear()
        IS_TRACING_ACTIVE = True 
        
        try:
            tx_hash = None
            if data is not None:
                tx_hash = self.w3.eth.send_transaction({
                    'to': self.contract_address, 'from': sender,
                    'value': value, 'gas': gas, 'data': data 
                })
            elif function_name:
                func = self.contract.functions[function_name]
                tx_hash = func(*args).transact({
                    'from': sender, 'value': value, 'gas': gas
                })
            else:
                tx_hash = self.w3.eth.send_transaction({
                    'to': self.contract_address, 'from': sender,
                    'value': value, 'gas': gas, 'data': b''
                })
            
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
            final_trace = list(GLOBAL_TRACE_BUFFER)

            return {
                'success': receipt.status == 1,
                'tx_hash': tx_hash.hex(),
                'gas_used': receipt.gasUsed,
                'logs': [dict(l) for l in receipt.logs],
                'trace': final_trace
            }
        except Exception as e:
            return {'success': False, 'error': str(e), 'trace': list(GLOBAL_TRACE_BUFFER)}
        finally:
            IS_TRACING_ACTIVE = False
            
    def get_balance(self, address: str) -> int:
        return self.w3.eth.get_balance(address)
    
    def get_storage(self, slot: int) -> str:
        return self.w3.eth.get_storage_at(self.contract_address, slot).hex()
    
    def snapshot(self): return self.eth_tester.take_snapshot()
    def revert(self, snapshot_id): return self.eth_tester.revert_to_snapshot(snapshot_id)