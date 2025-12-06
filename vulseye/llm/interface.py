import ollama
from typing import List, Dict, Optional

class LLMInterface:
    """
    Interface for interacting with local Ollama instance.
    """
    def __init__(self, model_name: str = "llama3:8b-instruct-q8_0"):
        self.model_name = model_name
        print(f"[*] LLM Interface initialized with model: {self.model_name}")
        try:
            ollama.list()
            print("    [+] Connection to Ollama successful.")
        except Exception:
            print(f"    [!] WARNING: Could not connect to Ollama at startup. Make sure it is running!")

    def chat_completion(self, messages: List[Dict], temperature: float = 0.7) -> Optional[str]:
        """
        Send a chat completion request to Ollama with retry logic.
        """
        max_retries = 3
        import time
        
        for attempt in range(max_retries):
            try:
                response = ollama.chat(
                    model=self.model_name,
                    messages=messages,
                    options={
                        'temperature': temperature
                    }
                )
                return response['message']['content']
            except Exception as e:
                if attempt < max_retries - 1:
                    print(f"    [!] Ollama connection failed (Attempt {attempt+1}/{max_retries}): {e}. Retrying in 2s...")
                    time.sleep(2)
                else:
                    print(f"[!] Ollama Error after {max_retries} attempts: {e}")
                    return None

    def generate_oracle(self, contract_code: str, guidance: str) -> str:
        """
        Generate a CustomOracle Python class for the given contract.
        """
        system_prompt = """You are an expert Smart Contract Security Auditor and Python Developer.
Your task is to write a Python class named `CustomOracle` that inherits from `BaseOracle`.
This oracle will be used to fuzz test a specific smart contract.

### API Requirement
You must implement the `check_invariants(self, trace, transaction)` method.
The method should return a list of `RuntimeReport` objects if any vulnerabilities are found.

### Data Structures
1. `trace`: A list of dictionaries, where each dictionary represents an execution step.
   - `pc` (int): Program counter.
   - `op` (str): Opcode name (e.g., 'CALL', 'SSTORE', 'SLOAD', 'SHA3').
   - `stack` (list): The EVM stack *before* execution. Top of stack is last element.
     - Example: `stack[-1]` is the top item.
     - Values are hex strings or integers. Use `int(val, 16)` if hex string.

2. `transaction`: A dictionary containing transaction info.
   - `from` (str): Sender address.
   - `to` (str): Contract address.
   - `value` (int): Wei value sent.
   - `input` (str): Hex string of input data.

### Common Patterns
- **Check Opcode**: `if step['op'] == 'SSTORE': ...`
- **Check Stack**: `slot = int(step['stack'][-1], 16)` (for SSTORE/SLOAD)
- **Check External Call**: `if step['op'] == 'CALL': ...`

### Output Format
Output ONLY the Python code for the class. Do not include markdown formatting or explanations.
"""
        
        user_prompt = f"""
Contract Code:
{contract_code}

Guidance (Lessons from Reasoning Bank):
{guidance}

Instruction:
Write the `CustomOracle` class. 
- Import `BaseOracle` from `vulseye.oracles.base`.
- Import `RuntimeReport`, `VulnType`, `Severity` from `vulseye.models`.
- Implement `check_invariants(self, trace, transaction)`.
- **CRITICAL**: Use `step['op']` (NOT 'opcode') and `step['stack']`.
"""
        
        messages = [
            {'role': 'system', 'content': system_prompt},
            {'role': 'user', 'content': user_prompt}
        ]
        
        return self.chat_completion(messages, temperature=0.2)

    def summarize_contract(self, contract_code: str) -> str:
        """
        Summarize the contract logic for vector embedding query.
        """
        prompt = f"Summarize the key business logic and features of this smart contract in 2-3 sentences. Focus on asset handling, state changes, and external interactions.\n\n{contract_code[:2000]}..." # Truncate to avoid context limit if needed
        
        messages = [{'role': 'user', 'content': prompt}]
        return self.chat_completion(messages, temperature=0.3)

    def generate_lesson(self, vulnerability_report: str, contract_code: str) -> str:
        """
        Synthesize a general security lesson from a specific vulnerability finding.
        """
        prompt = f"""
You are a Senior Security Researcher.
We found a vulnerability in the following smart contract:

Contract Code (Snippet):
{contract_code[:1500]}...

Vulnerability Report:
{vulnerability_report}

Instruction:
Synthesize a SINGLE, concise, and generalizable security lesson (heuristic) from this finding.
The lesson should be applicable to other smart contracts.
Format: "When [context], ensure [check/action] to prevent [risk]."
Do not mention the specific contract name or variable names unless they are standard (e.g., msg.sender, tx.origin).
Only output the lesson string.
"""
        messages = [{'role': 'user', 'content': prompt}]
        return self.chat_completion(messages, temperature=0.4)
