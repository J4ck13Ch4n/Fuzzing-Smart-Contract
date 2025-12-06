from .interface import LLMInterface
from .reasoning_bank import ReasoningBank
import re

class OracleGenerator:
    """
    Orchestrates the Guided Generation of Dynamic Oracles.
    """
    def __init__(self, llm: LLMInterface, reasoning_bank: ReasoningBank):
        self.llm = llm
        self.reasoning_bank = reasoning_bank

    def generate(self, contract_code: str, n_candidates: int = 3) -> list[str]:
        """
        Generate multiple candidate oracles for the given contract.
        
        Process:
        1. Summarize contract.
        2. Retrieve lessons.
        3. Generate candidates using LLM.
        """
        print("[*] Starting Guided Generation...")
        
        # 1. Analyze & Summarize
        print("    [1] Analyzing contract...")
        summary = self.llm.summarize_contract(contract_code)
        if not summary:
            summary = "Smart contract with unknown logic."
        print(f"    -> Summary: {summary[:100]}...")
        
        # 2. Retrieve Guidance
        print("    [2] Retrieving lessons from Reasoning Bank...")
        lessons = self.reasoning_bank.retrieve_lessons(summary)
        guidance = "\n".join([f"- {l}" for l in lessons])
        print(f"    -> Found {len(lessons)} relevant lessons.")
        
        # 3. Generate Candidates
        candidates = []
        print(f"    [3] Generating {n_candidates} candidate oracles...")
        for i in range(n_candidates):
            print(f"      -> Generating candidate {i+1}/{n_candidates}...")
            code = self.llm.generate_oracle(contract_code, guidance)
            if code:
                # Clean up code (remove markdown blocks if present)
                clean_code = self._clean_code(code)
                print(f"\n[DEBUG] Generated Oracle {i+1}:\n{clean_code}\n{'='*40}")
                if self._validate_syntax(clean_code):
                    candidates.append(clean_code)
                else:
                    print("      [!] Syntax error in generated code. Skipping.")
        
        return candidates

    def _clean_code(self, code: str) -> str:
        """Remove markdown code blocks and extra text."""
        # Extract content inside ```python ... ``` or ``` ... ```
        match = re.search(r'```(?:python|Python)?\n?(.*?)```', code, re.DOTALL | re.IGNORECASE)
        if match:
            return match.group(1)
        return code

    def _validate_syntax(self, code: str) -> bool:
        """Check if the generated code is valid Python."""
        try:
            compile(code, '<string>', 'exec')
            return True
        except SyntaxError:
            return False
