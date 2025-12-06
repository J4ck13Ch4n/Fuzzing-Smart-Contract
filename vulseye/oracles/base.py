from typing import List, Dict
from ..models import VulnType, Severity
from ..analysis.detector import RuntimeReport

class BaseOracle:
    """
    Base class for all Dynamic Oracles.
    Generated oracles must inherit from this class.
    """
    def __init__(self):
        pass

    def check_invariants(self, trace: List[Dict], transaction: Dict) -> List[RuntimeReport]:
        """
        Check for invariant violations in the execution trace.
        
        Args:
            trace: List of execution steps (dicts with 'op', 'stack', 'pc', etc.)
            transaction: Dict containing tx info ('to', 'from', 'value', 'input', 'hash')
            
        Returns:
            List of RuntimeReport objects describing found vulnerabilities.
        """
        raise NotImplementedError("Subclasses must implement check_invariants")
