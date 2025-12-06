from vulseye.oracles.base import BaseOracle
from vulseye.models import RuntimeReport, VulnType, Severity

class CustomOracle(BaseOracle):
    def check_invariants(self, trace, transaction):
        reports = []
        
        for step in trace:
            if step['op'] == 'CALL':
                if step['stack'][-1] == transaction['from']:
                    report = RuntimeReport(
                        vuln_type=VulnType.REENTRANCY,
                        severity=Severity.CRITICAL,
                        description='Reentrancy detected'
                    )
                    reports.append(report)
        
        return reports
