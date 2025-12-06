#!/usr/bin/env python3
"""
VULSEYE - Main Entry Point
"""
import sys
import json
from pathlib import Path
from vulseye.analyzer import VulseyeWithEVM

def main():
    """Main entry point"""
    if len(sys.argv) < 2:
        print("Usage: python main.py <contract.sol>")
        sys.exit(1)
    
    contract_path = sys.argv[1]
    
    if not Path(contract_path).exists():
        print(f"Error: Contract not found: {contract_path}")
        sys.exit(1)
    
    print("="*60)
    print("VULSEYE ANALYZER WITH REAL EVM")
    print("="*60)
    print(f"Contract: {contract_path}")
    print(f"EVM Backend: eth-tester (Pure Python)")
    print("="*60)
    
    # Run analysis
    analyzer = VulseyeWithEVM(contract_path, use_evm=True)
    result = analyzer.analyze()
    
    # Save report
    output_path = Path(contract_path).stem + "_evm_report.json"
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, default=str, ensure_ascii=False)
    
    print(f"\n\n[+] Report saved to: {output_path}")
    
    # Print summary
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)
    print(f"EVM Deployed: {result.get('evm_deployed', False)}")
    if result.get('evm_tests'):
        print(f"EVM Tests Run: {len(result['evm_tests'])}")
    




if __name__ == "__main__":
    main()