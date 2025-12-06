import sys
import os

# Add local directory to path to find vulseye module
sys.path.append(os.getcwd())

try:
    from vulseye.llm.reasoning_bank import ReasoningBank
    print("[+] Successfully imported ReasoningBank")
except ImportError as e:
    print(f"[-] ImportError: {e}")
    sys.exit(1)

def test_bank():
    print("-" * 50)
    print("TESTING REASONING BANK")
    print("-" * 50)
    
    # 1. Initialize
    try:
        bank = ReasoningBank(persist_path="./vulseye_data/test_db")
    except Exception as e:
        print(f"[-] Failed to initialize ChromaDB. Make sure you have chromadb installed.")
        print(f"    Error: {e}")
        return

    # 2. Add a test lesson
    test_lesson = "TEST_LESSON: Always validate user input in public functions to prevent integer overflow."
    print(f"\n[1] Adding lesson: '{test_lesson}'")
    bank.add_lesson(test_lesson, source="manual_test")
    
    # 3. Retrieve
    query = "integer overflow prevention"
    print(f"\n[2] Querying: '{query}'")
    results = bank.retrieve_lessons(query)
    
    print(f"\n[3] Results:")
    found = False
    for res in results:
        print(f"    - {res}")
        if "TEST_LESSON" in res:
            found = True
            
    if found:
        print("\n[SUCCESS] Reasoning Bank is working correctly! Data was saved and retrieved.")
    else:
        print("\n[WARNING] Lesson added but not found in top results. Vector search might be fuzzy.")

if __name__ == "__main__":
    test_bank()
