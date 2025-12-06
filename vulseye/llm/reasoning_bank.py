import chromadb
from chromadb.utils import embedding_functions
import uuid
from typing import List, Dict

class ReasoningBank:
    """
    Manages the storage and retrieval of security lessons using ChromaDB.
    """
    def __init__(self, persist_path: str = "./vulseye_data/chroma_db"):
        self.client = chromadb.PersistentClient(path=persist_path)
        
        # Use default Sentence Transformer embedding function
        self.embedding_fn = embedding_functions.DefaultEmbeddingFunction()
        
        self.collection = self.client.get_or_create_collection(
            name="security_lessons",
            embedding_function=self.embedding_fn
        )
        print(f"[*] Reasoning Bank initialized at {persist_path}")
        
        # Seed with some initial lessons if empty
        if self.collection.count() == 0:
            self._seed_initial_lessons()

    def _seed_initial_lessons(self):
        print("[*] Seeding Reasoning Bank with initial lessons...")
        lessons = [
            "When handling ERC20 tokens, always check for fee-on-transfer tokens where the received amount is less than the sent amount. Use balance checks (post-pre) instead of trusting input amounts.",
            "In reentrancy scenarios, ensure state changes happen before external calls (Checks-Effects-Interactions pattern). Detect SLOAD after CALL in the same transaction.",
            "For arithmetic operations, ensure checks for overflow/underflow if using Solidity < 0.8.0, or look for unchecked blocks in >= 0.8.0.",
            "Delegatecall to user-controlled addresses allows logic hijacking. Ensure the target address is trusted or immutable.",
            "Strict equality checks (==) for ETH balance can be broken by selfdestruct or mining rewards. Use >= or <= instead."
        ]
        ids = [str(uuid.uuid4()) for _ in lessons]
        metadatas = [{"source": "initial_seed"} for _ in lessons]
        
        self.collection.add(
            documents=lessons,
            ids=ids,
            metadatas=metadatas
        )

    def retrieve_lessons(self, query: str, n_results: int = 3) -> List[str]:
        """
        Retrieve relevant lessons based on a query string (e.g., contract summary).
        """
        results = self.collection.query(
            query_texts=[query],
            n_results=n_results
        )
        
        if results and results['documents']:
            return results['documents'][0]
        return []

    def add_lesson(self, lesson: str, source: str = "feedback_loop"):
        """
        Add a new lesson to the bank.
        """
        self.collection.add(
            documents=[lesson],
            ids=[str(uuid.uuid4())],
            metadatas=[{"source": source}]
        )
        print(f"[+] Added new lesson to Reasoning Bank: {lesson[:50]}...")
