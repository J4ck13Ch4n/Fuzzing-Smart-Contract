import numpy as np
from scipy.spatial import ConvexHull
from scipy.stats import rankdata
from sklearn.decomposition import PCA
from sklearn.preprocessing import normalize
from sklearn.neighbors import NearestNeighbors
try:
    from archetypes import AA
    from sentence_transformers import SentenceTransformer
    ADVANCED_MODE = True
except ImportError:
    ADVANCED_MODE = False
    print("[!] Warning: 'archetypes' or 'sentence-transformers' not found. Falling back to simple mode.")
    from sklearn.feature_extraction.text import TfidfVectorizer

from typing import List, Tuple
import warnings

# Filter warnings
warnings.filterwarnings('ignore', category=FutureWarning)
warnings.filterwarnings('ignore', category=UserWarning)

class OracleSelector:
    """
    Selects the best oracle using Advanced Geometric Uncertainty Analysis.
    Implements Archetypal Analysis (AA) + Convex Hull Volume.
    """
    def __init__(self, n_archetypes=5, pca_dim=4, k_neighbors=3, embedding_model='all-MiniLM-L6-v2'):
        self.K = n_archetypes
        self.d_prime = pca_dim
        self.k = k_neighbors
        self.advanced_mode = ADVANCED_MODE
        
        if self.advanced_mode:
            print(f"[*] Loading Embedding Model ({embedding_model})...")
            try:
                self.embedder = SentenceTransformer(embedding_model)
                self.pca = PCA(n_components=self.d_prime)
                self.aa = AA(n_archetypes=self.K, max_iter=2000, random_state=42)
                self.A = None
                print("[+] Advanced Geometric Selector Ready.")
            except Exception as e:
                print(f"[!] Failed to load advanced models: {e}. Fallback to TF-IDF.")
                self.advanced_mode = False
        
        if not self.advanced_mode:
            self.vectorizer = TfidfVectorizer()

    def _preprocess_embeddings(self, embeddings: np.ndarray) -> np.ndarray:
        # 1. L2-normalization
        normalized_embeddings = normalize(embeddings, norm='l2', axis=1)
        
        # 2. PCA
        n_samples = normalized_embeddings.shape[0]
        n_components = min(self.d_prime, n_samples)
        
        if n_components < 2:
            return normalized_embeddings # Cannot reduce further meaningfully
            
        if n_samples > self.d_prime:
            reduced_embeddings = self.pca.fit_transform(normalized_embeddings)
        else:
            temp_pca = PCA(n_components=n_components)
            reduced_embeddings = temp_pca.fit_transform(normalized_embeddings)
            
        return reduced_embeddings

    def get_embeddings(self, responses: list[str]) -> np.ndarray:
        if self.advanced_mode:
            return self.embedder.encode(responses, show_progress_bar=False)
        else:
            return self.vectorizer.fit_transform(responses).toarray()

    def calculate_geometric_volume(self, X: np.ndarray) -> float:
        """
        Calculates Global Uncertainty (Geometric Volume) using Archetypal Analysis.
        """
        # Dynamic K adjustment for small sample sizes
        current_K = min(self.K, X.shape[0] - 1)
        if current_K < 2:
            current_K = max(2, X.shape[0]) # Try to fit at least something
        
        print(f"    [*] Running Archetypal Analysis (K={current_K})...")
        
        try:
            # Re-initialize AA if K changed or first run
            temp_aa = AA(n_archetypes=current_K, max_iter=2000, random_state=42)
            temp_aa.fit(X)
            self.A = temp_aa.transform(X)
            archetypes = temp_aa.archetypes_
        except Exception as e:
            print(f"    [!] AA failed: {e}. Trying simple Convex Hull on data points.")
            archetypes = X # Fallback: use data points themselves
            self.A = np.eye(X.shape[0]) # Dummy A

        try:
            if archetypes.shape[0] >= 3 and archetypes.shape[1] >= 2:
                hull = ConvexHull(archetypes)
                volume = hull.volume
            else:
                volume = 0.0
        except Exception as e:
            print(f"    [!] Convex Hull failed: {e}. Volume = 0.")
            volume = 0.0

        epsilon = 1e-12 
        H_G = np.log(volume + epsilon)
        return H_G

    def calculate_geometric_suspicion(self, X: np.ndarray) -> Tuple[np.ndarray, int]:
        """
        Calculates Local Uncertainty (Geometric Suspicion).
        Returns (Scores, BestIndex).
        """
        n_samples = X.shape[0]
        
        # Ensure A is available
        if self.A is None:
            self.A = np.eye(n_samples) # Fallback

        A = self.A 
        
        # === Metric 1: Local Density (L) ===
        effective_k = min(self.k, n_samples - 1)
        if effective_k > 0:
            nn = NearestNeighbors(n_neighbors=effective_k + 1, metric='euclidean')
            nn.fit(X)
            distances, _ = nn.kneighbors(X)
            L_scores = np.mean(distances[:, 1:], axis=1) 
        else:
            L_scores = np.zeros(n_samples)

        # === Metric 2: Distance from Consensus (D) ===
        x_c = np.mean(X, axis=0) 
        D_scores = np.linalg.norm(X - x_c, axis=1) 
        
        # === Metric 3: Usage Rarity (U) ===
        # A (n x K) -> alpha_bar_k (K,)
        if A.shape[1] > 0:
            alpha_bar_k = np.mean(A, axis=0)
            U_scores = (A * (1 - alpha_bar_k)).sum(axis=1)
        else:
            U_scores = np.zeros(n_samples)

        # === Final Score: Rank Aggregation ===
        rank_L = rankdata(L_scores)
        rank_D = rankdata(D_scores)
        rank_U = rankdata(U_scores)
        
        S_scores = rank_L + rank_D + rank_U
        best_index = np.argmin(S_scores)
        
        return S_scores, best_index

    def select_best_oracle(self, candidates: List[str]) -> Tuple[str, float]:
        """
        Main entry point for selection.
        """
        if not candidates:
            return None, 0.0
        
        if len(candidates) == 1:
            return candidates[0], 1.0

        print(f"[*] Selecting Best Oracle from {len(candidates)} candidates (Advanced Geometric Mode)...")

        try:
            # 1. Embed & Preprocess
            raw_embeddings = self.get_embeddings(candidates)
            X_reduced = self._preprocess_embeddings(raw_embeddings)
            
            # 2. Global Volume (Uncertainty)
            H_G = self.calculate_geometric_volume(X_reduced)
            print(f"    -> Global Uncertainty (Log Volume): {H_G:.4f}")
            
            # 3. Local Suspicion (Selection)
            S_scores, best_idx = self.calculate_geometric_suspicion(X_reduced)
            
            best_candidate = candidates[best_idx]
            
            # Normalize confidence from H_G (lower is better)
            # H_G typically ranges from -inf to positive. 
            # We map it roughly to [0, 1] for display.
            # Heuristic: if H_G < -10 (very small volume) -> Conf ~ 1.0
            #            if H_G > 0 (large volume) -> Conf ~ 0.0
            confidence = 1.0 / (1.0 + np.exp(H_G + 5)) # Sigmoid-like mapping
            
            print(f"    -> Selected Candidate #{best_idx + 1}. Suspicion Score: {S_scores[best_idx]:.2f}")
            
            return best_candidate, confidence

        except Exception as e:
            print(f"    [!] Advanced selection failed: {e}. Returning first candidate.")
            return candidates[0], 0.5
