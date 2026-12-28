"""Pure Python + NumPy/SciPy TF-IDF Vectorizer for SMS Shield.

Implements the exact scikit-learn style sublinear TF-IDF formulation:
  - Tokenizes text into word unigrams/bigrams (configurable `ngram_range`).
  - Filters terms by `min_df` and `max_df` STRICTLY on training documents.
  - Keeps top `max_features` terms by corpus frequency (deterministic tie-break).
  - Applies sublinear term frequency scaling: tf' = 1 + log(tf) when enabled.
  - Applies smoothed IDF: idf(t) = log((1 + n) / (1 + df(t))) + 1.
  - Applies L2 row normalization to every document vector.
  - Outputs `scipy.sparse.csr_matrix` compatible directly with
    `sklearn.linear_model.LogisticRegression`.

Why this module exists:
  On some Windows 11 machines with Application Control / Smart App Control,
  `sklearn.feature_extraction._hashing_fast` (.pyd) can be blocked from loading
  even though `sklearn.linear_model`, `scipy.sparse`, and `numpy` load normally.
  This drop-in TF-IDF vectorizer implements standard scikit-learn math with zero
  dependency on `_hashing_fast`.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np
from scipy.sparse import csr_matrix

DEFAULT_TOKEN_PATTERN = re.compile(r"(?u)\b\w\w+\b")


class PureTfidfVectorizer:
    """Drop-in scikit-learn-compatible TF-IDF vectorizer using SciPy CSR matrices."""

    def __init__(
        self,
        ngram_range: Tuple[int, int] = (1, 2),
        min_df: int = 2,
        max_df: float = 0.95,
        max_features: Optional[int] = 12000,
        sublinear_tf: bool = True,
        token_pattern: str = r"(?u)\b\w\w+\b",
    ) -> None:
        self.ngram_range = ngram_range
        self.min_df = min_df
        self.max_df = max_df
        self.max_features = max_features
        self.sublinear_tf = sublinear_tf
        self.token_pattern = token_pattern

        self.vocabulary_: Dict[str, int] = {}
        self.idf_: Optional[np.ndarray] = None
        self._feature_names: Optional[np.ndarray] = None

    def _extract_ngrams(self, doc: str) -> List[str]:
        pattern = re.compile(self.token_pattern)
        tokens = pattern.findall(doc.lower()) if isinstance(doc, str) else []
        min_n, max_n = self.ngram_range
        if min_n == 1 and max_n == 1:
            return tokens
        n_tokens = len(tokens)
        ngrams: List[str] = []
        for n in range(min_n, max_n + 1):
            if n == 1:
                ngrams.extend(tokens)
            elif n <= n_tokens:
                ngrams.extend(" ".join(tokens[i:i + n]) for i in range(n_tokens - n + 1))
        return ngrams

    def fit(self, raw_documents: Iterable[str]) -> "PureTfidfVectorizer":
        docs = list(raw_documents)
        n_docs = len(docs)
        if n_docs == 0:
            raise ValueError("Cannot fit PureTfidfVectorizer on an empty corpus.")

        df_counts: Counter[str] = Counter()
        tf_totals: Counter[str] = Counter()

        for doc in docs:
            ngrams = self._extract_ngrams(doc)
            if not ngrams:
                continue
            counts = Counter(ngrams)
            tf_totals.update(counts)
            df_counts.update(counts.keys())

        max_doc_count = self.max_df * n_docs if isinstance(self.max_df, float) else int(self.max_df)
        min_doc_count = self.min_df * n_docs if isinstance(self.min_df, float) else int(self.min_df)

        kept = [
            term for term, df in df_counts.items()
            if df >= min_doc_count and df <= max_doc_count
        ]

        if self.max_features is not None and len(kept) > self.max_features:
            kept.sort(key=lambda t: (-tf_totals[t], t))
            kept = kept[: self.max_features]

        kept.sort()
        self.vocabulary_ = {term: idx for idx, term in enumerate(kept)}
        self._feature_names = np.array(kept, dtype=object)

        idf = np.zeros(len(kept), dtype=np.float64)
        for term, idx in self.vocabulary_.items():
            df = df_counts[term]
            # Smooth IDF formula matching scikit-learn default (smooth_idf=True)
            idf[idx] = math.log((1.0 + n_docs) / (1.0 + df)) + 1.0
        self.idf_ = idf
        return self

    def transform(self, raw_documents: Sequence[str]) -> csr_matrix:
        if self.idf_ is None or not self.vocabulary_:
            raise ValueError("PureTfidfVectorizer is not fitted yet.")

        vocab = self.vocabulary_
        idf = self.idf_
        rows: List[int] = []
        cols: List[int] = []
        data: List[float] = []

        docs = list(raw_documents)
        for row_idx, doc in enumerate(docs):
            ngrams = self._extract_ngrams(doc)
            if not ngrams:
                continue
            counts: Dict[int, int] = {}
            for term in ngrams:
                col_idx = vocab.get(term)
                if col_idx is not None:
                    counts[col_idx] = counts.get(col_idx, 0) + 1
            if not counts:
                continue

            norm_sq = 0.0
            row_vals: List[Tuple[int, float]] = []
            for col_idx, tf in counts.items():
                tf_scaled = (1.0 + math.log(tf)) if self.sublinear_tf else float(tf)
                val = tf_scaled * float(idf[col_idx])
                row_vals.append((col_idx, val))
                norm_sq += val * val

            norm = math.sqrt(norm_sq) if norm_sq > 0 else 1.0
            for col_idx, val in row_vals:
                rows.append(row_idx)
                cols.append(col_idx)
                data.append(val / norm)

        return csr_matrix(
            (np.array(data, dtype=np.float64), (np.array(rows, dtype=np.int32), np.array(cols, dtype=np.int32))),
            shape=(len(docs), len(vocab)),
            dtype=np.float64,
        )

    def fit_transform(self, raw_documents: Iterable[str]) -> csr_matrix:
        docs = list(raw_documents)
        self.fit(docs)
        return self.transform(docs)

    def get_feature_names_out(self) -> np.ndarray:
        if self._feature_names is None:
            raise ValueError("PureTfidfVectorizer is not fitted yet.")
        return self._feature_names
