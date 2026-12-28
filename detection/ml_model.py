"""Machine Learning model loader and inference wrapper for SMS Shield."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

import joblib
import numpy as np

from detection.preprocessing import preprocess_for_ml

BASE_DIR = Path(__file__).resolve().parent.parent
SAVED_MODEL_DIR = BASE_DIR / "model" / "saved_model"
VECTORIZER_PATH = SAVED_MODEL_DIR / "tfidf_vectorizer.joblib"
CLASSIFIER_PATH = SAVED_MODEL_DIR / "logistic_regression.joblib"
METADATA_PATH = SAVED_MODEL_DIR / "metadata.json"

CANONICAL_CLASSES = ["Legitimate", "Spam", "Phishing"]


class MLModelError(RuntimeError):
    """Raised when the trained ML model cannot be loaded or queried."""


class SMSMLModel:
    """Wrapper around saved TF-IDF Vectorizer + Logistic Regression classifier."""

    def __init__(
        self,
        vectorizer_path: Path = VECTORIZER_PATH,
        classifier_path: Path = CLASSIFIER_PATH,
        metadata_path: Path = METADATA_PATH,
    ) -> None:
        self.vectorizer_path = Path(vectorizer_path)
        self.classifier_path = Path(classifier_path)
        self.metadata_path = Path(metadata_path)
        self.vectorizer = None
        self.classifier = None
        self.metadata: Dict = {}
        self.loaded = False
        self.load_error: Optional[str] = None
        self.load()

    def load(self) -> bool:
        """Load persisted Joblib model artifacts without retraining."""
        try:
            if not self.vectorizer_path.exists() or not self.classifier_path.exists():
                self.loaded = False
                self.load_error = (
                    f"Trained model files not found in {self.vectorizer_path.parent}. "
                    "Run 'python model/train_model.py' to train and save the model."
                )
                return False

            self.vectorizer = joblib.load(self.vectorizer_path)
            self.classifier = joblib.load(self.classifier_path)
            if self.metadata_path.exists():
                self.metadata = json.loads(self.metadata_path.read_text(encoding="utf-8"))
            else:
                self.metadata = {}
            self.loaded = True
            self.load_error = None
            return True
        except Exception as exc:
            self.loaded = False
            self.load_error = f"Failed to load ML model artifacts: {exc}"
            return False

    def is_ready(self) -> bool:
        return self.loaded and self.vectorizer is not None and self.classifier is not None

    def get_metadata(self) -> dict:
        if not self.is_ready():
            return {"loaded": False, "error": self.load_error}
        return {"loaded": True, **self.metadata}

    def predict(self, text: str) -> dict:
        """
        Predict SMS class and probabilities using TF-IDF + Logistic Regression.
        Returns normalized probability dict, predicted label, confidence,
        and top positive contributing terms for explainability.
        """
        if not self.is_ready():
            # Attempt a lazy reload in case the model was trained after startup
            if not self.load():
                raise MLModelError(self.load_error or "ML model is unavailable.")

        processed = preprocess_for_ml(text)
        if not processed:
            return {
                "available": True,
                "predicted_class": "Legitimate",
                "confidence": 0.0,
                "probabilities": {c: 0.0 for c in self.classifier.classes_},
                "malicious_probability": 0.0,
                "top_features": [],
                "preprocessed_text": "",
                "warning": "No meaningful lexical tokens remained after preprocessing.",
            }

        features = self.vectorizer.transform([processed])
        probs_arr = self.classifier.predict_proba(features)[0]
        classes = list(self.classifier.classes_)
        probabilities = {str(cls): round(float(p), 4) for cls, p in zip(classes, probs_arr)}

        best_idx = int(np.argmax(probs_arr))
        predicted_class = str(classes[best_idx])
        confidence = round(float(probs_arr[best_idx]), 4)

        # Combined probability of unwanted/malicious SMS (Spam + Phishing)
        malicious_prob = float(
            sum(p for cls, p in zip(classes, probs_arr) if str(cls) != "Legitimate")
        )
        phishing_prob = float(probabilities.get("Phishing", 0.0))
        spam_prob = float(probabilities.get("Spam", 0.0))

        # Compute top contributing TF-IDF terms for the predicted class (linear model interpretability)
        top_features: List[dict] = []
        try:
            feature_names = self.vectorizer.get_feature_names_out()
            if hasattr(self.classifier, "coef_"):
                if len(classes) == 2:
                    coef = self.classifier.coef_[0] if best_idx == 1 else -self.classifier.coef_[0]
                else:
                    coef = self.classifier.coef_[best_idx]
                row = features.tocoo()
                contributions = [
                    (str(feature_names[col]), float(val * coef[col]))
                    for col, val in zip(row.col, row.data)
                    if val * coef[col] > 0
                ]
                contributions.sort(key=lambda x: x[1], reverse=True)
                top_features = [
                    {"term": term, "contribution": round(score, 4)}
                    for term, score in contributions[:8]
                ]
        except Exception:
            top_features = []

        return {
            "available": True,
            "predicted_class": predicted_class,
            "confidence": confidence,
            "probabilities": probabilities,
            "phishing_probability": round(phishing_prob, 4),
            "spam_probability": round(spam_prob, 4),
            "malicious_probability": round(min(1.0, max(0.0, malicious_prob)), 4),
            "top_features": top_features,
            "preprocessed_text": processed,
        }


# Shared lazy singleton
_model_instance: Optional[SMSMLModel] = None


def get_ml_model() -> SMSMLModel:
    """Return the shared ML model wrapper instance."""
    global _model_instance
    if _model_instance is None:
        _model_instance = SMSMLModel()
    return _model_instance
