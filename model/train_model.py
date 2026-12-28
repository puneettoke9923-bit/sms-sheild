"""Training script for SMS Shield ML model (TF-IDF + Logistic Regression).

Dataset:
  Uses model/sms_dataset.csv (standardized from the public Mishra & Soni
  SMS Phishing Dataset for Machine Learning and Pattern Recognition,
  Dataset_5971.csv: ham -> Legitimate, spam -> Spam, Smishing -> Phishing).

Leakage Prevention:
  - Normalizes labels and validates non-empty text.
  - Deduplicates identical raw AND preprocessed messages BEFORE splitting
    so no duplicate message can appear in both train and test splits.
  - Fits TfidfVectorizer strictly on the training split (via sklearn Pipeline
    or fit_transform on X_train only, transform on X_test).

Evaluation:
  - Reports genuine held-out stratified test set accuracy, precision, recall,
    F1-score (macro, weighted, and per-class), and confusion matrix.
  - Runs 5-fold stratified cross-validation on the training set for stability.
  - Saves artifacts with Joblib + metadata.json in model/saved_model/.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from detection.preprocessing import preprocess_for_ml  # noqa: E402
from detection.tfidf import PureTfidfVectorizer  # noqa: E402

DATASET_PATH = BASE_DIR / "model" / "sms_dataset.csv"
SAVED_MODEL_DIR = BASE_DIR / "model" / "saved_model"
VECTORIZER_PATH = SAVED_MODEL_DIR / "tfidf_vectorizer.joblib"
CLASSIFIER_PATH = SAVED_MODEL_DIR / "logistic_regression.joblib"
METADATA_PATH = SAVED_MODEL_DIR / "metadata.json"

LABEL_MAP = {
    "ham": "Legitimate",
    "legitimate": "Legitimate",
    "legit": "Legitimate",
    "spam": "Spam",
    "smishing": "Phishing",
    "phishing": "Phishing",
}

CLASS_ORDER = ["Legitimate", "Spam", "Phishing"]


def load_and_clean_dataset(path: Path) -> tuple[pd.DataFrame, dict]:
    """Load CSV, standardize column names/labels, validate and deduplicate."""
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {path}. Place sms_dataset.csv in model/ before training."
        )

    df = pd.read_csv(path, encoding="utf-8-sig")
    raw_count = len(df)

    # Support either standardized (label, text) or raw Dataset_5971 (LABEL, TEXT)
    col_map = {c.lower().strip(): c for c in df.columns}
    if "label" not in col_map or "text" not in col_map:
        raise ValueError(
            f"Expected columns 'label' and 'text' (case-insensitive), found: {list(df.columns)}"
        )

    clean_df = pd.DataFrame({
        "raw_label": df[col_map["label"]].astype(str).str.strip().str.lower(),
        "text": df[col_map["text"]].astype(str),
    })

    # Drop nulls / empty strings / unmapped labels
    clean_df = clean_df[clean_df["text"].notna() & (clean_df["text"].str.strip() != "")]
    clean_df["label"] = clean_df["raw_label"].map(LABEL_MAP)
    dropped_unmapped = int(clean_df["label"].isna().sum())
    clean_df = clean_df.dropna(subset=["label"]).copy()

    # Preprocess text before deduplicating to eliminate near-exact leakage across splits
    clean_df["processed_text"] = clean_df["text"].apply(preprocess_for_ml)
    clean_df = clean_df[clean_df["processed_text"].str.len() > 0].copy()

    before_dedup = len(clean_df)
    # Remove duplicate preprocessed messages; if conflicting labels exist, keep the more severe label
    severity_rank = {"Phishing": 2, "Spam": 1, "Legitimate": 0}
    clean_df["severity_rank"] = clean_df["label"].map(severity_rank)
    clean_df = (
        clean_df.sort_values(by=["processed_text", "severity_rank"], ascending=[True, False])
        .drop_duplicates(subset=["processed_text"], keep="first")
        .drop(columns=["severity_rank", "raw_label"])
        .reset_index(drop=True)
    )
    removed_dupes = before_dedup - len(clean_df)

    stats = {
        "raw_records": raw_count,
        "dropped_unmapped_labels": dropped_unmapped,
        "duplicates_removed_pre_split": removed_dupes,
        "usable_unique_records": len(clean_df),
        "class_distribution": {
            cls: int((clean_df["label"] == cls).sum()) for cls in CLASS_ORDER
            if (clean_df["label"] == cls).any()
        },
    }
    return clean_df, stats


def train_and_evaluate(dataset_path: Path = DATASET_PATH, output_dir: Path = SAVED_MODEL_DIR) -> dict:
    """Train TF-IDF + Logistic Regression with strict train/test isolation and save artifacts."""
    df, data_stats = load_and_clean_dataset(dataset_path)

    X = df["processed_text"].to_numpy(dtype=object)
    y = df["label"].to_numpy(dtype=object)
    present_classes = [cls for cls in CLASS_ORDER if cls in set(y)]

    # Stratified 80/20 split AFTER deduplication (prevents data leakage)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    # Fit TF-IDF vectorizer ONLY on training data (prevents data leakage)
    vectorizer = PureTfidfVectorizer(
        ngram_range=(1, 2),
        min_df=2,
        max_df=0.95,
        max_features=12000,
        sublinear_tf=True,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    # Logistic Regression with balanced class weighting to handle Legitimate/Spam/Phishing imbalance
    classifier = LogisticRegression(
        C=2.5,
        max_iter=1000,
        class_weight="balanced",
        random_state=42,
    )
    classifier.fit(X_train_vec, y_train)

    # 5-fold stratified cross-validation strictly on the training set (fresh TF-IDF per fold!)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = []
    for tr_idx, val_idx in skf.split(X_train, y_train):
        fold_vec = PureTfidfVectorizer(
            ngram_range=(1, 2), min_df=2, max_df=0.95, max_features=12000, sublinear_tf=True,
        )
        X_tr_f = fold_vec.fit_transform(X_train[tr_idx])
        X_val_f = fold_vec.transform(X_train[val_idx])
        fold_clf = LogisticRegression(
            C=2.5, max_iter=1000, class_weight="balanced", random_state=42,
        )
        fold_clf.fit(X_tr_f, y_train[tr_idx])
        fold_pred = fold_clf.predict(X_val_f)
        cv_scores.append(float(f1_score(y_train[val_idx], fold_pred, average="macro", zero_division=0)))
    cv_f1_macro = np.array(cv_scores, dtype=np.float64)

    # Held-out test evaluation
    y_pred = classifier.predict(X_test_vec)
    accuracy = float(accuracy_score(y_test, y_pred))
    precision_macro = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
    recall_macro = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
    f1_macro = float(f1_score(y_test, y_pred, average="macro", zero_division=0))
    precision_weighted = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))
    recall_weighted = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))
    f1_weighted = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))

    per_class = classification_report(
        y_test, y_pred, labels=present_classes, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_test, y_pred, labels=present_classes).tolist()

    # Persist artifacts
    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(vectorizer, output_dir / "tfidf_vectorizer.joblib")
    joblib.dump(classifier, output_dir / "logistic_regression.joblib")

    metadata = {
        "model_name": "SMS Shield Hybrid ML Classifier (TF-IDF + Logistic Regression)",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_source": (
            "Public SMS Phishing Dataset for Machine Learning and Pattern Recognition "
            "(Mishra & Soni, Dataset_5971.csv — Mendeley Data DOI: 10.17632/f45bkkt8pr.1). "
            "Labels mapped: ham -> Legitimate, spam -> Spam, Smishing -> Phishing."
        ),
        "limitations": [
            "Dataset originates from historical English SMS corpora and may not capture every regional or emerging scam phrasing.",
            "Class imbalance exists (majority Legitimate messages); balanced class weights are applied during training.",
            "Evaluated metrics reflect a held-out split of this public corpus, not guaranteed real-world detection accuracy.",
            "TF-IDF bag-of-n-grams captures lexical patterns and relies on the rule engine + static URL analyzer for structural cues.",
        ],
        "classes": list(classifier.classes_),
        "class_order": present_classes,
        "dataset_stats": data_stats,
        "split": {
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "test_size": 0.20,
            "stratified": True,
            "random_state": 42,
        },
        "vocabulary_size": int(len(vectorizer.vocabulary_)),
        "metrics": {
            "accuracy": round(accuracy, 4),
            "precision_macro": round(precision_macro, 4),
            "recall_macro": round(recall_macro, 4),
            "f1_macro": round(f1_macro, 4),
            "precision_weighted": round(precision_weighted, 4),
            "recall_weighted": round(recall_weighted, 4),
            "f1_weighted": round(f1_weighted, 4),
            "cv_5fold_f1_macro_mean": round(float(np.mean(cv_f1_macro)), 4),
            "cv_5fold_f1_macro_std": round(float(np.std(cv_f1_macro)), 4),
            "per_class": {
                cls: {
                    "precision": round(float(per_class[cls]["precision"]), 4),
                    "recall": round(float(per_class[cls]["recall"]), 4),
                    "f1_score": round(float(per_class[cls]["f1-score"]), 4),
                    "support": int(per_class[cls]["support"]),
                }
                for cls in present_classes
            },
            "confusion_matrix": {
                "labels": present_classes,
                "matrix": cm,
            },
        },
    }

    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print("=" * 68)
    print("SMS SHIELD — MODEL TRAINING & EVALUATION SUMMARY")
    print("=" * 68)
    print(f"Dataset raw records:         {data_stats['raw_records']}")
    print(f"Duplicates removed pre-split:{data_stats['duplicates_removed_pre_split']}")
    print(f"Unique usable records:       {data_stats['usable_unique_records']}")
    print(f"Class distribution:          {data_stats['class_distribution']}")
    print(f"Train / Test split:          {len(X_train)} / {len(X_test)} (stratified 80/20)")
    print(f"TF-IDF vocabulary size:      {len(vectorizer.vocabulary_)}")
    print("-" * 68)
    print(f"5-fold CV Macro F1 (train):  {np.mean(cv_f1_macro):.4f} +/- {np.std(cv_f1_macro):.4f}")
    print(f"Held-out Test Accuracy:      {accuracy:.4f}")
    print(f"Held-out Precision (macro):  {precision_macro:.4f} | (weighted): {precision_weighted:.4f}")
    print(f"Held-out Recall    (macro):  {recall_macro:.4f} | (weighted): {recall_weighted:.4f}")
    print(f"Held-out F1-score  (macro):  {f1_macro:.4f} | (weighted): {f1_weighted:.4f}")
    print("-" * 68)
    print(classification_report(y_test, y_pred, labels=present_classes, digits=4, zero_division=0))
    print(f"Confusion Matrix (rows=true, cols=pred) {present_classes}:")
    for label, row in zip(present_classes, cm):
        print(f"  {label:<12}: {row}")
    print(f"\nSaved artifacts to: {output_dir}")
    print("=" * 68)
    return metadata


if __name__ == "__main__":
    train_and_evaluate()
