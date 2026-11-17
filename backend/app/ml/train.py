"""
ml/train.py — ML model training script.

Run this script to train and save the classifier:
  python -m app.ml.train

What it does:
  1. Generates the synthetic demonstration dataset.
  2. Splits into train/test sets (NO data leakage — split before any processing).
  3. Trains a Random Forest classifier.
  4. Evaluates precision, recall, F1, and confusion matrix on the test set.
  5. Saves the trained model to ml/model.pkl.

⚠️  This is a DEMONSTRATION model trained on a synthetic dataset.
    It should NOT be used as a production security control.
    Real WAF ML models require large, diverse, validated datasets.
"""
import os
import pickle
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)
from app.ml.dataset import build_dataset

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")


def train() -> dict:
    """Train the model and return evaluation metrics."""
    print("Building synthetic demonstration dataset...")
    X, y = build_dataset()
    print(f"Dataset: {len(y)} samples ({sum(y==0)} benign, {sum(y==1)} malicious)")

    # Split BEFORE fitting — preventing data leakage
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    print(f"Train: {len(y_train)} | Test: {len(y_test)}")

    # Train a Random Forest
    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=6,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)
    print("Model trained.")

    # Evaluate
    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)[:, 1]

    prec   = precision_score(y_test, y_pred, zero_division=0)
    rec    = recall_score(y_test, y_pred, zero_division=0)
    f1     = f1_score(y_test, y_pred, zero_division=0)
    cm     = confusion_matrix(y_test, y_pred).tolist()

    print("\n── Evaluation Results ──────────────────────────────────────")
    print(classification_report(y_test, y_pred, target_names=["benign", "malicious"]))
    print(f"Confusion Matrix:\n{np.array(cm)}")
    print(f"\nPrecision: {prec:.3f} | Recall: {rec:.3f} | F1: {f1:.3f}")

    # Save model
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(clf, f)
    print(f"\nModel saved to {MODEL_PATH}")

    return {
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "confusion_matrix": cm,
        "train_samples": int(len(y_train)),
        "test_samples": int(len(y_test)),
        "model_path": MODEL_PATH,
        "warning": (
            "This is a SYNTHETIC DEMONSTRATION model. "
            "Not suitable for production use."
        ),
    }


if __name__ == "__main__":
    results = train()
    print("\nMetrics:", results)
