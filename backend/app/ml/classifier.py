"""
ml/classifier.py — ML threat classifier interface.

Loads the trained model and exposes a callable that the WAF engine can use.
If the model file does not exist, the classifier silently returns None
(the WAF engine falls back to rule-only mode).
"""
import os
import pickle
import logging
import numpy as np
from typing import Optional, Tuple

from app.ml.dataset import extract_features
from app.firewall.rules import RequestContext

logger = logging.getLogger(__name__)
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")

_model = None


def load_model():
    """Load the trained model from disk (lazy, once)."""
    global _model
    if _model is not None:
        return _model
    if not os.path.exists(MODEL_PATH):
        logger.warning("ML model not found at %s. Run: python -m app.ml.train", MODEL_PATH)
        return None
    try:
        with open(MODEL_PATH, "rb") as f:
            _model = pickle.load(f)
        logger.info("ML model loaded from %s", MODEL_PATH)
    except Exception as e:
        logger.error("Failed to load ML model: %s", e)
        _model = None
    return _model


def classify(ctx: RequestContext) -> Optional[Tuple[float, str]]:
    """
    Classify a request using the ML model.

    Returns:
        (probability_of_malicious, label) if model is available
        None if model is not loaded

    The score is a probability [0.0, 1.0].
    The caller (WAF engine) decides whether to act on this score
    based on the configured ml_threshold.
    """
    model = load_model()
    if model is None:
        return None

    try:
        # Build a combined string from the request context
        request_str = f"{ctx.method} {ctx.path}?{ctx.query_string} {ctx.body}"
        features = extract_features(request_str).reshape(1, -1)
        proba = model.predict_proba(features)[0]
        malicious_prob = float(proba[1])
        label = "malicious" if malicious_prob >= 0.5 else "benign"
        return malicious_prob, label
    except Exception as e:
        logger.error("ML classification error: %s", e)
        return None
