import json
import joblib
import pandas as pd
from ml.train_pipeline import (
    ALL_FEATURES,
    CATEGORICAL_FEATURES,
    METRICS_PATH,
    MODEL_PATH,
    NUMERIC_FEATURES,
    run_training_pipeline,
)

_MODEL_CACHE = None


def ensure_model_loaded():
    global _MODEL_CACHE
    if _MODEL_CACHE is not None:
        return _MODEL_CACHE

    if not MODEL_PATH.exists() or not METRICS_PATH.exists():
        run_training_pipeline()

    _MODEL_CACHE = joblib.load(MODEL_PATH)
    return _MODEL_CACHE


def get_model_metrics() -> dict:
    if not METRICS_PATH.exists():
        run_training_pipeline()
    return json.loads(METRICS_PATH.read_text(encoding='utf-8'))


def classify_threat_indicators(payload: dict) -> dict:
    bundle = ensure_model_loaded()
    clf = bundle['classifier']
    iso_prep = bundle['iso_prep']
    iso_forest = bundle['iso_forest']

    row = {}
    for col in CATEGORICAL_FEATURES:
        val = str(payload.get(col, '')).strip()
        if not val:
            val = 'tcp' if col == 'protocol_type' else 'http' if col == 'service' else 'SF'
        row[col] = val

    for col in NUMERIC_FEATURES:
        try:
            row[col] = max(0.0, float(payload.get(col, 0.0)))
        except (TypeError, ValueError):
            row[col] = 0.0

    df = pd.DataFrame([row], columns=ALL_FEATURES)
    predicted_label = str(clf.predict(df)[0])
    probs_arr = clf.predict_proba(df)[0]
    classes = [str(c) for c in clf.classes_]
    probabilities = {cls: round(float(prob), 4) for cls, prob in zip(classes, probs_arr)}

    # Anomaly detection check
    iso_x = iso_prep.transform(df)
    iso_pred = int(iso_forest.predict(iso_x)[0])  # -1 = anomaly, 1 = normal
    is_anomaly = iso_pred == -1

    # Risk score derived from non-normal probability mass + anomaly adjustment
    normal_prob = probabilities.get('normal', 0.0)
    threat_prob = 1.0 - normal_prob
    risk_score = int(round(threat_prob * 90 + (10 if is_anomaly else 0)))
    risk_score = max(0, min(100, risk_score))

    explanation_map = {
        'normal': 'Traffic feature profile aligns with baseline legitimate connections in the benchmark test distribution.',
        'dos': 'High connection burst / SYN error profile consistent with Denial-of-Service patterns.',
        'probe': 'Elevated connection rejection and service diversity consistent with port/host probing patterns.',
        'r2l': 'Failed login or service payload pattern matching remote-to-local intrusion signatures.',
        'u2r': 'Session indicators align with privilege-escalation (U2R) benchmark signatures.',
    }

    return {
        'predicted_label': predicted_label,
        'risk_score': risk_score,
        'is_anomaly': is_anomaly,
        'probabilities': probabilities,
        'explanation': explanation_map.get(predicted_label, 'Classified against intrusion benchmark model.'),
    }
