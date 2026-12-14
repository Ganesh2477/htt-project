"""
Documented AI/ML Threat Classification Training Pipeline
========================================================
Dataset: Public KDD Cup 1999 Intrusion Detection Benchmark (10% subset via sklearn.datasets.fetch_kddcup99)
Classes: normal, dos, probe, r2l, u2r (mapped from canonical KDD attack labels)
Models:
  1. RandomForestClassifier inside a ColumnTransformer Pipeline (supervised multi-class classification)
  2. IsolationForest fitted exclusively on normal traffic samples (unsupervised anomaly detection)
Evaluation:
  Strict 75/25 stratified train/test split with zero leakage; metrics persisted to model_metrics.json.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.datasets import fetch_kddcup99
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

ARTIFACTS_DIR = Path(__file__).resolve().parent / 'artifacts'
MODEL_PATH = ARTIFACTS_DIR / 'threat_classifier.joblib'
METRICS_PATH = ARTIFACTS_DIR / 'model_metrics.json'

CATEGORICAL_FEATURES = ['protocol_type', 'service', 'flag']
NUMERIC_FEATURES = [
    'duration',
    'src_bytes',
    'dst_bytes',
    'wrong_fragment',
    'hot',
    'num_failed_logins',
    'logged_in',
    'count',
    'srv_count',
    'serror_rate',
    'rerror_rate',
    'same_srv_rate',
    'diff_srv_rate',
    'dst_host_count',
    'dst_host_srv_count',
    'dst_host_serror_rate',
]
ALL_FEATURES = CATEGORICAL_FEATURES + NUMERIC_FEATURES

# Standard KDD Cup 99 41-column names
KDD_COLUMNS = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate',
]

ATTACK_CATEGORY_MAP = {
    'normal': 'normal',
    # DoS
    'back': 'dos', 'land': 'dos', 'neptune': 'dos', 'pod': 'dos', 'smurf': 'dos', 'teardrop': 'dos',
    # Probe
    'ipsweep': 'probe', 'nmap': 'probe', 'portsweep': 'probe', 'satan': 'probe',
    # R2L
    'ftp_write': 'r2l', 'guess_passwd': 'r2l', 'imap': 'r2l', 'multihop': 'r2l',
    'phf': 'r2l', 'spy': 'r2l', 'warezclient': 'r2l', 'warezmaster': 'r2l',
    # U2R
    'buffer_overflow': 'u2r', 'loadmodule': 'u2r', 'perl': 'r2l' if False else 'u2r', 'rootkit': 'u2r',
}


def _decode_if_bytes(val):
    if isinstance(val, (bytes, bytearray)):
        return val.decode('utf-8', errors='replace')
    return str(val)


def run_training_pipeline(sample_limit: int = 35000) -> dict:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    bunch = fetch_kddcup99(subset=None, percent10=True, shuffle=True, random_state=42)
    df = pd.DataFrame(bunch.data, columns=KDD_COLUMNS)
    raw_labels = [_decode_if_bytes(lbl).rstrip('.').lower() for lbl in bunch.target]
    df['label_group'] = [ATTACK_CATEGORY_MAP.get(lbl, 'other') for lbl in raw_labels]

    # Decode categorical byte fields & cast numerics
    for col in CATEGORICAL_FEATURES:
        df[col] = df[col].apply(_decode_if_bytes)
    for col in NUMERIC_FEATURES:
        df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0.0)

    # Keep known canonical categories with sufficient support; include all r2l/u2r/probe + balanced normal/dos
    df = df[df['label_group'].isin(['normal', 'dos', 'probe', 'r2l', 'u2r'])].copy()
    if len(df) > sample_limit:
        rare = df[df['label_group'].isin(['r2l', 'u2r', 'probe'])]
        common_needed = max(5000, sample_limit - len(rare))
        common = df[df['label_group'].isin(['normal', 'dos'])].sample(
            n=min(common_needed, len(df[df['label_group'].isin(['normal', 'dos'])])),
            random_state=42,
        )
        df = pd.concat([rare, common], ignore_index=True).sample(frac=1.0, random_state=42)

    X = df[ALL_FEATURES].copy()
    y = df['label_group'].copy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42
    )

    preprocessor = ColumnTransformer(
        transformers=[
            ('cat', OneHotEncoder(handle_unknown='ignore', sparse_output=False), CATEGORICAL_FEATURES),
            ('num', StandardScaler(), NUMERIC_FEATURES),
        ]
    )

    clf = Pipeline(
        steps=[
            ('prep', preprocessor),
            (
                'rf',
                RandomForestClassifier(
                    n_estimators=120,
                    max_depth=20,
                    class_weight='balanced_subsample',
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )

    clf.fit(X_train, y_train)

    # Fit Isolation Forest strictly on normal training instances
    normal_train = X_train[y_train == 'normal']
    iso_prep = ColumnTransformer(
        transformers=[
            ('cat', OneHotEncoder(handle_unknown='ignore', sparse_output=False), CATEGORICAL_FEATURES),
            ('num', StandardScaler(), NUMERIC_FEATURES),
        ]
    )
    X_normal_transformed = iso_prep.fit_transform(normal_train)
    iso_forest = IsolationForest(contamination=0.05, random_state=42, n_jobs=-1)
    iso_forest.fit(X_normal_transformed)

    # Evaluate strictly on held-out test split
    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)
    classes = list(clf.classes_)

    acc = float(accuracy_score(y_test, y_pred))
    prec_w = float(precision_score(y_test, y_pred, average='weighted', zero_division=0))
    rec_w = float(recall_score(y_test, y_pred, average='weighted', zero_division=0))
    f1_w = float(f1_score(y_test, y_pred, average='weighted', zero_division=0))

    roc_auc = None
    try:
        roc_auc = float(roc_auc_score(y_test, y_proba, multi_class='ovr', average='weighted', labels=classes))
    except Exception:
        roc_auc = None

    report_dict = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
    per_class = {
        cls: report_dict[cls]
        for cls in classes
        if cls in report_dict
    }

    cm = confusion_matrix(y_test, y_pred, labels=classes).tolist()

    # Extract feature importances aggregated back to original feature names
    rf_model = clf.named_steps['rf']
    prep_step = clf.named_steps['prep']
    encoded_names = prep_step.get_feature_names_out()
    importances = rf_model.feature_importances_
    agg_importance = {feat: 0.0 for feat in ALL_FEATURES}
    for enc_name, imp in zip(encoded_names, importances):
        clean_name = enc_name.split('__', 1)[-1]
        matched = False
        for cat in CATEGORICAL_FEATURES:
            if clean_name.startswith(f'{cat}_'):
                agg_importance[cat] += float(imp)
                matched = True
                break
        if not matched and clean_name in agg_importance:
            agg_importance[clean_name] += float(imp)

    top_features = [
        {'feature': k, 'importance': round(v, 5)}
        for k, v in sorted(agg_importance.items(), key=lambda x: x[1], reverse=True)
    ]

    metrics = {
        'dataset_name': 'KDD Cup 1999 (10% Public Benchmark)',
        'train_samples': int(len(X_train)),
        'test_samples': int(len(X_test)),
        'classes': classes,
        'accuracy': round(acc, 5),
        'precision_weighted': round(prec_w, 5),
        'recall_weighted': round(rec_w, 5),
        'f1_weighted': round(f1_w, 5),
        'roc_auc_ovr': round(roc_auc, 5) if roc_auc is not None else None,
        'per_class': per_class,
        'confusion_matrix': cm,
        'top_features': top_features,
        'trained_at': datetime.now(timezone.utc).isoformat(),
        'pipeline_summary': (
            '75/25 stratified train-test split on KDD Cup 99 10% dataset; '
            'OneHotEncoder + StandardScaler -> RandomForestClassifier (120 trees) '
            'paired with IsolationForest trained solely on normal traffic.'
        ),
    }

    bundle = {
        'classifier': clf,
        'iso_prep': iso_prep,
        'iso_forest': iso_forest,
        'features': ALL_FEATURES,
    }
    joblib.dump(bundle, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding='utf-8')
    return metrics


if __name__ == '__main__':
    result = run_training_pipeline()
    print(f"Trained successfully! Accuracy={result['accuracy']}, F1={result['f1_weighted']}")
