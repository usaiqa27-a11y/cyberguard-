"""Train offline login anomaly detector and export REAL holdout evaluation metrics."""

import argparse
import random
import time

import joblib
import numpy as np

from ml.common import MODELS_DIR, save_metrics

FEATURE_NAMES = [
    ("Geographic Travel Velocity", "Speed implied between consecutive logins (km/h)"),
    ("Failed Auth Streak", "Consecutive failed attempts preceding this login"),
    ("Unfamiliar Device Flag", "Unrecognized User-Agent / device fingerprint"),
    ("TOR / Proxy Indicator", "Connection originating from anonymizing relay"),
    ("Access Hour (UTC)", "Deviation from typical working/evening login hours"),
]


def generate_synthetic_logins(n_samples: int = 1500, seed: int = 42):
    rng = random.Random(seed)
    X, y = [], []
    n_normal = int(n_samples * 0.88)
    for _ in range(n_normal):
        hour = rng.randint(7, 22)
        velocity = rng.uniform(0, 90)
        failed = rng.choice([0, 0, 0, 1])
        unfamiliar = 0 if rng.random() < 0.92 else 1
        tor = 0
        X.append([hour, velocity, failed, unfamiliar, tor])
        y.append(0)

    for _ in range(n_samples - n_normal):
        hour = rng.randint(0, 5) if rng.random() < 0.7 else rng.randint(6, 23)
        velocity = rng.uniform(600, 3000)
        failed = rng.randint(2, 12)
        unfamiliar = 1
        tor = 1 if rng.random() < 0.75 else 0
        X.append([hour, velocity, failed, unfamiliar, tor])
        y.append(1)
    return np.array(X), np.array(y)


def _sample_roc(fpr, tpr, max_points: int = 16):
    idxs = (
        range(len(fpr))
        if len(fpr) <= max_points
        else np.linspace(0, len(fpr) - 1, max_points, dtype=int)
    )
    return [{"fpr": round(float(fpr[i]), 3), "tpr": round(float(tpr[i]), 3)} for i in idxs]


def train(synthetic: bool = True):
    from sklearn.ensemble import IsolationForest
    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
        roc_curve,
    )
    from sklearn.model_selection import train_test_split
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import OneClassSVM

    X, y = generate_synthetic_logins(1500)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    iso = IsolationForest(n_estimators=150, contamination=0.12, random_state=42)
    iso.fit(X_train)
    t0 = time.perf_counter()
    iso_scores = -iso.decision_function(X_test)  # higher = more anomalous
    iso_latency = round(((time.perf_counter() - t0) / len(X_test)) * 1000, 3)
    iso_preds = (iso.predict(X_test) == -1).astype(int)

    # One-Class SVM trained on normal traffic only
    ocsvm = make_pipeline(StandardScaler(), OneClassSVM(nu=0.12, gamma="scale"))
    ocsvm.fit(X_train[y_train == 0])
    t1 = time.perf_counter()
    svm_scores = -ocsvm.decision_function(X_test)
    svm_latency = round(((time.perf_counter() - t1) / len(X_test)) * 1000, 3)
    svm_preds = (ocsvm.predict(X_test) == -1).astype(int)

    iso_f1 = float(f1_score(y_test, iso_preds, zero_division=0))
    svm_f1 = float(f1_score(y_test, svm_preds, zero_division=0))

    models_report = [
        {
            "algorithm": "Isolation Forest (150 Trees)",
            "accuracy": round(float(accuracy_score(y_test, iso_preds)), 3),
            "precision": round(float(precision_score(y_test, iso_preds, zero_division=0)), 3),
            "recall": round(float(recall_score(y_test, iso_preds, zero_division=0)), 3),
            "f1Score": round(iso_f1, 3),
            "rocAuc": round(float(roc_auc_score(y_test, iso_scores)), 3),
            "latencyMs": max(0.01, iso_latency),
            "isChampion": iso_f1 >= svm_f1,
        },
        {
            "algorithm": "One-Class SVM (RBF Kernel)",
            "accuracy": round(float(accuracy_score(y_test, svm_preds)), 3),
            "precision": round(float(precision_score(y_test, svm_preds, zero_division=0)), 3),
            "recall": round(float(recall_score(y_test, svm_preds, zero_division=0)), 3),
            "f1Score": round(svm_f1, 3),
            "rocAuc": round(float(roc_auc_score(y_test, svm_scores)), 3),
            "latencyMs": max(0.01, svm_latency),
            "isChampion": svm_f1 > iso_f1,
        },
    ]

    joblib.dump(iso, MODELS_DIR / "anomaly_model.joblib")

    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y_test, iso_preds, labels=[0, 1]).ravel())
    fpr, tpr, _ = roc_curve(y_test, iso_scores)

    # Derive feature importances from absolute correlation with anomaly score
    raw_corrs = [
        abs(float(np.corrcoef(X_test[:, i], iso_scores)[0, 1])) if np.std(X_test[:, i]) > 0 else 0.0
        for i in range(X_test.shape[1])
    ]
    total_corr = sum(raw_corrs) or 1.0
    col_order = [1, 2, 3, 4, 0]  # map FEATURE_NAMES order to X column order
    importances = [
        {
            "feature": fname,
            "importance": round(raw_corrs[col_order[idx]] / total_corr, 3),
            "description": fdesc,
        }
        for idx, (fname, fdesc) in enumerate(FEATURE_NAMES)
    ]
    importances.sort(key=lambda x: x["importance"], reverse=True)

    save_metrics(
        "login-anomaly",
        {
            "module": "login-anomaly",
            "datasetName": "SYNTHETIC Login Telemetry (injected impossible travel & stuffing)",
            "datasetSize": len(X),
            "methodology": {
                "split": "80% Train / 20% Holdout Outlier Evaluation",
                "validation": "Unsupervised Isolation Forest evaluated vs injected ground truth",
                "featureCount": X.shape[1],
                "notes": (
                    "SYNTHETIC telemetry logs with injected anomalies. "
                    "Isolation Forest model is live-loaded and scores every /auth/login attempt."
                ),
            },
            "models": models_report,
            "confusionMatrix": {
                "truePositive": tp,
                "falsePositive": fp,
                "falseNegative": fn,
                "trueNegative": tn,
            },
            "rocCurve": _sample_roc(fpr, tpr),
            "featureImportances": importances,
        },
    )
    print("Saved Login Anomaly model and real test metrics.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--synthetic", action="store_true", default=True)
    args = parser.parse_args()
    train(synthetic=args.synthetic)
