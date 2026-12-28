"""Train network intrusion detection model (stretch module) with REAL holdout metrics."""

import argparse
import random
import time

import joblib
import numpy as np

from ml.common import MODELS_DIR, save_metrics

FEATURE_NAMES = [
    ("Source Bytes Transferred", "Data bytes sent from source to destination host"),
    ("Destination Bytes Transferred", "Data bytes returned from destination host"),
    ("Failed Login Attempts", "Authentication failure count on the connection"),
    ("Same-Service Connection Rate", "Fraction of connections targeting the same service"),
    ("SYN Error Rate", "Percentage of connections exhibiting SYN handshake errors"),
]


def generate_intrusion_data(n_samples: int = 1200, seed: int = 42):
    rng = random.Random(seed)
    X, y = [], []
    for _ in range(n_samples // 2):
        src = rng.randint(100, 6000)
        dst = rng.randint(200, 15000)
        failed = 0 if rng.random() < 0.94 else 1
        same_srv = rng.uniform(0.75, 1.0)
        serror = rng.uniform(0.0, 0.08)
        X.append([src, dst, failed, same_srv, serror])
        y.append(0)
    for _ in range(n_samples // 2):
        src = rng.choice([0, rng.randint(30000, 200000)])
        dst = rng.choice([0, rng.randint(0, 120)])
        failed = rng.choice([0, rng.randint(2, 18)])
        same_srv = rng.uniform(0.0, 0.4)
        serror = rng.uniform(0.45, 1.0)
        X.append([src, dst, failed, same_srv, serror])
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
    from sklearn.ensemble import RandomForestClassifier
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
    from sklearn.tree import DecisionTreeClassifier

    X, y = generate_intrusion_data(1200)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    candidates = {
        "Random Forest (150 Estimators)": RandomForestClassifier(
            n_estimators=150, max_depth=8, random_state=42
        ),
        "Decision Tree (CART)": DecisionTreeClassifier(max_depth=6, random_state=42),
    }

    models_report = []
    best_name, best_clf, best_f1, best_cm, best_roc = None, None, -1.0, None, []

    for name, clf in candidates.items():
        clf.fit(X_train, y_train)
        t0 = time.perf_counter()
        probs = clf.predict_proba(X_test)[:, 1]
        latency_ms = round(((time.perf_counter() - t0) / len(X_test)) * 1000, 3)
        preds = (probs >= 0.5).astype(int)
        f1 = float(f1_score(y_test, preds, zero_division=0))
        models_report.append(
            {
                "algorithm": name,
                "accuracy": round(float(accuracy_score(y_test, preds)), 3),
                "precision": round(float(precision_score(y_test, preds, zero_division=0)), 3),
                "recall": round(float(recall_score(y_test, preds, zero_division=0)), 3),
                "f1Score": round(f1, 3),
                "rocAuc": round(float(roc_auc_score(y_test, probs)), 3),
                "latencyMs": max(0.01, latency_ms),
                "isChampion": False,
            }
        )
        if f1 > best_f1:
            best_f1, best_name, best_clf = f1, name, clf
            best_cm = confusion_matrix(y_test, preds, labels=[0, 1])
            fpr, tpr, _ = roc_curve(y_test, probs)
            best_roc = _sample_roc(fpr, tpr)

    for m in models_report:
        if m["algorithm"] == best_name:
            m["isChampion"] = True

    joblib.dump(best_clf, MODELS_DIR / "intrusion_model.joblib")
    tn, fp, fn, tp = (int(v) for v in best_cm.ravel())
    rf = candidates["Random Forest (150 Estimators)"]
    importances = [
        {"feature": fname, "importance": round(float(imp), 3), "description": fdesc}
        for (fname, fdesc), imp in sorted(
            zip(FEATURE_NAMES, rf.feature_importances_), key=lambda x: x[1], reverse=True
        )
    ]

    save_metrics(
        "intrusion",
        {
            "module": "intrusion",
            "datasetName": "SYNTHETIC Network Flow Corpus (replace with NSL-KDD)",
            "datasetSize": len(X),
            "methodology": {
                "split": "80% Train / 20% Stratified Holdout Test",
                "validation": "Computed on real holdout split (seed=42)",
                "featureCount": X.shape[1],
                "notes": (
                    "SYNTHETIC STAND-IN METRICS for the NSL-KDD intrusion detection stretch module."
                ),
            },
            "models": models_report,
            "confusionMatrix": {
                "truePositive": tp,
                "falsePositive": fp,
                "falseNegative": fn,
                "trueNegative": tn,
            },
            "rocCurve": best_roc,
            "featureImportances": importances,
        },
    )
    print(f"Saved Intrusion champion model ({best_name}) and real test metrics.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--synthetic", action="store_true", default=True)
    args = parser.parse_args()
    train(synthetic=args.synthetic)
