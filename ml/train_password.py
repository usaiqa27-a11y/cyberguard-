"""Train offline password strength classifier and export REAL holdout evaluation metrics."""

import argparse
import random
import time

import joblib
import numpy as np

from ml.common import MODELS_DIR, save_metrics

FEATURE_NAMES = [
    ("Password Length", "Total number of characters in the password"),
    ("Uppercase Count", "Count of A-Z uppercase characters"),
    ("Lowercase Count", "Count of a-z lowercase characters"),
    ("Digit Count", "Count of 0-9 numeric digits"),
    ("Symbol Count", "Count of special symbol characters"),
    ("Shannon Entropy", "Character randomness in bits per character"),
    ("Repeated Run Flag", "Presence of 3+ consecutive identical characters"),
    ("Sequence / Walk Flag", "Presence of keyboard walks or sequential runs"),
    ("Common List Flag", "Match against known breached common password Bloom filter"),
]


def generate_synthetic_password_features(n_samples: int = 1200, seed: int = 42):
    rng = random.Random(seed)
    X, y = [], []
    for _ in range(n_samples):
        tier = rng.randint(0, 3)
        if tier == 0:  # Weak
            length = rng.randint(4, 9)
            upper = rng.choice([0, 1])
            lower = rng.randint(2, 6)
            digits = rng.choice([0, 1, 2])
            symbols = 0
            entropy = round(rng.uniform(1.2, 2.7), 2)
            has_repeats = rng.random() < 0.55
            has_sequences = rng.random() < 0.45
            is_common = rng.random() < 0.55
        elif tier == 1:  # Medium
            length = rng.randint(8, 12)
            upper = rng.randint(1, 2)
            lower = rng.randint(3, 6)
            digits = rng.randint(1, 3)
            symbols = rng.choice([0, 1])
            entropy = round(rng.uniform(2.5, 3.5), 2)
            has_repeats = rng.random() < 0.25
            has_sequences = rng.random() < 0.25
            is_common = False
        elif tier == 2:  # Strong
            length = rng.randint(11, 16)
            upper = rng.randint(2, 4)
            lower = rng.randint(4, 8)
            digits = rng.randint(2, 4)
            symbols = rng.randint(1, 3)
            entropy = round(rng.uniform(3.3, 4.3), 2)
            has_repeats = rng.random() < 0.08
            has_sequences = False
            is_common = False
        else:  # Very Strong
            length = rng.randint(15, 24)
            upper = rng.randint(3, 6)
            lower = rng.randint(6, 12)
            digits = rng.randint(3, 6)
            symbols = rng.randint(2, 5)
            entropy = round(rng.uniform(4.1, 5.2), 2)
            has_repeats = False
            has_sequences = False
            is_common = False

        X.append(
            [
                length,
                upper,
                lower,
                digits,
                symbols,
                entropy,
                1 if has_repeats else 0,
                1 if has_sequences else 0,
                1 if is_common else 0,
            ]
        )
        y.append(tier)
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
    from sklearn.neighbors import KNeighborsClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.tree import DecisionTreeClassifier

    X, y = generate_synthetic_password_features(1200)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    candidates = {
        "Random Forest (150 Estimators)": RandomForestClassifier(
            n_estimators=150, max_depth=10, random_state=42
        ),
        "Decision Tree (CART)": DecisionTreeClassifier(max_depth=8, random_state=42),
        "K-Nearest Neighbors (k=7)": make_pipeline(
            StandardScaler(), KNeighborsClassifier(n_neighbors=7)
        ),
    }

    models_report = []
    best_name, best_clf, best_f1, best_preds, best_probs = None, None, -1.0, None, None

    for name, clf in candidates.items():
        clf.fit(X_train, y_train)
        t0 = time.perf_counter()
        probs = clf.predict_proba(X_test)
        latency_ms = round(((time.perf_counter() - t0) / len(X_test)) * 1000, 3)
        preds = np.argmax(probs, axis=1)

        f1 = float(f1_score(y_test, preds, average="macro", zero_division=0))
        auc = float(roc_auc_score(y_test, probs, multi_class="ovr", average="macro"))
        models_report.append(
            {
                "algorithm": name,
                "accuracy": round(float(accuracy_score(y_test, preds)), 3),
                "precision": round(
                    float(precision_score(y_test, preds, average="macro", zero_division=0)), 3
                ),
                "recall": round(
                    float(recall_score(y_test, preds, average="macro", zero_division=0)), 3
                ),
                "f1Score": round(f1, 3),
                "rocAuc": round(auc, 3),
                "latencyMs": max(0.01, latency_ms),
                "isChampion": False,
            }
        )
        if f1 > best_f1:
            best_f1, best_name, best_clf, best_preds, best_probs = f1, name, clf, preds, probs

    for m in models_report:
        if m["algorithm"] == best_name:
            m["isChampion"] = True

    joblib.dump(best_clf, MODELS_DIR / "password_model.joblib")

    # Binary Strong/Very Strong vs Weak/Medium confusion matrix for 2x2 UI heatmap
    y_bin = (y_test >= 2).astype(int)
    p_bin = (best_preds >= 2).astype(int)
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y_bin, p_bin, labels=[0, 1]).ravel())
    fpr, tpr, _ = roc_curve(y_bin, best_probs[:, 2] + best_probs[:, 3])

    rf = candidates["Random Forest (150 Estimators)"]
    importances = [
        {"feature": fname, "importance": round(float(imp), 3), "description": fdesc}
        for (fname, fdesc), imp in sorted(
            zip(FEATURE_NAMES, rf.feature_importances_), key=lambda x: x[1], reverse=True
        )
    ]

    save_metrics(
        "password",
        {
            "module": "password",
            "datasetName": "SYNTHETIC Feature Vectors (replace with RockYou + zxcvbn labels)",
            "datasetSize": len(X),
            "methodology": {
                "split": "80% Train / 20% Stratified Holdout Test",
                "validation": "Multi-class macro metrics computed on real holdout split",
                "featureCount": X.shape[1],
                "notes": (
                    "SYNTHETIC STAND-IN METRICS trained ONLY on non-sensitive feature vectors "
                    "(never raw passwords). 2x2 matrix groups Strong/Very Strong as positive."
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
    print(f"Saved Password champion model ({best_name}) and real test metrics.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--synthetic", action="store_true", default=True)
    args = parser.parse_args()
    train(synthetic=args.synthetic)
