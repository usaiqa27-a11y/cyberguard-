"""Train offline URL phishing classifier and export REAL holdout evaluation metrics."""

import argparse
import random
import time

import joblib
import numpy as np

from app.services.url_heuristics import analyze_url
from ml.common import MODELS_DIR, save_metrics

FEATURE_NAMES = [
    ("HTTPS Protocol Flag", "Whether the URL uses encrypted HTTPS transport"),
    ("Raw IP Host Presence", "Direct IP literal bypassing DNS reputation"),
    ("Hostname Shannon Entropy", "Randomness indicating DGA/obfuscated domains"),
    ("Subdomain Depth", "Excessive subdomain nesting obscuring the real domain"),
    ("URL Length", "Abnormally long URLs concealing redirect parameters"),
    ("Typosquatting Flag", "Low Levenshtein/homoglyph distance to top brands"),
    ("Triggered Indicator Count", "Total count of heuristic phishing flags"),
    ("Heuristic Probability", "Composite lexical phishing risk score"),
]


def _extract_features(url: str):
    res = analyze_url(url)
    return [
        1 if res["isHttps"] else 0,
        1 if res["isIpAddress"] else 0,
        res["domainEntropy"],
        res["subdomainDepth"],
        res["urlLength"],
        1 if res["typosquatMatch"].get("isTyposquat") else 0,
        len(res["indicators"]),
        res.get("heuristicProbability", res["phishingProbability"]),
    ]


def generate_synthetic_urls(n_samples: int = 1200, seed: int = 42):
    rng = random.Random(seed)
    legit_domains = [
        "google.com",
        "github.com",
        "wikipedia.org",
        "python.org",
        "mozilla.org",
        "stackoverflow.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "netflix.com",
        "bbc.co.uk",
        "cnn.com",
        "reddit.com",
        "linkedin.com",
        "cloudflare.com",
    ]
    phish_stems = [
        "paypa1-security",
        "login-verify-account",
        "apple-id-suspended",
        "chase-banking-alert",
        "secure-update-billing",
        "micros0ft-auth-verify",
        "auth-token-refresh",
        "account-compromised",
        "xj99k2lmm0184zq",
        "qp84xz2m1k90ab",
    ]
    tlds = [".top", ".xyz", ".tk", ".cf", ".online", ".site"]
    legit_paths = ["", "/about", "/docs/guide", "/user/profile", "/search?q=security", "/blog/2026"]

    X, y = [], []
    for _ in range(n_samples // 2):
        # Mix mostly clean HTTPS with occasional noisy edge cases (e.g. long URL or HTTP)
        domain = rng.choice(legit_domains)
        proto = "http" if rng.random() < 0.08 else "https"
        sub = "login." if rng.random() < 0.06 else ("www." if rng.random() < 0.6 else "")
        path = rng.choice(legit_paths)
        X.append(_extract_features(f"{proto}://{sub}{domain}{path}"))
        y.append(0)

    for _ in range(n_samples // 2):
        if rng.random() < 0.15:
            ip = f"http://192.168.{rng.randint(1, 250)}.{rng.randint(1, 250)}/login?t={rng.randint(10,999)}"
            url = ip
        elif rng.random() < 0.08:
            # Harder phishing sample over HTTPS with benign-looking path
            url = f"https://{rng.choice(phish_stems)}.com/welcome"
        else:
            proto = "http" if rng.random() < 0.65 else "https"
            tld = rng.choice(tlds)
            stem = rng.choice(phish_stems)
            url = f"{proto}://{stem}{tld}/verify?session_id={rng.randint(1000, 9999)}"
        X.append(_extract_features(url))
        y.append(1)

    return np.array(X), np.array(y)


def _sample_roc(fpr, tpr, max_points: int = 16):
    if len(fpr) <= max_points:
        idxs = range(len(fpr))
    else:
        idxs = np.linspace(0, len(fpr) - 1, max_points, dtype=int)
    return [{"fpr": round(float(fpr[i]), 3), "tpr": round(float(tpr[i]), 3)} for i in idxs]


def train(synthetic: bool = True):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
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
    from sklearn.svm import SVC

    X, y = generate_synthetic_urls(1200)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    candidates = {
        "Random Forest (150 Estimators)": RandomForestClassifier(
            n_estimators=150, max_depth=8, random_state=42
        ),
        "Logistic Regression (L2)": make_pipeline(
            StandardScaler(), LogisticRegression(max_iter=500, random_state=42)
        ),
        "Support Vector Machine (RBF Kernel)": make_pipeline(
            StandardScaler(), SVC(probability=True, random_state=42)
        ),
    }

    models_report = []
    best_name, best_clf, best_f1 = None, None, -1.0
    best_cm = None
    best_roc = []

    for name, clf in candidates.items():
        clf.fit(X_train, y_train)
        t0 = time.perf_counter()
        probs = clf.predict_proba(X_test)[:, 1]
        latency_ms = round(((time.perf_counter() - t0) / len(X_test)) * 1000, 3)
        preds = (probs >= 0.5).astype(int)

        f1 = float(f1_score(y_test, preds, zero_division=0))
        entry = {
            "algorithm": name,
            "accuracy": round(float(accuracy_score(y_test, preds)), 3),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 3),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 3),
            "f1Score": round(f1, 3),
            "rocAuc": round(float(roc_auc_score(y_test, probs)), 3),
            "latencyMs": max(0.01, latency_ms),
            "isChampion": False,
        }
        models_report.append(entry)

        if f1 > best_f1:
            best_f1 = f1
            best_name = name
            best_clf = clf
            best_cm = confusion_matrix(y_test, preds, labels=[0, 1])
            fpr, tpr, _ = roc_curve(y_test, probs)
            best_roc = _sample_roc(fpr, tpr)

    for m in models_report:
        if m["algorithm"] == best_name:
            m["isChampion"] = True

    # Save champion model for live API inference
    joblib.dump(best_clf, MODELS_DIR / "url_model.joblib")

    # Feature importances from RF (or best tree model)
    rf = candidates["Random Forest (150 Estimators)"]
    importances = [
        {
            "feature": fname,
            "importance": round(float(imp), 3),
            "description": fdesc,
        }
        for (fname, fdesc), imp in sorted(
            zip(FEATURE_NAMES, rf.feature_importances_), key=lambda x: x[1], reverse=True
        )
    ]

    tn, fp, fn, tp = (int(v) for v in best_cm.ravel())
    save_metrics(
        "url",
        {
            "module": "url",
            "datasetName": "SYNTHETIC URL Corpus (replace with PhiUSIIL dataset)",
            "datasetSize": len(X),
            "methodology": {
                "split": "80% Train / 20% Stratified Holdout Test",
                "validation": "Computed on real holdout split (seed=42)",
                "featureCount": X.shape[1],
                "notes": (
                    "SYNTHETIC STAND-IN METRICS computed from actual train/test evaluation "
                    "on generated URL lexical features (zero page fetching). Replace with "
                    "PhiUSIIL Phishing URL Dataset for final benchmark."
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
    print(f"Saved URL champion model ({best_name}) and real test metrics.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--synthetic", action="store_true", default=True)
    args = parser.parse_args()
    train(synthetic=args.synthetic)
