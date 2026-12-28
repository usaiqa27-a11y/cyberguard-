"""Train offline email phishing classifier and export REAL holdout evaluation metrics."""

import argparse
import random
import time

import joblib
import numpy as np

from ml.common import MODELS_DIR, save_metrics

LEGIT_TEMPLATES = [
    "Hi team, please find attached the meeting minutes from yesterday's {topic} sync.",
    "Your package #{num} has been shipped and will arrive on Friday. Tracking details inside.",
    "Weekly newsletter: top trends in modern {topic} and software architecture.",
    "Reminder: your appointment is scheduled for next Tuesday at {num}:00 AM.",
    "Thank you for attending our {topic} seminar. Slides and recordings are now available.",
    "Sprint planning starts in {num} minutes in conference room B. Please review the backlog.",
    "Welcome to the engineering workspace! Check the documentation to get started with {topic}.",
    "Code review feedback requested on pull request #{num} for the {topic} module.",
    "Receipt for your monthly {topic} subscription. No action is required from you.",
]

PHISH_TEMPLATES = [
    "URGENT ACTION REQUIRED: Your account will be suspended today. Verify your password immediately.",
    "Final notice: Unauthorized access detected from {loc}. Enter your PIN to confirm your identity.",
    "Wire transfer of ${num} required within 24 hours to prevent legal action and penalties apply.",
    "Security alert: Your credentials are compromised. Click here to log in and reset credentials.",
    "CEO directive: Buy {num} gift cards immediately and send the codes. Treat as confidential.",
    "Update your billing details now or your account will be terminated within 24 hours.",
    "Overdue payment notice: send cryptocurrency payment to bitcoin wallet address #{num}.",
    "Direct deposit update required: fill out this form with your banking password immediately.",
    "Act now to avoid arrest warrant or legal action regarding unpaid balance #{num}.",
]

TOPICS = ["cloud", "security", "database", "API", "design", "backend", "DevOps", "analytics"]
LOCS = ["Moscow", "St. Petersburg", "unknown proxy", "overseas IP", "TOR exit node"]


def generate_synthetic_corpus(n_samples: int = 800, seed: int = 42):
    rng = random.Random(seed)
    texts, labels = [], []
    for _ in range(n_samples // 2):
        t = rng.choice(LEGIT_TEMPLATES).format(topic=rng.choice(TOPICS), num=rng.randint(10, 999))
        if rng.random() < 0.12:
            # Slight overlap noise so metrics are realistic
            t += " Please review this urgent update when you have time."
        texts.append(t)
        labels.append(0)
    for _ in range(n_samples // 2):
        t = rng.choice(PHISH_TEMPLATES).format(loc=rng.choice(LOCS), num=rng.randint(100, 9999))
        if rng.random() < 0.08:
            t = "Hello team, " + t.replace("URGENT ACTION REQUIRED: ", "")
        texts.append(t)
        labels.append(1)
    return texts, np.array(labels)


def _sample_roc(fpr, tpr, max_points: int = 16):
    idxs = (
        range(len(fpr))
        if len(fpr) <= max_points
        else np.linspace(0, len(fpr) - 1, max_points, dtype=int)
    )
    return [{"fpr": round(float(fpr[i]), 3), "tpr": round(float(tpr[i]), 3)} for i in idxs]


def train(synthetic: bool = True):
    from sklearn.feature_extraction.text import TfidfVectorizer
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
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.pipeline import Pipeline

    texts, y = generate_synthetic_corpus(800)
    X_train, X_test, y_train, y_test = train_test_split(
        texts, y, test_size=0.2, random_state=42, stratify=y
    )

    candidates = {
        "TF-IDF + Logistic Regression": Pipeline(
            [
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1, stop_words="english")),
                ("clf", LogisticRegression(C=2.0, max_iter=500, random_state=42)),
            ]
        ),
        "TF-IDF + Multinomial Naive Bayes": Pipeline(
            [
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1, stop_words="english")),
                ("clf", MultinomialNB(alpha=0.5)),
            ]
        ),
    }

    models_report = []
    best_name, best_clf, best_f1, best_cm, best_roc = None, None, -1.0, None, []

    for name, pipe in candidates.items():
        pipe.fit(X_train, y_train)
        t0 = time.perf_counter()
        probs = pipe.predict_proba(X_test)[:, 1]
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
            best_f1 = f1
            best_name = name
            best_clf = pipe
            best_cm = confusion_matrix(y_test, preds, labels=[0, 1])
            fpr, tpr, _ = roc_curve(y_test, probs)
            best_roc = _sample_roc(fpr, tpr)

    for m in models_report:
        if m["algorithm"] == best_name:
            m["isChampion"] = True

    joblib.dump(best_clf, MODELS_DIR / "email_model.joblib")

    # Top weighted TF-IDF terms from LogisticRegression
    lr_pipe = candidates["TF-IDF + Logistic Regression"]
    vec = lr_pipe.named_steps["tfidf"]
    coef = lr_pipe.named_steps["clf"].coef_[0]
    top_idx = np.argsort(np.abs(coef))[::-1][:6]
    max_w = float(np.max(np.abs(coef[top_idx]))) or 1.0
    importances = [
        {
            "feature": str(vec.get_feature_names_out()[i]),
            "importance": round(float(abs(coef[i]) / max_w), 3),
            "description": (
                "Strong phishing indicator n-gram"
                if coef[i] > 0
                else "Strong benign email indicator n-gram"
            ),
        }
        for i in top_idx
    ]

    tn, fp, fn, tp = (int(v) for v in best_cm.ravel())
    save_metrics(
        "email",
        {
            "module": "email",
            "datasetName": "SYNTHETIC Email Corpus (replace with Kaggle Phishing + SMS Spam)",
            "datasetSize": len(texts),
            "methodology": {
                "split": "80% Train / 20% Stratified Holdout Test",
                "validation": "Computed on real holdout split (seed=42)",
                "featureCount": int(len(vec.get_feature_names_out())),
                "notes": (
                    "SYNTHETIC STAND-IN METRICS computed from actual TF-IDF holdout evaluation. "
                    "Replace with Kaggle Phishing Email Dataset & SMS Spam Collection."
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
    print(f"Saved Email champion model ({best_name}) and real test metrics.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--synthetic", action="store_true", default=True)
    args = parser.parse_args()
    train(synthetic=args.synthetic)
