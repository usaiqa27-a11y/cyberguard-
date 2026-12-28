"""Train compound cyber risk classifier modeling synergistic vulnerabilities."""

import argparse
import random

import joblib

from ml.common import MODELS_DIR


def generate_risk_samples(n_samples: int = 1200):
    X = []
    y = []

    for _ in range(n_samples):
        pwd = random.randint(0, 100)
        url = random.randint(0, 100)
        email = random.randint(0, 100)
        prac = random.randint(0, 100)

        # Baseline weighted average
        avg = 0.25 * (pwd + url + email + prac)

        # Multiplicative risk synergy
        if pwd < 50 and prac < 50:
            avg -= 8
        if url < 50 and email < 50:
            avg -= 6
        if pwd > 85 and prac > 85:
            avg += 4

        avg = max(0, min(100, avg))

        if avg >= 80:
            tier = 3  # Low
        elif avg >= 60:
            tier = 2  # Moderate
        elif avg >= 40:
            tier = 1  # High
        else:
            tier = 0  # Critical

        X.append([pwd, url, email, prac])
        y.append(tier)

    return X, y


def train(synthetic: bool = True):
    from sklearn.tree import DecisionTreeClassifier

    X, y = generate_risk_samples(1200)
    clf = DecisionTreeClassifier(max_depth=6, random_state=42)
    clf.fit(X, y)

    model_path = MODELS_DIR / "risk_model.joblib"
    joblib.dump(clf, model_path)
    print(f"Saved Risk model to {model_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--synthetic", action="store_true", default=True)
    args = parser.parse_args()
    train(synthetic=args.synthetic)
