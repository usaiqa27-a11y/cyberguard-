"""Orchestrate training of all offline ML models and export of metrics artifacts."""

import argparse
import sys
from pathlib import Path

# Ensure project root is in sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))


def train_all(synthetic: bool = True):
    print("=" * 60)
    print("CyberGuard ML Pipeline: Training all offline models")
    print(f"Mode: {'Synthetic' if synthetic else 'Production datasets'}")
    print("=" * 60)

    from ml.train_url import train as train_url

    print("\n[1/6] Training URL Phishing Classifier...")
    train_url(synthetic=synthetic)

    from ml.train_email import train as train_email

    print("\n[2/6] Training Email Threat NLP Classifier...")
    train_email(synthetic=synthetic)

    from ml.train_password import train as train_password

    print("\n[3/6] Training Password Structural Resilience Classifier...")
    train_password(synthetic=synthetic)

    from ml.train_anomaly import train as train_anomaly

    print("\n[4/6] Training IAM Login Anomaly Model...")
    train_anomaly(synthetic=synthetic)

    from ml.train_risk import train as train_risk

    print("\n[5/6] Training Compound Cyber Risk Model...")
    train_risk(synthetic=synthetic)

    from ml.train_intrusion import train as train_intrusion

    print("\n[6/6] Training Network Intrusion Detection Model...")
    train_intrusion(synthetic=synthetic)

    print("\n" + "=" * 60)
    print("All ML training completed successfully. Artifacts ready.")
    print("=" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train all CyberGuard ML models")
    parser.add_argument(
        "--synthetic", action="store_true", default=True, help="Use synthetic dataset generators"
    )
    args = parser.parse_args()
    train_all(synthetic=args.synthetic)
