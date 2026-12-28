"""Common utilities, artifact paths, and synthetic dataset generators for ML training."""

import json
from pathlib import Path
from typing import Any, Dict

BASE_DIR = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"
MODELS_DIR = ARTIFACTS_DIR / "models"
METRICS_DIR = ARTIFACTS_DIR / "metrics"
BLOOM_DIR = ARTIFACTS_DIR / "bloom"

for d in [ARTIFACTS_DIR, MODELS_DIR, METRICS_DIR, BLOOM_DIR]:
    d.mkdir(parents=True, exist_ok=True)


def save_metrics(module_name: str, metrics: Dict[str, Any]) -> Path:
    """Save metrics payload to JSON file in artifacts/metrics/."""
    file_path = METRICS_DIR / f"{module_name}.json"
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)
    return file_path


def load_metrics(module_name: str) -> Dict[str, Any]:
    """Load metrics payload from JSON file in artifacts/metrics/."""
    file_path = METRICS_DIR / f"{module_name}.json"
    if file_path.exists():
        with open(file_path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}
