"""ML Model Registry: Loads offline-trained models with heuristic fallbacks."""

import logging
from typing import Any, Dict, Optional

import joblib

from app.core.config import settings

logger = logging.getLogger("cyberguard.ml")


class ModelRegistry:
    """Manages local scikit-learn/joblib models for inference with heuristic fallbacks."""

    def __init__(self):
        self._models: Dict[str, Any] = {}
        self.models_dir = settings.MODELS_DIR

    def load_all_models(self):
        """Scan artifacts/models/ and load available joblib models."""
        if not self.models_dir.exists():
            return

        model_files = {
            "url": "url_model.joblib",
            "email": "email_model.joblib",
            "password": "password_model.joblib",
            "anomaly": "anomaly_model.joblib",
            "risk": "risk_model.joblib",
        }

        for key, filename in model_files.items():
            path = self.models_dir / filename
            if path.exists():
                try:
                    self._models[key] = joblib.load(path)
                    logger.info(f"Loaded ML model '{key}' from {path}")
                except Exception as e:
                    logger.warning(f"Failed to load ML model '{key}': {e}")
            else:
                logger.debug(f"ML model '{key}' not found at {path}, using heuristic fallback.")

    def get_model(self, name: str) -> Optional[Any]:
        return self._models.get(name)

    def is_loaded(self, name: str) -> bool:
        return name in self._models

    def loaded_names(self) -> list[str]:
        return sorted(self._models.keys())


model_registry = ModelRegistry()
