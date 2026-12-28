"""ML Lab metrics endpoint reading real evaluation JSON artifacts from disk."""

import json

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import settings
from app.core.deps import get_current_user
from app.schemas.auth import UserProfile

router = APIRouter(prefix="/ml", tags=["ML Lab"])


@router.get(
    "/metrics/{module}",
    summary="Retrieve ML model training metrics from artifacts/metrics/*.json",
)
async def get_ml_metrics(
    module: str,
    current_user: UserProfile = Depends(get_current_user),
):
    """
    Returns training metrics, confusion matrix, ROC curve, feature importances, and methodology
    loaded directly from `artifacts/metrics/{module}.json`.
    Available modules: url, email, password, login-anomaly, intrusion.
    """
    normalized = module.lower().strip()
    aliases = {
        "loginanomaly": "login-anomaly",
        "login_anomaly": "login-anomaly",
        "anomaly": "login-anomaly",
    }
    normalized = aliases.get(normalized, normalized)

    # Prevent path traversal
    allowed = {"url", "email", "password", "login-anomaly", "intrusion"}
    if normalized not in allowed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown ML module '{module}'. Valid modules: {sorted(allowed)}",
        )

    metrics_file = settings.METRICS_DIR / f"{normalized}.json"
    if not metrics_file.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Metrics artifact not found for '{normalized}'. Run training first.",
        )

    with open(metrics_file, "r", encoding="utf-8") as f:
        return json.load(f)
