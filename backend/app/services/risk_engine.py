"""Cyber Risk Assessment Engine combining individual modules into a unified score."""

from typing import Any, Dict, Optional

from app.services.model_registry import model_registry
from app.services.recommendations import generate_recommendations

DEFAULT_WEIGHTS = {
    "password": 0.25,
    "url": 0.25,
    "email": 0.25,
    "practices": 0.25,
}

_TIER_TO_SCORE = {
    0: 25,  # Critical
    1: 50,  # High
    2: 70,  # Moderate
    3: 90,  # Low
}
_TIER_TO_LABEL = {
    0: "Critical",
    1: "High",
    2: "Moderate",
    3: "Low",
}


def get_risk_level(score: int) -> str:
    """Map numeric score (0 - 100) to standardized Risk Level."""
    if score >= 80:
        return "Low"
    elif score >= 60:
        return "Moderate"
    elif score >= 40:
        return "High"
    return "Critical"


def calculate_composite_risk(
    scores: Dict[str, float],
    weights: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """Calculate weighted composite score, ML risk score, risk level, and recommendations."""
    effective_weights = dict(weights) if weights else dict(DEFAULT_WEIGHTS)
    for k in ["password", "url", "email", "practices"]:
        if k not in effective_weights or effective_weights[k] is None:
            effective_weights[k] = 0.25
        if effective_weights[k] < 0:
            raise ValueError(f"Weight for '{k}' cannot be negative.")

    sum_weights = (
        effective_weights["password"]
        + effective_weights["url"]
        + effective_weights["email"]
        + effective_weights["practices"]
    )
    if sum_weights <= 0:
        raise ValueError("At least one module weight must be greater than zero.")

    nw = {
        "password": effective_weights["password"] / sum_weights,
        "url": effective_weights["url"] / sum_weights,
        "email": effective_weights["email"] / sum_weights,
        "practices": effective_weights["practices"] / sum_weights,
    }

    pwd_s = float(scores.get("password", 0))
    url_s = float(scores.get("url", 0))
    email_s = float(scores.get("email", 0))
    prac_s = float(scores.get("practices", 0))

    raw_score = (
        pwd_s * nw["password"]
        + url_s * nw["url"]
        + email_s * nw["email"]
        + prac_s * nw["practices"]
    )

    composite_score = round(min(100.0, max(0.0, raw_score)))
    risk_level = get_risk_level(composite_score)

    # Compound non-linear ML risk model (uses trained DecisionTreeClassifier if loaded)
    risk_model = model_registry.get_model("risk")
    ml_confidence = 0.85
    ml_level = risk_level
    ml_model_name = "heuristic_synergy_fallback"

    if risk_model is not None:
        try:
            features = [[pwd_s, url_s, email_s, prac_s]]
            pred_class = int(risk_model.predict(features)[0])
            probs = risk_model.predict_proba(features)[0]
            ml_level = _TIER_TO_LABEL.get(pred_class, risk_level)
            ml_confidence = round(float(max(probs)), 3)
            # Expected score weighted by class probabilities
            expected = sum(
                _TIER_TO_SCORE.get(int(cls), 50) * float(p)
                for cls, p in zip(risk_model.classes_, probs)
            )
            # Blend expected ML score with synergy-adjusted composite for smooth readout
            ml_risk_score = round(min(100.0, max(0.0, expected * 0.45 + composite_score * 0.55)))
            ml_model_name = "decision_tree_risk_v1"
        except Exception:
            ml_risk_score = _synergy_fallback(composite_score, pwd_s, url_s, email_s, prac_s)
    else:
        ml_risk_score = _synergy_fallback(composite_score, pwd_s, url_s, email_s, prac_s)
        ml_level = get_risk_level(ml_risk_score)

    recommendations = generate_recommendations(scores, nw)

    return {
        "compositeScore": composite_score,
        "composite_score": composite_score,
        "mlRiskScore": ml_risk_score,
        "ml_risk_score": ml_risk_score,
        "ml_based": {
            "score": ml_risk_score,
            "level": ml_level,
            "confidence": ml_confidence,
            "model": ml_model_name,
        },
        "riskLevel": risk_level,
        "risk_level": risk_level,
        "level": risk_level,
        "moduleScores": scores,
        "module_scores": scores,
        "weights": effective_weights,
        "recommendations": recommendations,
    }


def _synergy_fallback(
    composite_score: int, pwd_s: float, url_s: float, email_s: float, prac_s: float
) -> int:
    ml_adjustment = 0
    if pwd_s < 50 and prac_s < 50:
        ml_adjustment -= 6
    if url_s < 50 and email_s < 50:
        ml_adjustment -= 5
    if pwd_s > 85 and prac_s > 85:
        ml_adjustment += 4
    return round(min(100.0, max(0.0, composite_score + ml_adjustment)))
