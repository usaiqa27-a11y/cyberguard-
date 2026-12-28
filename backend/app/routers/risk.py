"""Risk assessment and assessment history endpoints."""

import re
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.core.deps import get_current_user, get_db
from app.core.rate_limit import limiter
from app.schemas.auth import UserProfile
from app.schemas.risk import RiskAssessRequest
from app.services.practices import score_practices_answers
from app.services.risk_engine import DEFAULT_WEIGHTS, calculate_composite_risk

router = APIRouter(prefix="/risk", tags=["Risk Engine"])


@router.post("/assess", summary="Run composite cybersecurity risk assessment")
@limiter.limit("30/minute")
async def assess_risk(
    request: Request,
    payload: RiskAssessRequest,
    current_user: UserProfile = Depends(get_current_user),
    db=Depends(get_db),
):
    """
    Accepts module scores (either nested `scores` or flat `*_score` fields),
    optional `practicesAnswers` (recomputed server-side when supplied), and optional weights.
    Returns rule-based composite score, ML risk prediction, risk level, and recommendations.
    """
    if payload.scores is not None:
        scores = {
            "password": float(payload.scores.password),
            "url": float(payload.scores.url),
            "email": float(payload.scores.email),
            "practices": float(payload.scores.practices),
        }
    else:
        scores = {
            "password": float(payload.password_score if payload.password_score is not None else 50),
            "url": float(payload.url_score if payload.url_score is not None else 50),
            "email": float(payload.email_score if payload.email_score is not None else 50),
            "practices": float(
                payload.practices_score if payload.practices_score is not None else 50
            ),
        }

    # If raw questionnaire answers are provided, recompute practices score authoritatively on server
    if payload.practicesAnswers:
        scores["practices"] = float(score_practices_answers(payload.practicesAnswers))

    weights = None
    if payload.weights:
        weights = {
            "password": payload.weights.password,
            "url": payload.weights.url,
            "email": payload.weights.email,
            "practices": payload.weights.practices,
        }

    try:
        result = calculate_composite_risk(scores, weights)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        )

    record_id = f"asmt_{uuid.uuid4().hex[:12]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    effective_weights = weights or dict(DEFAULT_WEIGHTS)

    record = {
        "id": record_id,
        "user_id": current_user.id,
        "timestamp": now_iso,
        "created_at": now_iso,
        "compositeScore": result["compositeScore"],
        "composite_score": result["compositeScore"],
        "mlRiskScore": result["mlRiskScore"],
        "ml_risk_score": result["mlRiskScore"],
        "ml_based": result["ml_based"],
        "riskLevel": result["riskLevel"],
        "risk_level": result["riskLevel"],
        "moduleScores": scores,
        "module_scores": scores,
        "weights": effective_weights,
        "recommendations": result["recommendations"],
    }

    await db["assessments"].insert_one(record)

    return {
        "id": record_id,
        "timestamp": now_iso,
        "compositeScore": result["compositeScore"],
        "mlRiskScore": result["mlRiskScore"],
        "mlBased": result["ml_based"],
        "riskLevel": result["riskLevel"],
        "moduleScores": scores,
        "weights": effective_weights,
        "recommendations": result["recommendations"],
    }


@router.get("/history", summary="Retrieve assessment history for authenticated user")
async def get_risk_history(
    current_user: UserProfile = Depends(get_current_user),
    db=Depends(get_db),
    q: Optional[str] = Query(default=None, description="Text search filter"),
    level: Optional[str] = Query(
        default=None, description="Risk level filter: Low/Moderate/High/Critical"
    ),
    limit: Optional[int] = Query(default=None, ge=1, le=200),
    offset: Optional[int] = Query(default=None, ge=0),
    paged: Optional[bool] = Query(default=False),
):
    """
    Returns assessment history for the authenticated user only.
    Without pagination params: returns plain list (matches frontend AssessmentRecord[]).
    With limit/offset/paged=true: returns { items, total, limit, offset }.
    """
    query: dict = {"user_id": current_user.id}

    if level:
        query["riskLevel"] = level

    if q:
        safe_q = re.escape(q.strip())
        query["$or"] = [
            {"id": {"$regex": safe_q, "$options": "i"}},
            {"riskLevel": {"$regex": safe_q, "$options": "i"}},
            {"timestamp": {"$regex": safe_q, "$options": "i"}},
        ]

    cursor = db["assessments"].find(query).sort([("created_at", -1)])
    all_records = await cursor.to_list(length=500)

    def normalize(rec):
        return {
            "id": rec.get("id", ""),
            "timestamp": rec.get("timestamp") or rec.get("created_at", ""),
            "compositeScore": (
                rec.get("compositeScore")
                if rec.get("compositeScore") is not None
                else rec.get("composite_score", 0)
            ),
            "mlRiskScore": (
                rec.get("mlRiskScore")
                if rec.get("mlRiskScore") is not None
                else rec.get("ml_risk_score", 0)
            ),
            "mlBased": rec.get("ml_based"),
            "riskLevel": rec.get("riskLevel") or rec.get("risk_level", "High"),
            "moduleScores": rec.get("moduleScores") or rec.get("module_scores", {}),
            "weights": rec.get("weights", DEFAULT_WEIGHTS),
            "recommendations": rec.get("recommendations", []),
        }

    normalized = [normalize(r) for r in all_records]

    if paged or (limit is not None) or (offset is not None):
        eff_limit = limit or 20
        eff_offset = offset or 0
        total = len(normalized)
        page = normalized[eff_offset : eff_offset + eff_limit]
        return {"items": page, "total": total, "limit": eff_limit, "offset": eff_offset}

    return normalized


@router.delete(
    "/history/{assessment_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a specific assessment record",
)
async def delete_assessment(
    assessment_id: str,
    current_user: UserProfile = Depends(get_current_user),
    db=Depends(get_db),
):
    result = await db["assessments"].delete_one({"id": assessment_id, "user_id": current_user.id})
    if result.deleted_count == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment record not found or not owned by this user.",
        )
