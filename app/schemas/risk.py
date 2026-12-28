"""Risk assessment and history schemas."""

from datetime import datetime, timezone
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class ModuleScores(BaseModel):
    password: float = Field(ge=0, le=100, default=50.0)
    url: float = Field(ge=0, le=100, default=50.0)
    email: float = Field(ge=0, le=100, default=50.0)
    practices: float = Field(ge=0, le=100, default=50.0)


class ModuleWeights(BaseModel):
    password: float = Field(ge=0, default=0.25)
    url: float = Field(ge=0, default=0.25)
    email: float = Field(ge=0, default=0.25)
    practices: float = Field(ge=0, default=0.25)


class Recommendation(BaseModel):
    id: str
    module: str
    title: str
    description: str
    severity: str
    impactPoints: int = Field(default=0, alias="impact_points")
    actionRoute: str = Field(default="", alias="action_route")
    actionLabel: str = Field(default="", alias="action_label")

    model_config = ConfigDict(populate_by_name=True)


class RiskAssessRequest(BaseModel):
    scores: Optional[ModuleScores] = None
    password_score: Optional[float] = Field(default=None, ge=0, le=100)
    url_score: Optional[float] = Field(default=None, ge=0, le=100)
    email_score: Optional[float] = Field(default=None, ge=0, le=100)
    practices_score: Optional[float] = Field(default=None, ge=0, le=100)
    practicesAnswers: Optional[Dict[str, str]] = Field(default=None, alias="practices_answers")
    weights: Optional[ModuleWeights] = None

    model_config = ConfigDict(populate_by_name=True)


class AssessmentRecord(BaseModel):
    id: str
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(), alias="created_at"
    )
    compositeScore: int = Field(alias="composite_score")
    mlRiskScore: int = Field(alias="ml_risk_score")
    riskLevel: str = Field(alias="risk_level")
    moduleScores: ModuleScores = Field(alias="module_scores")
    weights: ModuleWeights
    recommendations: List[Recommendation] = Field(default_factory=list)

    model_config = ConfigDict(populate_by_name=True)


class PaginatedAssessmentResponse(BaseModel):
    items: List[AssessmentRecord]
    total: int
    limit: int
    offset: int
