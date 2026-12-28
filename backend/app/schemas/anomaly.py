"""Login anomaly event telemetry schemas."""

from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class LoginEvent(BaseModel):
    id: str
    timestamp: str
    ipAddress: str = Field(alias="ip_address")
    location: str
    device: str
    browser: str
    status: str  # 'SUCCESS' | 'FAILED' | 'BLOCKED'
    anomalyScore: int = Field(alias="anomaly_score")  # 0 - 100
    isSuspicious: bool = Field(alias="is_suspicious")
    anomalyReason: Optional[str] = Field(default=None, alias="anomaly_reason")

    model_config = ConfigDict(populate_by_name=True)
