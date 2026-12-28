"""Analysis schemas for Password, URL, and Email analyzers."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class PasswordFeaturesRequest(BaseModel):
    """Features-only payload for password assessment. Raw passwords are strictly forbidden."""

    length: Optional[int] = Field(default=8, ge=0)
    upper: Optional[int] = Field(default=0, ge=0)
    lower: Optional[int] = Field(default=0, ge=0)
    digits: Optional[int] = Field(default=0, ge=0)
    symbols: Optional[int] = Field(default=0, ge=0)
    entropy: Optional[float] = Field(default=0.0, ge=0.0)
    has_repeats: Optional[bool] = Field(default=False, alias="hasRepeats")
    has_sequences: Optional[bool] = Field(default=False, alias="hasSequences")
    is_common: Optional[bool] = Field(default=False, alias="isCommon")

    model_config = ConfigDict(populate_by_name=True, extra="allow")

    @model_validator(mode="before")
    @classmethod
    def check_no_raw_password(cls, values: Any) -> Any:
        if isinstance(values, dict) and "password" in values:
            raise ValueError(
                "RAW_PASSWORD_NOT_ALLOWED: Raw password transmission is prohibited. Send features only."
            )
        return values


class PasswordMlVerdict(BaseModel):
    classifier: str
    resistanceScore: float = Field(alias="resistance_score")
    confidence: float
    ngramPerplexity: float = Field(alias="ngram_perplexity")
    maskAttackVulnerability: str = Field(alias="mask_attack_vulnerability")
    modelSummary: str = Field(alias="model_summary")

    model_config = ConfigDict(populate_by_name=True)


class PasswordAnalysisResponse(BaseModel):
    score: int
    strengthLabel: str = Field(alias="strength_label")
    shannonEntropy: float = Field(alias="shannon_entropy")
    bitStrength: int = Field(alias="bit_strength")
    patterns: Dict[str, Any]
    isCommon: bool = Field(alias="is_common")
    mlVerdict: PasswordMlVerdict = Field(alias="ml_verdict")

    model_config = ConfigDict(populate_by_name=True)


class UrlAnalysisRequest(BaseModel):
    url: str = Field(min_length=1, description="Candidate URL string for analysis (never fetched)")


class UrlIndicator(BaseModel):
    id: str
    label: str
    severity: str
    description: str
    impactScore: int = Field(default=0, alias="impact_score")

    model_config = ConfigDict(populate_by_name=True)


class UrlAnalysisResponse(BaseModel):
    inputUrl: str = Field(alias="input_url")
    cleanHost: str = Field(alias="clean_host")
    protocol: str
    isHttps: bool = Field(alias="is_https")
    isIpAddress: bool = Field(alias="is_ip_address")
    domainEntropy: float = Field(alias="domain_entropy")
    subdomainDepth: int = Field(alias="subdomain_depth")
    urlLength: int = Field(alias="url_length")
    typosquatMatch: Dict[str, Any] = Field(alias="typosquat_match")
    indicators: List[UrlIndicator]
    phishingProbability: float = Field(alias="phishing_probability")
    securityScore: int = Field(alias="security_score")
    verdict: str
    mlPrediction: Dict[str, Any] = Field(alias="ml_prediction")

    model_config = ConfigDict(populate_by_name=True)


class EmailAnalysisRequest(BaseModel):
    text: str = Field(min_length=1, max_length=50000, description="Pasted email body text")


class EmailAnalysisResponse(BaseModel):
    totalMatches: int = Field(alias="total_matches")
    riskScore: int = Field(alias="risk_score")
    phishingProbability: float = Field(alias="phishing_probability")
    categoryCounts: Dict[str, int] = Field(alias="category_counts")
    matches: List[Dict[str, Any]]
    segments: List[Dict[str, Any]]
    findings: List[Dict[str, Any]]
    mlClassification: Dict[str, Any] = Field(alias="ml_classification")

    model_config = ConfigDict(populate_by_name=True)
