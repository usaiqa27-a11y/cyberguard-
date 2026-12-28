"""Application configuration using Pydantic Settings."""

from pathlib import Path
from typing import List, Union

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "CyberGuard API"
    VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False

    # Security & Auth
    SECRET_KEY: str = "cyberguard_super_secure_jwt_secret_key_2026_production_grade"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours

    # Database
    MONGODB_URL: str = "mongodb://localhost:27017"
    DATABASE_NAME: str = "cyberguard"
    TEST_DATABASE_NAME: str = "cyberguard_test"

    # CORS
    CORS_ORIGINS: Union[str, List[str]] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
    ]

    @field_validator("CORS_ORIGINS", mode="after")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str):
            if v.startswith("[") and v.endswith("]"):
                import json

                return json.loads(v)
            return [i.strip() for i in v.split(",") if i.strip()]
        return v

    # Rate Limiting
    RATE_LIMIT_DEFAULT: str = "100/minute"
    RATE_LIMIT_AUTH: str = "20/minute"
    RATE_LIMIT_ANALYZER: str = "60/minute"

    # Directories
    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent
    ARTIFACTS_DIR: Path = BASE_DIR / "artifacts"
    MODELS_DIR: Path = ARTIFACTS_DIR / "models"
    METRICS_DIR: Path = ARTIFACTS_DIR / "metrics"
    BLOOM_DIR: Path = ARTIFACTS_DIR / "bloom"

    # Demo Seed Credentials
    DEMO_USER_EMAIL: str = "demo@cyberguard.io"
    DEMO_USER_PASSWORD: str = "CyberGuard!2026"
    DEMO_USER_NAME: str = "Alex Rivera"
    DEMO_USER_ROLE: str = "Senior Cyber Analyst"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="allow",
    )

    def validate_production_secrets(self) -> None:
        if (
            self.ENVIRONMENT.lower() == "production"
            and self.SECRET_KEY == "cyberguard_super_secure_jwt_secret_key_2026_production_grade"
        ):
            raise RuntimeError(
                "SECRET_KEY must be overridden with a strong secret in production mode."
            )


settings = Settings()
settings.validate_production_secrets()
