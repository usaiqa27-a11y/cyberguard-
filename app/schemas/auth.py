"""Authentication Pydantic schemas."""

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserProfile(BaseModel):
    id: str
    email: EmailStr
    name: str
    role: str = "Cyber Hygiene Learner"
    avatarUrl: Optional[str] = Field(default=None, alias="avatar_url")
    createdAt: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(), alias="created_at"
    )

    model_config = ConfigDict(populate_by_name=True, from_attributes=True)


class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, description="User password must be at least 8 characters")
    name: str = Field(default="Security Explorer")


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str


class AuthResponse(BaseModel):
    token: str
    user: UserProfile
