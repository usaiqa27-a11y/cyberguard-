"""FastAPI dependencies for database access and authenticated user extraction."""

from typing import Optional

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.security import decode_access_token
from app.db.mongo import get_database
from app.schemas.auth import UserProfile

security_scheme = HTTPBearer(auto_error=False)


async def get_db():
    """Dependency returning the active database instance."""
    return await get_database()


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(security_scheme),
    db=Depends(get_db),
) -> UserProfile:
    """Validate Bearer JWT token and return active UserProfile, or raise 401."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    payload = decode_access_token(token)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = payload["sub"]
    user_doc = await db["users"].find_one({"$or": [{"id": user_id}, {"email": user_id}]})
    if not user_doc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account associated with this token was not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return UserProfile(
        id=user_doc.get("id", str(user_doc.get("_id", user_id))),
        email=user_doc["email"],
        name=user_doc.get("name", "Security Explorer"),
        role=user_doc.get("role", "Cyber Hygiene Learner"),
        avatarUrl=user_doc.get("avatarUrl") or user_doc.get("avatar_url"),
        createdAt=user_doc.get("createdAt") or user_doc.get("created_at"),
    )


async def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(security_scheme),
    db=Depends(get_db),
) -> Optional[UserProfile]:
    """Return UserProfile if valid token present, otherwise None."""
    if not credentials or not credentials.credentials:
        return None
    try:
        return await get_current_user(credentials, db)
    except HTTPException:
        return None
