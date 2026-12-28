"""Login anomaly events endpoint backed by database per-user telemetry."""

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.deps import get_current_user, get_db
from app.schemas.auth import UserProfile

router = APIRouter(prefix="/anomaly", tags=["Login Anomaly"])


@router.get("/events", summary="Retrieve login anomaly telemetry events for current user")
async def get_anomaly_events(
    current_user: UserProfile = Depends(get_current_user),
    db=Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
):
    """
    Returns persisted login events for the authenticated user sorted newest first.
    Includes real login attempts recorded by /auth/login plus seeded demo telemetry.
    """
    cursor = (
        db["login_events"].find({"user_id": current_user.id}).sort([("timestamp", -1)]).limit(limit)
    )
    events = await cursor.to_list(length=limit)

    return [
        {
            "id": e.get("id", ""),
            "timestamp": e.get("timestamp", ""),
            "ipAddress": e.get("ipAddress") or e.get("ip", "unknown"),
            "location": e.get("location", "Unknown"),
            "device": e.get("device", "Unknown Device"),
            "browser": e.get("browser", "Unknown Browser"),
            "status": e.get("status", "SUCCESS"),
            "anomalyScore": int(e.get("anomalyScore", 0)),
            "isSuspicious": bool(e.get("isSuspicious", False)),
            "anomalyReason": e.get("anomalyReason"),
        }
        for e in events
    ]


@router.post(
    "/events/{event_id}/revoke",
    summary="Mark a login event/session as revoked (BLOCKED)",
)
async def revoke_anomaly_event(
    event_id: str,
    current_user: UserProfile = Depends(get_current_user),
    db=Depends(get_db),
):
    """Marks a login event belonging to the current user as BLOCKED."""
    event = await db["login_events"].find_one({"id": event_id, "user_id": current_user.id})
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Login event not found for this user.",
        )

    await db["login_events"].update_one(
        {"id": event_id, "user_id": current_user.id},
        {
            "$set": {
                "status": "BLOCKED",
                "isSuspicious": True,
                "anomalyReason": event.get("anomalyReason")
                or "Manually revoked by authenticated user.",
            }
        },
    )
    return {"id": event_id, "status": "BLOCKED"}
