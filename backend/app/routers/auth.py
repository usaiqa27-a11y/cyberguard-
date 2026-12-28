"""Authentication and user profile endpoints with real login anomaly recording."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.core.deps import get_current_user, get_db
from app.core.security import create_access_token, hash_password, verify_password
from app.schemas.auth import AuthResponse, UserLoginRequest, UserProfile, UserRegisterRequest
from app.services.model_registry import model_registry

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _score_login_anomaly(
    hour: int,
    unfamiliar_device: bool,
    failed_prior: int,
    ip_address: str,
) -> tuple[int, bool, str | None]:
    """Score a login attempt using IsolationForest model (or heuristic fallback)."""
    is_local = ip_address in ("127.0.0.1", "::1", "testclient", "localhost")
    tor_or_proxy = 0
    velocity_kmh = 0.0 if is_local else (350.0 if unfamiliar_device else 15.0)
    reasons: list[str] = []

    if hour < 6:
        reasons.append(f"Unusual access hour ({hour:02d}:00 UTC)")
    if unfamiliar_device:
        reasons.append("Unrecognized device/browser user-agent")
    if failed_prior >= 3:
        reasons.append(f"{failed_prior} consecutive failed login attempts")

    anomaly_model = model_registry.get_model("anomaly")
    if anomaly_model is not None:
        try:
            vec = [[hour, velocity_kmh, failed_prior, 1 if unfamiliar_device else 0, tor_or_proxy]]
            pred = int(anomaly_model.predict(vec)[0])  # -1 = anomaly, 1 = normal
            raw_score = float(anomaly_model.decision_function(vec)[0])
            # Convert decision_function (higher = normal, ~ -0.3..+0.3) to 0..100 risk score
            norm_score = int(max(4, min(98, round((0.25 - raw_score) / 0.55 * 100))))
            if failed_prior >= 3:
                norm_score = max(norm_score, 72)
            suspicious = pred == -1 or norm_score >= 60 or failed_prior >= 3
            return norm_score, suspicious, "; ".join(reasons) if suspicious and reasons else None
        except Exception:
            pass

    # Deterministic fallback heuristic
    score = 10
    if hour < 6:
        score += 22
    if unfamiliar_device:
        score += 28
    score += min(40, failed_prior * 15)
    score = min(98, score)
    suspicious = score >= 60
    return score, suspicious, "; ".join(reasons) if suspicious and reasons else None


async def _record_login_event(
    db,
    user_id: str,
    request: Request,
    status_label: str,
) -> None:
    """Persist every login attempt into login_events with anomaly score."""
    now = datetime.now(timezone.utc)
    ip_address = request.client.host if request.client else "127.0.0.1"
    user_agent = (request.headers.get("user-agent") or "Unknown Client")[:120]

    # Classify device/browser simply without external lookups
    ua_lower = user_agent.lower()
    if "windows" in ua_lower:
        device = "Windows PC"
    elif "macintosh" in ua_lower or "mac os" in ua_lower:
        device = "MacBook / macOS"
    elif "iphone" in ua_lower:
        device = "iPhone"
    elif "android" in ua_lower:
        device = "Android Device"
    elif "linux" in ua_lower:
        device = "Linux Workstation"
    else:
        device = "Web / API Client"

    if "edg" in ua_lower:
        browser = "Edge"
    elif "chrome" in ua_lower:
        browser = "Chrome"
    elif "firefox" in ua_lower:
        browser = "Firefox"
    elif "safari" in ua_lower:
        browser = "Safari"
    else:
        browser = user_agent.split(" ")[0][:28]

    # Check prior events for this user
    prior_events = (
        await db["login_events"]
        .find({"user_id": user_id})
        .sort([("timestamp", -1)])
        .to_list(length=10)
    )
    known_devices = {e.get("device") for e in prior_events if e.get("status") == "SUCCESS"}
    unfamiliar_device = bool(known_devices) and device not in known_devices

    failed_streak = 0
    for evt in prior_events:
        if evt.get("status") == "FAILED":
            failed_streak += 1
        else:
            break
    if status_label == "FAILED":
        failed_streak += 1

    anomaly_score, is_suspicious, reason = _score_login_anomaly(
        hour=now.hour,
        unfamiliar_device=unfamiliar_device,
        failed_prior=failed_streak,
        ip_address=ip_address,
    )

    event_doc = {
        "id": f"evt_{uuid.uuid4().hex[:10]}",
        "user_id": user_id,
        "timestamp": now.isoformat(),
        "ipAddress": ip_address,
        "location": (
            "Local Network" if ip_address in ("127.0.0.1", "::1", "testclient") else "Client IP"
        ),
        "device": device,
        "browser": browser,
        "status": status_label,
        "anomalyScore": anomaly_score,
        "isSuspicious": is_suspicious,
        "anomalyReason": reason,
    }
    await db["login_events"].insert_one(event_doc)


@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new cybersecurity explorer profile",
)
async def register_user(payload: UserRegisterRequest, db=Depends(get_db)):
    email_norm = str(payload.email).lower().strip()

    existing = await db["users"].find_one({"email": email_norm})
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    user_id = f"usr_{uuid.uuid4().hex[:10]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    avatar_url = f"https://api.dicebear.com/7.x/identicon/svg?seed={email_norm}"
    role = "Cyber Hygiene Learner"

    user_doc = {
        "id": user_id,
        "email": email_norm,
        "name": payload.name.strip() or "Security Explorer",
        "role": role,
        "avatar_url": avatar_url,
        "avatarUrl": avatar_url,
        "password_hash": hash_password(payload.password),
        "created_at": now_iso,
        "createdAt": now_iso,
    }
    await db["users"].insert_one(user_doc)

    token = create_access_token(subject=user_id)
    profile = UserProfile(
        id=user_id,
        email=email_norm,
        name=user_doc["name"],
        role=role,
        avatarUrl=avatar_url,
        createdAt=now_iso,
    )

    return AuthResponse(token=token, user=profile)


@router.post(
    "/login",
    response_model=AuthResponse,
    summary="Authenticate user and return signed JWT token",
)
async def login_user(request: Request, payload: UserLoginRequest, db=Depends(get_db)):
    email_norm = str(payload.email).lower().strip()

    user_doc = await db["users"].find_one({"email": email_norm})
    # Ensure demo accounts exist if login happens in an unseeded test DB
    if not user_doc and email_norm in (
        "demo@cyberguard.io",
        "security.analyst@cyberguard.io",
        "demo@cyberguard.app",
    ):
        from scripts.seed_demo import seed_demo_accounts

        await seed_demo_accounts(db)
        user_doc = await db["users"].find_one({"email": email_norm})

    if not user_doc or not verify_password(payload.password, user_doc.get("password_hash", "")):
        if user_doc:
            await _record_login_event(db, user_doc.get("id", email_norm), request, "FAILED")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    user_id = user_doc.get("id", str(user_doc.get("_id")))
    await _record_login_event(db, user_id, request, "SUCCESS")

    token = create_access_token(subject=user_id)
    profile = UserProfile(
        id=user_id,
        email=user_doc["email"],
        name=user_doc.get("name", "Security Explorer"),
        role=user_doc.get("role", "Cyber Hygiene Learner"),
        avatarUrl=user_doc.get("avatarUrl") or user_doc.get("avatar_url"),
        createdAt=user_doc.get("createdAt") or user_doc.get("created_at"),
    )

    return AuthResponse(token=token, user=profile)


@router.get(
    "/me",
    response_model=UserProfile,
    summary="Get authenticated user profile",
)
async def get_me(current_user: UserProfile = Depends(get_current_user)):
    return current_user
