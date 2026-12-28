"""CyberGuard FastAPI application entry point."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from app.core.config import settings
from app.core.logging import RequestLoggingMiddleware
from app.core.rate_limit import limiter
from app.db.indexes import ensure_indexes
from app.db.mongo import db_manager
from app.routers import analyze, anomaly, auth, crypto, ml, risk
from app.services.model_registry import model_registry


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup: connect to DB, ensure indexes, load ML models, seed demo data."""
    await db_manager.connect()
    await ensure_indexes(db_manager.db)

    # Load offline-trained scikit-learn/joblib models into memory
    model_registry.load_all_models()

    # Seed demo accounts + sample history + anomaly events at startup
    try:
        from scripts.seed_demo import seed_demo_accounts

        await seed_demo_accounts(db_manager.db)
    except Exception as e:
        logging.getLogger("cyberguard.startup").warning(f"Demo seed skipped: {e}")

    yield  # Application runs

    await db_manager.close()


def create_application() -> FastAPI:
    app = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.VERSION,
        description=(
            "CyberGuard — AI-enhanced cybersecurity assessment platform API. "
            "Provides password analysis, URL phishing detection, email threat scanning, "
            "cyber risk scoring, crypto lab operations, and ML model metrics."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # ── Rate limiting ──────────────────────────────────────────────────────────
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    app.add_middleware(SlowAPIMiddleware)

    # ── CORS ───────────────────────────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID"],
    )

    # ── Request logging ────────────────────────────────────────────────────────
    app.add_middleware(RequestLoggingMiddleware)

    # ── Security headers ───────────────────────────────────────────────────────
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    # ── Uniform validation error shape ─────────────────────────────────────────
    @app.exception_handler(RequestValidationError)
    async def request_validation_exception_handler(request: Request, exc: RequestValidationError):
        errors = []
        raw_text = ""
        for err in exc.errors():
            loc = " → ".join(str(part) for part in err.get("loc", []) if part != "body")
            msg = err.get("msg", "Invalid value")
            raw_text += f" {msg}"
            errors.append({"field": loc or "body", "message": msg})

        code = "VALIDATION_ERROR"
        detail = (
            errors[0]["message"]
            if len(errors) == 1
            else "Request validation failed. Check the submitted fields."
        )
        if "RAW_PASSWORD_NOT_ALLOWED" in raw_text:
            code = "RAW_PASSWORD_NOT_ALLOWED"
            detail = "Raw password transmission is prohibited. Send features only."

        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": detail, "code": code, "errors": errors},
        )

    # ── Routers ────────────────────────────────────────────────────────────────
    app.include_router(auth.router)
    app.include_router(analyze.router)
    app.include_router(risk.router)
    app.include_router(crypto.router)
    app.include_router(ml.router)
    app.include_router(anomaly.router)

    @app.get("/health", tags=["System"], summary="Health check endpoint")
    async def health_check():
        return {
            "status": "healthy",
            "version": settings.VERSION,
            "db": "connected" if not db_manager.is_in_memory else "in-memory",
            "loadedModels": model_registry.loaded_names(),
        }

    return app


app = create_application()
