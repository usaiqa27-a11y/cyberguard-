"""Structured request logging middleware with sensitive field redaction."""

import logging
import sys
import time
from typing import Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)

logger = logging.getLogger("cyberguard.api")

REDACTED_FIELDS = {
    "password",
    "token",
    "secret",
    "secret_key",
    "secretKey",
    "authorization",
    "passphrase",
    "private_key",
    "privateKeyPem",
}


def sanitize_dict(data: dict) -> dict:
    """Recursively redact sensitive keys from dictionary for safe logging."""
    sanitized = {}
    for k, v in data.items():
        if any(
            sensitive in k.lower() for sensitive in ["password", "secret", "token", "passphrase"]
        ):
            sanitized[k] = "[REDACTED]"
        elif isinstance(v, dict):
            sanitized[k] = sanitize_dict(v)
        elif isinstance(v, list):
            sanitized[k] = [sanitize_dict(item) if isinstance(item, dict) else item for item in v]
        else:
            sanitized[k] = v
    return sanitized


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Logs incoming HTTP requests and completion time without logging sensitive payload data."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start_time = time.time()
        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path

        # Process request
        response = await call_next(request)
        duration_ms = (time.time() - start_time) * 1000

        # Don't clutter logs with health checks
        if path != "/health":
            logger.info(
                f"{request.method} {path} - {response.status_code} ({duration_ms:.1f}ms) [client={client_ip}]"
            )

        return response
