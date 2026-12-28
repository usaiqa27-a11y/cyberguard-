"""Rate limiting setup using slowapi."""

import os

from slowapi import Limiter
from slowapi.util import get_remote_address

from app.core.config import settings

is_test = settings.ENVIRONMENT == "test" or os.environ.get("TESTING") == "1"

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[settings.RATE_LIMIT_DEFAULT],
    storage_uri="memory://",
    enabled=not is_test,
)
