"""Pytest configuration and shared fixtures for CyberGuard test suite."""

import os

os.environ["ENVIRONMENT"] = "test"
os.environ["TESTING"] = "1"

from app.core.rate_limit import limiter

limiter.enabled = False
