"""CyberGuard Backend Test Suite"""

import pytest


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"
