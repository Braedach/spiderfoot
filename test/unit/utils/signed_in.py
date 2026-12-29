"""A test client signed in as a real administrator, for tests that use the API with a real database."""
from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from spiderfoot.api import rate_limit_middleware
from spiderfoot.auth import service as auth_service
from spiderfoot.db.repositories.factory import reset_repository_factory
from spiderfoot.security.rate_limiter import RateLimiterService


def sign_in(client: TestClient) -> None:
    """Create an administrator, sign in through the API and send its token with every request of ``client``."""
    if rate_limit_middleware._limiter is None:  # another test's reset_rate_limit_state() cleared the one the app made
        rate_limit_middleware._limiter = RateLimiterService()
    reset_repository_factory()  # an earlier test can leave a scanner's stand-in configuration behind
    auth_service.reset_auth_service()
    service = auth_service.get_auth_service()
    service.initialize()
    name = f"admin-{uuid.uuid4().hex[:8]}"
    password = "Str0ng-Test-Passw0rd!x"
    service.create_user(name, f"{name}@example.invalid", password, role="admin")
    reply = client.post("/api/v1/auth/login", json={"username": name, "password": password})
    assert reply.status_code == 200, reply.text
    client.headers["Authorization"] = f"Bearer {reply.json()['access_token']}"
