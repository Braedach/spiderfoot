"""The agents service against the real auth service and PostgreSQL (``SF_TEST_POSTGRES=1 scripts/run-tests.sh``)."""
from __future__ import annotations

import os
import uuid

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

from fastapi.testclient import TestClient


@pytest.fixture()
def tokens(monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    from spiderfoot.auth import service as auth_service
    auth_service.reset_auth_service()
    svc = auth_service.get_auth_service()
    svc.initialize()
    out = {}
    for role in ("viewer", "analyst", "admin"):
        name = f"{role}-{uuid.uuid4().hex[:8]}"
        user = svc.create_user(name, f"{name}@example.invalid", "Str0ng-Test-Passw0rd!x", role=role)
        out[role] = svc._issue_login(user, "", "")["access_token"]
    return out


def test_roles_decide_what_the_agents_service_allows(tokens):
    from spiderfoot.agents import service
    c = TestClient(service.app, raise_server_exceptions=False)
    h = {r: {"Authorization": f"Bearer {t}"} for r, t in tokens.items()}
    assert c.get("/health").status_code == 200
    assert c.get("/status").status_code == 401
    assert c.post("/analyze", json={"events": []}).status_code == 401
    assert c.get("/status", headers=h["viewer"]).status_code == 200
    assert c.post("/analyze", json={"events": []}, headers=h["viewer"]).status_code == 403
    assert c.post("/analyze", json={"events": []}, headers=h["analyst"]).status_code not in (401, 403)
    assert c.post("/analyze", json={"events": []}, headers=h["admin"]).status_code not in (401, 403)
