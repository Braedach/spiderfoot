"""The whole application against real PostgreSQL, using only /api/v1/ (``SF_TEST_POSTGRES=1 scripts/run-tests.sh``)."""
from __future__ import annotations

import os
import uuid

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

from fastapi.testclient import TestClient


@pytest.fixture()
def api(monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    from spiderfoot.auth import service as auth_service
    auth_service.reset_auth_service()
    svc = auth_service.get_auth_service()
    svc.initialize()
    name = f"admin-{uuid.uuid4().hex[:8]}"
    password = "Str0ng-Test-Passw0rd!x"
    svc.create_user(name, f"{name}@example.invalid", password, role="admin")
    from spiderfoot.api.main import app
    return TestClient(app, raise_server_exceptions=False), name, password


def test_sign_in_and_use_the_api_only_through_v1(api):
    c, name, password = api
    login = c.post("/api/v1/auth/login", json={"username": name, "password": password})
    assert login.status_code == 200, login.text
    h = {"Authorization": f"Bearer {login.json()['access_token']}"}

    assert c.get("/api/v1/scans", headers=h).status_code == 200
    assert c.get("/api/v1/workspaces", headers=h).status_code == 200
    assert c.get("/api/v1/auth/status").status_code == 200                       # public

    # the older paths are gone, signed in or not, and say where to go
    for path in ("/api/scans", "/api/workspaces", "/api/auth/login"):
        for headers in ({}, h):
            r = c.get(path, headers=headers)
            assert r.status_code == 410 and "/api/v1" in r.json()["error"]["message"], (path, r.status_code)
    assert c.post("/api/auth/login", json={"username": name, "password": password}).status_code == 410
