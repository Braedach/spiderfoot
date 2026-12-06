"""The older unversioned /api/ paths are gone: every REST route lives under /api/v1/ only."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from spiderfoot.api.main import app
from spiderfoot.api.versioning import is_removed_legacy_path

ALLOWED_UNVERSIONED = ("/api/docs", "/api/redoc", "/api/openapi.json", "/docs/oauth2-redirect")


def _all_paths():
    out = set()
    for r in app.routes:
        contexts = list(r.effective_route_contexts()) if type(r).__name__ == "_IncludedRouter" else [r]
        out.update(c.path for c in contexts if getattr(c, "path", None))
    return out


def test_no_route_is_mounted_under_the_unversioned_api_prefix():
    stray = sorted(p for p in _all_paths() if p.startswith("/api/") and not p.startswith("/api/v1/")
                   and not p.startswith(ALLOWED_UNVERSIONED))
    assert not stray, stray


def test_rest_routes_exist_under_v1():
    paths = _all_paths()
    assert "/api/v1/scans" in paths and "/api/v1/auth/login" in paths and "/api/v1/workspaces" in paths


@pytest.mark.parametrize("path,removed", [
    ("/api/scans", True), ("/api/auth/login", True), ("/api/agents/report", True), ("/api/graphql", True),
    ("/api/v1/scans", False), ("/api/v1", False), ("/api/docs", False), ("/api/redoc", False),
    ("/api/openapi.json", False), ("/health", False), ("/ws/scan", False), ("/api-keys", False),
])
def test_which_paths_count_as_removed(path, removed):
    assert is_removed_legacy_path(path) is removed


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize("method,path", [("get", "/api/scans"), ("post", "/api/auth/login"), ("get", "/api/workspaces"),
                                           ("delete", "/api/scans/abc")])
def test_a_removed_path_answers_410_and_names_the_new_one_even_when_not_signed_in(client, method, path):
    r = getattr(client, method)(path)
    assert r.status_code == 410
    body = r.json()["error"]
    assert body["code"] == "API_PATH_REMOVED" and f"/api/v1{path[4:]}" in body["message"]
    assert f"/api/v1{path[4:]}" in r.headers["link"]


def test_v1_still_asks_for_a_sign_in_and_the_docs_stay(client):
    assert client.get("/api/v1/scans").status_code == 401
    assert client.get("/api/openapi.json").status_code == 200
    assert client.get("/api/docs").status_code == 200
