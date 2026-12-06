"""The agents service signs its callers in and checks their role (it used to answer anyone who could reach it)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from spiderfoot.auth.rbac import Role, UserContext


class _Svc:
    def __init__(self, role):
        self.role = role

    def token_to_user_context(self, token):
        if token != "good":
            raise ValueError("bad token")
        return UserContext(user_id="u", username="u", role=self.role)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    from spiderfoot.agents import service
    return TestClient(service.app, raise_server_exceptions=False)


def _as(monkeypatch, role):
    monkeypatch.setattr("spiderfoot.auth.service.get_auth_service", lambda: _Svc(role))
    return {"Authorization": "Bearer good"}


GENERATE = [("post", "/report/start", {"events": []}), ("post", "/analyze", {"events": []}),
            ("post", "/process", {"events": []}), ("post", "/index/abc", None), ("post", "/iac/review", {})]
READ = [("get", "/status"), ("get", "/metrics"), ("get", "/index"), ("get", "/index/abc"),
        ("get", "/report/status/x"), ("get", "/report/result/x")]


def test_health_is_public(client):
    assert client.get("/health").status_code == 200


@pytest.mark.parametrize("method,path,body", GENERATE)
def test_no_sign_in_is_refused_on_generating_routes(client, method, path, body):
    assert getattr(client, method)(path, json=body).status_code == 401


@pytest.mark.parametrize("method,path", READ + [("get", "/openapi.json")])
def test_no_sign_in_is_refused_on_reading_routes(client, method, path):
    assert getattr(client, method)(path).status_code == 401


@pytest.mark.parametrize("method,path,body", GENERATE)
def test_a_viewer_may_not_start_work(client, monkeypatch, method, path, body):
    assert getattr(client, method)(path, json=body, headers=_as(monkeypatch, Role.VIEWER)).status_code == 403


@pytest.mark.parametrize("method,path", [("get", "/report/status/x"), ("get", "/status"), ("get", "/index")])
def test_a_viewer_may_read(client, monkeypatch, method, path):
    assert getattr(client, method)(path, headers=_as(monkeypatch, Role.VIEWER)).status_code not in (401, 403)


def test_an_analyst_passes_the_check_on_generating_routes(client, monkeypatch):
    r = client.post("/analyze", json={"events": []}, headers=_as(monkeypatch, Role.ANALYST))
    assert r.status_code not in (401, 403)


def test_every_route_is_covered(client):
    from spiderfoot.agents import service
    open_routes = {"/health", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}
    for route in service.app.routes:
        path = getattr(route, "path", "")
        if path in open_routes or not hasattr(route, "dependant"):
            continue
        assert any(getattr(d.call, "__qualname__", "").startswith("require_permission") for d in route.dependant.dependencies), path
