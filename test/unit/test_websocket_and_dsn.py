"""Who may follow a scan over the WebSocket, and connection strings in the settings API."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from spiderfoot.api.routers import websocket as ws
from spiderfoot.auth import service as auth_service
from spiderfoot.auth.rbac import Role, UserContext
from spiderfoot.db.secret_options import SECRET_MASK, hide_password, mask_config, restore_masked, without_secrets


class FakeAuth:
    def token_to_user_context(self, token):
        if token != "good":
            raise ValueError(token)
        return UserContext(user_id="u", role=Role.VIEWER)

    def api_key_to_user_context(self, key):
        if key == "sf_scans":
            return UserContext(user_id="u", role=Role.VIEWER, metadata={"allowed_endpoints": "/ws/scans/*"})
        return UserContext(user_id="u", role=Role.VIEWER, metadata={"allowed_endpoints": "/api/v1/reports/*"})


@pytest.fixture()
def client(monkeypatch):
    async def stream(websocket, scan_id):
        await websocket.send_text(scan_id)
    monkeypatch.setattr(ws, "_polling_mode", stream)
    monkeypatch.setattr(ws, "_relay_mode", stream)
    monkeypatch.setattr(auth_service, "get_auth_service", FakeAuth)
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    app = FastAPI()
    app.include_router(ws.router, prefix="/ws")
    return TestClient(app)


@pytest.mark.parametrize("query", ["", "?token=bad", "?token=sf_reports"])
def test_a_scan_stream_needs_a_valid_token(client, query):
    with pytest.raises(WebSocketDisconnect) as refused, client.websocket_connect(f"/ws/scans/S1{query}") as c:
        c.receive_text()
    assert refused.value.code == 4003


@pytest.mark.parametrize("query", ["?token=good", "?token=sf_scans"])
def test_a_scan_stream_opens_with_a_token(client, query):
    with client.websocket_connect(f"/ws/scans/S1{query}") as c:
        assert c.receive_text() == "S1"


def test_a_scan_stream_is_open_when_sign_in_is_switched_off(client, monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "false")
    with client.websocket_connect("/ws/scans/S1") as c:
        assert c.receive_text() == "S1"


DSN = "postgresql://sf:p@ss:w/rd@db:5432/spiderfoot?sslmode=disable"


def test_hide_password():
    assert hide_password(DSN) == "postgresql://sf:***@db:5432/spiderfoot?sslmode=disable"
    assert hide_password("host=db password='a b' user=sf") == "host=db password=*** user=sf"
    assert hide_password("host=db password=ab user=sf") == "host=db password=*** user=sf"
    assert hide_password("/var/lib/sf.db") == "/var/lib/sf.db" and hide_password(None) == ""


def test_the_database_address_is_treated_as_a_secret():
    config = {"__database": DSN, "_maxthreads": 3}
    assert mask_config(config) == {"__database": SECRET_MASK, "_maxthreads": 3}
    assert restore_masked(mask_config(config), config) == config
    assert without_secrets(config) == {"_maxthreads": 3}


def test_the_summary_hides_the_password():
    from spiderfoot.config.app_config import AppConfig
    app_config = AppConfig()
    app_config.database.db_path = DSN
    assert "p@ss" not in str(app_config.summary()) and "db:5432" in app_config.summary()["db_path"]
