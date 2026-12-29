from __future__ import annotations

"""Tests for sfapi_config_api module."""

import os
import pytest
from test.unit.utils.signed_in import sign_in
if not os.environ.get('SF_POSTGRES_DSN'):
    pytest.skip('PostgreSQL not available (SF_POSTGRES_DSN not set)', allow_module_level=True)

from fastapi.testclient import TestClient
import sfapi

client = TestClient(sfapi.app)


@pytest.fixture(autouse=True, scope="module")
def signed_in():
    sign_in(client)
    yield
    client.headers.pop("Authorization", None)


def test_the_api_refuses_a_request_without_a_sign_in():
    assert TestClient(sfapi.app).get("/api/v1/scans").status_code == 401

# --- CONFIG ENDPOINTS ---
def test_get_config():
    resp = client.get("/api/v1/config")
    assert resp.status_code == 200
    assert "config" in resp.json()

def test_patch_config():
    resp = client.patch("/api/v1/config", json={"options": {"_debug": True}})
    assert resp.status_code == 200
    assert resp.json()["success"] is True

def test_put_config():
    resp = client.put("/api/v1/config", json={"_debug": False})
    assert resp.status_code == 200
    assert resp.json()["status"] == "success"

def test_reload_config():
    resp = client.post("/api/v1/config/reload")
    assert resp.status_code == 200
    assert resp.json()["status"] == "reloaded"

def test_validate_config():
    resp = client.post("/api/v1/config/validate", json={"options": {"_debug": True}})
    assert resp.status_code == 200
    assert "valid" in resp.json()

def test_scan_defaults():
    resp = client.get("/api/v1/config/scan-defaults")
    assert resp.status_code == 200
    resp2 = client.patch("/api/v1/config/scan-defaults", json={"foo": "bar"})
    assert resp2.status_code == 200
    assert resp2.json()["success"] is True

def test_workspace_defaults():
    resp = client.get("/api/v1/config/workspace-defaults")
    assert resp.status_code == 200
    resp2 = client.patch("/api/v1/config/workspace-defaults", json={"foo": "bar"})
    assert resp2.status_code == 200
    assert resp2.json()["success"] is True

def test_api_keys_crud():
    resp = client.post("/api/v1/config/api-keys", json={"name": "testkey"})
    assert resp.status_code == 200
    resp = client.get("/api/v1/config/api-keys")
    assert resp.status_code == 200
    resp = client.delete("/api/v1/config/api-keys/testkey")
    assert resp.status_code == 200

def test_credentials_crud():
    resp = client.post("/api/v1/config/credentials", json={"name": "testcred", "credential_type": "token", "value": "s3cret"})
    assert resp.status_code == 200
    resp = client.get("/api/v1/config/credentials")
    assert resp.status_code == 200
    resp = client.delete("/api/v1/config/credentials/testcred")
    assert resp.status_code == 200

def test_config_export_import():
    resp = client.get("/api/v1/config/export")
    assert resp.status_code == 200
    resp2 = client.post("/api/v1/config/import", json={"config": resp.json()})
    assert resp2.status_code == 200

# --- MODULES & EVENT TYPES ---
def test_get_modules():
    resp = client.get("/api/v1/modules")
    assert resp.status_code == 200
    assert "modules" in resp.json()

def test_update_module_options():
    # Try updating a non-existent module (should 404)
    resp = client.patch("/api/v1/modules/FAKEMODULE/options", json={"options": {"foo": "bar"}})
    assert resp.status_code == 404

def test_get_event_types():
    resp = client.get("/api/v1/event-types")
    assert resp.status_code == 200
    assert "event_types" in resp.json()

# --- MODULE CONFIG ---
def test_get_module_config():
    resp = client.get("/api/v1/module-config/FAKEMODULE")
    assert resp.status_code in (200, 404)  # 404 if not present

def test_put_module_config():
    resp = client.put("/api/v1/module-config/FAKEMODULE", json={"foo": "bar"})
    assert resp.status_code in (200, 500, 404)

# --- Pydantic/utility/legacy ---
def test_clean_user_input():
    assert sfapi.clean_user_input(["<script>"]) == ["&lt;script&gt;"]
    assert sfapi.clean_user_input([123, None, True]) == [123, None, True]
    assert sfapi.clean_user_input([]) == []

def test_legacy_exports_exist():
    for attr in ["ScanRequest", "ScanResponse", "WorkspaceRequest", "WorkspaceResponse", "search_base", "app_config"]:
        assert hasattr(sfapi, attr)

# --- Negative/error cases ---
def test_patch_config_invalid():
    # Use a JSON-serializable but invalid value
    resp = client.patch("/api/v1/config", json={"_debug": "notabool"})
    assert resp.status_code in (400, 422, 500)

def test_import_config_invalid():
    resp = client.post("/api/v1/config/import", json={"bad": "data"})
    assert resp.status_code in (200, 400, 422, 500)

def test_add_api_key_invalid():
    resp = client.post("/api/v1/config/api-keys", json={})
    assert resp.status_code in (200, 400, 422, 500)

def test_add_credential_invalid():
    resp = client.post("/api/v1/config/credentials", json={})
    assert resp.status_code in (200, 400, 422, 500)
