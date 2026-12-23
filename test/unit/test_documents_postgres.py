"""Documents through the API against real PostgreSQL (``SF_TEST_POSTGRES=1 scripts/run-tests.sh``)."""
from __future__ import annotations

import os
import uuid

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

from fastapi.testclient import TestClient

from spiderfoot import SpiderFootDb
from spiderfoot.documents import extraction


@pytest.fixture()
def api(monkeypatch):
    """A client, and the headers of an admin and of a viewer."""
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    SpiderFootDb(SpiderFootDb.build_config_from_env(), init=True).close()
    from spiderfoot.auth import service as auth_service
    auth_service.reset_auth_service()
    svc = auth_service.get_auth_service()
    svc.initialize()
    from spiderfoot.api.main import app
    client = TestClient(app, raise_server_exceptions=False)
    headers = {}
    for role in ("admin", "viewer"):
        name = f"{role}-{uuid.uuid4().hex[:8]}"
        svc.create_user(name, f"{name}@example.invalid", "Str0ng-Test-Passw0rd!x", role=role)
        token = client.post("/api/v1/auth/login", json={"username": name, "password": "Str0ng-Test-Passw0rd!x"})
        headers[role] = {"Authorization": f"Bearer {token.json()['access_token']}"}
    return client, headers


def upload(api, data, name="notes.txt", role="admin"):
    client, headers = api
    return client.post("/api/v1/documents", files={"file": (name, data)}, headers=headers[role])


def test_upload_read_list_and_delete(api):
    client, headers = api
    unique = uuid.uuid4().hex[:12]
    text = f"Ask pat@{unique}.example.com about 8.8.8.8\0".replace("\0", "")
    r = upload(api, text.encode(), "../../notes.txt")
    assert r.status_code == 201, r.text
    doc = r.json()
    assert (doc["name"], doc["kind"], doc["already_uploaded"]) == ("notes.txt", "text", False)
    assert doc["indicators"]["email"] == [f"pat@{unique}.example.com"] and doc["created_by"].startswith("admin-")

    again = upload(api, text.encode(), "copy.txt")
    assert (again.status_code, again.json()["id"], again.json()["already_uploaded"]) == (200, doc["id"], True)

    listed = client.get("/api/v1/documents", headers=headers["viewer"]).json()
    assert doc["id"] in [d["id"] for d in listed["documents"]]
    assert all("text" not in d and "content" not in d for d in listed["documents"])
    assert client.get(f"/api/v1/documents/{doc['id']}", headers=headers["viewer"]).json()["text"] == text

    assert client.delete(f"/api/v1/documents/{doc['id']}", headers=headers["admin"]).status_code == 200
    assert client.get(f"/api/v1/documents/{doc['id']}", headers=headers["admin"]).status_code == 404


def test_who_may_do_what(api):
    client, headers = api
    assert client.get("/api/v1/documents").status_code == 401
    assert upload(api, b"x", role="viewer").status_code == 403
    assert client.delete(f"/api/v1/documents/{'0' * 32}", headers=headers["viewer"]).status_code == 403


def test_refused_uploads(api, monkeypatch):
    assert upload(api, b"").status_code == 422
    assert upload(api, b"\x7fELF" + bytes(500)).status_code == 415
    monkeypatch.setattr(extraction, "MAX_FILE_BYTES", 10)
    assert upload(api, b"x" * 11).status_code == 413


def test_a_scan_keeps_its_documents(api, monkeypatch):
    """The scan is handed the documents and the module that reads them, and a rerun is too."""
    client, headers = api
    from spiderfoot.api.routers import scan
    started = []
    monkeypatch.setattr("spiderfoot.celery_app.is_celery_available", lambda: False)
    monkeypatch.setattr(scan, "_spawn_isolated_scan", lambda *a: started.append(a))
    doc = upload(api, f"{uuid.uuid4().hex}.example.com".encode()).json()["id"]
    body = {"name": "t", "target": "example.com", "modules": ["sfp_email"], "documents": [doc]}
    r = client.post("/api/v1/scans", json=body, headers=headers["admin"])
    assert r.status_code == 201, r.text
    modules, config = started[0][4], started[0][5]
    assert "sfp_document_analyzer" in modules and config["_documents"] == doc

    restored = scan._config_from_scan({"__modules__": {}}, {"_documents": doc})
    assert restored["_documents"] == doc

    client.delete(f"/api/v1/documents/{doc}", headers=headers["admin"])
    assert client.post("/api/v1/scans", json=body, headers=headers["admin"]).status_code == 422
    assert client.post("/api/v1/scans", json={**body, "documents": ["x'; --"]}, headers=headers["admin"]).status_code == 422
