from __future__ import annotations

"""Tests for sfapi_scan_api module."""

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

# --- SCAN ENDPOINTS ---
def test_list_scans():
    resp = client.get("/api/v1/scans")
    assert resp.status_code == 200
    assert "items" in resp.json() and "total" in resp.json()

def test_create_scan_invalid():
    # Missing required fields
    resp = client.post("/api/v1/scans", json={})
    assert resp.status_code in (400, 422)

def test_get_scan_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID")
    assert resp.status_code == 404

def test_delete_scan_not_found():
    resp = client.delete("/api/v1/scans/FAKESCANID")
    assert resp.status_code == 404

def test_delete_scan_full_not_found():
    resp = client.delete("/api/v1/scans/FAKESCANID/full")
    assert resp.status_code == 404

def test_stop_scan_not_found():
    resp = client.post("/api/v1/scans/FAKESCANID/stop")
    assert resp.status_code == 404

def test_export_scan_event_results_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID/events/export")
    assert resp.status_code in (404, 500)

def test_export_scan_json_multi_empty():
    resp = client.get("/api/v1/scans/export-multi?ids=FAKESCANID")
    assert resp.status_code in (200, 404)
    if resp.status_code == 200:
        assert resp.headers["content-type"].startswith("application/json")

def test_export_scan_search_results_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID/search/export")
    assert resp.status_code in (404, 500)

def test_export_scan_viz_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID/viz")
    assert resp.status_code == 404

def test_export_scan_viz_multi_empty():
    resp = client.get("/api/v1/scans/viz-multi?ids=FAKESCANID")
    assert resp.status_code in (404, 400)

def test_get_scan_options_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID/options")
    assert resp.status_code == 200
    assert resp.json() == {}

def test_rerun_scan_not_found():
    resp = client.post("/api/v1/scans/FAKESCANID/rerun")
    assert resp.status_code == 404

def test_rerun_scan_multi_empty():
    resp = client.post("/api/v1/scans/rerun-multi?ids=FAKESCANID")
    assert resp.status_code == 200
    assert "new_scan_ids" in resp.json()

def test_clone_scan_not_found():
    resp = client.post("/api/v1/scans/FAKESCANID/clone")
    assert resp.status_code == 404

def test_set_results_false_positive_invalid():
    resp = client.post("/api/v1/scans/FAKESCANID/results/falsepositive", json={"resultids": ["id1"], "fp": "2"})
    assert resp.status_code in (400, 422)

def test_export_scan_logs_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID/logs/export")
    assert resp.status_code == 404

def test_export_scan_correlations_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID/correlations/export")
    assert resp.status_code == 404

def test_get_scan_metadata_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID/metadata")
    assert resp.status_code == 404

def test_update_scan_metadata_not_found():
    resp = client.patch("/api/v1/scans/FAKESCANID/metadata", json={"foo": "bar"})
    assert resp.status_code == 404

def test_get_scan_notes_not_found():
    resp = client.get("/api/v1/scans/FAKESCANID/notes")
    assert resp.status_code == 404

def test_update_scan_notes_not_found():
    resp = client.patch("/api/v1/scans/FAKESCANID/notes", json="test note")
    assert resp.status_code == 404

def test_archive_scan_not_found():
    resp = client.post("/api/v1/scans/FAKESCANID/archive")
    assert resp.status_code == 404

def test_unarchive_scan_not_found():
    resp = client.post("/api/v1/scans/FAKESCANID/unarchive")
    assert resp.status_code == 404

def test_clear_scan_not_found():
    resp = client.post("/api/v1/scans/FAKESCANID/clear")
    assert resp.status_code == 404
