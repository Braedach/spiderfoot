"""Launching scans from a workspace, and the targets a workspace accepts (11 Dec 2026).

A name, email address and phone number could be added to a workspace but not scanned from it, and a username, an
"AS13335" style ASN or an IPv6 address could not be added at all.
"""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

import spiderfoot.api.routers.scan as scan_mod
import spiderfoot.api.routers.workspace as ws_mod
from spiderfoot import SpiderFootHelpers
from spiderfoot.api.dependencies import get_api_key, get_scan_service, optional_auth
from spiderfoot.auth.route_policy import permission_for


@pytest.mark.parametrize("value,kind,stored", [
    ("Pat Example", "HUMAN_NAME", "Pat Example"),
    ('"Pat Example"', "HUMAN_NAME", "Pat Example"),
    ("Mary-Jane O'Brien", "HUMAN_NAME", "Mary-Jane O'Brien"),
    ("pat@example.com", "EMAILADDR", "pat@example.com"),
    ("+61400000000", "PHONE_NUMBER", "+61400000000"),
    ("0400 000 000", "PHONE_NUMBER", "0400 000 000"),
    ("jdoe", "USERNAME", "jdoe"),
    ("@jdoe", "USERNAME", "jdoe"),
    ("AS13335", "BGP_AS_OWNER", "13335"),
    ("13335", "BGP_AS_OWNER", "13335"),
    ("example.com", "INTERNET_NAME", "example.com"),
    ("203.0.113.10", "IP_ADDRESS", "203.0.113.10"),
    ("2001:db8::1", "IPV6_ADDRESS", "2001:db8::1"),
    ("192.0.2.0/24", "NETBLOCK_OWNER", "192.0.2.0/24"),
])
def test_every_kind_of_target_the_page_offers_is_accepted(value, kind, stored):
    assert ws_mod._normalise_target(value, kind) == (stored, kind)


def test_an_ipv6_range_is_stored_as_one():
    assert ws_mod._normalise_target("2001:db8::/48", "NETBLOCK_OWNER") == ("2001:db8::/48", "NETBLOCKV6_OWNER")


@pytest.mark.parametrize("value,kind", [
    ("not an email", "EMAILADDR"), ("example.com", "IP_ADDRESS"), ("two words", "USERNAME"),
    ("12345", "HUMAN_NAME"), ("ASxyz", "BGP_AS_OWNER"), ("203.0.113.10", "IPV6_ADDRESS"), ("", "INTERNET_NAME"),
])
def test_a_value_of_the_wrong_kind_is_refused(value, kind):
    assert ws_mod._normalise_target(value, kind) is None


@pytest.mark.parametrize("kind,value,expected", [
    ("HUMAN_NAME", "Pat Example", "HUMAN_NAME"), ("USERNAME", "jdoe", "USERNAME"),
    ("EMAILADDR", "pat@example.com", "EMAILADDR"), ("PHONE_NUMBER", "+61400000000", "PHONE_NUMBER"),
    ("BGP_AS_OWNER", "13335", "BGP_AS_OWNER"), ("INTERNET_NAME", "example.com", "INTERNET_NAME"),
])
def test_the_scan_reads_the_target_as_the_kind_the_workspace_holds(kind, value, expected):
    text = ws_mod._scan_target({"type": kind, "value": value})
    assert SpiderFootHelpers.targetTypeFromString(text) == expected


TARGETS = [
    {"target_id": "t-name", "type": "HUMAN_NAME", "value": "Pat Example"},
    {"target_id": "t-mail", "type": "EMAILADDR", "value": "pat@example.com"},
    {"target_id": "t-phone", "type": "PHONE_NUMBER", "value": "+61400000000"},
    {"target_id": "t-dom", "type": "INTERNET_NAME", "value": "example.com"},
    {"target_id": "t-coin", "type": "BITCOIN_ADDRESS", "value": "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"},
]


class _Workspace:
    linked: list = []
    name = "Pat"

    def __init__(self, config, workspace_id):
        if workspace_id != "ws1":
            raise ValueError("no such workspace")

    def get_targets(self):
        return [dict(t) for t in TARGETS]

    def add_scan(self, scan_id, target_id=None, metadata=None):
        self.linked.append((scan_id, target_id))


@pytest.fixture
def app(monkeypatch):
    _Workspace.linked = []
    started, fail = [], set()

    async def fake_create_scan(request, scan_request, background_tasks, api_key, svc):
        if scan_request.target in fail:
            raise HTTPException(status_code=500, detail="Unable to create scan instance in database")
        started.append(scan_request)
        return type("R", (), {"id": f"scan{len(started)}"})()

    class _Config:
        def get_config(self):
            return {"__modules__": {}}

    monkeypatch.setattr(ws_mod, "SpiderFootWorkspace", _Workspace)
    monkeypatch.setattr(ws_mod, "get_app_config", lambda: _Config())
    monkeypatch.setattr(scan_mod, "create_scan", fake_create_scan)
    monkeypatch.setattr(scan_mod, "_configured_modules", lambda: set())
    modules = _modules()
    monkeypatch.setattr(scan_mod, "_get_all_modules_dict", lambda: modules)
    api = FastAPI()
    api.include_router(ws_mod.router)
    api.dependency_overrides[get_api_key] = lambda: "k"
    api.dependency_overrides[optional_auth] = lambda: "k"
    api.dependency_overrides[get_scan_service] = lambda: None
    app = TestClient(api)
    app.started, app.fail = started, fail
    return app


def _modules():
    from spiderfoot import SpiderFootHelpers as helpers
    return helpers.loadModulesAsDict("modules", ["sfp_template.py"])


def test_the_plan_names_the_search_for_each_target(app):
    plan = {p["target_id"]: p for p in app.get("/workspaces/ws1/launch-plan").json()["targets"]}
    assert {k: v["profile"] for k, v in plan.items()} == {
        "t-name": "person-name", "t-mail": "email-address", "t-phone": "phone-number", "t-dom": "full-footprint",
        "t-coin": None}
    assert plan["t-dom"]["requires_authorisation"] and not plan["t-mail"]["requires_authorisation"]


def test_a_name_email_and_phone_each_get_their_own_scan(app):
    r = app.post("/workspaces/ws1/multi-scan", json={"target_ids": ["t-name", "t-mail", "t-phone"]})
    assert r.status_code == 200 and r.json()["message"] == "3 scan(s) started"
    assert [(s.target, s.profile) for s in app.started] == [
        ('"Pat Example"', "person-name"), ("pat@example.com", "email-address"), ("+61400000000", "phone-number")]
    assert _Workspace.linked == [("scan1", "t-name"), ("scan2", "t-mail"), ("scan3", "t-phone")]
    assert all(s.authorised_to_test is None for s in app.started)


def test_nothing_starts_until_active_testing_is_confirmed(app):
    body = {"target_ids": ["t-mail", "t-dom"]}
    r = app.post("/workspaces/ws1/multi-scan", json=body)
    assert r.status_code == 422 and "example.com" in r.json()["detail"] and app.started == []
    r = app.post("/workspaces/ws1/multi-scan", json={**body, "authorised_to_test": True})
    assert r.status_code == 200 and len(app.started) == 2
    # the statement is recorded only on the scan it is needed for
    assert [s.authorised_to_test for s in app.started] == [None, True]


@pytest.mark.parametrize("body,code", [
    ({"target_ids": ["t-coin"]}, 422), ({"target_ids": ["someone-else"]}, 422), ({"target_ids": []}, 400),
    ({"target_ids": ["x"] * 21}, 422),
])
def test_a_launch_that_cannot_work_starts_nothing(app, body, code):
    assert app.post("/workspaces/ws1/multi-scan", json=body).status_code == code
    assert app.started == []


def test_unknown_workspace(app):
    assert app.post("/workspaces/nope/multi-scan", json={"target_ids": ["t-mail"]}).status_code == 404
    assert app.get("/workspaces/nope/launch-plan").status_code == 404


def test_one_scan_failing_does_not_hide_the_others(app):
    app.fail.add("+61400000000")
    r = app.post("/workspaces/ws1/multi-scan", json={"target_ids": ["t-phone", "t-mail"]}).json()
    assert [f["target_id"] for f in r["failed"]] == ["t-phone"] and [x["target_id"] for x in r["started"]] == ["t-mail"]


def test_launching_needs_the_permission_to_create_scans():
    assert permission_for("POST", "/api/v1/workspaces/ws1/multi-scan") == ("scan:create", True)
    assert permission_for("POST", "/api/v1/workspaces/ws1/targets")[0] == "scan:update"
    assert permission_for("GET", "/api/v1/workspaces/ws1/launch-plan")[0] == "scan:read"
