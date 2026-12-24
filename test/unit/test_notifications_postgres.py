"""Notifications and watched domains on a real PostgreSQL (``SF_TEST_POSTGRES=1 scripts/run-tests.sh``)."""
from __future__ import annotations

import os
import time

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

from fastapi import FastAPI
from fastapi.testclient import TestClient

from spiderfoot.api.dependencies import get_api_key
from spiderfoot.api.routers import monitor, notifications
from spiderfoot.notifications import destinations, engine, store
from spiderfoot.scan import subdomain_monitor as sm

HOOK = {"url": "https://hooks.example.com/very-secret"}


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("SF_JWT_SECRET", "test-secret")
    monkeypatch.setattr(engine, "_alive", lambda scan_id: False)
    from spiderfoot.db import SpiderFootDb
    SpiderFootDb({"__database": os.environ["SF_POSTGRES_DSN"], "__dbtype": "postgresql"}).close()
    with sm._cursor() as cur:
        cur.execute("TRUNCATE tbl_notify_destination, tbl_notify_rule, tbl_notify_event, tbl_notify_delivery, tbl_notify_mail, "
                    "tbl_monitor_domain, tbl_monitor_host, tbl_monitor_change")
        cur.execute("DELETE FROM tbl_config WHERE scope = 'NOTIFY'")
        cur.execute("DELETE FROM tbl_scan_correlation_results WHERE scan_instance_id LIKE 'nt-%'")
        cur.execute("DELETE FROM tbl_scan_instance WHERE guid LIKE 'nt-%'")
    app = FastAPI()
    app.dependency_overrides[get_api_key] = lambda: "k"
    app.include_router(notifications.router)
    app.include_router(notifications.mail_router)
    app.include_router(monitor.router)
    return TestClient(app)


@pytest.fixture()
def outbox(monkeypatch):
    """What would have been sent. ``outbox.fail`` is raised instead when it is set."""
    class Outbox(list):
        fail = None

    box = Outbox()

    def send(kind, settings, secrets, message):
        if box.fail:
            raise box.fail
        box.append((kind, secrets, message))

    monkeypatch.setattr(destinations, "send", send)
    return box


def _destination(client, **kw):
    r = client.post("/notifications/destinations", json={"name": "Ops", "kind": "slack", "values": HOOK, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def _rule(client, *ids, **kw):
    r = client.post("/notifications/rules", json={"name": "r", "events": ["scan.finished", "scan.failed"],
                                                  "destinations": list(ids), **kw})
    assert r.status_code == 201, r.text
    return r.json()


def _scan(guid, status="FINISHED", target="example.com", age=0, found=()):
    now = int(time.time() * 1000) - age * 1000
    with store.cursor() as cur:
        cur.execute("INSERT INTO tbl_scan_instance (guid, name, seed_target, created, started, ended, status) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)", (guid, guid, target, now - 120000, now - 120000, now, status))
        for i, (risk, title) in enumerate(found):
            cur.execute("INSERT INTO tbl_scan_correlation_results (id, scan_instance_id, title, rule_risk, rule_id, rule_name, "
                        "rule_descr, rule_logic) VALUES (%s, %s, %s, %s, 'r', 'r', '', '')", (f"{guid}{i}", guid, title, risk))


def test_secrets_are_stored_encrypted_and_never_returned(client):
    d = _destination(client)
    assert d["points_to"] == "hooks.example.com" and d["secrets_set"] == ["url"]
    assert "very-secret" not in client.get("/notifications/destinations").text
    with store.cursor() as cur:
        cur.execute("SELECT settings || secrets AS raw FROM tbl_notify_destination")
        assert "very-secret" not in cur.fetchone()["raw"]
    r = client.patch(f"/notifications/destinations/{d['id']}", json={"name": "Renamed", "values": {}})
    assert r.json()["name"] == "Renamed" and r.json()["secrets_set"] == ["url"]


def test_a_changed_jwt_secret_asks_for_the_address_again(client, monkeypatch, outbox):
    d = _destination(client)
    monkeypatch.setenv("SF_JWT_SECRET", "another")
    assert client.get("/notifications/destinations").json()["destinations"][0]["unreadable"] is True
    assert client.patch(f"/notifications/destinations/{d['id']}", json={"values": {}}).status_code == 422
    assert client.patch(f"/notifications/destinations/{d['id']}", json={"values": HOOK}).json()["unreadable"] is False


def test_scans_that_ended_before_are_not_news(client, outbox):
    _rule(client, _destination(client)["id"])
    _scan("nt-old", age=60)
    engine.announce_scans()
    assert engine.announce_scans() == 0 and engine.deliver() == 0 and not outbox


def test_a_finished_scan_is_told_once_with_what_is_new(client, outbox):
    d = _destination(client)
    _rule(client, d["id"])
    _rule(client, d["id"], name="again")            # two rules, one destination: one message
    client.put("/notifications/settings", json={"public_url": "https://sf.example.com/"})
    engine.announce_scans()
    store.set_setting("since", str(int(time.time()) - 3600))
    _scan("nt-1", age=600, found=[("HIGH", "Known problem")])
    _scan("nt-2", found=[("HIGH", "Known problem"), ("LOW", "Fresh detail")])
    assert engine.announce_scans() == 2 and engine.announce_scans() == 0
    assert engine.deliver() == 2 and engine.deliver() == 0
    message = next(m for _, _, m in outbox if m.data["scan_id"] == "nt-2")
    assert message.data["risks"] == {"HIGH": 1, "LOW": 1} and message.data["new_risks"] == {"LOW": 1}
    assert "Fresh detail" in message.text and "Known problem" not in message.text
    assert message.link == "https://sf.example.com/scans/nt-2"
    assert outbox[0][1] == HOOK
    sent = client.get("/notifications/deliveries").json()
    assert sent["total"] == 2 and {r["status"] for r in sent["deliveries"]} == {"sent"}
    assert len(client.get("/notifications/feed").json()["events"]) == 2


def test_a_scan_still_correlating_waits(client, outbox, monkeypatch):
    engine.announce_scans()
    store.set_setting("since", "1")
    _scan("nt-3")
    monkeypatch.setattr(engine, "_alive", lambda scan_id: True)
    assert engine.announce_scans() == 0
    monkeypatch.setattr(engine, "_alive", lambda scan_id: False)
    assert engine.announce_scans() == 1


def test_a_failed_message_is_tried_again_then_given_up_and_can_be_retried(client, outbox):
    d = _destination(client)
    _rule(client, d["id"])
    engine.announce_scans()
    store.set_setting("since", "1")
    _scan("nt-4", status="ERROR-FAILED")
    engine.announce_scans()
    outbox.fail = destinations.SendError("The server had a problem (500)", wait=900)
    engine.deliver()
    row = client.get("/notifications/deliveries").json()["deliveries"][0]
    assert row["status"] == "waiting" and row["attempts"] == 1 and row["next_attempt"] >= time.time() + 890
    assert client.get("/notifications/destinations").json()["destinations"][0]["last_error"].endswith("(500)")
    for _ in engine.RETRY_WAITS:
        with store.cursor() as cur:
            cur.execute("UPDATE tbl_notify_delivery SET next_attempt = 0")
        engine.deliver()
    row = client.get("/notifications/deliveries?status=failed").json()["deliveries"][0]
    assert row["attempts"] == len(engine.RETRY_WAITS) + 1
    outbox.fail = None
    assert client.post(f"/notifications/deliveries/{row['id']}/retry").status_code == 200
    assert engine.deliver() == 1 and "failed" in outbox[0][2].title
    assert client.post(f"/notifications/deliveries/{row['id']}/retry").status_code == 409


def test_deleting_a_destination_takes_it_out_of_the_rules(client):
    a, b = _destination(client), _destination(client, name="B")
    rule = _rule(client, a["id"], b["id"])
    assert client.delete(f"/notifications/destinations/{a['id']}").status_code == 204
    assert client.get("/notifications/rules").json()["rules"][0]["destinations"] == [b["id"]]
    assert client.put(f"/notifications/rules/{rule['id']}", json={"name": "r", "events": ["scan.failed"],
                                                                 "destinations": [a["id"]]}).status_code == 422


def test_one_loop_at_a_time(client, monkeypatch):
    import psycopg2
    other = psycopg2.connect(os.environ["SF_POSTGRES_DSN"])
    try:
        with other.cursor() as cur:
            cur.execute("SELECT pg_advisory_lock(hashtext('spiderfoot-notify-loop'))")
            assert engine.run_once() is False
    finally:
        other.close()
    assert engine.run_once() is True


def test_a_watched_domain_from_baseline_to_change(client, outbox, monkeypatch):
    from spiderfoot.tasks import monitor as task
    handed = []
    monkeypatch.setattr(task.check_subdomain_changes, "apply_async", lambda **kw: handed.append(kw["kwargs"]["target"]))
    monkeypatch.setattr(sm.time, "sleep", lambda s: None)
    names, dns = {"www.example.com", "old.example.com"}, {}
    monkeypatch.setattr(sm, "names_in_certificates", lambda domain, options: set(names))
    monkeypatch.setattr(sm, "lookup", lambda name: dns.get(name, []))
    _rule(client, _destination(client)["id"], events=["domain.changed", "domain.check_failed"], targets=["example.com"])

    assert client.post("/monitor/domains", json={"domain": "Example.com"}).status_code == 201
    assert client.post("/monitor/domains", json={"domain": "example.com"}).status_code == 409
    assert client.post("/monitor/domains/example.com/check").status_code == 409 and handed == ["example.com"]

    dns.update({"example.com": ["192.0.2.1"], "www.example.com": ["192.0.2.1"], "old.example.com": ["192.0.2.3"]})
    assert sm.run_check("example.com", set())["first"] is True
    assert client.get("/monitor/domains/example.com").json()["hosts"] == 3
    assert engine.deliver() == 0                    # the first check only notes what is there

    names.add("new.example.com")
    dns.update({"new.example.com": ["198.51.100.9"], "old.example.com": [], "www.example.com": None})
    assert sm.run_check("example.com", set())["changes"] == 2
    d = client.get("/monitor/domains/example.com").json()
    assert {(c["kind"], c["hostname"]) for c in d["changes"]} == {("new", "new.example.com"), ("gone", "old.example.com")}
    assert next(h for h in d["host_list"] if h["hostname"] == "www.example.com")["up"] is True      # no answer: unchanged
    assert next(h for h in d["host_list"] if h["hostname"] == "old.example.com")["addresses"] == ["192.0.2.3"]
    assert engine.deliver() == 1 and outbox[0][2].title == "example.com: 1 new, 1 gone"

    for name in list(dns):
        dns[name] = None
    for _ in range(4):
        assert sm.run_check("example.com", set())["status"] == "failed"
    assert engine.deliver() == 1 and "could not be checked" in outbox[1][2].title       # told once
    assert client.delete("/monitor/domains/example.com").status_code == 204
    assert client.get("/monitor/changes").json()["changes"] == []


def test_a_check_the_worker_never_finished_counts_as_failed(client, monkeypatch):
    from spiderfoot.tasks import monitor as task
    monkeypatch.setattr(task.check_subdomain_changes, "apply_async", lambda **kw: None)
    client.post("/monitor/domains", json={"domain": "example.com"})
    with sm._cursor() as cur:
        cur.execute("UPDATE tbl_monitor_domain SET checking_since = checking_since - 3600")
    sm.start_due_checks()
    d = client.get("/monitor/domains").json()["domains"][0]
    assert d["failures"] == 1 and d["checking_since"] is None and "did not finish" in d["last_error"]


def test_scan_results_give_names_to_a_check(client):
    from spiderfoot.tasks.monitor import _get_current_subdomains
    _scan("nt-5")
    with store.cursor() as cur:
        for i, name in enumerate(("a.example.com", "example.com.evil.net", "b.other.com")):
            cur.execute("INSERT INTO tbl_scan_results (scan_instance_id, hash, type, generated, module, data) "
                        "VALUES ('nt-5', %s, 'INTERNET_NAME', 1, 'm', %s)", (f"h{i}", name))
    try:
        assert _get_current_subdomains("example.com") == ["a.example.com"]
    finally:
        with store.cursor() as cur:
            cur.execute("DELETE FROM tbl_scan_results WHERE scan_instance_id = 'nt-5'")


# ---- the mail server and private addresses are the administrator's

SERVER = {"host": "smtp.example.com", "port": 587, "security": "starttls", "from": "sf@example.com", "username": "u"}


def test_mail_server_is_set_once_for_every_email(client, monkeypatch):
    sent = []
    monkeypatch.setattr(destinations, "send_mail", lambda server, to, message: sent.append((server, to)))
    assert client.get("/config/mail-server").json()["set"] is False
    assert client.get("/notifications/settings").json()["mail_server_set"] is False
    r = client.put("/config/mail-server", json={"values": {**SERVER, "password": "pw"}})
    assert r.status_code == 200 and "pw" not in r.text and r.json()["secrets_set"] == ["password"]
    client.put("/config/mail-server", json={"values": {**SERVER, "from": "new@example.com"}})
    assert client.post("/config/mail-server/test", json={"to": "x@example.com"}).json() == {"ok": True, "error": ""}
    d = _destination(client, kind="email", values={"to": "a@example.com"})
    assert d["values"] == {"to": "a@example.com"}
    client.post(f"/notifications/destinations/{d['id']}/test")
    assert [to for _, to in sent] == ["x@example.com", "a@example.com"]
    assert sent[1][0] == {"settings": {**SERVER, "from": "new@example.com"}, "secrets": {"password": "pw"}}
    assert client.delete("/config/mail-server").status_code == 204
    assert store.get_mail_server() is None


def test_the_mail_servers_of_rc3_are_carried_over(client):
    old = {**SERVER, "private_network": False}
    failing = store.add_destination("Local", "email", True, {**old, "to": "l@example.com", "host": "local.example.com"}, {})
    working = store.add_destination("Mail", "email", True, {**old, "to": "a@example.com"}, {"password": "pw"})
    store.note_result(failing, "no")
    store.note_result(working)
    store._ready.discard("notify")                      # as after a restart
    assert store.get_mail_server() == {"settings": SERVER, "secrets": {"password": "pw"}}
    assert {d["name"]: d["settings"] for d in store.list_destinations()} == {
        "Local": {"to": "l@example.com"}, "Mail": {"to": "a@example.com"}}
    store.delete_mail_server()
    store._ready.discard("notify")
    assert store.get_mail_server() is None              # only once: a removed server does not come back


def test_two_working_mail_servers_of_rc3_keep_the_newest_and_switch_the_other_off(client):
    old = {**SERVER, "private_network": False}
    lan = {**SERVER, "host": "lan.example.com", "port": 25, "security": "none", "username": ""}
    first = store.add_destination("Outside", "email", True, {**old, "to": "a@example.com"}, {"password": "pw"})
    second = store.add_destination("Local", "email", True, {**lan, "private_network": True, "to": "b@example.com"}, {})
    same = store.add_destination("Same", "email", True, {**lan, "private_network": True, "to": "c@example.com"}, {})
    with store.cursor() as cur:                         # one rule sends to all, and the older destination delivers last
        cur.execute("UPDATE tbl_notify_destination SET created = 100, last_ok = 900 WHERE id = %s", (first,))
        cur.execute("UPDATE tbl_notify_destination SET created = 200, last_ok = 899 WHERE id = %s", (second,))
        cur.execute("UPDATE tbl_notify_destination SET created = 300 WHERE id = %s", (same,))
    store._ready.discard("notify")
    assert store.get_mail_server() == {"settings": lan, "secrets": {}}
    after = {d["name"]: d for d in store.list_destinations()}
    assert {n: d["enabled"] for n, d in after.items()} == {"Outside": False, "Local": True, "Same": True}
    assert SERVER["host"] in after["Outside"]["last_error"] and "lan.example.com" in after["Outside"]["last_error"]
    assert not after["Local"]["last_error"] and after["Outside"]["settings"] == {"to": "a@example.com"}
    moved = [e for e in client.get("/notifications/feed").json()["events"] if e["type"] == "mail.moved"]
    assert len(moved) == 1 and "Outside" in moved[0]["message"] and "Local" not in moved[0]["message"]


def test_only_an_administrator_opens_private_addresses(client):
    from types import SimpleNamespace

    from spiderfoot.auth.rbac import Role
    role = {"now": Role.ADMIN}

    @client.app.middleware("http")
    async def _user(request, call_next):
        request.state.user = SimpleNamespace(role=role["now"])
        return await call_next(request)

    lan = {"url": "http://192.168.1.20/hook", "private_network": True}
    d = _destination(client, values=lan)
    role["now"] = Role.OPERATOR
    path = f"/notifications/destinations/{d['id']}"
    assert client.post("/notifications/destinations", json={"name": "x", "kind": "slack", "values": lan}).status_code == 403
    assert client.patch(path, json={"values": {**lan, "url": "http://192.168.1.1/"}}).status_code == 403
    assert client.patch(path, json={"name": "New name", "values": {"private_network": True}}).status_code == 200
    assert client.patch(path, json={"enabled": False}).status_code == 200
    _destination(client)                                # a public address is the operator's to add
