"""Export and import of module API keys: encrypted, authenticated, previewed before applied, no values leaked."""
import json
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from spiderfoot.api import api_key_bundle as kb

PASS = "correct horse battery"
MODS = {
    "sfp_abusech": {"opts": {"api_key": "ABUSE-KEY-1", "cacheperiod": 18}},
    "sfp_spamhaus": {"opts": {"dqs_key": "", "netblocklookup": True}},
    "sfp_hunter": {"opts": {"api_key": "HUNTER-KEY"}},
}


def test_collect_only_credential_options_with_values():
    items = kb.collect(MODS)
    assert {(i["module"], i["option"]) for i in items} == {("sfp_abusech", "api_key"), ("sfp_hunter", "api_key")}


def test_round_trip_and_nothing_readable_in_the_file():
    items = kb.collect(MODS)
    bundle = kb.encrypt(items, PASS)
    text = json.dumps(bundle)
    assert "ABUSE-KEY-1" not in text and "sfp_abusech" not in text and PASS not in text
    assert kb.decrypt(bundle, PASS) == items


def test_two_exports_differ():
    a, b = kb.encrypt(kb.collect(MODS), PASS), kb.encrypt(kb.collect(MODS), PASS)
    assert a["salt"] != b["salt"] and a["ciphertext"] != b["ciphertext"]


def test_wrong_passphrase_and_tampering_fail_the_same_way():
    bundle = kb.encrypt(kb.collect(MODS), PASS)
    with pytest.raises(kb.BundleError, match="Wrong passphrase"):
        kb.decrypt(bundle, "another passphrase here")
    bad = {**bundle, "ciphertext": bundle["ciphertext"][:-8] + ("AAAAAAAA" if not bundle["ciphertext"].endswith("AAAAAAAA") else "BBBBBBBB")}
    with pytest.raises(kb.BundleError, match="Wrong passphrase"):
        kb.decrypt(bad, PASS)
    with pytest.raises(kb.BundleError):                       # the header is authenticated too
        kb.decrypt({**bundle, "version": 1, "n": 2 ** 13}, PASS)


def test_short_passphrase_refused_and_foreign_files_refused():
    with pytest.raises(kb.BundleError, match="at least"):
        kb.encrypt([], "short")
    with pytest.raises(kb.BundleError, match="not a SpiderFoot"):
        kb.decrypt({"hello": 1}, PASS)
    with pytest.raises(kb.BundleError, match="damaged"):
        kb.decrypt({**kb.encrypt([], PASS), "n": 2 ** 25}, PASS)    # a hostile file cannot ask for unbounded work


def test_plan_actions_without_values():
    items = [{"module": "sfp_abusech", "option": "api_key", "value": "NEW"},
             {"module": "sfp_spamhaus", "option": "dqs_key", "value": "X"},
             {"module": "sfp_hunter", "option": "api_key", "value": "HUNTER-KEY"},
             {"module": "sfp_nope", "option": "api_key", "value": "X"},
             {"module": "sfp_abusech", "option": "nothing", "value": "X"},
             {"module": "sfp_abusech", "option": "cacheperiod", "value": "5"}]
    acts = {(p["module"], p["option"]): p["action"] for p in kb.plan(items, MODS, overwrite=False)}
    assert acts == {("sfp_abusech", "api_key"): "keep", ("sfp_spamhaus", "dqs_key"): "add", ("sfp_hunter", "api_key"): "same",
                    ("sfp_nope", "api_key"): "unknown_module", ("sfp_abusech", "nothing"): "unknown_option",
                    ("sfp_abusech", "cacheperiod"): "not_a_key"}
    assert kb.plan(items[:1], MODS, overwrite=True)[0]["action"] == "overwrite"
    assert all("value" not in p for p in kb.plan(items, MODS, True))


def _client(role="admin"):
    from spiderfoot.api.routers import api_key_transfer as r
    app = FastAPI()
    app.dependency_overrides[r.get_api_key] = lambda: "k"
    @app.middleware("http")
    async def user(request, call_next):
        request.state.user = MagicMock(role=role)
        return await call_next(request)
    app.include_router(r.router, prefix="/api/v1")
    cfg = MagicMock()
    state = json.loads(json.dumps(MODS))
    cfg.get_config.return_value = {"__modules__": state}
    def setter(mod, opts):
        if mod not in state: return False
        state[mod]["opts"].update(opts); return True
    cfg.set_module_options.side_effect = setter
    return TestClient(app), cfg, state, r


def test_only_administrators():
    c, cfg, state, r = _client(role="viewer")
    with patch.object(r, "get_app_config", return_value=cfg):
        assert c.post("/api/v1/settings/api-keys/export", json={"passphrase": PASS}).status_code == 403


def test_export_then_preview_then_apply_into_a_blank_install():
    src, cfg_src, _, r = _client()
    with patch.object(r, "get_app_config", return_value=cfg_src):
        out = src.post("/api/v1/settings/api-keys/export", json={"passphrase": PASS}).json()
    assert out["count"] == 2 and "ABUSE-KEY-1" not in json.dumps(out)

    dst, cfg_dst, state, r = _client()
    for m in state.values():
        for k in list(m["opts"]):
            if k.endswith("_key"): m["opts"][k] = ""
    with patch.object(r, "get_app_config", return_value=cfg_dst):
        pre = dst.post("/api/v1/settings/api-keys/import", json={"bundle": out["bundle"], "passphrase": PASS}).json()
        assert pre["dry_run"] is True and pre["applied"] == 0 and pre["counts"] == {"add": 2}
        assert state["sfp_abusech"]["opts"]["api_key"] == ""           # a preview changes nothing
        assert "ABUSE-KEY-1" not in json.dumps(pre)
        done = dst.post("/api/v1/settings/api-keys/import", json={"bundle": out["bundle"], "passphrase": PASS, "apply": True}).json()
    assert done["applied"] == 2 and state["sfp_abusech"]["opts"]["api_key"] == "ABUSE-KEY-1"
    assert state["sfp_hunter"]["opts"]["api_key"] == "HUNTER-KEY"


def test_existing_keys_are_kept_unless_overwrite_and_nothing_is_deleted():
    src, cfg_src, _, r = _client()
    with patch.object(r, "get_app_config", return_value=cfg_src):
        bundle = src.post("/api/v1/settings/api-keys/export", json={"passphrase": PASS}).json()["bundle"]
    dst, cfg_dst, state, r = _client()
    state["sfp_abusech"]["opts"]["api_key"] = "MY-OWN-KEY"
    state["sfp_spamhaus"]["opts"]["dqs_key"] = "KEEP-ME"
    with patch.object(r, "get_app_config", return_value=cfg_dst):
        res = dst.post("/api/v1/settings/api-keys/import", json={"bundle": bundle, "passphrase": PASS, "apply": True}).json()
        assert res["counts"].get("keep") == 1 and state["sfp_abusech"]["opts"]["api_key"] == "MY-OWN-KEY"
        assert state["sfp_spamhaus"]["opts"]["dqs_key"] == "KEEP-ME"
        res = dst.post("/api/v1/settings/api-keys/import", json={"bundle": bundle, "passphrase": PASS, "apply": True, "overwrite": True}).json()
    assert state["sfp_abusech"]["opts"]["api_key"] == "ABUSE-KEY-1"


def test_wrong_passphrase_is_a_clear_422_with_no_value_in_it():
    src, cfg_src, _, r = _client()
    with patch.object(r, "get_app_config", return_value=cfg_src):
        bundle = src.post("/api/v1/settings/api-keys/export", json={"passphrase": PASS}).json()["bundle"]
        res = src.post("/api/v1/settings/api-keys/import", json={"bundle": bundle, "passphrase": "not the passphrase"})
    assert res.status_code == 422 and "Wrong passphrase" in res.text and "ABUSE" not in res.text


def test_audit_log_never_records_the_body_of_a_key_request():
    from spiderfoot.api.audit_middleware import _is_sensitive_path
    assert _is_sensitive_path("/api/v1/settings/api-keys/export") and _is_sensitive_path("/api/v1/settings/api-keys/import")
    assert _is_sensitive_path("/api/v1/config/credentials") and not _is_sensitive_path("/api/v1/scans")
