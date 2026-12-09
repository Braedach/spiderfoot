"""Every module that takes an API key has a "Test key" button that works: one request, the key sent only to the
service, and the answer read the same way everywhere (accepted, refused, limited)."""
from __future__ import annotations

import importlib
import pathlib

import pytest

from spiderfoot import SpiderFoot
from spiderfoot.scan.scan_profile import key_options
from spiderfoot.key_check import KeyCheck, apilayer_judge, combine, etherscan_judge, error_field_judge, http_check

KEY = "k3y-0123456789abcdef"
NO_TEST_NEEDED = {"sfp__stor_db", "sfp_tool_gobuster"}  # a database password, and a key the tool itself checks
OWN_TESTS = {"sfp_spamhaus"}  # a DNS test with its own cases in test_key_check.py
NOT_KEYS_BUT_NEEDED = {"api_email": "someone@example.com", "user_id": "someone", "hackerone_api_user": "someone",
                       "api_key_username": "someone"}
PLAIN_HTTP = {"sfp_ipapicom", "sfp_ipstack", "sfp_numverify", "sfp_malwarepatrol"}  # the services' free plans


def _keyed_modules() -> list[str]:
    names = []
    for path in sorted(pathlib.Path("modules").glob("sfp_*.py")):
        name = path.stem
        if name in NO_TEST_NEEDED:
            continue
        if key_options(name):                      # the key options its declared type names
            names.append(name)
    return names


KEYED = _keyed_modules()


def test_the_list_is_not_empty():
    assert len(KEYED) >= 100


def test_a_switch_named_like_a_password_is_not_a_key():
    assert "sfp_archiveorg" not in KEYED


@pytest.mark.parametrize("name", KEYED)
def test_every_keyed_module_has_a_key_test(name):
    cls = getattr(importlib.import_module("modules." + name), name)
    assert callable(getattr(cls, "testApiKey", None)), f"{name} takes an API key but has no Test key"


def _module(name):
    cls = getattr(importlib.import_module("modules." + name), name)
    m = cls()
    m.__name__ = name
    keys = key_options(name)
    opts = {k: (KEY if k in keys else NOT_KEYS_BUT_NEEDED.get(k, v)) for k, v in cls.opts.items()}
    opts.update({"_useragent": "SpiderFoot", "_fetchtimeout": 5})
    m.setup(SpiderFoot({"_useragent": "SpiderFoot"}), opts)
    return m


def _run(name, code, monkeypatch):
    m = _module(name)
    calls = []

    def fake_fetch(url, **kw):
        calls.append((url, kw))
        return {"code": code, "content": '{"access_token": "t", "status": "1"}'}
    m.fetch_url = fake_fetch
    import socket
    monkeypatch.setattr(socket, "gethostbyname", lambda host: "127.1.1.0" if code == "200" else (_ for _ in ()).throw(
        socket.gaierror("no answer")))
    return m.testApiKey(), calls


@pytest.mark.parametrize("name", KEYED)
def test_key_test_reads_accepted_and_refused(name, monkeypatch):
    if name in OWN_TESTS:
        pytest.skip("tested in test_key_check.py")
    accepted, calls = _run(name, "200", monkeypatch)
    if accepted.status == "no_test":  # a module that does not use its key (TikTok) says so
        return
    assert accepted.status == "ok", f"{name}: {accepted}"
    assert KEY not in accepted.message
    for url, kw in calls:
        assert kw.get("use_cache") is False
        assert url.startswith("https://") or name in PLAIN_HTTP, url
    refused, _ = _run(name, "401", monkeypatch)
    assert refused.status == "refused", f"{name}: {refused}"
    assert KEY not in refused.message


def test_apilayer_errors_in_a_200_answer():
    judge = apilayer_judge("ipstack")
    assert judge({"ip": "8.8.8.8"}) is None
    assert judge({"success": False, "error": {"code": 101, "type": "invalid_access_key", "info": "bad"}}).status == "refused"
    assert judge({"success": False, "error": {"code": 104, "type": "usage_limit_reached"}}).status == "limited"
    assert judge({"success": False, "error": {"code": 105, "type": "function_access_restricted"}}).status == "error"


def test_etherscan_errors_in_a_200_answer():
    judge = etherscan_judge("Etherscan")
    assert judge({"status": "1", "result": {}}) is None
    assert judge({"status": "0", "message": "NOTOK", "result": "Invalid API Key"}).status == "refused"
    assert judge({"status": "0", "message": "NOTOK", "result": "Max rate limit reached"}).status == "limited"
    assert judge({"status": "0", "message": "No transactions found", "result": []}) is None


def test_error_field_judge():
    judge = error_field_judge("abuse.ch", "query_status", ("ok", "no_results"))
    assert judge({"query_status": "no_results"}) is None
    assert judge({"query_status": "unknown_auth_key"}).status == "refused"
    assert error_field_judge("X")({"error": False}) is None


def test_combine_keeps_every_message_and_the_worst_status():
    out = combine([KeyCheck("ok", "A accepted the key."), KeyCheck("refused", "B refused the key.")])
    assert out.status == "refused" and "A accepted" in out.message and "B refused" in out.message
    assert combine([]).status == "no_key"


class _Fake:
    opts = {"_useragent": "SpiderFoot"}

    def fetch_url(self, url, **kw):
        self.kw = kw
        return {"code": "200", "content": '{"error": "Invalid API key"}'}


def test_http_check_passes_post_data_and_uses_the_judge():
    m = _Fake()
    out = http_check(m, "https://api.example.com/x", method="POST", data="a=b", judge=error_field_judge("Example"))
    assert m.kw["data"] == "a=b" and m.kw["method"] == "POST"
    assert out.status == "refused"


def test_cve_by_version_key_test_can_fetch_without_a_stub():
    """The live button crashed: this module had no fetch_url of its own (the tests above stub it)."""
    m = _module("sfp_cve_by_version")
    m.opts["nvd_api_key"] = KEY
    seen = []
    m.sf.fetchUrl = lambda url, **kw: seen.append((url, kw)) or {"code": "200", "content": "{}"}
    assert m.testApiKey().status == "ok"
    url, kw = seen[0]
    assert url.startswith("https://services.nvd.nist.gov/") and kw["headers"]["apiKey"] == KEY


def test_dnsdumpster_key_test_does_not_use_a_domain_the_service_rejects():
    m = _module("sfp_dnsdumpster")
    urls = []
    m.fetch_url = lambda url, **kw: urls.append(url) or {"code": "200", "content": "{}"}
    m.testApiKey()
    assert urls and "example.com" not in urls[0]
