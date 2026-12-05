"""The "Test key" button: spiderfoot.key_check, the module tests, and Spamhaus's own check at scan start."""
from __future__ import annotations

import time

import pytest

from spiderfoot import SpiderFootEvent
from spiderfoot import key_check
from spiderfoot.key_check import KeyCheck, http_check, run_key_check

KEY = "k3y-0123456789abcdef"


class _FakeModule:
    def __init__(self, code):
        self.code = code
        self.opts = {"_useragent": "SpiderFoot"}
        self.calls = []

    def fetch_url(self, url, **kw):
        self.calls.append((url, kw))
        return None if self.code is None else {"code": self.code, "content": ""}


@pytest.mark.parametrize("code,status", [
    ("200", "ok"), ("401", "refused"), ("403", "refused"), ("429", "limited"),
    ("503", "unreachable"), (None, "unreachable"), ("404", "error"),
])
def test_http_check_reads_the_answer_code(code, status):
    m = _FakeModule(code)
    r = http_check(m, "https://api.example.com/account", service="Example")
    assert r.status == status and r.message.startswith("Example")
    assert m.calls[0][1]["use_cache"] is False  # a cached answer would not test the key


def test_opencorporates_403_means_rate_limited():
    from modules.sfp_opencorporates import sfp_opencorporates
    from spiderfoot import SpiderFoot
    m = sfp_opencorporates()
    m.setup(SpiderFoot({"_useragent": "SpiderFoot"}), {"api_key": KEY, "_useragent": "SpiderFoot"})
    for code, status in (("403", "limited"), ("401", "refused")):
        m.fetch_url = lambda url, _c=code, **kw: {"code": _c, "content": ""}
        assert m.testApiKey().status == status


def test_http_check_says_when_it_spent_quota():
    assert "quota" in http_check(_FakeModule("200"), "u", spends_quota=True).message


def _config(opts):
    return {"_useragent": "SpiderFoot", "__modules__": {"sfp_dnsdumpster": {"opts": opts}}}


def test_no_key_entered():
    assert run_key_check("sfp_dnsdumpster", _config({"api_key": ""}))["status"] == "no_key"


def test_unknown_module_is_refused():
    with pytest.raises(KeyError):
        run_key_check("os", _config({}))


def test_a_typed_but_unsaved_key_is_tested_and_never_returned(monkeypatch):
    seen = {}

    def fake_test(self):
        seen["key"] = self.opts["api_key"]
        return KeyCheck("refused", f"The service refused {self.opts['api_key']}")
    monkeypatch.setattr("modules.sfp_dnsdumpster.sfp_dnsdumpster.testApiKey", fake_test)
    out = run_key_check("sfp_dnsdumpster", _config({"api_key": "saved-key-000"}), {"api_key": KEY, "unknown": "x"})
    assert seen["key"] == KEY
    assert out == {"status": "refused", "message": "The service refused ***"}


def test_a_module_without_a_test(monkeypatch):
    monkeypatch.delattr("modules.sfp_dnsdumpster.sfp_dnsdumpster.testApiKey")
    assert run_key_check("sfp_dnsdumpster", _config({"api_key": KEY}))["status"] == "no_test"


def test_a_hanging_service_times_out(monkeypatch):
    monkeypatch.setattr("modules.sfp_dnsdumpster.sfp_dnsdumpster.testApiKey", lambda self: time.sleep(2))
    out = run_key_check("sfp_dnsdumpster", _config({"api_key": KEY}), timeout=0.2)
    assert out["status"] == "unreachable"


def test_an_exception_never_carries_the_key_out(monkeypatch):
    def boom(self):
        raise RuntimeError(f"bad {self.opts['api_key']}")
    monkeypatch.setattr("modules.sfp_dnsdumpster.sfp_dnsdumpster.testApiKey", boom)
    out = run_key_check("sfp_dnsdumpster", _config({"api_key": KEY}))
    assert out["status"] == "error" and KEY not in out["message"]


# --- each module asks its account or status endpoint, with the key where the service wants it -----------------

ENDPOINTS = {
    "sfp_dnsdumpster": ("https://api.dnsdumpster.com/domain/example.com", "X-API-Key"),
    "sfp_opencorporates": ("https://api.opencorporates.com/v0.4/account_status?api_token=" + KEY, None),
    "sfp_shodan": ("https://api.shodan.io/api-info?key=" + KEY, None),
    "sfp_securitytrails": ("https://api.securitytrails.com/v1/ping", "APIKEY"),
    "sfp_hunter": ("https://api.hunter.io/v2/account?api_key=" + KEY, None),
    "sfp_virustotal": ("https://www.virustotal.com/api/v3/users/" + KEY, "x-apikey"),
}


@pytest.mark.parametrize("name", sorted(ENDPOINTS))
def test_module_key_tests(name):
    from spiderfoot import SpiderFoot
    mod_cls = getattr(__import__("modules." + name, fromlist=[name]), name)
    m = mod_cls()
    m.setup(SpiderFoot({"_useragent": "SpiderFoot"}), {"api_key": KEY, "_useragent": "SpiderFoot"})
    calls = []
    m.fetch_url = lambda url, **kw: calls.append((url, kw)) or {"code": "200", "content": "{}"}
    r = m.testApiKey()
    url, header = ENDPOINTS[name]
    assert r.status == "ok" and calls[0][0] == url
    if header:
        assert (calls[0][1].get("headers") or {}).get(header) == KEY
    assert KEY not in r.message


# --- Spamhaus: its permanent test entry, and the check at the start of a scan ----------------------------------------

def _spamhaus(answers, key=KEY):
    from modules.sfp_spamhaus import sfp_spamhaus
    from spiderfoot import SpiderFoot
    m = sfp_spamhaus()
    m.__name__ = "sfp_spamhaus"
    m.setup(SpiderFoot({"_useragent": "SpiderFoot"}), {"dqs_key": key})
    asked = []

    def resolve(name):
        asked.append(name)
        return answers(name) if callable(answers) else answers
    m.resolve_host = resolve
    m.errors, m.emitted = [], []
    m.error = lambda msg: m.errors.append(msg)
    m.notifyListeners = lambda e: m.emitted.append(e)
    m.checkForStop = lambda: False
    return m, asked


@pytest.mark.parametrize("answers,status", [
    (["127.0.0.2", "127.0.0.4"], "ok"), ([], "refused"), (["127.255.255.254"], "refused"),
    (["127.255.255.255"], "limited"),
])
def test_spamhaus_key_test(answers, status):
    m, asked = _spamhaus(answers)
    assert m.testApiKey().status == status
    assert asked == [f"2.0.0.127.{KEY}.zen.dq.spamhaus.net"]


def test_spamhaus_without_a_key_that_gets_no_answer_is_unreachable():
    m, asked = _spamhaus([], key="")
    assert m.testApiKey().status == "unreachable" and asked == ["2.0.0.127.zen.spamhaus.org"]


def test_spamhaus_stops_the_scan_when_its_key_is_not_recognised():
    """Before: an unrecognised key failed every lookup quietly, so every address looked clean."""
    m, asked = _spamhaus([])
    root = SpiderFootEvent("ROOT", "192.0.2.10", "", "")
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "192.0.2.10", "sfp_test", root))
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "192.0.2.11", "sfp_test", root))
    assert m.errorState is True and len(asked) == 1
    assert "Nothing was checked against Spamhaus" in m.errors[0]


def test_spamhaus_with_a_working_key_checks_once_then_scans():
    m, asked = _spamhaus(lambda n: ["127.0.0.2"] if n.startswith("2.0.0.127.") else [])
    root = SpiderFootEvent("ROOT", "192.0.2.10", "", "")
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "192.0.2.10", "sfp_test", root))
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "192.0.2.11", "sfp_test", root))
    assert m.errorState is False and len(asked) == 3  # the test entry once, then one lookup per address


def test_the_key_options_are_the_ones_the_module_type_declares():
    from spiderfoot.scan.scan_profile import key_options
    assert key_options("sfp_spamhaus") == ("dqs_key",) and key_options("sfp_dnsdumpster") == ("api_key",)
    assert key_options("sfp_dnsresolve") == () and key_options("sfp_nonexistent") == ()
