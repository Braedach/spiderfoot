"""abuse.ch needs an Auth-Key now (ThreatFox 401, URLhaus 410): the modules send it, say plainly when it is missing, and one
failing feed does not stop the others. No network."""
import json
import time
from unittest.mock import MagicMock

import pytest

from modules.sfp_abusech import sfp_abusech
from modules.sfp_threatfox import sfp_threatfox
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot

KEY = "test-key-0123456789"
OPTS = {'_fetchtimeout': 5, '_useragent': 'SpiderFoot', '_internettlds': 'com', '__logging': True}


def _mod(cls, **opts):
    sf = SpiderFoot({**OPTS})
    m = cls()
    m.setup(sf, {**opts})
    m.opts.update({'_fetchtimeout': 5, '_useragent': 'SpiderFoot'})
    m.opts.update(opts)
    m.infos, m.errors, m.urls, m.headers = [], [], [], []
    m.info = lambda msg, *a, **k: m.infos.append(msg)
    m.error = lambda msg, *a, **k: m.errors.append(msg)
    m.debug = lambda *a, **k: None
    m.cache_get = lambda *a, **k: None
    m.cache_put = lambda *a, **k: None
    m.sf.cacheGet, m.sf.cachePut = lambda *a, **k: None, lambda *a, **k: None
    return m


def _fetch(m, code, content="x"):
    def f(url, **kw):
        m.urls.append(url)
        m.headers.append(kw.get('headers'))
        return {'code': str(code), 'content': content}
    m.fetch_url = f


CSV = '# header\n"1","2026-11-01","http://evil.example/a.exe","online"\n' + "".join(
    f'"{n}","d","http://h{n}.example/a","online"\n' for n in range(2, 120))


def test_urlhaus_skipped_without_key_and_said_once():
    m = _mod(sfp_abusech)
    _fetch(m, 200, CSV)
    assert m.retrieveUrlHausBlacklist() is None
    assert m.retrieveUrlHausBlacklist() is None
    assert m.urls == []                                  # no request without a key
    assert len(m.infos) == 1 and "Auth-Key" in m.infos[0]
    assert m.errors == []


def test_urlhaus_uses_new_address_and_key_never_in_messages():
    m = _mod(sfp_abusech, api_key=KEY)
    _fetch(m, 200, CSV)
    hosts = m.retrieveUrlHausBlacklist()
    assert m.urls == [f"https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv"]
    assert "evil.example" in hosts
    assert not any(KEY in s for s in m.infos + m.errors)


@pytest.mark.parametrize("code", ["401", "403", "404", "410", "500"])
def test_urlhaus_failure_is_one_error_without_the_key_and_not_repeated(code):
    m = _mod(sfp_abusech, api_key=KEY)
    _fetch(m, code)
    assert not m.queryUrlHausBlacklist("evil.example", "domain")
    assert not m.queryUrlHausBlacklist("other.example", "domain")
    assert len(m.urls) == 1 and len(m.errors) == 1
    assert not any(KEY in s for s in m.errors)
    assert m.errorState is False                          # the other feeds keep working


def test_urlhaus_event_text_has_no_key():
    m = _mod(sfp_abusech, api_key=KEY)
    _fetch(m, 200, CSV + '"999","d","http://1.2.3.4/a","online"\n')
    out = []
    m.notifyListeners = lambda e: out.append(e)
    root = SpiderFootEvent("ROOT", "x", "", None)
    ev = SpiderFootEvent("IP_ADDRESS", "1.2.3.4", "t", root)
    m.handleEvent(ev)
    assert out and all(KEY not in e.data for e in out)


def test_threatfox_sends_auth_key_header():
    m = _mod(sfp_threatfox, api_key=KEY)
    _fetch(m, 200, json.dumps({"query_status": "no_result"}))
    m.query("1.2.3.4")
    assert m.headers[0]["Auth-Key"] == KEY
    assert not any(KEY in s for s in m.errors + m.infos)


def test_threatfox_without_key_says_so_and_makes_no_request():
    m = _mod(sfp_threatfox)
    _fetch(m, 200, "{}")
    root = SpiderFootEvent("ROOT", "x", "", None)
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "1.2.3.4", "t", root))
    assert m.urls == [] and m.errorState is True
    assert len(m.errors) == 1 and "Auth-Key" in m.errors[0]


@pytest.mark.parametrize("code", ["401", "403"])
def test_threatfox_refused_key_is_one_clear_error(code):
    m = _mod(sfp_threatfox, api_key=KEY)
    _fetch(m, code, '{"error": "Unauthorized"}')
    assert m.query("1.2.3.4") is None
    assert m.errorState is True and len(m.errors) == 1 and KEY not in m.errors[0]


def test_threatfox_hit_still_reported():
    m = _mod(sfp_threatfox, api_key=KEY)
    _fetch(m, 200, json.dumps({"query_status": "ok", "data": [{"id": 1}]}))
    out = []
    m.__name__ = "sfp_threatfox"
    m.notifyListeners = lambda e: out.append(e.eventType)
    root = SpiderFootEvent("ROOT", "x", "", None)
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "1.2.3.4", "t", root))
    assert "MALICIOUS_IPADDR" in out


def test_log_lines_hide_the_export_key():
    from spiderfoot.sflib.network import quiet
    from spiderfoot.sflib.async_network import quiet as aquiet
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv"
    for q in (quiet, aquiet):
        assert KEY not in q(url)
        assert KEY not in q(f"HTTPSConnectionPool: Max retries exceeded with url: /v2/files/exports/{KEY}/recent.csv (x)")
        assert q("https://example.com/a/b") == "https://example.com/a/b"


@pytest.mark.parametrize("kind, found", [("NETBLOCK_OWNER", "MALICIOUS_NETBLOCK"), ("NETBLOCK_MEMBER", "MALICIOUS_SUBNET")])
def test_urlhaus_addresses_are_matched_within_netblocks(kind, found):
    m = _mod(sfp_abusech, api_key=KEY, checknetblocks=True, checksubnets=True)
    _fetch(m, 200, CSV + '"999","d","http://203.0.113.9/a","online"\n')
    out = []
    m.notifyListeners = lambda e: out.append(e.eventType)
    root = SpiderFootEvent("ROOT", "x", "", None)
    m.handleEvent(SpiderFootEvent(kind, "203.0.113.0/24", "t", root))
    assert out == [found]


def test_urlhaus_export_is_read_once_a_scan():
    m = _mod(sfp_abusech, api_key=KEY)
    _fetch(m, 200, CSV)
    assert m.queryUrlHausBlacklist("evil.example", "domain")
    assert not m.queryUrlHausBlacklist("good.example", "domain")
    assert len(m.urls) == 1


@pytest.mark.parametrize("settings, days_old, used", [
    ({}, 6, True), ({}, 8, False),                       # seven days unless set
    ({"holdperiod": 336}, 13, True), ({"holdperiod": 336}, 15, False),
    ({"holdperiod": 48}, 3, False), ({"holdperiod": 0}, 2, False),
    ({"holdperiod": "not a number"}, 6, True),
])
def test_urlhaus_hold_time_is_a_setting(settings, days_old, used):
    m = _mod(sfp_abusech, api_key=KEY, **settings)
    saved = f"{int(time.time() - days_old * 86400)}\nevil.example"
    m.sf.cacheGet = lambda label, hours: saved if days_old * 24 < hours else None
    _fetch(m, 500)
    assert m.retrieveUrlHausBlacklist() == ({"evil.example"} if used else None)
    assert len(m.errors) == (0 if used else 1)


def test_a_short_hold_time_still_refuses_a_halved_list():
    m = _mod(sfp_abusech, api_key=KEY, holdperiod=0)
    old = "\n".join([str(int(time.time() - 25 * 3600))] + [f"h{n}.example" for n in range(1000)])
    m.sf.cacheGet = lambda *a: old
    _fetch(m, 200, CSV)                                  # 119 hosts where there were 1000
    assert m.retrieveUrlHausBlacklist() is None
