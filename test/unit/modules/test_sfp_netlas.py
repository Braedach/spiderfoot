"""sfp_netlas against the current Netlas Host Info API (GET https://app.netlas.io/api/host/<host>/, optional Bearer key).

The module called https://api.netlas.io/v1/search, a host that no longer resolves (checked 2026-12-02). Response shapes
below follow a live keyless answer for a public address and the vendor's API reference. No network.
"""
from spiderfoot.module_type import traits
import json

import pytest

from modules.sfp_netlas import sfp_netlas
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot

KEY = "netlas-test-key-0123456789"
HOST = {"ip": "203.0.113.5", "type": "ip", "ptr": ["host.example.net"], "organization": "Example Net",
        "domains": [f"d{i}.example.org" for i in range(500)], "domains_count": 500,
        "ports": [{"prot4": "tcp", "protocol": "https", "port": 443}, {"prot4": "udp", "protocol": "dns_udp", "port": 53},
                  {"prot4": "tcp", "protocol": "https", "port": 443}],
        "geo": {"country": "US", "city": "Exampleton", "location": {"lat": 37.7, "lon": -97.8}}}


def _mod(responses, **opts):
    m = sfp_netlas()
    m.setup(SpiderFoot({'_useragent': 'SpiderFoot', '_fetchtimeout': 5}), {})
    m.opts.update({'_useragent': 'SpiderFoot', 'pause': 0, **opts})
    m.calls, m.events, m.errors, m.infos = [], [], [], []
    m.error, m.info = m.errors.append, m.infos.append
    m.debug = lambda *a, **k: None
    m.notifyListeners = m.events.append
    seq = list(responses)
    def fetch(url, **kw):
        m.calls.append((url, kw))
        code, body = seq.pop(0) if seq else (404, {})
        return {'code': str(code), 'content': json.dumps(body), 'headers': {'Retry-After': '1'}}
    m.fetch_url = fetch
    return m


def _ev(kind="IP_ADDRESS", data="203.0.113.5"):
    return SpiderFootEvent(kind, data, "sfp_x", SpiderFootEvent("ROOT", data, "", None))


def test_current_endpoint_and_optional_bearer_key():
    m = _mod([(200, HOST)])
    m.handleEvent(_ev())
    assert m.calls[0][0] == "https://app.netlas.io/api/host/203.0.113.5/"
    assert "Authorization" not in m.calls[0][1]["headers"]          # keyless works (lower rate)
    m2 = _mod([(200, HOST)], api_key=KEY)
    m2.handleEvent(_ev())
    assert m2.calls[0][1]["headers"]["Authorization"] == f"Bearer {KEY}"


def test_ports_location_and_a_trimmed_raw_record():
    m = _mod([(200, HOST)])
    m.handleEvent(_ev())
    by = {}
    for e in m.events:
        by.setdefault(e.eventType, []).append(e.data)
    assert by["TCP_PORT_OPEN"] == ["203.0.113.5:443"] and by["UDP_PORT_OPEN"] == ["203.0.113.5:53"]
    assert by["GEOINFO"] == ["Exampleton, US"] and by["PHYSICAL_COORDINATES"] == ["37.7, -97.8"]
    raw = json.loads(by["RAW_RIR_DATA"][0])
    assert "domains" not in raw and len(raw["domains_sample"]) == 20 and raw["domains_count"] == 500


def test_a_domain_gets_the_record_but_no_port_events():
    m = _mod([(200, {"type": "domain", "domain": "example.org", "ports": [{"prot4": "tcp", "port": 443}]})])
    m.handleEvent(_ev("DOMAIN_NAME", "example.org"))
    assert [e.eventType for e in m.events] == ["RAW_RIR_DATA"]


def test_no_data_is_quiet_and_not_an_error():
    m = _mod([(404, {"detail": "not found"})])
    m.handleEvent(_ev())
    assert m.events == [] and m.errors == [] and not m.errorState


@pytest.mark.parametrize("code", [401, 403, 500])
def test_refusals_are_one_clear_error_and_stop(code):
    m = _mod([(code, {}), (200, HOST)], api_key=KEY)
    m.handleEvent(_ev())
    m.handleEvent(_ev(data="203.0.113.6"))
    assert len(m.calls) == 1 and m.errorState and len(m.errors) == 1 and KEY not in m.errors[0]


def _limited(m, headers, key=""):
    """Let the module's requests go through fetch_url, with only the sending replaced."""
    answers = m.fetch_url
    del m.fetch_url
    m._fetch_url_unrecorded = lambda url, *a, **kw: {**answers(url), "headers": headers}
    m.RATE_LIMIT_WAITS = (0.01, 0.01)
    m.opts["api_key"] = key
    return m


@pytest.mark.parametrize("key", ["", KEY])
def test_a_rate_limit_is_waited_out(key):
    m = _limited(_mod([(429, {}), (429, {}), (200, HOST)]), {}, key)
    m.handleEvent(_ev())
    assert len(m.calls) == 3 and m.events and not m.errorState and not m.errors


def test_a_wait_of_some_minutes_is_not_a_used_up_quota(monkeypatch):
    m = _limited(_mod([(429, {}), (200, HOST)]), {"Retry-After": "600"}, KEY)
    waits = []
    monkeypatch.setattr(m, "_pause", lambda s: waits.append(round(s)) or True)
    m.handleEvent(_ev())
    assert m.events and not m.errorState and 590 <= max(waits) <= 600
    assert "limits requests, asked again in" in m.progress_text()


def test_a_used_up_quota_stops_the_module_and_says_why():
    m = _limited(_mod([(429, {})] * 9), {"Retry-After": "40000"}, KEY)
    m.handleEvent(_ev())
    m.handleEvent(_ev(data="203.0.113.6"))
    assert len(m.calls) == 1 and m.errorState and "quota exceeded" in m.errors[0]


def test_the_same_host_asked_again_counts_once():
    m = _mod([(404, {})] * 5, max_hosts=1)
    m.query("203.0.113.1")
    m.query("203.0.113.1")
    m.query("203.0.113.2")
    assert len(m.calls) == 2


def test_per_scan_lookup_limit():
    m = _mod([(404, {})] * 5, max_hosts=2)
    for i in range(4):
        m.handleEvent(_ev(data=f"203.0.113.{i}"))
    assert len(m.calls) == 2 and len(m.infos) == 1


def test_options_match_and_no_key_needed():
    assert set(sfp_netlas.opts) == set(sfp_netlas.optdescs)
    assert "keyed" not in traits(sfp_netlas.module_type)
