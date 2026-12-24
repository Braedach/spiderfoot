"""sfp_dehashed against the DeHashed API v2 (POST /v2/search, Dehashed-Api-Key header, list-valued fields).

The old API (GET /search with username:key) was retired by DeHashed; the module used it until 2026-12-02.
Responses below follow the vendor's documentation of 2 July 2026. No network.
"""
import json
from unittest.mock import MagicMock

import pytest

from modules.sfp_dehashed import sfp_dehashed
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot

KEY = "dehashed-test-key-0123456789"
ROW = {"id": "1", "email": ["victim@example.com", "other@example.org"], "password": ["hunter2"],
       "hashed_password": ["5f4dcc3b5aa765d61d8327deb882cf99"], "username": ["victim"], "database_name": "ExampleBreach"}


def _mod(responses, **opts):
    m = sfp_dehashed()
    m.setup(SpiderFoot({'_useragent': 'SpiderFoot', '_fetchtimeout': 5}), {})
    m.opts.update({'_useragent': 'SpiderFoot', 'pause': 0, **opts})
    m.calls, m.events, m.errors, m.infos = [], [], [], []
    m.error = m.errors.append
    m.info = m.infos.append
    m.debug = lambda *a, **k: None
    m.checkForStop = lambda: False
    m.notifyListeners = m.events.append
    seq = list(responses)
    def fetch(url, **kw):
        m.calls.append((url, kw))
        code, body = seq.pop(0) if seq else (200, {"entries": [], "total": 0, "balance": 1})
        return {'code': str(code), 'content': json.dumps(body) if not isinstance(body, str) else body}
    m.fetch_url = fetch
    return m


def _ev(kind="EMAILADDR", data="victim@example.com"):
    root = SpiderFootEvent("ROOT", data, "", None)
    return SpiderFootEvent(kind, data, "sfp_x", root)


def _types(m):
    return [e.eventType for e in m.events]


def test_v2_request_shape_and_key_header():
    m = _mod([(200, {"balance": 99, "entries": [ROW], "total": 1})], api_key=KEY)
    m.handleEvent(_ev())
    url, kw = m.calls[0]
    assert url == "https://api.dehashed.com/v2/search"
    body = json.loads(kw["postData"])
    assert body["query"] == "email:victim@example.com" and body["page"] == 1 and body["de_dupe"] is True
    assert body["regex"] is False and body["wildcard"] is False and 1 <= body["size"] <= 10000
    assert kw["headers"]["Dehashed-Api-Key"] == KEY
    assert "Authorization" not in kw["headers"]               # the old Basic username:key scheme is gone


def test_list_valued_fields_become_events_for_the_target_only():
    m = _mod([(200, {"balance": 99, "entries": [ROW], "total": 1})], api_key=KEY)
    m.handleEvent(_ev())
    data = [e.data for e in m.events]
    assert "victim@example.com [ExampleBreach]" in data
    assert "victim@example.com:hunter2 [ExampleBreach]" in data
    assert "victim@example.com:5f4dcc3b5aa765d61d8327deb882cf99 [ExampleBreach]" in data
    assert not [d for d in data if d.startswith("other@example.org")]   # another address in the same record is not the target


def test_domain_search_uses_email_domain_and_reports_each_address():
    m = _mod([(200, {"balance": 9, "entries": [ROW], "total": 1})], api_key=KEY)
    m.handleEvent(_ev("DOMAIN_NAME", "example.com"))
    assert json.loads(m.calls[0][1]["postData"])["query"] == "email_domain:example.com"
    assert _types(m).count("EMAILADDR") == 2 and "EMAILADDR_COMPROMISED" in _types(m)


@pytest.mark.parametrize("code,needle", [(400, "refresh it"), (401, "search subscription AND API credits"),
                                         (403, "not enough API credits"), (500, "HTTP 500")])
def test_each_refusal_is_one_clear_error_and_stops(code, needle):
    m = _mod([(code, {"error": "x"})], api_key=KEY)
    m.handleEvent(_ev())
    m.handleEvent(_ev(data="second@example.com"))
    assert len(m.calls) == 1 and m.errorState and len(m.errors) == 1 and needle in m.errors[0]
    assert KEY not in m.errors[0] and m.events == []


def test_rate_limit_is_retried_once():
    m = _mod([(429, {"error": "too many requests"}), (200, {"balance": 5, "entries": [], "total": 0})], api_key=KEY)
    _through_the_shared_rules(m)
    m.handleEvent(_ev())
    assert len(m.calls) == 2 and not m.errorState


def test_a_request_without_an_answer_does_not_use_up_the_scan_s_limit():
    m = _mod([(429, {"error": "too many requests"})] * 3, api_key=KEY, max_requests=1)
    m.handleEvent(_ev())
    assert m._requests == 0


def _through_the_shared_rules(m):
    """Let the module's requests go through fetch_url, with only the sending replaced."""
    answers = m.fetch_url
    del m.fetch_url
    m._fetch_url_unrecorded = lambda url, *a, **kw: {**answers(url), "headers": {}}
    m.RATE_LIMIT_WAITS = (0.01, 0.01)


def test_no_key_means_one_error_and_no_request():
    m = _mod([])
    m.handleEvent(_ev())
    assert m.calls == [] and m.errorState and "did not set a DeHashed API key" in m.errors[0]


def test_per_scan_request_limit_protects_credits():
    m = _mod([(200, {"entries": [], "total": 0})] * 5, api_key=KEY, max_requests=2)
    for i in range(4):
        m.handleEvent(_ev(data=f"user{i}@example.com"))
    assert len(m.calls) == 2 and len(m.infos) == 1 and "max_requests" in m.infos[0]


def test_short_or_quoted_values_are_not_sent():
    m = _mod([], api_key=KEY)
    m.handleEvent(_ev("DOMAIN_NAME", "a.b"))
    assert m.calls == []


def test_old_username_option_is_gone():
    assert "api_key_username" not in sfp_dehashed.opts
    assert set(sfp_dehashed.opts) == set(sfp_dehashed.optdescs)
