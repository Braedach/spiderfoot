"""Site Search, PasteBin and Social Media Profile Finder search through the owner's SearXNG server."""
from __future__ import annotations

import json
from unittest import mock

import pytest

from modules.sfp_googlesearch import sfp_googlesearch
from modules.sfp_pastebin import sfp_pastebin
from modules.sfp_socialprofiles import sfp_socialprofiles
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot

BASE = "http://searx.example:8080"


def answer(*urls, code="200"):
    return {"code": code, "content": json.dumps({"results": [{"url": u, "title": "t", "content": "c"} for u in urls]})}


def build(cls, answers, pages=None, **opts):
    m = cls()
    m.__name__ = cls.__name__
    m.log_lines, m.sent, m.found = [], [], []
    m.info = m.error = m.log_lines.append
    base = {"_searxng_enabled": True, "_searxng_url": BASE, "_searxng_max_queries": 6, "_searxng_delay": 0,
            "_searxng_timeout": 5, "_searxng_results": 10, "_useragent": "SpiderFoot", "_fetchtimeout": 5,
            "_internettlds": ["com"]}
    m.setup(SpiderFoot({**base, **opts}), {**base, **opts})
    m.checkForStop = lambda: False
    m.notifyListeners = lambda e: m.found.append((e.eventType, e.data))
    m.getTarget = lambda: mock.MagicMock(getNames=lambda: [])
    queue = list(answers)

    def fetch(url, **_kw):
        if url.startswith(BASE):
            m.sent.append(url)
            return queue.pop(0) if queue else answer()
        return {"code": "200", "content": (pages or {}).get(url)}
    m.fetch_url = fetch
    return m


def send(m, etype, data):
    m.handleEvent(SpiderFootEvent(etype, data, "test", SpiderFootEvent("ROOT", "example.com", "", None)))


@pytest.mark.parametrize("cls,etype", [(sfp_googlesearch, "INTERNET_NAME"), (sfp_pastebin, "DOMAIN_NAME"),
                                       (sfp_socialprofiles, "HUMAN_NAME")])
def test_without_a_server_the_module_is_skipped_with_one_line_and_needs_no_key(cls, etype):
    m = build(cls, [], _searxng_enabled=False)
    assert m.errorState and len(m.log_lines) == 1 and "not configured" in m.log_lines[0]
    send(m, etype, "example.com")
    assert not m.sent and not m.found
    assert not any("api_key" in o for o in cls.opts)


def test_site_search_reports_only_pages_of_the_host_and_its_subdomains():
    m = build(sfp_googlesearch, [answer("https://www.example.com/a", "https://example.com/b", "https://notexample.com/c")])
    send(m, "INTERNET_NAME", "example.com")
    assert "q=site%3Aexample.com" in m.sent[0]
    assert [d for t, d in m.found if t == "LINKED_URL_INTERNAL"] == ["https://www.example.com/a", "https://example.com/b"]


def test_pastebin_reports_only_pastes_that_contain_the_target():
    hit, miss = "https://pastebin.com/aaa", "https://pastebin.com/bbb"
    m = build(sfp_pastebin, [answer(hit, miss, "https://other.example/x")],
              {hit: "user bob@example.com leaked", miss: "nothing here"})
    send(m, "EMAILADDR", "bob@example.com")
    assert [d for t, d in m.found if t == "LEAKSITE_URL"] == [hit]


def test_social_profiles_are_taken_from_the_result_links():
    m = build(sfp_socialprofiles, [answer("https://www.facebook.com/pat.example"),
                                   answer("https://au.linkedin.com/in/pat-example?x=1", "https://news.example/story")])
    send(m, "HUMAN_NAME", "Pat Example")
    assert len(m.sent) == 2
    found = [d for t, d in m.found if t == "SOCIAL_MEDIA"]
    assert "Facebook: <SFURL>https://www.facebook.com/pat.example</SFURL>" in found
    assert any(d.startswith("LinkedIn:") and "pat-example" in d for d in found)


def test_the_search_limit_is_kept_and_said_once():
    m = build(sfp_googlesearch, [], _searxng_max_queries=2)
    for i in range(5):
        send(m, "INTERNET_NAME", f"h{i}.example.com")
    assert len(m.sent) == 2 and sum("limit of 2 searches" in x for x in m.log_lines) == 1


def test_a_refusing_server_stops_the_module():
    m = build(sfp_socialprofiles, [answer(code="429")])
    send(m, "HUMAN_NAME", "Pat Example")
    assert m.errorState and len(m.sent) == 1
