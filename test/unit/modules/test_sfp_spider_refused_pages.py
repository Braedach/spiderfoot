"""A site that answers "too many requests" is asked more slowly, and the refused pages are read later in the scan."""
from __future__ import annotations

import time
from unittest.mock import MagicMock

import pytest

from modules.sfp_spider import sfp_spider
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import shared_rate
from spiderfoot.scan.module_outcomes import outcome
from spiderfoot.sflib import SpiderFoot


@pytest.fixture(autouse=True)
def fresh():
    shared_rate.reset()
    yield
    shared_rate.reset()


class Site:
    """A start page that links to ``pages`` others. ``refuse`` says which requests, by number, get HTTP 429."""

    def __init__(self, pages, refuse, headers=None):
        self.pages, self.refuse, self.headers, self.asked, self.times = pages, refuse, headers or {}, [], []

    def __call__(self, url, *args, **kwargs):
        self.asked.append(url)
        self.times.append(time.monotonic())
        if self.refuse(len(self.asked), url):
            return {"code": "429", "content": "Too many requests", "headers": dict(self.headers), "realurl": url, "status": ""}
        links = "".join(f'<a href="/p{i}">x</a>' for i in range(self.pages)) if url.endswith("example.com") else ""
        return {"code": "200", "content": f"<html>{url}{links}<a href='https://other.example.net/{len(url)}'>o</a></html>",
                "headers": {}, "realurl": url, "status": "OK"}


def spider(site, **attrs):
    m = sfp_spider()
    sf = SpiderFoot({"_fetchtimeout": 5, "_useragent": "x", "_internettlds": ["com", "net"]})
    m.setup(sf, {"_fetchtimeout": 5, "_useragent": "x", "robotsonly": False})
    m.__name__ = "sfp_spider"
    target = MagicMock(targetType="INTERNET_NAME")
    target.matches = lambda host, **kw: str(host).endswith("example.com")
    target.getNames = lambda: ["example.com"]
    target.egressHealth = None
    m.getTarget = lambda: target
    m._scope_egress_blocked = lambda url: None
    m._fetch_url_unrecorded = site
    m.sf.resolveHost = lambda host: ["192.0.2.7"]
    m.sent, m.said = [], []
    m.notifyListeners = lambda e: m.sent.append((e.eventType, e.data))
    m.checkForStop = lambda: False
    m.info = m.said.append
    m.error = m.said.append
    m.SITE_WAITS, m.SITE_GAPS, m.REFUSED_REST = (0.01, 0.01), (0.001, 0.002), 0.01
    for name, value in attrs.items():
        setattr(m, name, value)
    return m


def run(m):
    m._handle(SpiderFootEvent("INTERNET_NAME", "www.example.com", "test", None))


def finish(m):
    m._finishing = True
    m.finish()
    m._finishing = False


def contents(m):
    return [d for t, d in m.sent if t == "TARGET_WEB_CONTENT"]


def test_a_short_limit_is_waited_out_and_costs_no_page():
    site = Site(4, lambda n, url: n == 4)
    m = spider(site)
    run(m)
    assert len(contents(m)) == 5 and not m._refused
    assert ("HTTP_CODE", "429") not in m.sent
    assert any("limits requests" in s for s in m.said)


def test_retry_after_is_honoured():
    site = Site(2, lambda n, url: n == 3, {"Retry-After": "1"})
    m = spider(site)
    run(m)
    assert site.times[3] - site.times[2] >= 0.95


def test_refused_pages_are_read_at_the_end_with_what_they_link_to():
    state = {"busy": True}
    site = Site(12, lambda n, url: state["busy"] and "/p" in url)
    m = spider(site)
    run(m)
    assert len(contents(m)) == 1 and len(m._refused) == 12
    assert len(site.asked) < 12                 # it does not run into the wall with every page
    state["busy"] = False
    finish(m)
    assert len(contents(m)) == 13 and not m._refused
    assert not any("Too many requests" in c for c in contents(m))
    assert "reason" not in outcome("sfp_spider", m)


def test_what_stays_unread_is_named():
    site = Site(3, lambda n, url: "/p" in url)
    m = spider(site)
    run(m)
    finish(m)
    assert m.sent.count(("HTTP_CODE", "429")) == 3
    assert any("3 page(s) were not read" in s and "www.example.com 3" in s for s in m.said)
    assert any("Pages not read" in s and "www.example.com/p2" in s for s in m.said)
    found = outcome("sfp_spider", m)
    assert found["reason"] == "rate-limited" and found["state"] == "partial"
    assert len(contents(m)) == 1


def test_the_page_limit_holds_over_both_rounds():
    state = {"busy": True}
    site = Site(30, lambda n, url: state["busy"] and "/p" in url)
    m = spider(site)
    m.opts["maxpages"] = 10
    run(m)
    state["busy"] = False
    finish(m)
    assert len(contents(m)) == 10


def test_sites_behind_one_address_share_the_pace():
    m = spider(Site(0, lambda n, url: False))
    m._handling = True
    assert m._site_key("https://a.example.com/") == m._site_key("https://b.example.com/") == "site:192.0.2.7"
    m._handling = False
    assert m._site_key("https://a.example.com/") == ""


def test_waiting_for_one_site_has_a_limit():
    site = Site(20, lambda n, url: n % 2 == 0)
    m = spider(site, SITE_PATIENCE=0.0)
    run(m)
    assert m._site_waited == 0.0 and m._refused
