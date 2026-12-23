"""Watched domains without a database: domain names, comparing two checks, and reading the certificate log."""
from __future__ import annotations

import json

import pytest

from spiderfoot.scan import subdomain_monitor as m


@pytest.mark.parametrize("typed,stored", [
    ("Example.COM.", "example.com"), (" a.example.co.uk ", "a.example.co.uk"), ("bücher.example", "xn--bcher-kva.example"),
    ("192.0.2.1", None), ("example", None), ("https://Example.com:8443/a?b", "example.com"),
    ("https://192.0.2.1/", None), ("ftp://example.com", None), ("a b.com", None), ("-x.com", None), ("1.2.3", None)])
def test_domain_names(typed, stored):
    assert m.normalise(typed) == stored


def _host(*addresses, up=True, networks=None):
    return {"addresses": list(addresses), "networks": networks or sorted(m._networks(list(addresses))), "up": up}


def _kinds(known, answers):
    return {c["hostname"]: c["kind"] for c in m.compare(known, answers)}


def test_compare_two_checks():
    known = {"gone.x.com": _host("192.0.2.1"), "back.x.com": _host("192.0.2.1", up=False), "moved.x.com": _host("192.0.2.1"),
             "same.x.com": _host("192.0.2.1"), "still-gone.x.com": _host("192.0.2.1", up=False)}
    answers = {"gone.x.com": [], "back.x.com": ["192.0.2.1"], "moved.x.com": ["198.51.100.1"], "same.x.com": ["192.0.2.1"],
               "still-gone.x.com": [], "new.x.com": ["192.0.2.9"], "old-certificate.x.com": []}
    assert _kinds(known, answers) == {"gone.x.com": "gone", "back.x.com": "back", "moved.x.com": "moved", "new.x.com": "new"}


def test_no_answer_from_dns_is_not_a_change():
    assert _kinds({"a.x.com": _host("192.0.2.1")}, {"a.x.com": None, "b.x.com": None}) == {}


def test_a_neighbouring_address_is_not_a_move():
    known = {"cdn.x.com": _host("192.0.2.1", networks=["192.0.2.0/24", "198.51.100.0/24"])}
    assert _kinds(known, {"cdn.x.com": ["192.0.2.77"]}) == {}
    assert _kinds(known, {"cdn.x.com": ["198.51.100.4"]}) == {}


def test_names_from_the_certificate_log(monkeypatch):
    rows = [{"name_value": "*.example.com\nWWW.example.com"}, {"name_value": "example.com.evil.net\nadmin@example.com"},
            {"name_value": "a.b.example.com"}]
    monkeypatch.setattr("spiderfoot.sflib.network.fetchUrl", lambda url, **k: {"code": "200", "content": json.dumps(rows)})
    assert m.names_in_certificates("example.com", {}) == {"example.com", "www.example.com", "a.b.example.com"}


def test_a_certificate_log_that_does_not_answer_is_none(monkeypatch):
    calls = []
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    monkeypatch.setattr("spiderfoot.sflib.network.fetchUrl",
                        lambda url, **k: calls.append(url) or {"code": "502", "content": "<html>"})
    assert m.names_in_certificates("example.com", {}) is None and len(calls) == 3
