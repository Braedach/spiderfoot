"""New Scan online / offline hint. No network: DNS and sockets are replaced."""
from __future__ import annotations

import socket
from unittest import mock

import pytest

pytest.importorskip("fastapi")
from fastapi import FastAPI
from fastapi.testclient import TestClient

from spiderfoot.api.dependencies import get_api_key
from spiderfoot.api.routers import target_check as tc


def infos(*addrs):
    out = []
    for a in addrs:
        fam = socket.AF_INET6 if ":" in a else socket.AF_INET
        out.append((fam, socket.SOCK_STREAM, 6, "", (a, 0)))
    return out


@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("  Example.COM. ", "example.com"),
    ("https://example.com/path?x=1", "example.com"),
    ("example.com:8443", "example.com"),
    ("203.0.113.9", "203.0.113.9"),
    ("[2001:db8::1]:443", "2001:db8::1"),
    ("2001:db8::1", "2001:db8::1"),
    ("203.0.113.0/24", None),
    ("a person@example.com", None),
    ("not a host", None),
    ("localhost", None),
    ("", None),
])
def test_clean_host(raw, expected):
    assert tc.clean_host(raw) == expected


def test_online_when_a_port_connects():
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos("203.0.113.9")), \
         mock.patch.object(tc, "_connects", side_effect=lambda a, f, p: p == 80):
        assert tc.check_online("example.com", contact=True) == {"status": "online"}


def test_offline_when_no_port_connects():
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos("203.0.113.9")), \
         mock.patch.object(tc, "_connects", return_value=False):
        assert tc.check_online("example.com", contact=True) == {"status": "offline"}


def test_unresolved_when_name_does_not_resolve():
    with mock.patch.object(tc.socket, "getaddrinfo", side_effect=socket.gaierror):
        assert tc.check_online("nope.example.com") == {"status": "unresolved"}


@pytest.mark.parametrize("addr", ["127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "::1", "fe80::1"])
def test_never_probes_loopback_link_local_and_friends(addr):
    probe = mock.Mock(return_value=True)
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos(addr)), mock.patch.object(tc, "_connects", probe):
        assert tc.check_online("example.com", contact=True) == {"status": "not_checked"}
    probe.assert_not_called()


def test_a_name_with_any_refused_address_is_not_probed():
    probe = mock.Mock(return_value=True)
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos("203.0.113.9", "127.0.0.1")), \
         mock.patch.object(tc, "_connects", probe):
        assert tc.check_online("rebind.example.com", contact=True)["status"] == "not_checked"
    probe.assert_not_called()


def test_private_lan_addresses_are_allowed():
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos("192.168.1.10")), \
         mock.patch.object(tc, "_connects", return_value=True):
        assert tc.check_online("192.168.1.10", contact=True) == {"status": "online"}


def test_ranges_and_names_are_not_checked_and_no_dns_is_used():
    with mock.patch.object(tc.socket, "getaddrinfo") as dns:
        assert tc.check_online("203.0.113.0/24") == {"status": "not_checked"}
        assert tc.check_online("Some Person") == {"status": "not_checked"}
    dns.assert_not_called()


def test_only_ports_443_and_80_are_tried():
    seen = []
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos("203.0.113.9")), \
         mock.patch.object(tc, "_connects", side_effect=lambda a, f, p: seen.append(p) or False):
        tc.check_online("example.com", contact=True)
    assert sorted(seen) == [80, 443]


def test_endpoint_answers_one_word_only():
    app = FastAPI()
    app.include_router(tc.router, prefix="/api")
    app.dependency_overrides[get_api_key] = lambda: None
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos("203.0.113.9")), \
         mock.patch.object(tc, "_connects", return_value=True):
        r = TestClient(app).get("/api/target/online", params={"target": "example.com", "contact": "true"})
    assert r.status_code == 200 and r.json() == {"status": "online"}


def test_without_contact_only_the_name_is_looked_up_and_nothing_is_connected_to():
    probe = mock.Mock(return_value=True)
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos("203.0.113.9")), mock.patch.object(tc, "_connects", probe):
        assert tc.check_online("example.com") == {"status": "resolves"}
    probe.assert_not_called()


def test_endpoint_defaults_to_no_contact():
    app = FastAPI()
    app.include_router(tc.router, prefix="/api")
    app.dependency_overrides[get_api_key] = lambda: None
    probe = mock.Mock(return_value=True)
    with mock.patch.object(tc.socket, "getaddrinfo", return_value=infos("203.0.113.9")), mock.patch.object(tc, "_connects", probe):
        r = TestClient(app).get("/api/target/online", params={"target": "example.com"})
    assert r.json() == {"status": "resolves"}
    probe.assert_not_called()
