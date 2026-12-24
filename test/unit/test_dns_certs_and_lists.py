"""Certificates, the DNS service's resolver, the domain-ending list, stealth on every request, and what is kept in Redis."""
from __future__ import annotations

import datetime
import socket
import ssl
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock

import dns.message
import dns.rrset
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from spiderfoot.scan.scanner import SpiderFootScanner
from spiderfoot.sflib.network import parseCert, safeSSLSocket


def _cert(cn: str | None, names: list[str], days: int, address: str | None = None):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn
                        else [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Org")])
    import ipaddress
    san = [x509.DNSName(n) for n in names] + ([x509.IPAddress(ipaddress.ip_address(address))] if address else [])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=400))
            .not_valid_after(now + datetime.timedelta(days=days, hours=1))
            .add_extension(x509.SubjectAlternativeName(san), False).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return pem, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()).decode()


@pytest.mark.parametrize("days,expired,expiring", [(-3, True, False), (5, False, True), (90, False, False)])
def test_expiry_is_seen(days, expired, expiring):
    out = parseCert(_cert("example.com", ["example.com"], days)[0], "example.com", 30)
    assert (out["expired"], out["expiring"]) == (expired, expiring)
    assert out["expirystr"].endswith("UTC") and out["issued"] == "CN=example.com"


@pytest.mark.parametrize("cn,names,host,mismatch", [
    ("example.com", ["*.example.com"], "www.example.com", False),
    ("example.com", ["*.example.com"], "WWW.Example.com", False),
    ("example.com", ["*.example.com"], "a.b.example.com", True),  # a wildcard is one label
    ("example.com", ["*.example.com"], "example.com", False),
    (None, ["www.example.com"], "www.example.com", False),  # no common name
    ("other.test", ["other.test"], "www.example.com", True),
])
def test_mismatch(cn, names, host, mismatch):
    assert parseCert(_cert(cn, names, 90)[0], host)["mismatch"] is mismatch


def test_certificate_for_an_address():
    assert parseCert(_cert(None, [], 90, "192.0.2.7")[0], "192.0.2.7")["mismatch"] is False


def test_an_expired_self_signed_certificate_is_read(tmp_path):
    pem, key = _cert("wrong.test", ["wrong.test"], -3)
    (tmp_path / "c").write_text(pem + key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c")
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = server.accept()
        try:
            ctx.wrap_socket(conn, server_side=True).recv(1)
        except OSError:
            pass
    threading.Thread(target=serve, daemon=True).start()
    sock = safeSSLSocket("127.0.0.1", server.getsockname()[1], 5)
    out = parseCert(ssl.DER_cert_to_PEM_cert(sock.getpeercert(True)), "127.0.0.1")
    sock.close()
    server.close()
    assert out["expired"] and out["mismatch"]


# --- the domain-ending list

def _scanner(cached, stale, downloaded):
    s = object.__new__(SpiderFootScanner)
    sf = MagicMock()
    sf.cacheGet.side_effect = lambda label, hours: stale if hours == 0 else cached
    sf.optValueToData.return_value = downloaded
    s._SpiderFootScanner__sf = sf
    s._SpiderFootScanner__config = {"_internettlds": "https://list.test/x", "_internettlds_cache": 72}
    return s, sf


def test_tld_list_sources_in_order():
    assert _scanner("com\nfresh\n", None, None)[0]._loadTlds() == ["com", "fresh"]
    s, sf = _scanner(None, None, "com\nnew\n")
    assert s._loadTlds() == ["com", "new"]
    sf.cachePut.assert_called_once()
    assert _scanner(None, "com\nold\n", None)[0]._loadTlds() == ["com", "old"]
    # an error page is not a list, and is not kept
    s, sf = _scanner(None, None, "<html>503</html>")
    lines = s._loadTlds()
    assert "co.uk" in lines and len(lines) > 5000
    sf.cachePut.assert_not_called()


def test_user_agent_list_gives_one():
    assert SpiderFootScanner._pickUserAgent("Agent A\n\nAgent B\n") in ("Agent A", "Agent B")
    assert SpiderFootScanner._pickUserAgent("Agent A") == "Agent A"


# --- DNS

def test_dns_service_asks_what_the_scan_asks(monkeypatch):
    from spiderfoot.services.dns_service import DnsService, DnsServiceConfig
    from spiderfoot.sflib import dns_override
    svc = DnsService(DnsServiceConfig.from_sf_config({"_dnsserver": "tls://1.1.1.1#cloudflare-dns.com", "_dnstimeout": 3}))
    active = SimpleNamespace(nameservers=["192.0.2.53"], timeout=1, lifetime=1)
    monkeypatch.setattr(dns_override, "_ACTIVE", active)
    assert svc._resolver.nameservers == ["192.0.2.53"]
    assert svc._resolver.timeout == 3
    active.nameservers = ["192.0.2.54"]  # the next scan, in the same worker process
    assert svc._resolver.nameservers == ["192.0.2.54"]


def test_dns_and_http_settings_are_those_of_the_scan_that_starts():
    from spiderfoot import service_registry as reg
    reg.reset_registry()
    try:
        first = reg.initialize_services({"_useragent": "One", "_fetchtimeout": 5}).get(reg.SERVICE_HTTP)
        second = reg.initialize_services({"_useragent": "Two", "_fetchtimeout": 9}).get(reg.SERVICE_HTTP)
    finally:
        reg.reset_registry()
    assert (first.config.user_agent, second.config.user_agent, second.config.timeout) == ("One", "Two", 9)


def test_sf_dns_cache_keeps_packed_answers():
    from spiderfoot.dns_service.resolver import Resolver
    q = dns.message.make_query("www.example.com", "A")
    answer = dns.message.make_response(q)
    answer.answer.append(dns.rrset.from_text("www.example.com.", 60, "IN", "A", "192.0.2.1"))
    upstream = MagicMock()
    upstream.query.return_value = answer
    r = Resolver(upstream)
    first, second = r.answer(q), r.answer(q)
    assert upstream.query.call_count == 1
    assert first.answer == second.answer
    assert all(isinstance(wire, bytes) for _, wire in r._cache.values())


# --- stealth

def _module(stealth):
    from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
    m = SpiderFootModernPlugin()
    m.sf = MagicMock()
    m.sf.opts = {"_stealth_level": stealth}
    m.sf.fetchUrl.return_value = {"code": "200"}
    m._http_service = MagicMock()
    m._http_service.fetch_url.return_value = {"code": "200"}
    return m


@pytest.mark.parametrize("level,through_stealth", [("high", True), ("none", False), ("", False), (None, False)])
def test_every_module_request_uses_the_stealth_level(level, through_stealth):
    m = _module(level)
    m.fetch_url("https://example.com/", post_data="x", headers={"A": "b"}, use_cache=False)
    assert m.sf.fetchUrl.called is through_stealth
    assert m._http_service.fetch_url.called is not through_stealth
    if through_stealth:
        assert m.sf.fetchUrl.call_args.kwargs == {"postData": "x", "headers": {"A": "b"}, "timeout": 30}


# --- results

def test_all_descendants_are_found_once():
    from spiderfoot.db.db_event import EventManager
    tree = {"a": ["b", "c"], "b": ["d"], "c": ["e", "d"], "d": ["f"], "e": ["a"]}  # back to "a": a loop
    em = object.__new__(EventManager)
    em.scanElementChildrenDirect = lambda sid, ids: [(None,) * 8 + (child,) for i in ids for child in tree.get(i, [])]
    assert em.scanElementChildrenAll("S", ["a"]) == ["b", "c", "d", "e", "f"]


def test_celery_does_not_keep_the_arguments_of_a_scan():
    from spiderfoot.celery_app import celery_app
    assert celery_app.conf.result_extended is False
