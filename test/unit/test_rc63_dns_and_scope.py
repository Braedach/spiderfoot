"""rc.62's domain scan of the owner's own domain reached the owner's LAN: the gateway rewrote plain DNS (even queries
addressed to 1.1.1.1) with its split-horizon records, active modules were handed the internal names and addresses, and
the scope guard was in log-only mode. From rc.63:

* a public target is resolved through the configured server over DNS over TLS, which a gateway cannot rewrite;
* a private address or range is an internal target and uses the network's own resolver;
* for a public target, the guard refuses any private address and any name that resolves to one, by the scan's DNS or
  by the DNS the external tools use;
* the guard enforces by default.

Synthetic data only: documentation addresses (RFC 5737, RFC 3849), RFC 1918 examples and example names."""
from __future__ import annotations

import dns.nameserver
import dns.resolver
import pytest

from spiderfoot import SpiderFootTarget
from spiderfoot.scan import scope_policy as sp
from spiderfoot.sflib import dns_override as do


def policy(value, ttype, *, resolver=None, local=None, aliases=()):
    target = SpiderFootTarget(value, ttype)
    for a, t in aliases:
        target.setAlias(a, t)
    return sp.ScopePolicy(target, resolver=resolver, local_resolver=local)


# ------------------------------------------------------------------------------------------------ the resolver


def test_a_configured_server_is_asked_over_tls():
    r = do.make_resolver("192.0.2.53")
    (ns,) = r.nameservers
    assert isinstance(ns, dns.nameserver.DoTNameserver) and ns.port == 853


def test_plain_dns_only_when_asked_for():
    assert do.make_resolver("192.0.2.53", encrypted=False).nameservers == ["192.0.2.53"]


def test_no_server_means_the_system_resolver():
    assert do.make_resolver(None).nameservers == dns.resolver.Resolver().nameservers


def test_modules_get_the_scans_own_resolver_not_resolv_conf():
    try:
        do.install_external_resolver("192.0.2.53")
        r = do.scan_resolver(timeout=2)
        (ns,) = r.nameservers
        assert isinstance(ns, dns.nameserver.DoTNameserver) and r.lifetime == 2 and r.search == []
        assert dns.resolver.get_default_resolver() is do._ACTIVE      # dns.resolver.resolve() asks it too
    finally:
        do.uninstall_external_resolver()
    assert do._ACTIVE is None and not any(isinstance(n, dns.nameserver.DoTNameserver)
                                          for n in dns.resolver.get_default_resolver().nameservers)


def test_an_unreachable_encrypted_server_is_reported_not_skipped(monkeypatch):
    def refuse(self, *a, **k):
        raise dns.resolver.NoNameservers("connection refused")
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", refuse)
    assert "connection refused" in do.check_external_resolver("192.0.2.53")


def test_what_the_tools_see_comes_from_the_real_system_resolver(monkeypatch):
    monkeypatch.setitem(do._SYSTEM, "getaddrinfo", lambda host, port: [(2, 1, 6, "", ("10.0.0.7", 0))])
    assert do.system_addresses("printer.example.com") == ["10.0.0.7"]


@pytest.mark.parametrize("addr,private", [("10.1.2.3", True), ("172.16.0.1", True), ("192.168.1.1", True),
                                          ("100.64.0.1", True), ("fd00::1", True), ("fe80::1", True),
                                          ("127.0.0.1", True), ("8.8.8.8", False), ("2606:4700::1", False),
                                          ("192.0.2.1", False), ("::ffff:192.168.1.1", True),
                                          ("not-an-ip", False)])
def test_private_addresses(addr, private):
    assert do.is_private_address(addr) is private


# ------------------------------------------------------------------------------------------------ internal or public


@pytest.mark.parametrize("ttype,value,internal", [
    ("IP_ADDRESS", "192.168.20.5", True), ("NETBLOCK_OWNER", "10.0.0.0/8", True), ("IPV6_ADDRESS", "fd12::1", True),
    ("NETBLOCK_OWNER", "100.64.0.0/10", True),
    ("IP_ADDRESS", "203.0.113.10", False),         # a documentation range is not a local network
    ("NETBLOCK_OWNER", "192.168.0.0/15", False),   # reaches past 192.168/16: not wholly private
    ("IP_ADDRESS", "8.8.8.8", False), ("NETBLOCK_OWNER", "8.8.8.0/24", False),
    ("INTERNET_NAME", "example.com", False), ("BGP_AS_OWNER", "64500", False), ("EMAILADDR", "pat@example.com", False),
])
def test_internal_targets_are_private_addresses_and_ranges_only(ttype, value, internal):
    assert sp.is_internal_target(ttype, value) is internal


# ------------------------------------------------------------------------------------------------ a public domain


class TestPublicDomain:

    def test_a_private_address_is_refused_even_when_the_target_resolved_to_it(self):
        p = policy("example.com", "INTERNET_NAME", aliases=[("192.168.1.1", "IP_ADDRESS")])
        d = p.decide("192.168.1.1")
        assert not d.allowed and "private address" in d.reason

    def test_a_subdomain_that_resolves_privately_for_the_tools_is_refused(self):
        p = policy("example.com", "INTERNET_NAME", resolver=lambda n: [], local=lambda n: ["192.168.1.15"])
        d = p.decide("media.example.com")
        assert not d.allowed and "split-horizon" in d.reason

    def test_a_subdomain_whose_public_answer_is_private_is_refused(self):
        p = policy("example.com", "INTERNET_NAME", resolver=lambda n: ["10.0.0.5"], local=lambda n: [])
        assert not p.decide("intranet.example.com").allowed

    def test_a_subdomain_that_is_public_everywhere_is_allowed(self):
        p = policy("example.com", "INTERNET_NAME", resolver=lambda n: ["198.51.100.7"], local=lambda n: ["198.51.100.7"])
        assert p.decide("www.example.com").allowed

    def test_a_url_on_such_a_name_is_refused_too(self):
        p = policy("example.com", "INTERNET_NAME", local=lambda n: ["192.168.1.15"])
        assert not p.decide_event("LINKED_URL_INTERNAL", "https://monitor.example.com/login").allowed

    def test_a_third_party_form_found_on_the_site_is_refused(self):
        p = policy("example.com", "INTERNET_NAME", local=lambda n: ["198.51.100.9"])
        assert not p.decide_event("URL_FORM", "https://maps.example.org/search.php?q=").allowed

    def test_lookups_are_cached(self):
        calls = []
        p = policy("example.com", "INTERNET_NAME", local=lambda n: calls.append(n) or ["198.51.100.7"])
        p.decide("www.example.com"), p.decide("www.example.com")
        assert calls == ["www.example.com"]


class TestInternalDomain:
    """An Internal scan of a domain keeps the names under it that resolve to the internal network (rc.2)."""

    def internal(self, **kw):
        target = SpiderFootTarget("example.com", "INTERNET_NAME")
        return sp.ScopePolicy(target, internal=True, **kw)

    def test_a_subdomain_that_resolves_privately_for_the_tools_is_allowed(self):
        p = self.internal(resolver=lambda n: [], local_resolver=lambda n: ["192.168.1.15"])
        d = p.decide("media.example.com")
        assert d.allowed and d.reason == "the target's own name or subdomain"

    def test_a_subdomain_whose_public_answer_is_private_is_allowed(self):
        p = self.internal(resolver=lambda n: ["10.0.0.5"], local_resolver=lambda n: [])
        assert p.decide("intranet.example.com").allowed

    def test_a_name_known_only_on_this_network_is_allowed(self):
        p = self.internal(resolver=lambda n: [], local_resolver=lambda n: ["192.168.1.20"])
        p.set_public_resolver(lambda n: [])
        assert p.decide("printer.example.com").allowed

    def test_another_domain_is_still_refused(self):
        p = self.internal(resolver=lambda n: ["10.0.0.5"], local_resolver=lambda n: ["10.0.0.5"])
        assert not p.decide("intranet.example.org").allowed

    def test_the_same_names_are_refused_in_an_external_scan(self):
        target = SpiderFootTarget("example.com", "INTERNET_NAME")
        p = sp.ScopePolicy(target, internal=False, resolver=lambda n: [], local_resolver=lambda n: ["192.168.1.15"])
        assert not p.decide("media.example.com").allowed


def test_a_public_ip_target_refuses_its_names_that_resolve_privately_here():
    p = policy("8.8.8.8", "IP_ADDRESS", resolver=lambda n: ["8.8.8.8"], local=lambda n: ["192.168.1.15"])
    assert not p.decide("dns.example.com").allowed
    assert p.decide("8.8.8.8").allowed


# ------------------------------------------------------------------------------------------------ an internal range


class TestInternalRange:

    def test_addresses_inside_the_range_are_allowed(self):
        assert policy("192.168.20.0/24", "NETBLOCK_OWNER").decide("192.168.20.219").allowed

    def test_other_private_addresses_are_not(self):
        assert not policy("192.168.20.0/24", "NETBLOCK_OWNER").decide("192.168.1.1").allowed

    def test_a_local_name_resolving_into_the_range_is_allowed(self):
        p = policy("192.168.20.0/24", "NETBLOCK_OWNER", resolver=lambda n: ["192.168.20.219"],
                   local=lambda n: ["192.168.20.219"])
        assert p.decide("printer.home.arpa").allowed

    def test_a_public_name_is_not(self):
        p = policy("192.168.20.0/24", "NETBLOCK_OWNER", resolver=lambda n: ["198.51.100.7"])
        assert not p.decide("www.example.com").allowed


# ------------------------------------------------------------------------------------------------ the default


def test_the_guard_enforces_by_default():
    from spiderfoot.core.config import ConfigManager
    assert sp.ScopePolicy(SpiderFootTarget("example.com", "INTERNET_NAME")).mode == "enforce"
    assert sp.ScopePolicy(SpiderFootTarget("example.com", "INTERNET_NAME"), "nonsense").mode == "enforce"
    assert ConfigManager.DEFAULT_CONFIG["_scope_guard_mode"] == "enforce"


# ------------------------------------------------------------------------------------------------ the modules


def test_dnsraw_asks_the_scans_resolver(monkeypatch):
    import modules.sfp_dnsraw as m
    asked = []

    class R:
        def resolve(self, name, rtype, raise_on_no_answer=True):
            asked.append((name, rtype))
            raise dns.resolver.NoNameservers("offline")

    monkeypatch.setattr(m, "scan_resolver", lambda timeout=None: R())
    mod = m.sfp_dnsraw()
    mod.__name__ = "sfp_dnsraw"
    mod.opts = dict(m.sfp_dnsraw.opts, _dnsserver="192.0.2.53")
    mod.results, mod.events, mod.checked = {}, {}, {}
    mod.errorState = False
    mod.sf = type("SF", (), {"hashstring": staticmethod(lambda x: x)})()
    mod.debug = lambda *a: None
    mod.checkForStop = lambda: False
    mod.error = lambda *a: None
    mod.notifyListeners = lambda e: None
    from spiderfoot import SpiderFootEvent
    root = SpiderFootEvent("ROOT", "example.com", "", "")
    mod.handleEvent(SpiderFootEvent("INTERNET_NAME", "www.example.com", "sfp_x", root))
    assert asked and all(n == "www.example.com" for n, _ in asked)
