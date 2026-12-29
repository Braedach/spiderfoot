"""sf-dns (rc.64): the resolution policy, the setting's forms, the network server and the scope guard's
"known only on this network" rule. Uses documentation addresses only."""
from __future__ import annotations

import asyncio
import socket
import threading

import dns.message
import dns.name
import dns.nameserver
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset
import sys
from unittest.mock import MagicMock

import pytest

from spiderfoot import SpiderFootTarget
from spiderfoot.dns_service import resolver as r
from spiderfoot.dns_service import server as srv
from spiderfoot.scan import scope_policy as sp
from spiderfoot.sflib.dns_override import make_resolver


# ------------------------------------------------------------------------------------------------ fakes

class FakeDns:
    """name -> {rdtype text: [addresses]}; a name not present is NXDOMAIN. Records each question."""

    def __init__(self, zone: dict[str, dict[str, list[str]]] | None = None, fail: bool = False):
        self.zone = zone or {}
        self.fail = fail
        self.asked: list[tuple[str, str]] = []

    def query(self, q: dns.message.Message) -> dns.message.Message:
        question = q.question[0]
        name, rdtype = question.name.to_text(), dns.rdatatype.to_text(question.rdtype)
        self.asked.append((name, rdtype))
        if self.fail:
            raise dns.exception.Timeout()
        resp = dns.message.make_response(q)
        if name not in self.zone:
            resp.set_rcode(dns.rcode.NXDOMAIN)
            return resp
        values = self.zone[name].get(rdtype, [])
        if values:
            resp.answer.append(dns.rrset.from_text_list(name, 120, "IN", rdtype, values))
        return resp


def ask(resolver: r.Resolver, name: str, rdtype: str = "A") -> dns.message.Message:
    return resolver.answer(dns.message.make_query(name, rdtype))


def addresses(resp: dns.message.Message) -> list[str]:
    return sorted(rd.to_text() for rrset in resp.answer for rd in rrset)


# ------------------------------------------------------------------------------------------------ setting forms

def test_the_dns_server_setting_forms():
    assert r.parse_upstream("") is None
    assert r.parse_upstream("1.1.1.1") == ("dot", "1.1.1.1", None, 853)
    assert r.parse_upstream("tls://9.9.9.9#dns.quad9.net") == ("dot", "9.9.9.9", "dns.quad9.net", 853)
    assert r.parse_upstream("192.0.2.1:8853") == ("dot", "192.0.2.1", None, 8853)
    assert r.parse_upstream("2606:4700:4700::1111") == ("dot", "2606:4700:4700::1111", None, 853)
    assert r.parse_upstream("https://dns.example/dns-query") == ("doh", "https://dns.example/dns-query", None, 443)


def test_a_dot_server_must_be_given_by_address():
    with pytest.raises(ValueError):
        r.parse_upstream("dns.example")


def test_make_resolver_takes_the_same_forms():
    dot = make_resolver("tls://9.9.9.9#dns.quad9.net").nameservers[0]
    assert isinstance(dot, dns.nameserver.DoTNameserver)
    assert (dot.address, dot.port, dot.hostname) == ("9.9.9.9", 853, "dns.quad9.net")
    with pytest.raises(ValueError, match="sf-dns"):  # dnspython's own DoH needs httpx2, which is not installed
        make_resolver("https://dns.example/dns-query")


def test_dns_over_https_with_a_kept_alive_client():
    """A real DoH exchange (wire format over POST) against a fake server: the first deployment failed every DoH lookup."""
    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST" and request.headers["content-type"] == "application/dns-message"
        q = dns.message.from_wire(request.content)
        resp = dns.message.make_response(q)
        resp.answer.append(dns.rrset.from_text_list(q.question[0].name, 60, "IN", "A", ["203.0.113.10"]))
        return httpx.Response(200, content=resp.to_wire(), headers={"content-type": "application/dns-message"})

    up = r.DoHUpstream("https://dns.example/dns-query", client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert addresses(up.query(dns.message.make_query("www.example.com.", "A"))) == ["203.0.113.10"]
    assert r.public_addresses(up, "www.example.com.") == ["203.0.113.10"]  # the fake answers A records only


def test_public_addresses_tells_none_from_could_not_ask():
    assert r.public_addresses(FakeDns({"a.example.": {"A": ["203.0.113.1"]}}), "a.example.") == ["203.0.113.1"]
    assert r.public_addresses(FakeDns(), "nothing.example.") == []
    assert r.public_addresses(FakeDns(fail=True), "a.example.") is None


# ------------------------------------------------------------------------------------------------ local names

@pytest.mark.parametrize("name", ["sf-redis.", "sf-postgres.dns.podman.", "printer.lan.", "nas.home.arpa.",
                                  "10.30.20.10.in-addr.arpa.", "1.0.168.192.in-addr.arpa.", "168.192.in-addr.arpa."])
def test_names_only_this_network_answers(name):
    assert r.is_local_name(dns.name.from_text(name))


@pytest.mark.parametrize("name", ["www.example.com.", "example.com.", "10.113.0.203.in-addr.arpa."])
def test_public_names(name):
    assert not r.is_local_name(dns.name.from_text(name))


# ------------------------------------------------------------------------------------------------ policy

def make(public: FakeDns | None, local: FakeDns) -> r.Resolver:
    res = r.Resolver(upstream=public, local=local)
    return res


def test_a_public_name_is_answered_by_the_public_dns():
    public = FakeDns({"www.example.com.": {"A": ["203.0.113.10"]}})
    local = FakeDns({"www.example.com.": {"A": ["10.20.30.40"]}})  # a gateway's rewritten answer
    resp = ask(make(public, local), "www.example.com.")
    assert addresses(resp) == ["203.0.113.10"]
    assert local.asked == []


def test_stack_names_go_to_the_local_dns_only():
    public, local = FakeDns(), FakeDns({"sf-redis.": {"A": ["10.89.3.5"]}})
    resp = ask(make(public, local), "sf-redis.")
    assert addresses(resp) == ["10.89.3.5"]
    assert public.asked == []


def test_a_name_the_internet_does_not_know_falls_back_to_the_local_dns():
    public = FakeDns()
    local = FakeDns({"search.lan-only.example.": {"A": ["10.20.30.7"]}})
    res = make(public, local)
    assert addresses(ask(res, "search.lan-only.example.")) == ["10.20.30.7"]
    assert res.stats["fallback"] == 1


def test_a_global_ipv6_lan_name_falls_back_too():
    public = FakeDns({"nas.example.": {"MX": ["10 mail.example."]}})  # the name exists publicly, with no address
    local = FakeDns({"nas.example.": {"AAAA": ["2001:db8::20"]}})
    assert addresses(ask(make(public, local), "nas.example.", "AAAA")) == ["2001:db8::20"]


def test_no_fallback_when_the_public_dns_has_the_other_address_family():
    public = FakeDns({"www.example.com.": {"A": ["203.0.113.10"]}})
    local = FakeDns({"www.example.com.": {"AAAA": ["2001:db8::99"]}})
    resp = ask(make(public, local), "www.example.com.", "AAAA")
    assert resp.rcode() == dns.rcode.NOERROR and resp.answer == []
    assert ("www.example.com.", "AAAA") not in local.asked


def test_unknown_everywhere_is_nxdomain():
    resp = ask(make(FakeDns(), FakeDns()), "nothing.example.")
    assert resp.rcode() == dns.rcode.NXDOMAIN


@pytest.mark.parametrize("rdtype, block", [("A", "0.0.0.0"), ("AAAA", "::")])
def test_a_block_answer_does_not_make_an_unknown_name_exist(caplog, rdtype, block):
    """A filtering DNS on this network answers 0.0.0.0 or :: for a name on its list, whether or not the name exists."""
    res = make(FakeDns(), FakeDns({"gone.example.com.": {rdtype: [block]}}))
    with caplog.at_level("INFO", logger="spiderfoot.dns_service"):
        resp = ask(res, "gone.example.com.", rdtype)
    assert resp.rcode() == dns.rcode.NXDOMAIN and not resp.answer
    assert (res.stats["blocked"], res.stats["fallback"]) == (1, 0)
    assert "gone.example.com. is on the block list of this network's DNS" in caplog.text


def test_a_block_answer_for_a_name_without_an_address_keeps_the_public_answer():
    res = make(FakeDns({"mail.example.com.": {"MX": ["10 mx.example.com."]}}),
               FakeDns({"mail.example.com.": {"A": ["0.0.0.0"]}}))
    resp = ask(res, "mail.example.com.")
    assert resp.rcode() == dns.rcode.NOERROR and not resp.answer


def test_a_real_address_beside_a_block_address_is_kept():
    res = make(FakeDns(), FakeDns({"nas.example.com.": {"A": ["0.0.0.0", "192.168.7.20"]}}))
    assert "192.168.7.20" in addresses(ask(res, "nas.example.com."))


def test_a_public_dns_failure_is_servfail_never_a_silent_local_answer():
    local = FakeDns({"www.example.com.": {"A": ["10.20.30.40"]}})
    resp = ask(make(FakeDns(fail=True), local), "www.example.com.")
    assert resp.rcode() == dns.rcode.SERVFAIL
    assert local.asked == []


def test_with_no_dns_server_set_everything_goes_local():
    local = FakeDns({"www.example.com.": {"A": ["203.0.113.10"]}})
    assert addresses(ask(make(None, local), "www.example.com.")) == ["203.0.113.10"]


def test_the_health_name_needs_no_upstream():
    resp = ask(make(FakeDns(fail=True), FakeDns(fail=True)), "health.sf-dns.")
    assert resp.rcode() == dns.rcode.NOERROR


def test_answers_are_cached_and_a_new_setting_clears_the_cache():
    public = FakeDns({"www.example.com.": {"A": ["203.0.113.10"]}})
    res = make(public, FakeDns())
    ask(res, "www.example.com.")
    ask(res, "www.example.com.")
    assert public.asked == [("www.example.com.", "A")]
    other = FakeDns({"www.example.com.": {"A": ["203.0.113.11"]}})
    res.set_upstream(other)
    assert addresses(ask(res, "www.example.com.")) == ["203.0.113.11"]


def test_the_local_dns_takes_the_first_server_that_knows_the_name(monkeypatch):
    answers = {"10.0.0.1": FakeDns(), "10.0.0.2": FakeDns({"sf-redis.": {"A": ["10.89.3.5"]}})}
    monkeypatch.setattr(dns.query, "udp_with_fallback", lambda q, server, timeout: (answers[server].query(q), False))
    local = r.LocalUpstream(["10.0.0.1", "10.0.0.2"])
    assert addresses(local.query(dns.message.make_query("sf-redis.", "A"))) == ["10.89.3.5"]


# ------------------------------------------------------------------------------------------------ server

@pytest.fixture()
def running_server():
    public = FakeDns({"www.example.com.": {"A": ["203.0.113.10"]},
                      "big.example.com.": {"A": [f"203.0.113.{i}" for i in range(1, 60)]}})
    server = srv.DnsServer(make(public, FakeDns()), workers=4)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()
    serving = asyncio.run_coroutine_threadsafe(server.serve("127.0.0.1", port), loop)
    for _ in range(100):
        with socket.socket() as c:
            if c.connect_ex(("127.0.0.1", port)) == 0:
                break
        threading.Event().wait(0.02)
    yield port
    serving.cancel()
    for _ in range(50):
        if serving.done():
            break
        threading.Event().wait(0.02)
    threading.Event().wait(0.05)
    loop.call_soon_threadsafe(loop.stop)


def test_the_server_answers_over_udp_and_tcp(running_server):
    q = dns.message.make_query("www.example.com.", "A")
    assert addresses(dns.query.udp(q, "127.0.0.1", port=running_server, timeout=3)) == ["203.0.113.10"]
    assert addresses(dns.query.tcp(q, "127.0.0.1", port=running_server, timeout=3)) == ["203.0.113.10"]


def test_a_large_udp_answer_is_truncated_and_complete_over_tcp(running_server):
    q = dns.message.make_query("big.example.com.", "A", use_edns=False)
    resp = dns.query.udp(q, "127.0.0.1", port=running_server, timeout=3, ignore_trailing=True)
    assert resp.flags & dns.flags.TC
    assert len(addresses(dns.query.tcp(q, "127.0.0.1", port=running_server, timeout=3))) == 59


def test_the_health_check(running_server):
    assert srv.check(port=running_server) == 0


def test_the_setting_comes_from_the_environment_first(monkeypatch):
    monkeypatch.setenv("SF_DNS_UPSTREAM", "tls://9.9.9.9#dns.quad9.net")
    assert srv.configured_upstream() == "tls://9.9.9.9#dns.quad9.net"
    monkeypatch.delenv("SF_DNS_UPSTREAM")
    monkeypatch.delenv("SF_POSTGRES_DSN", raising=False)
    assert srv.configured_upstream() == ""


@pytest.mark.parametrize("row, expected", [(None, "94.140.14.140#unfiltered.adguard-dns.com"), (("",), ""),
                                            (("1.1.1.1",), "1.1.1.1"), (("9.9.9.10",), "9.9.9.10")])
def test_the_setting_from_the_database(monkeypatch, row, expected):
    """No saved row is the default; a setting saved empty stays empty; a saved server stays."""
    connection = MagicMock()
    cursor = connection.__enter__.return_value.cursor.return_value.__enter__.return_value
    cursor.fetchone.return_value = row
    monkeypatch.setitem(sys.modules, "psycopg2", MagicMock(connect=MagicMock(return_value=connection)))
    monkeypatch.delenv("SF_DNS_UPSTREAM", raising=False)
    monkeypatch.setenv("SF_POSTGRES_DSN", "postgresql://test")
    assert srv.configured_upstream() == expected


def test_the_default_is_asked_over_tls_with_the_certificate_checked_against_its_name():
    assert r.parse_upstream(srv.DEFAULT_UPSTREAM) == ("dot", "94.140.14.140", "unfiltered.adguard-dns.com", 853)


def test_the_default_is_the_settings_default():
    from spiderfoot.config.app_config import NetworkConfig
    assert srv.DEFAULT_UPSTREAM == NetworkConfig().dns_server


# ------------------------------------------------------------------------------------------------ scope guard

def _policy(value, ttype, public, local):
    policy = sp.ScopePolicy(SpiderFootTarget(value, ttype), "enforce",
                            resolver=lambda n: local.get(n, []), local_resolver=lambda n: local.get(n, []))
    policy.set_public_resolver(public)
    return policy


def test_a_name_known_only_on_this_network_is_refused_for_a_public_target():
    local = {"nas.example.com": ["2001:db8::20"], "www.example.com": ["203.0.113.10"]}
    public = {"www.example.com": ["203.0.113.10"]}
    policy = _policy("example.com", "INTERNET_NAME", lambda n: public.get(n, []), local)
    assert not policy.decide("nas.example.com").allowed
    assert "known only on this network" in policy.decide("nas.example.com").reason
    assert policy.decide("www.example.com").allowed


def test_a_public_dns_that_could_not_be_asked_refuses_nothing():
    local = {"nas.example.com": ["2001:db8::20"]}
    policy = _policy("example.com", "INTERNET_NAME", lambda n: None, local)
    assert policy.decide("nas.example.com").allowed


def test_an_internal_target_keeps_its_local_names():
    local = {"printer.example.com": ["10.20.30.9"]}
    policy = _policy("10.20.30.0/24", "NETBLOCK_OWNER", lambda n: [], local)
    assert policy.decide("printer.example.com").allowed


def test_the_rule_is_off_without_a_public_resolver():
    policy = sp.ScopePolicy(SpiderFootTarget("example.com", "INTERNET_NAME"), "enforce",
                            local_resolver=lambda n: ["2001:db8::20"])
    assert policy.decide("nas.example.com").allowed


# ------------------------------------------------------------------------------------------------ tools with their own resolvers

def _tool(cls):
    from unittest.mock import MagicMock
    m = cls()
    m.setup(MagicMock(), {})
    m.notifyListeners = MagicMock()
    m._find_binary = lambda *a, **k: "/bin/tool"
    return m


def _capture(monkeypatch):
    import subprocess
    seen: dict = {}

    def fake_run(cmd, *a, **kw):
        seen["cmd"] = list(cmd)
        path = cmd[cmd.index("-r") + 1] if "-r" in cmd else ""
        if path.endswith(".resolvers"):
            seen["resolvers"] = open(path).read().strip()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return seen


def _event(data):
    from spiderfoot import SpiderFootEvent
    return SpiderFootEvent("INTERNET_NAME", data, "sfp_test", None)


def test_naabu_asks_sf_dns_in_the_stack(monkeypatch):
    from modules.sfp_tool_naabu import sfp_tool_naabu
    monkeypatch.setenv("SF_DNS_SERVICE", "10.20.30.53")
    seen = _capture(monkeypatch)
    _tool(sfp_tool_naabu).handleEvent(_event("www.example.com"))
    cmd = seen["cmd"]
    assert cmd[cmd.index("-r") + 1] == "10.20.30.53"


def test_naabu_outside_the_stack_is_unchanged(monkeypatch):
    from modules.sfp_tool_naabu import sfp_tool_naabu
    monkeypatch.delenv("SF_DNS_SERVICE", raising=False)
    seen = _capture(monkeypatch)
    _tool(sfp_tool_naabu).handleEvent(_event("www.example.com"))
    assert "-r" not in seen["cmd"] and "-system-resolver" in seen["cmd"]


def test_massdns_asks_sf_dns_in_the_stack_with_a_capped_rate(monkeypatch, tmp_path):
    from modules.sfp_tool_massdns import sfp_tool_massdns
    monkeypatch.setenv("SF_DNS_SERVICE", "10.20.30.53")
    seen = _capture(monkeypatch)
    m = _tool(sfp_tool_massdns)
    m.opts["resolvers_file"] = str(tmp_path / "public.txt")
    (tmp_path / "public.txt").write_text("192.0.2.1\n")
    m.opts["concurrent"] = 10000
    m.handleEvent(_event("www.example.com"))
    cmd = seen["cmd"]
    assert seen["resolvers"] == "10.20.30.53"
    assert cmd[cmd.index("-s") + 1] == str(sfp_tool_massdns.SF_DNS_CONCURRENT)
    assert not __import__("os").path.exists(cmd[cmd.index("-r") + 1])  # the temporary list is removed


# ------------------------------------------------------------------------------------------------ System Health

def test_the_health_name_reports_the_upstream_state(running_server):
    status = srv.status("127.0.0.1", port=running_server)
    assert status["answering"] and status["upstream"] in ("untested", "ok")


def test_probe_upstream_records_a_failure_and_a_recovery():
    res = make(FakeDns(fail=True), FakeDns())
    assert res.probe_upstream().startswith("failing")
    res.set_upstream(FakeDns())
    assert res.upstream_status == "untested" and res.probe_upstream() == "ok"
    res.set_upstream(None)
    assert res.probe_upstream() == "none"


@pytest.mark.parametrize("answer,expected", [
    ({"answering": False, "error": "Timeout"}, "down"),
    ({"answering": True, "upstream": "failing: TimeoutError: timed out"}, "degraded"),
    ({"answering": True, "upstream": "ok"}, "up"),
    ({"answering": True, "upstream": "none"}, "up"),
])
def test_system_health_reports_sf_dns(monkeypatch, answer, expected):
    from spiderfoot.api.routers import health
    monkeypatch.setenv("SF_DNS_HEALTH_ADDRESS", "10.20.30.53")
    monkeypatch.setattr(srv, "status", lambda address: answer)
    result = health._check_sf_dns()
    assert result["status"] == expected
    if expected == "down":
        assert "no scan can start" in result["message"]


def test_sf_dns_is_a_core_service_only_where_it_is_deployed(monkeypatch):
    from spiderfoot.api.routers import health
    monkeypatch.delenv("SF_DNS_HEALTH_ADDRESS", raising=False)
    assert "sf_dns" not in health._get_core_subsystems()
    assert health._check_sf_dns()["status"] == "unknown"
    monkeypatch.setenv("SF_DNS_HEALTH_ADDRESS", "10.20.30.53")
    assert "sf_dns" in health._get_core_subsystems()


def test_a_down_sf_dns_makes_the_system_down_and_is_marked_core(monkeypatch):
    from spiderfoot.api.routers import health
    monkeypatch.setenv("SF_DNS_HEALTH_ADDRESS", "10.20.30.53")
    up = lambda: {"status": "up"}  # noqa: E731
    checks = {name: up for name in health._SUBSYSTEM_CHECKS}
    checks["sf_dns"] = lambda: {"status": "down", "message": "x"}
    monkeypatch.setattr(health, "_SUBSYSTEM_CHECKS", checks)
    result = health.run_all_checks()
    assert result["status"] == "down"
    assert result["components"]["sf_dns"]["core"] is True and "sf_dns" in result["core"]
