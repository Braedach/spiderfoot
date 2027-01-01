"""A lookup that failed, or found nothing, must not become a finding."""
from __future__ import annotations

import importlib
import json
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.resolver
import pytest

from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.sflib import provider_dns


def make(name, **opts):
    cls = getattr(importlib.import_module(f"modules.{name}"), name)
    m = cls()
    m.sf = MagicMock()
    m.opts = dict(cls.opts, **opts)
    m.results = {}
    m.errorState = False
    m.unanswered, m._lock = {}, threading.Lock()
    m.notifyListeners = MagicMock()
    m.checkForStop = MagicMock(return_value=False)
    m.error = MagicMock()
    m.__name__ = name
    return m


def ev(etype, data):
    return SpiderFootEvent(etype, data, "sfp_test", SpiderFootEvent("ROOT", "example.com", "", None))


def found(module):
    return [(c.args[0].eventType, c.args[0].data) for c in module.notifyListeners.call_args_list]


# ---------------------------------------------------------------- DNS filters

NX, SILENT, NO_A = dns.resolver.NXDOMAIN, dns.resolver.LifetimeTimeout, dns.resolver.NoAnswer


@pytest.mark.parametrize("provider,public,verdict", [
    (None, None, "allowed"),
    (NO_A, None, "allowed"),
    (NX, None, "blocked"),
    (NX, NO_A, "blocked"),
    (NX, NX, "allowed"),            # a name only the local network knows
    (NX, SILENT, "unknown"),
    (SILENT, None, "unknown"),
    (dns.resolver.NoNameservers, None, "unknown"),
])
def test_provider_verdict(provider, public, verdict):
    asked, unfiltered = MagicMock(), MagicMock()
    asked.resolve.side_effect, unfiltered.resolve.side_effect = provider, public
    with patch.object(provider_dns, "provider_resolver", return_value=unfiltered):
        assert provider_dns.provider_verdict(asked, "www.example.com") == verdict


@pytest.mark.parametrize("backup,verdict", [(None, "blocked"), (NX, "allowed"), (SILENT, "unknown")])
def test_the_backup_confirms_when_the_first_unfiltered_resolver_is_silent(backup, verdict):
    asked, first, second = MagicMock(), MagicMock(), MagicMock()
    asked.resolve.side_effect, first.resolve.side_effect, second.resolve.side_effect = NX, SILENT, backup
    by_list = {id(provider_dns.UNFILTERED): first, id(provider_dns.UNFILTERED_BACKUP): second}
    with patch.object(provider_dns, "provider_resolver", side_effect=lambda servers: by_list[id(servers)]):
        assert provider_dns.provider_verdict(asked, "www.example.com") == verdict
    assert first.resolve.called and second.resolve.called


@pytest.mark.parametrize("name", ["sfp_cleanbrowsing", "sfp_comodo"])
@pytest.mark.parametrize("verdict,reported", [("blocked", True), ("allowed", False), ("unknown", False)])
def test_only_a_blocked_name_is_reported(name, verdict, reported):
    m = make(name)
    m.resolve_host = MagicMock(return_value=["192.0.2.1"])
    patches = [patch(f"modules.{name}.provider_verdict", return_value=verdict)]
    if name == "sfp_comodo":
        patches.append(patch(f"modules.{name}.plain_dns_intercepted", return_value=False))
    for p in patches:
        p.start()
    try:
        m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
    finally:
        patch.stopall()
    assert bool(found(m)) is reported


def test_uceprotect_needs_a_listed_answer():
    m = make("sfp_uceprotect")
    m.sf.validIP.return_value = True
    m.resolve_host = MagicMock(return_value=["203.0.113.80"])
    m.handleEvent(ev("IP_ADDRESS", "192.0.2.5"))
    assert found(m) == []
    m.results = {}
    m.resolve_host.return_value = ["127.0.0.2"]
    m.handleEvent(ev("IP_ADDRESS", "192.0.2.5"))
    assert ("BLACKLISTED_IPADDR" in {t for t, _ in found(m)})


# ---------------------------------------------------------------- web services

@pytest.mark.parametrize("name", ["sfp_recordedfuture", "sfp_luminar", "sfp_cisco_umbrella"])
@pytest.mark.parametrize("reply", [None, {}, {"data": []}])
def test_no_answer_is_no_finding(name, reply):
    m = make(name, api_key="placeholder")
    m.query = MagicMock(return_value=reply)
    m.handleEvent(ev("DOMAIN_NAME", "example.com"))
    assert [t for t, _ in found(m) if t in ("VULNERABILITY_DISCLOSURE", "THREAT_INTELLIGENCE")] == []
    if not reply:
        assert found(m) == []


def test_tiktok_page_without_a_profile():
    m = make("sfp_tiktok_osint", rate_limit_delay=0, _fetchtimeout=5, _useragent="test")
    m.fetch_url = MagicMock(return_value={"code": "200", "content": "<html><title>TikTok</title></html>"})
    m.handleEvent(ev("USERNAME", "nobody_has_this"))
    assert found(m) == []
    m.results = {}
    m.fetch_url.return_value["content"] = '{"nickname":"Pat Example","followerCount":3}'
    m.handleEvent(ev("USERNAME", "somebody"))
    assert found(m)


# ---------------------------------------------------------------- tools

def run_dnstwist(names, answers, returncode=0, **attributes):
    """Run DNSTwist's module on made-up names. ``answers`` is what a lookup of each gives: True, False, or None for none.
    Returns the names asked for, the events, the log and the errors."""
    m = make("sfp_tool_dnstwist", skipwildcards=False, _internettlds=["com"])
    m.sf.domainKeyword.return_value = "example"
    m.getTarget = MagicMock(return_value=SpiderFootTarget("example.com", "INTERNET_NAME"))
    for key, value in attributes.items():
        setattr(m, key, value)
    asked, commands = [], []

    def check(todo, check, **kwargs):
        asked.extend(todo)
        return {name: answers[name] for name in todo}

    def start(cmd, **kwargs):
        commands.append(cmd)
        process = MagicMock(returncode=returncode)
        process.communicate.return_value = ("\n".join(names).encode(), b"broken")
        return process

    m.info = MagicMock()
    with patch("modules.sfp_tool_dnstwist.which", return_value="/bin/true"), \
            patch("modules.sfp_tool_dnstwist.Popen", side_effect=start), \
            patch("modules.sfp_tool_dnstwist.check_names", side_effect=check):
        m.handleEvent(ev("DOMAIN_NAME", "example.com"))
    assert all("-r" not in cmd for cmd in commands)             # DNSTwist itself looks nothing up
    return asked, found(m), [c.args[0] for c in m.info.call_args_list], [c.args[0] for c in m.error.call_args_list]


def test_dnstwist_reports_names_that_exist_and_lists_the_unknown_ones():
    answers = {"real.com": True, "gone.com": False, "zz.com": None, "aa.com": None}
    asked, events, log, errors = run_dnstwist(["example.com", *answers, "real.com"], answers)
    assert not errors and asked == list(answers)
    assert log[0].startswith("Checking 4 look-alike names of example.com")
    assert log[-1].startswith("Look-alike names of example.com: 1 exist, 2 could not be checked")
    assert events[0] == ("SIMILARDOMAIN", "real.com") and len(events) == 2
    assert events[1][0] == "SIMILARDOMAIN_UNCONFIRMED"
    assert events[1][1].splitlines()[1:] == ["aa.com", "zz.com"]


def test_dnstwist_that_can_not_list_its_names_says_so():
    asked, events, _, errors = run_dnstwist([], {}, returncode=1)
    assert asked == events == [] and "none were checked: broken" in errors[0]


def test_dnstwist_of_a_stopped_scan_reports_nothing():
    _, events, _, _ = run_dnstwist(["real.com"], {"real.com": None}, checkForStop=lambda: True)
    assert events == []


def run_tldsearch(answers, wildcards=None, **opts):
    m = make("sfp_tldsearch", _internettlds=["// comment", "*.ck", "!www.ck", "com", *answers], **opts)
    m.sf.domainKeyword.return_value = "example"
    m.getTarget = MagicMock(return_value=SpiderFootTarget("example.com", "INTERNET_NAME"))
    m.info = MagicMock()
    with patch("modules.sfp_tldsearch.check_names", side_effect=lambda names, check, **kw: {
            name: answers[tld] for name, tld in names.items()}), \
            patch("modules.sfp_tldsearch.wildcard_addresses", side_effect=lambda tld: (wildcards or {}).get(tld, frozenset())):
        m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
    assert m.info.call_count < 10
    return found(m)


def test_tldsearch_lists_wildcard_and_failed_names_apart():
    one, two = frozenset({"192.0.2.1"}), frozenset({"192.0.2.2"})
    answers = {"net": one, "org": frozenset(), "wild.se": one, "own.se": two, "odd.io": one, "bad.fr": None}
    events = run_tldsearch(answers, {"wild.se": one, "own.se": one, "odd.io": None})
    assert [d for t, d in events if t == "SIMILARDOMAIN"] == ["example.net", "example.odd.io"]
    doubtful, failed = [d.splitlines() for t, d in events if t == "SIMILARDOMAIN_UNCONFIRMED"]
    assert doubtful[0].startswith("2 names for example under TLDs that answer to any name")
    assert doubtful[1:] == ["example.own.se (its address differs from a made-up name's)", "example.wild.se"]
    assert failed[0].startswith("1 names") and failed[1:] == ["example.bad.fr"]


def test_tldsearch_reports_wildcard_names_when_told_to():
    one = frozenset({"192.0.2.1"})
    assert run_tldsearch({"wild.se": one}, {"wild.se": one}, skipwildcards=False) == [("SIMILARDOMAIN", "example.wild.se")]


def test_no_module_follows_up_unconfirmed_names():
    from pathlib import Path
    users = {p.stem for p in Path("modules").glob("sfp_*.py") if "SIMILARDOMAIN_UNCONFIRMED" in p.read_text()}
    assert users == {"sfp_tool_dnstwist", "sfp_tldsearch"}
    for name in users:
        assert "SIMILARDOMAIN_UNCONFIRMED" not in make(name).watchedEvents()


def run_sslyze(scan_result):
    m = make("sfp_tool_sslyze")
    m._find_binary = MagicMock(return_value="/usr/bin/sslyze")
    m._run_again, m._no_connection, m._missed_checks = {}, [], {}
    commands = []

    def fake(cmd, **kwargs):
        commands.append(cmd)
        with open(cmd[cmd.index("--json_out") + 1], "w") as f:
            json.dump({"server_scan_results": [{"scan_result": scan_result}]}, f)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("modules.sfp_tool_sslyze.subprocess.run", side_effect=fake):
        m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
    assert not m.error.called
    return commands[0], found(m)


@pytest.mark.parametrize("result,reported", [
    ("NOT_VULNERABLE_NO_ORACLE", False), ("NOT_VULNERABLE_RSA_NOT_SUPPORTED", False),
    ("VULNERABLE_WEAK_ORACLE", True), ("VULNERABLE_STRONG_ORACLE", True)])
def test_sslyze_robot(result, reported):
    _, events = run_sslyze({"robot": {"status": "COMPLETED", "result": {"robot_result": result}}})
    assert any("ROBOT" in d for _, d in events) is reported


def test_sslyze_protocol_versions_and_failed_checks():
    suites = {"status": "COMPLETED", "result": {"accepted_cipher_suites": [{}, {}]}}
    failed = {"status": "ERROR", "result": None}
    cmd, events = run_sslyze({"tls_1_0_cipher_suites": suites, "tls_1_2_cipher_suites": suites, "heartbleed": failed,
                              "robot": failed, "certificate_info": failed})
    assert {"--sslv2", "--sslv3", "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3"} <= set(cmd)
    assert [d for t, d in events if t == "VULNERABILITY_GENERAL"] == [
        "www.example.com: Accepts weak protocol TLS 1.0 (2 cipher suites)"]
    assert any("TLS 1.2: 2 ciphers" in d for t, d in events if t == "RAW_RIR_DATA")


@pytest.mark.parametrize("line,reported", [("TLSv1.2 vulnerable to heartbleed", True),
                                           ("TLSv1.2 not vulnerable to heartbleed", False)])
def test_sslscan_heartbleed(line, reported):
    m = make("sfp_tool_sslscan")
    m._find_binary = MagicMock(return_value="/usr/bin/sslscan")
    output = SimpleNamespace(returncode=0, stdout=f"  Heartbleed:\nTLSv1.3 not vulnerable to heartbleed\n{line}\n", stderr="")
    with patch("modules.sfp_tool_sslscan.subprocess.run", return_value=output):
        m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
    assert ("VULNERABILITY_GENERAL", "www.example.com: Heartbleed") in found(m) or not reported
    assert any("Heartbleed" in d for t, d in found(m) if t == "VULNERABILITY_GENERAL") is reported
