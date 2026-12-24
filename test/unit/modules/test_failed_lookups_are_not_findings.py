"""A lookup that failed, or found nothing, must not become a finding."""
from __future__ import annotations

import importlib
import json
from subprocess import TimeoutExpired
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.resolver
import pytest

from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import provider_dns


def make(name, **opts):
    cls = getattr(importlib.import_module(f"modules.{name}"), name)
    m = cls()
    m.sf = MagicMock()
    m.opts = dict(cls.opts, **opts)
    m.results = {}
    m.errorState = False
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


@pytest.mark.parametrize("name", ["sfp_quad9", "sfp_cleanbrowsing", "sfp_comodo"])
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

@pytest.mark.parametrize("row,registered", [
    ({"dns_a": ["!ServFail"], "dns_ns": ["!ServFail"], "dns_mx": ["!ServFail"]}, False),
    ({"dns_a": ["192.0.2.1"], "dns_mx": ["!ServFail"]}, True),
    ({"dns-a": ["192.0.2.1"]}, True),
    ({"dns_a": [""]}, False),
])
def test_dnstwist_rows(row, registered):
    from modules.sfp_tool_dnstwist import sfp_tool_dnstwist
    assert sfp_tool_dnstwist._is_registered({"fuzzer": "bitsquatting", "domain": "examp1e.com", **row}) is registered


def run_dnstwist(rows, answers, names=(), timed_out=False, **attributes):
    """Run DNSTwist's module on made-up output. `answers` is what the module's own lookup of a name gives, `names` what
    DNSTwist lists before it looks anything up. Returns the names asked for, the events, the log and the errors."""
    m = make("sfp_tool_dnstwist", skipwildcards=False, _internettlds=["com"])
    m.sf.domainKeyword.return_value = "example"
    m.getTarget = MagicMock(return_value=SimpleNamespace(matches=lambda name, **kw: name == "example.com"))
    for key, value in attributes.items():
        setattr(m, key, value)
    asked = []

    def resolve(name, *args, **kwargs):
        asked.append(name)
        if answers[name]:
            raise answers[name]

    def start(cmd, **kwargs):
        process = MagicMock(returncode=0)
        if "list" in cmd:
            process.communicate.return_value = ("\n".join(names).encode(), b"")
        elif timed_out:
            process.communicate.side_effect = [TimeoutExpired(cmd, 300), (b"", b"")]
        else:
            process.communicate.return_value = (json.dumps(rows).encode(), b"")
        return process

    m.info = MagicMock()
    with patch("modules.sfp_tool_dnstwist.which", return_value="/bin/true"), \
            patch("modules.sfp_tool_dnstwist.Popen", side_effect=start), \
            patch("modules.sfp_tool_dnstwist.dns.resolver.Resolver", return_value=MagicMock(resolve=resolve)):
        m.handleEvent(ev("DOMAIN_NAME", "example.com"))
    return asked, found(m), [c.args[0] for c in m.info.call_args_list], [c.args[0] for c in m.error.call_args_list]


FAILED = {"dns_ns": ["!ServFail"]}
ROWS = [{"domain": "example.com", "dns_a": ["192.0.2.1"]}, {"domain": "real.com", "dns_a": ["192.0.2.2"]},
        {"domain": "slow.com", **FAILED}, {"domain": "bare.com", **FAILED}, {"domain": "gone.com", **FAILED},
        {"domain": "zz.com", **FAILED}, {"domain": "aa.com", **FAILED}]
ANSWERS = {"slow.com": None, "bare.com": NO_A, "gone.com": NX, "zz.com": SILENT, "aa.com": dns.resolver.NoNameservers}


def test_dnstwist_tries_a_failed_name_once_more_and_lists_the_rest():
    asked, events, log, errors = run_dnstwist(ROWS, ANSWERS, names=["example.com", *ANSWERS, "real.com"])
    assert not errors
    assert log[0].startswith("Checking 6 look-alike names of example.com")
    assert log[-1].startswith("Look-alike names of example.com: 3 exist, 2 could not be checked")
    assert sorted(asked) == sorted(ANSWERS)                     # each once, and not the ones that already answered
    assert [d for t, d in events if t == "SIMILARDOMAIN"] == ["real.com", "slow.com", "bare.com"]
    lists = [d for t, d in events if t == "SIMILARDOMAIN_UNCONFIRMED"]
    assert len(lists) == 1 and lists[0].startswith("2 look-alike names of example.com")
    assert lists[0].splitlines()[1:] == ["aa.com", "zz.com"]


def test_dnstwist_lists_the_names_it_had_no_time_for():
    asked, events, _, errors = run_dnstwist(ROWS, ANSWERS, RETRY_TOTAL_SECONDS=0)
    assert asked == [] and not errors
    assert events[-1][1].splitlines()[1:] == ["aa.com", "bare.com", "gone.com", "slow.com", "zz.com"]


def test_dnstwist_without_failures_adds_no_list():
    _, events, _, errors = run_dnstwist(ROWS[:2], {})
    assert not errors and events == [("SIMILARDOMAIN", "real.com")]


def test_dnstwist_that_runs_out_of_time_says_so_and_loses_no_names():
    asked, events, _, errors = run_dnstwist([], ANSWERS, names=["example.com", *ANSWERS], timed_out=True)
    assert len(errors) == 1 and "did not finish example.com in 300 seconds" in errors[0]
    assert sorted(asked) == sorted(ANSWERS)
    assert [d for t, d in events if t == "SIMILARDOMAIN"] == ["slow.com", "bare.com"]
    assert events[-1][1].splitlines()[1:] == ["aa.com", "zz.com"]


def test_dnstwist_that_runs_out_of_time_without_a_list_of_names_says_so():
    asked, events, _, errors = run_dnstwist([], {}, timed_out=True)
    assert asked == events == [] and "were not checked" in errors[0]


def test_no_module_follows_up_unconfirmed_names():
    from pathlib import Path
    users = [p.name for p in Path("modules").glob("sfp_*.py") if "SIMILARDOMAIN_UNCONFIRMED" in p.read_text()]
    assert users == ["sfp_tool_dnstwist.py"]


def run_sslyze(scan_result):
    m = make("sfp_tool_sslyze")
    m._find_binary = MagicMock(return_value="/usr/bin/sslyze")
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
