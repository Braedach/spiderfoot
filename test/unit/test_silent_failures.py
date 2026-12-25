"""Tools and sources that could not do their work must not look like ones that found nothing."""
from __future__ import annotations

import re
import stat
from datetime import datetime
from pathlib import Path

import pytest

from modules.sfp_hackertarget import sfp_hackertarget
from modules.sfp_maltiverse import sfp_maltiverse
from modules.sfp_tool_nbtscan import sfp_tool_nbtscan
from modules.sfp_tool_sslscan import sfp_tool_sslscan
from modules.sfp_tool_testsslsh import sfp_tool_testsslsh
from modules.sfp_tool_whatweb import sfp_tool_whatweb
from spiderfoot.plugins import shared_rate
from spiderfoot.scan import module_outcomes as mo
from test.unit.test_web_search_coverage import NOBODY, ok, scan

ROOT = Path(__file__).resolve().parents[2]
IP = ("IP_ADDRESS", "192.0.2.10")
TARGET = ("192.0.2.10", "IP_ADDRESS")


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    monkeypatch.setattr(sfp_hackertarget, "shared_gap", 0.0)
    shared_rate.reset()
    yield
    shared_rate.reset()


def tool(tmp_path, body):
    path = tmp_path / "tool"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def end(name, module):
    found = mo.outcome(name, module)
    return found["state"], found.get("reason"), found.get("detail", "")


NO_DIG = 'echo \'Fatal error: Neither "dig", "host", "drill" nor "nslookup" is present\'; exit 249'


def test_testssl_without_its_dns_tool_is_a_source_that_was_not_checked(tmp_path):
    module = scan(sfp_tool_testsslsh, None, IP, target=TARGET, testsslsh_path=tool(tmp_path, NO_DIG))
    state, reason, detail = end("sfp_tool_testsslsh", module)
    assert (state, reason) == ("stopped", "tool-failed")
    assert "1 of 1 run(s)" in detail and "exit code 249" in detail and "is present" in detail
    line = mo.describe([mo.outcome("sfp_tool_testsslsh", module)])[0]
    assert line.startswith("Tool did not run (1).") and "nslookup" in line          # what the AI is told


def test_a_server_that_does_not_answer_is_not_a_failed_tool(tmp_path):
    module = scan(sfp_tool_testsslsh, None, IP, target=TARGET, testsslsh_path=tool(tmp_path, "exit 246"))
    assert end("sfp_tool_testsslsh", module)[:2] == ("partial", "unreachable")      # its TLS was not tested, though


def test_one_failed_run_among_good_ones_is_partial(tmp_path):
    exe = tool(tmp_path, 'for a; do t=$a; done; [ "$t" = 192.0.2.10 ] && { echo broken >&2; exit 250; }; exit 0')
    module = scan(sfp_tool_testsslsh, None, IP, ("IP_ADDRESS", "192.0.2.11"), target=("192.0.2.0/24", "NETBLOCK_OWNER"),
                  testsslsh_path=exe)
    assert end("sfp_tool_testsslsh", module)[:2] == ("partial", "tool-failed")


@pytest.mark.parametrize("cls, option", [(sfp_tool_sslscan, "sslscan_path"), (sfp_tool_nbtscan, "nbtscan_path"),
                                         (sfp_tool_whatweb, "whatweb_path")])
def test_other_tools_say_it_too(cls, option, tmp_path):
    exe = tool(tmp_path, "echo 'libssl.so.3: cannot open shared object file' >&2; exit 127")
    event = ("INTERNET_NAME", "www.example.com") if cls is sfp_tool_whatweb else IP
    module = scan(cls, None, event, target=("example.com", "INTERNET_NAME") if cls is sfp_tool_whatweb else TARGET,
                  **{option: exe, "ruby_path": "/bin/sh"})
    state, reason, detail = end(cls.__name__, module)
    assert (state, reason) == ("stopped", "tool-failed") and "libssl.so.3" in detail


def test_every_module_that_runs_a_tool_accounts_for_it():
    silent = [p.name for p in sorted((ROOT / "modules").glob("sfp_*.py"))
              if re.search(r"^\s*(import subprocess|from subprocess)", p.read_text(encoding="utf-8"), re.M)
              and not re.search(r"\.(toolFailed|noteToolRun)\(", p.read_text(encoding="utf-8"))]
    assert silent == []


def test_the_active_scanner_has_what_testssl_needs_and_its_build_tries_it():
    text = (ROOT / "deploy/docker/Dockerfile.active-scanner").read_text(encoding="utf-8")
    packages = text.split("apt-get upgrade -y && apt-get install -y")[1].split("apt-get clean")[0]
    assert all(name in packages.split() for name in ("openssl", "bsdextrautils", "bind9-dnsutils", "procps"))
    assert '[ "$code" = 246 ]' in text


# -- HackerTarget ---------------------------------------------------------------------------------------------------------

def limited(count, quota=50):
    return {"code": "429", "content": "", "headers": {"X-API-Count": str(count), "X-API-Quota": str(quota)}, "status": "x"}


@pytest.mark.parametrize("answer", [ok("API count exceeded - Increase Quota with Membership"), limited(50)])
def test_a_used_up_day_at_hackertarget_is_a_quota(answer):
    asked = []
    module = scan(sfp_hackertarget, lambda url: asked.append(url) or answer, IP, ("IP_ADDRESS", "192.0.2.11"), target=TARGET)
    assert end("sfp_hackertarget", module)[:2] == ("stopped", "quota") and len(asked) == 1


def test_too_many_requests_a_second_cost_no_result():
    answers = [limited(3), ok("one.example\ntwo.example")]
    module = scan(sfp_hackertarget, lambda url: answers.pop(0) if len(answers) > 1 else answers[0], IP, target=TARGET, verify=False)
    assert end("sfp_hackertarget", module)[:2] == ("ran", None)
    assert sorted(data for _, data in module.sent) == ["one.example", "two.example"]


@pytest.mark.parametrize("answer", [ok("error getting results"), dict(NOBODY), {**ok("<html>\nbad\n</html>"), "code": "502"}])
def test_an_answer_that_is_none_is_said_and_not_read_as_hosts(answer):
    module = scan(sfp_hackertarget, lambda url: answer, IP, target=TARGET, verify=False)
    state, reason, _ = end("sfp_hackertarget", module)
    assert state == "partial" and reason in ("unreachable", "timed-out", "refused") and not module.sent


def test_an_address_without_hosts_is_an_answer():
    module = scan(sfp_hackertarget, lambda url: ok("No DNS A records found"), IP, target=TARGET)
    assert end("sfp_hackertarget", module)[:2] == ("ran", None) and not module.sent


# -- Maltiverse -----------------------------------------------------------------------------------------------------------

def test_maltiverse_says_that_it_was_refused():
    module = scan(sfp_maltiverse, lambda url: {**ok("{}"), "code": "403"}, IP, target=TARGET)
    assert end("sfp_maltiverse", module)[:2] == ("partial", "refused")
    assert "HTTP 403" in module._last_error


def test_an_address_maltiverse_does_not_know_does_not_end_the_check_of_the_others():
    asked = []

    def fetch(url):
        asked.append(url)
        ip = url.rsplit("/", 1)[1]
        if ip != "192.0.2.3":
            return {**ok("{}"), "code": "404"}
        return ok({"ip_addr": ip, "blacklist": [{"description": "Bad", "last_seen": f"{datetime.now():%Y-%m-%d %H:%M:%S}"}]})
    module = scan(sfp_maltiverse, fetch, ("NETBLOCK_OWNER", "192.0.2.0/30"), target=("192.0.2.0/30", "NETBLOCK_OWNER"))
    assert len(asked) == 4 and "MALICIOUS_IPADDR" in dict(module.sent)
    assert end("sfp_maltiverse", module)[:2] == ("ran", None)
