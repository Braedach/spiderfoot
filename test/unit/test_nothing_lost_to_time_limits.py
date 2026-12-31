"""Modules and tools that run out of time keep what they found, and account sites that are silent are asked again."""
from __future__ import annotations

import subprocess
import sys
import threading
import json
import time
from collections import Counter
from unittest.mock import MagicMock

import pytest

from modules.sfp_accounts import sfp_accounts
from modules.sfp_crt import sfp_crt
from modules.sfp_nmap import sfp_nmap
from modules.sfp_subdomain_takeover import sfp_subdomain_takeover
from modules.sfp_tool_testsslsh import sfp_tool_testsslsh
from modules.sfp_whois import sfp_whois
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
from spiderfoot.scan.module_outcomes import outcome
from test.unit.test_second_chance import NOTHING, OK, ROOT, Scan, Source, answer, sfp_source


def event(kind, data):
    return SpiderFootEvent(kind, data, "sfp_test", ROOT)


# ------------------------------------------------------------------------------------------------------------ tools

class sfp_tool(sfp_source):  # noqa: N801
    """Runs a real program that prints two results and then hangs."""

    rate_limit_wait = False
    again = False
    limit = 0.6

    def handleEvent(self, event):
        self.handled.append(event.data)
        self.limits = [*getattr(self, "limits", []), self.toolTime(self.limit)]
        code = "import time; print('one', flush=True); print('two', flush=True); time.sleep(30)"
        try:
            proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=self.toolTime(self.limit))
        except subprocess.TimeoutExpired as e:
            proc = self.toolStopped("tool", event.data, e, again=self.again)
        if self.toolFailed("tool", proc, event.data):
            return
        for line in proc.stdout.split():
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", f"{line} {event.data}", "sfp_source", event))


def test_a_tool_that_runs_out_of_time_keeps_what_it_printed():
    scan = Scan(Source(), sfp_tool).add("a").end()
    assert [e.data for e in scan.sent] == ["one a", "two a"]
    found = outcome("sfp_source", scan.module)
    assert (found["state"], found["reason"]) == ("partial", "timed-out") and "is kept" in found["detail"]


def test_a_tool_that_writes_at_the_end_is_run_once_more_with_twice_the_time():
    scan = Scan(Source(), sfp_tool, again=True).add("a").end()
    assert scan.module.handled == ["a", "a"]
    assert scan.module.limits == [0.6, 1.2]
    assert [e.data for e in scan.sent] == ["one a", "two a"]        # and nothing twice


def test_only_a_few_targets_of_a_tool_are_done_again():
    scan = Scan(Source(), sfp_tool, again=True, limit=0.05, TOOLS_AGAIN=2).add("a", "b", "c", "d").end()
    assert Counter(scan.module.handled) == {"a": 2, "b": 2, "c": 1, "d": 1}


def test_an_unfinished_port_scan_of_a_range_keeps_the_hosts_that_were_done():
    module = sfp_nmap()
    module.opts = dict(sfp_nmap.opts)
    module.error = module.info = lambda *_: None
    done = ('<nmaprun><host><status state="up"/><address addr="192.0.2.1"/><ports><port protocol="tcp" portid="22">'
            '<state state="open"/></port></ports></host>')
    found = module._parse_nmap_xml(module._closed_xml(done + '<host><status state="up"/><addr'))
    assert [(f["type"], f["host"]) for f in found] == [("host", "192.0.2.1"), ("port", "192.0.2.1")]
    assert module._closed_xml("<nmaprun>") == ""


@pytest.mark.parametrize("text, count", [
    ('[ {"id": "a", "finding": "x {y}"}, {"id": "b"}, {"id": "c", "fin', 2), ('[ {"id": "a"}', 1), ("[", None), ("", None)])
def test_the_findings_of_an_unfinished_tls_check_are_read(tmp_path, text, count):
    path = tmp_path / "out.json"
    path.write_text(text)
    found = sfp_tool_testsslsh._unfinished(str(path))
    assert found is None if count is None else len(found) == count
    assert sfp_tool_testsslsh._unfinished(str(tmp_path / "missing")) is None


# ---------------------------------------------------------------------------------------------------- Account Finder

def sites(*names):
    return [{"name": n, "uri_check": f"https://{n}.example/{{account}}", "e_code": 200, "e_string": "profile",
             "m_string": "not found", "m_code": 404, "cat": "social"} for n in names]


PROFILE = answer(200, "profile page")


class Accounts:
    """The account module with its own list of sites; ``fetch(site, name)`` answers for them."""

    def __init__(self, fetch, names):
        self.module = mod = sfp_accounts()
        mod.sf, mod.__name__ = MagicMock(), "sfp_accounts"
        mod.opts = dict(sfp_accounts.opts, _fetchtimeout=1, _useragent="t", _genericusers="", musthavename=False,
                        ignorenamedict=False, ignoreworddict=False)
        mod.results, mod.reportedUsers, mod.unreachable, mod.unreachableReported = {}, [], set(), set()
        mod.silent, mod.postponed, mod.neverAnswered, mod.siteResults = {}, {}, {}, {}
        mod.lock, mod.distrustedChecked, mod.LIMITED_WAIT = threading.Lock(), True, 0
        mod.sites, self.asked, self.found, self.said = sites(*names), [], [], []

        def fetch_url(url, timeout=None, **_):
            site, name = url.split("//")[1].split(".example/")
            self.asked.append((site, name, timeout))
            return fetch(site, name)
        mod.fetch_url = fetch_url
        mod.warning = mod.error = mod.info = self.said.append
        mod.debug = lambda *_: None
        mod.notifyListeners = lambda e: self.found.append((e.data.split(" ")[0], e.sourceEvent.data))

    def look(self, *names):
        for name in names:
            self.module.handleEvent(event("USERNAME", name))
        return self


def test_a_site_that_answers_again_is_asked_about_every_name_it_missed():
    down = [True]
    run = Accounts(lambda site, name: NOTHING if site == "slow" and down[0] else PROFILE, ["ok", "slow"])
    run.look("aaaa", "bbbb", "cccc", "dddd")
    assert sorted(run.found) == [("ok", n) for n in ("aaaa", "bbbb", "cccc", "dddd")]
    assert len([a for a in run.asked if a[0] == "slow"]) == 2       # then it no longer slows the other names down
    down[0] = False
    run.module.finish()
    assert sorted(run.found) == sorted((s, n) for s in ("ok", "slow") for n in ("aaaa", "bbbb", "cccc", "dddd"))
    assert run.asked[-1][2] == 20 and outcome("sfp_accounts", run.module)["state"] == "ran"
    before = len(run.asked)
    run.module.finish()
    assert len(run.asked) == before                                 # finish is called more than once


def test_a_site_that_never_answers_is_named_and_counted():
    run = Accounts(lambda site, name: NOTHING if site == "dead" else PROFILE, ["ok", "dead"]).look("aaaa", "bbbb", "cccc")
    run.module.finish()
    assert len([a for a in run.asked if a[0] == "dead"]) == 3       # twice at first, once at the end
    found = outcome("sfp_accounts", run.module)
    assert found["state"] == "partial" and "3 name and site pair(s) were not checked" in found["detail"]
    assert "Sites: dead" in run.said[-1]


def test_a_site_that_limits_requests_gets_a_pause_and_then_answers():
    replies = [answer(429), answer(429)]
    run = Accounts(lambda site, name: replies.pop() if replies else PROFILE, ["busy"]).look("aaaa")
    assert run.found == []
    run.module.finish()
    assert run.found == [("busy", "aaaa")] and not run.module.not_checked


def test_an_older_list_of_sites_is_better_than_none():
    run = Accounts(lambda *_: NOTHING, [])
    run.module.cache_get = lambda *_: None
    run.module.fetch_url = lambda *_, **__: NOTHING
    run.module.sf.cacheGet.return_value = '{"sites": [{"name": "old"}]}'
    assert run.module.loadSites() and run.module.sites == [{"name": "old"}]
    run.module.sites, run.module.sf.cacheGet.return_value = [], None
    assert not run.module.loadSites() and run.module.errorState is False


# ------------------------------------------------------------------------------------------------------ other modules

def test_only_the_missing_certificates_are_fetched_again(monkeypatch):
    monkeypatch.setattr("modules.sfp_crt.time.sleep", lambda *_: None)
    asked, down = [], {"2"}

    def fetch(url):
        if "output=json" in url:
            return answer(200, '[{"id": 1, "name_value": "a.example.com"}, {"id": 2, "name_value": "b.example.com"}]')
        asked.append(url.rsplit("=", 1)[-1])
        return NOTHING if asked[-1] in down else answer(200, "-----BEGIN CERTIFICATE-----")

    class crt(sfp_crt):  # noqa: N801
        __name__ = "sfp_crt"
        opts = {**sfp_crt.opts, "verify": False, "_useragent": "t", "_internettlds": []}
        REST_SECONDS = (0.05,)
    scan = Scan(fetch, crt, rate_limit_wait=True)
    scan.module.cert_ids = {}
    scan.module.sf.parseCert.side_effect = lambda *_: {"text": f"certificate {asked[-1]}", "altnames": []}
    scan.module.sf.validHost.return_value = False
    scan.module.setTarget = scan.module.getTarget = lambda *_: MagicMock(matches=lambda *a, **k: False)
    scan.module.incomingEventQueue.put(event("DOMAIN_NAME", "example.com"))
    until = time.monotonic() + 5
    while asked.count("2") < 3 and time.monotonic() < until:
        time.sleep(0.01)
    down.clear()
    scan.end()
    assert asked.count("1") == 1
    assert sorted(e.data for e in scan.sent if e.eventType == "SSL_CERTIFICATE_RAW") == ["certificate 1", "certificate 2"]


def test_the_fingerprint_list_is_asked_for_again_when_it_did_not_come():
    module = sfp_subdomain_takeover()
    entries = json.dumps([{"service": f"s{n}", "cname": [f"x{n}.example"], "fingerprint": ["gone"]} for n in range(12)])
    came = []
    module.sf = MagicMock(cacheGet=lambda *_: None)
    module.opts = {"cacheperiod": 24, "_fetchtimeout": 5, "_useragent": "t"}
    module.fetch_url = lambda url, **_: answer(200, entries) if came and "subjack" in url else NOTHING
    module.answerMissing = lambda: not came
    module.error = module.noteGap = lambda *_: None
    module.fingerprints, module._lists = None, {}
    assert not module.loadFingerprints() and module.errorState is False
    came.append(True)
    assert module.loadFingerprints() and module.fingerprints[0]["service"] == "s0"


def test_a_whois_server_that_throttles_is_asked_again_later(monkeypatch):
    replies = [MagicMock(text="slow down"), MagicMock(text="Domain Name: EXAMPLE.COM " * 20)]
    monkeypatch.setattr("modules.sfp_whois.whois.whois", lambda *_, **__: replies.pop(0))

    class quick(sfp_whois):  # noqa: N801
        __name__ = "sfp_whois"
        opts = {**sfp_whois.opts, "use_rdap": False}
        REST_SECONDS = (0.05,)
    scan = Scan(Source(), quick)
    scan.module.incomingEventQueue.put(event("AFFILIATE_DOMAIN_NAME", "example.com"))
    scan.end()
    assert [e.eventType for e in scan.sent] == ["AFFILIATE_DOMAIN_WHOIS"]


def test_a_page_found_through_a_search_engine_does_not_count_against_the_engine():
    class engine(sfp_source):  # noqa: N801
        def handleEvent(self, event):
            self.fetch_url("http://gone.onion/", visit=True, timeout=5)
    scan = Scan(Source(then=NOTHING), engine).add(*[f"n{i}" for i in range(5)]).end()
    assert not scan.module._down and outcome("sfp_source", scan.module)["state"] == "ran"
    assert {c.kwargs["timeout"] for c in scan.module.sf.fetchUrl.call_args_list} == {60}


def test_every_module_can_be_asked_later():
    """The marks a module sets on itself must not hide the shared ones."""
    names = {n for n in vars(SpiderFootModernPlugin.__mro__[1]) if n.startswith("_") and not n.startswith("__")}
    import glob
    import re
    for path in glob.glob("modules/sfp_*.py"):
        used = set(re.findall(r"self\.(_[a-z_]+) *=[^=]", open(path, encoding="utf-8").read()))
        assert not used & (names | {"_down", "_sent", "_silent", "_noted", "_unchecked", "_answering", "_last_empty"}), path
    assert OK["code"] == "200"
