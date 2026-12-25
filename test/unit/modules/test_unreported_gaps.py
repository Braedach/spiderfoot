"""What a module could not check is asked again when that can help, and is then named for the scan log and the AI report
(docs/design/module-outcomes.md). Invented names and addresses; the shapes are those seen in test scans."""
from __future__ import annotations

import json
import stat
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.scan import module_outcomes
from spiderfoot.sflib import SpiderFoot

CFG = {"_useragent": "SpiderFoot", "_fetchtimeout": 5, "__logging": False, "_internettlds": ["com", "example", "test"],
       "_dnsserver": ""}
ROOT = SpiderFootEvent("ROOT", "root", "", None)


def module(name, **opts):
    cls = getattr(__import__(f"modules.{name}", fromlist=[name]), name)
    m = cls()
    m.__name__ = name
    m.setup(SpiderFoot(CFG), {**CFG, **opts})
    target = SpiderFootTarget("example.com", "INTERNET_NAME")
    m.setTarget(target)
    m.sent = []
    m.notifyListeners = m.sent.append
    m.checkForStop = lambda: False
    return m


def ev(data, kind="INTERNET_NAME"):
    return SpiderFootEvent(kind, data, "test", ROOT)


def outcome(m):
    found = module_outcomes.outcome(m.__name__, m)
    return found["state"], found.get("reason"), found.get("detail", "")


def handle(m, event, late=None):
    """As the worker does it: with the second chances switched on."""
    m._handle(event, late)


def tool(tmp_path, script):
    path = tmp_path / "tool"
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


# ------------------------------------------------------------------------------------------------ the shared parts

def test_a_gap_reaches_the_report_and_can_be_taken_back():
    m = module("sfp_intfiles")
    m.noteGap("limit", "3 left out.", "own-limit")
    m.noteGap("pages", "2 not opened.")
    assert outcome(m) == ("partial", "unreachable", "2 not opened. 3 left out.")
    assert "2 not opened" in module_outcomes.coverage_text([module_outcomes.outcome(m.__name__, m)])
    m.noteGap("pages", "")
    m.noteGap("limit", "")
    assert outcome(m)[0] == "ran"


def test_a_gap_does_not_hide_runs_that_were_stopped():
    m = module("sfp_tool_katana")
    m.noteGap("refused", "1 page refused.", "rate-limited")
    m._tools_stopped = 2
    assert outcome(m) == ("partial", "rate-limited", "1 page refused. 2 run(s) of its tool were stopped at the time limit.")


def test_the_limit_of_a_tool_is_named():
    m = module("sfp_tool_gowitness")
    assert [m.pastTargetLimit("gowitness", 2, f"t{i}") for i in range(5)] == [False, False, True, True, True]
    assert outcome(m)[:2] == ("partial", "own-limit") and outcome(m)[2].startswith("3 target(s)")


def test_a_module_that_stops_after_an_answer_is_not_called_not_set_up():
    m = module("sfp_mnemonic")
    m._count_request({"code": "200"})
    m.info("No passive DNS data found for www.example.com")
    m.errorState = True
    assert outcome(m)[1] == "stopped"


# ------------------------------------------------------------------------------------------------ katana

def page(url, code=200, **more):
    return json.dumps({"request": {"endpoint": url}, "response": {"status_code": code}, **more})


class _Katana:
    """Stands in for katana: the first crawl meets a refusal, the slow one answers with ``slow``."""

    def __init__(self, first, slow):
        self.first, self.slow, self.cmds, self.starts = first, slow, [], []

    def __call__(self, cmd, **kw):
        self.cmds.append(cmd)
        slow = "-disable-unique-filter" in cmd
        if slow:
            with open(cmd[cmd.index("-u") + 1]) as f:
                self.starts = f.read().split()
        with open(cmd[cmd.index("-o") + 1], "w") as f:
            f.write("\n".join(self.slow if slow else self.first) + "\n")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


def crawl(first, slow):
    m = module("sfp_tool_katana", katana_path="/bin/true", spa_headless=False)
    fake = _Katana(first, slow)
    with patch("modules.sfp_tool_katana.subprocess.run", fake):
        m.handleEvent(ev("https://www.example.com/"))
        during = outcome(m)
        m.finish()
        m.finish()
    return m, fake, during


def test_katana_crawls_a_site_that_refused_pages_again_slowly():
    m, fake, during = crawl([page("https://www.example.com/a"), page("https://www.example.com/b", 429)],
                            [page("https://www.example.com/a"), page("https://www.example.com/b"), page("https://www.example.com/b/new")])
    assert during[:2] == ("partial", "rate-limited")
    assert len(fake.cmds) == 2 and fake.starts == ["https://www.example.com/"]
    assert fake.cmds[1][fake.cmds[1].index("-rl") + 1] == "5"
    assert [e.data for e in m.sent] == ["https://www.example.com/a", "https://www.example.com/b", "https://www.example.com/b/new"]
    assert all(e.sourceEvent.data == "https://www.example.com/" for e in m.sent)
    assert outcome(m)[0] == "ran"                       # nothing is missing any more


def test_katana_names_the_pages_that_stay_refused():
    m, _, _ = crawl([page("https://www.example.com/b", 429)], [page("https://www.example.com/b", 429), page("https://www.example.com/c")])
    state, reason, detail = outcome(m)
    assert (state, reason) == ("partial", "rate-limited") and "1 page(s)" in detail and "https://www.example.com/b" in detail


def test_katana_says_so_when_the_slow_crawl_gives_nothing():
    m, _, _ = crawl([page("https://www.example.com/b", 429)], [])
    assert outcome(m)[:2] == ("partial", "rate-limited") and "not finished" in outcome(m)[2]


def test_katana_without_a_refusal_is_run_once():
    m, fake, _ = crawl([page("https://www.example.com/a"), page("https://www.example.com/x", 404)], [])
    assert len(fake.cmds) == 1 and outcome(m)[0] == "ran"


def test_a_page_of_the_slow_crawl_belongs_to_the_crawl_it_came_from():
    m = module("sfp_tool_katana")
    again = {"https://a.example.com": "A", "https://a.example.com/shop": "S", "https://b.example.com/": "B"}
    assert m._started_from("https://a.example.com/shop/1", again) == "S"
    assert m._started_from("https://a.example.com/x", again) == "A"
    assert m._started_from("https://b.example.com/x", again) == "B"
    assert m._started_from("https://elsewhere.example/", again) == "A"


def test_a_katana_that_fails_does_not_raise():
    m = module("sfp_tool_katana", katana_path="/bin/true")
    with patch("modules.sfp_tool_katana.subprocess.run", return_value=SimpleNamespace(returncode=2, stdout="", stderr="bad flag")):
        m.handleEvent(ev("https://www.example.com/"))
    assert outcome(m)[1] == "tool-failed"


# ------------------------------------------------------------------------------------------------ testssl.sh

def run_testssl(tmp_path, script, states, *events):
    m = module("sfp_tool_testsslsh", testsslsh_path=tool(tmp_path, script))
    with patch("modules.sfp_tool_testsslsh.port_states", side_effect=lambda places: {p: states[p[0]] for p in places}):
        for event in events:
            m.handleEvent(event)
        m.finish()
    return m


def test_testssl_tests_a_busy_server_again_at_the_end(tmp_path):
    seen = tmp_path / "seen"
    m = run_testssl(tmp_path, f'[ -e {seen} ] || {{ touch {seen}; exit 246; }}\n'
                'while [ "$1" != --jsonfile ]; do shift; done\n'
                'echo \'[{"id":"weak","finding":"offered","severity":"LOW"}]\' > "$2"\n', {"www.example.com": "open"}, ev("www.example.com"))
    assert [e.data for e in m.sent] == ["weak (offered)"]
    assert outcome(m)[0] == "ran"


def test_testssl_names_the_servers_it_never_reached(tmp_path):
    m = run_testssl(tmp_path, "exit 246\n", {"a.example.com": "open", "b.example.com": "silent", "c.example.com": "closed"},
                ev("a.example.com"), ev("b.example.com"), ev("c.example.com"))
    state, reason, detail = outcome(m)
    assert (state, reason) == ("partial", "unreachable")
    assert "2 server(s)" in detail and "a.example.com, b.example.com" in detail and "c.example.com" not in detail


def test_unused_addresses_of_a_range_are_not_a_gap(tmp_path):
    m = run_testssl(tmp_path, "exit 246\n", {"203.0.113.1": "silent", "203.0.113.2": "closed"}, ev("203.0.113.0/30", "NETBLOCK_OWNER"))
    assert outcome(m)[0] == "ran"


# ------------------------------------------------------------------------------------------------ files

ZIP = {"code": "200", "content": "PK", "headers": {"content-type": "application/zip"}}
NONE = {"code": None, "content": None, "headers": None}


def files(answers, *urls):
    m = module("sfp_intfiles")
    m.asked = []

    def fetch(url, **kw):
        m.asked.append(url)
        left = answers[url]
        return left.pop(0) if len(left) > 1 else left[0]
    m.fetch_url = fetch
    for url in urls:
        m.handleEvent(ev(url, "LINKED_URL_INTERNAL"))
    m.finish()
    return m


@pytest.mark.parametrize("first", [NONE, None, {"code": "429", "content": "slow down"}, {"code": "503", "content": ""}])
def test_a_file_whose_check_got_no_answer_is_asked_for_again(first):
    url = "https://www.example.com/backup.zip"
    m = files({url: [first, ZIP]}, url)
    assert [e.data for e in m.sent] == [url] and outcome(m)[0] == "ran"


def test_a_file_that_was_never_checked_is_named():
    url = "https://www.example.com/backup.zip"
    m = files({url: [NONE]}, url)
    assert not m.sent
    assert outcome(m)[:2] == ("partial", "unreachable") and url in outcome(m)[2]


def test_a_file_that_is_not_there_is_no_gap():
    url = "https://www.example.com/backup.zip"
    m = files({url: [{"code": "404", "content": "no"}]}, url)
    assert not m.sent and m.asked == [url] and outcome(m)[0] == "ran"


def test_a_dead_site_with_many_files_does_not_hold_up_the_scan():
    urls = [f"https://www.example.com/{i}.zip" for i in range(50)]
    m = files({u: [NONE] for u in urls}, *urls)
    assert len(m.asked) == 50 + 3 and "50 linked file(s)" in outcome(m)[2]


# ------------------------------------------------------------------------------------------------ certificates of servers

def test_the_certificate_check_names_servers_that_never_answered():
    m = module("sfp_sslcert")
    m.sf = MagicMock()
    m.sf.safeSSLSocket.side_effect = TimeoutError("timed out")
    states = {("a.example.com", 443): "open", ("b.example.com", 443): "silent", ("c.example.com", 443): "closed"}
    with patch("modules.sfp_sslcert.port_states", return_value=states):
        for host, _ in states:
            m.handleEvent(ev(host))
        m.finish()
    state, reason, detail = outcome(m)
    assert (state, reason) == ("partial", "timed-out")
    assert "a.example.com:443" in detail and "b.example.com:443" in detail and "c.example.com" not in detail


# ------------------------------------------------------------------------------------------------ crt.sh

LISTED = {"code": "200", "content": json.dumps([{"id": 1, "name_value": "a.example.com"}, {"id": 2, "name_value": "b.example.com"}])}


class _Crt:
    """crt.sh, whose answers a test sets: ``names`` for a search, ``certs`` for each certificate."""

    def __init__(self):
        self.names, self.certs = LISTED, {}

    def __call__(self, url, **kw):
        return self.names if "q=" in url else self.certs.get(url.rsplit("=", 1)[1], {"code": "404", "content": ""})


@pytest.fixture
def crt():
    m = module("sfp_crt", verify=False, retries=0)
    m.site = _Crt()
    m.sf.parseCert = lambda text: {"text": text}

    def fetch(url, **kw):
        res = m.site(url)
        m._note_answer("crt.sh", res, "unreachable")
        return res
    m.fetch_url = fetch
    with patch("modules.sfp_crt.time.sleep"):
        yield m


GOOD = {"code": "200", "content": "-----BEGIN CERTIFICATE-----"}


def test_a_certificate_that_crtsh_lists_and_then_does_not_know_is_asked_for_again(crt):
    crt.site.certs = {"1": GOOD}
    handle(crt, ev("example.com", "DOMAIN_NAME"))
    assert "1 of the 2 certificates" in crt.not_checked and len(crt._missed) == 1
    crt.site.certs["2"] = GOOD
    handle(crt, crt._missed[0].event, crt._missed.popleft())
    assert sum(e.eventType == "SSL_CERTIFICATE_RAW" for e in crt.sent) == 2
    assert crt.not_checked == "" and outcome(crt)[0] == "ran"


def test_not_found_after_a_list_does_not_make_the_run_clean(crt):
    """In a test scan crt.sh failed, then answered "not found" for the same names, and the scan recorded a clean run."""
    handle(crt, ev("example.com", "DOMAIN_NAME"))
    crt.site.names = {"code": "404", "content": ""}
    while crt._missed:
        handle(crt, crt._missed[0].event, crt._missed.popleft())
    state, reason, detail = outcome(crt)
    assert (state, reason) == ("partial", "unreachable")
    assert "2 of the 2 certificates" in detail and "1 name(s): example.com" in detail


def test_not_found_for_a_name_without_a_failure_is_an_answer(crt):
    crt.site.names = {"code": "404", "content": ""}
    handle(crt, ev("quiet.example.com"))
    assert not crt._missed and outcome(crt)[0] == "ran"


# ------------------------------------------------------------------------------------------------ Mnemonic, multiproxy.org

def test_mnemonics_limit_is_waited_out_and_called_a_rate_limit():
    m = module("sfp_mnemonic", verify=False)
    over = {"code": "200", "content": '{"responseCode": 402}'}
    m.fetch_url = lambda *a, **k: over
    with patch("modules.sfp_mnemonic.time.sleep"):
        handle(m, ev("www.example.com"))
        assert not m.errorState and len(m._missed) == 1
        while m._missed:
            handle(m, m._missed[0].event, m._missed.popleft())
        assert outcome(m)[:2] == ("partial", "rate-limited")
        m.fetch_url = lambda *a, **k: {"code": "200", "content": '{"responseCode": 200, "data": [], "size": 0, "count": 0}'}
        handle(m, ev("other.example.com"))              # it goes on with the others
    assert "other.example.com" in m.results


def test_an_empty_list_of_multiproxy_is_named_and_not_kept():
    m = module("sfp_multiproxy")
    m.cache_get, m.cache_put = lambda *a: None, MagicMock()
    m.fetch_url = lambda *a, **k: {"code": "200", "content": "# no proxies today\n"}
    m.handleEvent(ev("203.0.113.9", "IP_ADDRESS"))
    assert outcome(m)[:2] == ("stopped", "unreachable") and "no addresses" in outcome(m)[2]
    m.cache_put.assert_not_called()


# ------------------------------------------------------------------------------------------------ gowitness, TLD Searcher

def test_gowitness_counts_the_pages_it_could_not_open(tmp_path):
    m = module("sfp_tool_gowitness", gowitness_path=tool(tmp_path, "exit 0\n"))
    for i in range(3):
        m.handleEvent(ev(f"https://www.example.com/{i}", "LINKED_URL_INTERNAL"))
    assert outcome(m)[:2] == ("partial", "unreachable") and outcome(m)[2].startswith("3 page(s)")


def test_tld_searcher_counts_the_names_without_an_answer():
    m = module("sfp_tldsearch", skipwildcards=False)
    with patch("modules.sfp_tldsearch.check_names", return_value={"example.test": None, "example.example": frozenset()}):
        m._search({"example.test": "test", "example.example": "example"}, ev("www.example.com"))
    assert outcome(m)[:2] == ("partial", "unreachable") and outcome(m)[2].startswith("1 of 2 names")
