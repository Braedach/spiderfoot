"""How the command-line tool modules start their tool, read what it says, and report that it failed."""

from __future__ import annotations

import json
import queue
import stat
import subprocess
from types import SimpleNamespace

import pytest

from modules.sfp_httpx import sfp_httpx
from modules.sfp_nuclei import sfp_nuclei
from modules.sfp_tool_dnsx import sfp_tool_dnsx
from modules.sfp_tool_gau import sfp_tool_gau
from modules.sfp_tool_gitleaks import sfp_tool_gitleaks
from modules.sfp_tool_gowitness import sfp_tool_gowitness
from modules.sfp_tool_masscan import sfp_tool_masscan
from modules.sfp_tool_testsslsh import sfp_tool_testsslsh
from modules.sfp_tool_tlsx import sfp_tool_tlsx
from modules.sfp_tool_wafw00f import sfp_tool_wafw00f
from spiderfoot import SpiderFootEvent
from spiderfoot.scan.scan_state_map import DB_STATUS_FINISHED
from spiderfoot.sflib import SpiderFoot

ROOT = SpiderFootEvent("ROOT", "example.com", "", "")


def ev(event_type, data):
    return SpiderFootEvent(event_type, data, "test", ROOT)


def make(cls, tmp_path=None, script=None, **opts):
    """A module with its events and log lines captured, and a small shell script in place of the real tool."""
    m = cls()
    m.__name__ = cls.__name__
    m.setup(SpiderFoot({"_fetchtimeout": 5}), {**cls.opts, **opts})
    m.events, m.errors, m.infos = [], [], []
    m.notifyListeners = m.events.append
    m.error = lambda text, *a: m.errors.append(text)
    m.info = lambda text, *a: m.infos.append(text)
    m.debug = lambda *a: None
    m.checkForStop = lambda: False
    if script:
        path = tmp_path / "tool"
        path.write_text("#!/bin/sh\n" + script)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        m._find_binary = m._find_httpx = lambda: str(path)
        m.tool = str(path)
    return m


# "last argument that follows <flag>" for the stand-in scripts
OUT = 'while [ $# -gt 0 ]; do case "$1" in {flag}) out="$2";; esac; shift; done\n'


def test_a_tool_that_rejects_its_arguments_is_an_error_not_zero_results(tmp_path):
    m = make(sfp_tool_gau, tmp_path, 'echo "unknown shorthand flag: o" >&2; exit 2\n')
    for i in range(5):
        m.handleEvent(ev("DOMAIN_NAME", f"d{i}.example.com"))
    assert len(m.errors) == 3 and "unknown shorthand flag" in m.errors[0] and "exit code 2" in m.errors[0]
    assert not any("found 0" in t for t in m.infos)


def test_gau_writes_to_the_file_the_module_reads(tmp_path):
    m = make(sfp_tool_gau, tmp_path, OUT.format(flag="--o") + 'echo https://example.com/old > "$out"\n')
    m.handleEvent(ev("DOMAIN_NAME", "example.com"))
    assert [e.data for e in m.events] == ["https://example.com/old"] and not m.errors


def test_tools_are_not_given_the_workers_stdin(tmp_path, monkeypatch):
    """The ProjectDiscovery tools read targets from an open stdin and then never end."""
    seen = {}
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: seen.update(kw) or SimpleNamespace(returncode=0, stdout="", stderr=""))
    make(sfp_tool_tlsx, tmp_path, "true").handleEvent(ev("INTERNET_NAME", "www.example.com"))
    assert seen["stdin"] == subprocess.DEVNULL


def test_the_target_limit_is_reported_once_and_names_the_option(tmp_path):
    m = make(sfp_tool_tlsx, tmp_path, "true", max_targets=2)
    for i in range(6):
        m.handleEvent(ev("INTERNET_NAME", f"h{i}.example.com"))
    assert len(m.errors) == 1 and "h2.example.com" in m.errors[0] and "max_targets" in m.errors[0]


def test_waiting_events_stop_at_the_end_of_scan_marker():
    m = make(sfp_tool_dnsx)
    m.incomingEventQueue = queue.Queue()
    for item in (ev("INTERNET_NAME", "a"), ev("INTERNET_NAME", "b"), DB_STATUS_FINISHED, ev("INTERNET_NAME", "c")):
        m.incomingEventQueue.put(item)
    assert [e.data for e in m.waitingEvents(10)] == ["a", "b"]
    assert m.waitingEvents(10) == [] and m.incomingEventQueue.get_nowait() == DB_STATUS_FINISHED
    assert [e.data for e in m.waitingEvents(0)] == []


def test_dnsx_runs_once_for_the_waiting_hosts_and_keeps_their_sources(tmp_path):
    script = f'echo "$@" >> {tmp_path}/calls\n' + OUT.format(flag="-o") + """
echo '{"host":"a.example.com","a":["192.0.2.1"]}' > "$out"
echo '{"host":"b.example.com","a":["192.0.2.2"]}' >> "$out"
"""
    m = make(sfp_tool_dnsx, tmp_path, script, wildcard_filter=True)
    m.incomingEventQueue = queue.Queue()
    m.incomingEventQueue.put(ev("INTERNET_NAME", "b.example.com"))
    m.handleEvent(ev("INTERNET_NAME", "a.example.com"))
    calls = (tmp_path / "calls").read_text().splitlines()
    assert len(calls) == 1 and "-auto-wildcard" in calls[0].split() and "-wd" not in calls[0].split()
    assert {(e.data, e.sourceEvent.data) for e in m.events if e.eventType == "IP_ADDRESS"} == {
        ("192.0.2.1", "a.example.com"), ("192.0.2.2", "b.example.com")}


def test_httpx_probes_hosts_and_named_ports_separately(tmp_path):
    script = f'echo "$@" >> {tmp_path}/calls\n' + """
while [ $# -gt 0 ]; do case "$1" in -o) out="$2";; -l) in="$2";; esac; shift; done
while read t; do echo "{\\"input\\":\\"$t\\",\\"url\\":\\"http://$t\\",\\"host\\":\\"$t\\"}" >> "$out"; done < "$in"
"""
    m = make(sfp_httpx, tmp_path, script)
    m.incomingEventQueue = queue.Queue()
    m.incomingEventQueue.put(ev("INTERNET_NAME", "b.example.com"))
    m.incomingEventQueue.put(ev("TCP_PORT_OPEN", "b.example.com:3000"))
    m.handleEvent(ev("INTERNET_NAME", "a.example.com"))
    calls = (tmp_path / "calls").read_text().splitlines()
    assert ["-ports" in c for c in calls] == [True, False]
    assert {(e.data, e.sourceEvent.data) for e in m.events if e.eventType == "URL_WEB"} == {
        ("http://a.example.com", "a.example.com"), ("http://b.example.com", "b.example.com"),
        ("http://b.example.com:3000", "b.example.com:3000")}


def test_nuclei_findings_go_to_the_target_they_were_found_on():
    m = make(sfp_nuclei)
    m._check_nuclei = lambda: True
    runs = []

    def run(targets, allowance):
        runs.append((list(targets), allowance))
        return [{"info": {"severity": "high", "name": "x"}, "host": "b.example.com:443", "matched-at": "b.example.com:443"},
                {"info": {"severity": "high", "name": "y"}, "url": "http://a.example.com:8080/z", "host": "a.example.com"}]

    m._run_nuclei = run
    m.incomingEventQueue = queue.Queue()
    m.incomingEventQueue.put(ev("INTERNET_NAME", "b.example.com"))
    m.incomingEventQueue.put(ev("LINKED_URL_INTERNAL", "http://a.example.com:8080/q"))
    m.handleEvent(ev("INTERNET_NAME", "a.example.com"))
    assert runs == [(["a.example.com", "b.example.com", "http://a.example.com:8080"], 3 * 600.0)]
    assert [e.sourceEvent.data for e in m.events if e.eventType == "VULNERABILITY_CVE_HIGH"] == [
        "b.example.com", "http://a.example.com:8080/q"]


@pytest.mark.parametrize("data,url", [
    ("Name: x\nURL: https://github.com/o/r\nDescription: see github.com", "https://github.com/o/r.git"),
    ("https://gitlab.com/o/r", "https://gitlab.com/o/r.git"),
    ("github.com/o/r/", "https://github.com/o/r.git"),
    ("Name: github.com thing", None),
])
def test_gitleaks_finds_the_repository_address(data, url):
    assert sfp_tool_gitleaks()._extract_repo_url(data) == url


def test_masscan_reads_the_banner_records():
    m = make(sfp_tool_masscan)
    m._find_binary = lambda: "masscan"
    records = [
        {"ip": "192.0.2.1", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]},
        {"ip": "192.0.2.1", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]},
        {"ip": "192.0.2.1", "ports": [{"port": 80, "proto": "tcp", "service": {"name": "http.server", "banner": "nginx"}}]},
    ]

    def run(cmd, **kw):
        with open(cmd[cmd.index("-oJ") + 1], "w") as f:
            f.write("[\n" + ",\n".join(json.dumps(r) for r in records) + "\n]\n")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(subprocess, "run", run)
        m.handleEvent(ev("IP_ADDRESS", "192.0.2.1"))
    assert [(e.eventType, e.data) for e in m.events] == [
        ("TCP_PORT_OPEN", "192.0.2.1:80"), ("WEBSERVER_BANNER", "192.0.2.1:80: nginx")]
    assert m.events[1].sourceEvent is m.events[0]


FINDING = '[{"id":"BREACH","severity":"MEDIUM","finding":"potentially vulnerable"}]'


@pytest.mark.parametrize("code,events,errors", [(0, 1, 0), (3, 1, 0), (246, 0, 0), (250, 0, 1)])
def test_testssl_exit_code_counts_doubtful_results(tmp_path, code, events, errors):
    script = OUT.format(flag="--jsonfile") + f"echo '{FINDING}' > \"$out\"\nexit {code}\n"
    m = make(sfp_tool_testsslsh, tmp_path, script)
    m.opts["testsslsh_path"] = m.tool
    m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
    assert (len(m.events), len(m.errors)) == (events, errors)


def test_wafw00f_no_firewall_is_not_a_technology(tmp_path):
    m = make(sfp_tool_wafw00f, tmp_path, 'echo \'[{"detected":false,"firewall":"None","manufacturer":"None"}]\'\n')
    m.opts["wafw00f_path"] = m.tool
    m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
    assert [e.eventType for e in m.events] == ["RAW_RIR_DATA"]


GOWITNESS = """
while [ $# -gt 0 ]; do case "$1" in --screenshot-path) dir="$2";; --write-jsonl-file) out="$2";; esac; shift; done
echo png > "$dir/p.png"
echo '{"final_url":"https://example.com/","response_code":200,"title":"T","file_name":"p.png"}' > "$out"
"""


@pytest.mark.parametrize("keep", [True, False])
def test_gowitness_only_names_a_picture_that_still_exists(tmp_path, keep):
    m = make(sfp_tool_gowitness, tmp_path, GOWITNESS, screenshot_dir=str(tmp_path / "shots") if keep else "")
    m.handleEvent(ev("DOMAIN_NAME", "example.com"))
    page = json.loads(m.events[0].data)
    assert page["title"] == "T" and page["status_code"] == 200
    if keep:
        assert open(page["screenshot"]).read() == "png\n"
    else:
        assert page["screenshot"] is None


def test_gowitness_records_nothing_for_a_page_it_could_not_open(tmp_path):
    m = make(sfp_tool_gowitness, tmp_path, "exit 0\n")
    m.handleEvent(ev("DOMAIN_NAME", "example.com"))
    assert not m.events and "could not open" in m.infos[0]
