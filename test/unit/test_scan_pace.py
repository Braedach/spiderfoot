"""Port scanners start slow, go as fast as their port list needs, and look again at hosts that do answer."""
from __future__ import annotations

import socket
import stat
from unittest.mock import MagicMock, patch

import pytest

from spiderfoot import SpiderFootEvent
from spiderfoot.scan_pace import GENTLE_RATE, answering, port_count, rate_for


@pytest.mark.parametrize("ports,count", [
    ("-F", 100), ("top-100", 100), ("top-1000", 1000), ("--top-ports 1000", 1000), ("full", 65535), ("-p-", 65535),
    ("80", 1), ("22,80,443", 3), ("1-1000", 1000), ("22,8000-8009", 11), ("T:80,U:53", 2), ("1-65535", 65535),
])
def test_port_count(ports, count):
    assert port_count(ports) == count


def test_a_long_port_list_is_sent_in_half_of_the_time():
    assert rate_for(40, "top-100", 3, 300) == 40
    assert rate_for(40, "full", 3, 300) == 1311


def test_answering_keeps_only_what_accepts_a_connection():
    with socket.socket() as there, socket.socket() as gone:
        there.bind(("127.0.0.1", 0))
        there.listen()
        gone.bind(("127.0.0.1", 0))         # bound, not listening: refused
        ports = there.getsockname()[1], gone.getsockname()[1]
        assert answering({"b": ("127.0.0.1", [ports[1]]), "a": ("127.0.0.1", [ports[1], ports[0]])}, seconds=2) == ["a"]
    assert answering({}) == []


def module(name, **opts):
    cls = getattr(__import__(f"modules.{name}", fromlist=[name]), name)
    m = cls()
    m.setup(MagicMock(), {})
    m.opts = dict(cls.opts, **opts)
    m.__name__ = name
    m.sent = []
    m.notifyListeners = lambda e: m.sent.append((e.eventType, e.data))
    m.checkForStop = lambda: False
    m.info, m.error, m.debug = MagicMock(), MagicMock(), MagicMock()
    return m


def ev(host, kind="INTERNET_NAME"):
    return SpiderFootEvent(kind, host, "test", None)


def tool(tmp_path, script):
    path = tmp_path / "tool"
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


# -- naabu ------------------------------------------------------------------------------------------------------------

def test_naabu_keeps_a_rate_somebody_chose():
    assert module("sfp_tool_naabu")._rate() == GENTLE_RATE
    assert module("sfp_tool_naabu", ports="full")._rate() == 1311
    assert module("sfp_tool_naabu", ports="full", rate=100)._rate() == 100


def test_naabu_looks_again_at_a_host_whose_web_port_answers(tmp_path):
    # finds nothing at the normal pace, port 443 at half of it
    script = '''while [ $# -gt 0 ]; do case "$1" in -o) out=$2;; -rate) rate=$2;; -host) host=$2;; esac; shift; done
echo "$host $rate" >> "$0.log"
[ "$rate" = 20 ] && echo "{\\"host\\":\\"$host\\",\\"port\\":443}" > "$out"; exit 0'''
    m = module("sfp_tool_naabu", naabu_path=tool(tmp_path, script))
    m.resolve_host = lambda name: ["192.0.2.1"]
    for host in ("a.example.org", "b.example.org", "dead.example.org"):
        m.handleEvent(ev(host))
    assert m.sent == []
    with patch("modules.sfp_tool_naabu.answering", return_value=["a.example.org", "b.example.org"]) as asked:
        m.finish()
        m.finish()
    assert asked.call_count == 1
    assert sorted(m.sent) == [("TCP_PORT_OPEN", "a.example.org:443"), ("TCP_PORT_OPEN", "b.example.org:443")]
    assert (tmp_path / "tool.log").read_text().splitlines()[-1] == "192.0.2.1 20"      # one run for the shared address


# -- nmap -------------------------------------------------------------------------------------------------------------

def test_nmap_is_slowed_down_for_one_host_only():
    m = module("sfp_nmap")
    cmd = m._build_nmap_cmd("192.0.2.1")
    assert cmd[cmd.index("--max-rate") + 1] == "40"
    assert "--max-rate" not in m._build_nmap_cmd("192.0.2.0/24", netblock=True)
    assert "--max-rate" not in module("sfp_nmap", max_rate=0)._build_nmap_cmd("192.0.2.1")
    cmd = module("sfp_nmap", port_range="1-65535")._build_nmap_cmd("192.0.2.1")
    assert cmd[cmd.index("--max-rate") + 1] == "1311"


# -- sslscan ----------------------------------------------------------------------------------------------------------

GOOD = '''echo "TLSv1.2   enabled"; echo "Accepted  TLSv1.2  256 bits  ECDHE-RSA-AES256-GCM-SHA384"
echo "Subject:  www.example.org"; echo "Issuer:   Test CA"'''


def test_sslscan_reads_the_subject_of_version_2(tmp_path):
    m = module("sfp_tool_sslscan", sslscan_path=tool(tmp_path, GOOD))
    m.handleEvent(ev("a.example.org"))
    assert ("SSL_CERTIFICATE_ISSUED", "www.example.org") in m.sent and not m._unfinished


def test_sslscan_does_not_report_a_host_it_can_not_reach(tmp_path):
    for said, again in (("connect: Connection refused", False), ("connect: Timed out", True)):
        script = f'echo "ERROR: Could not open a connection to host h on port 443 ({said})." >&2; echo "Version: 2.1.2"'
        m = module("sfp_tool_sslscan", sslscan_path=tool(tmp_path, script))
        m.handleEvent(ev("a.example.org"))
        assert m.sent == [] and bool(m._unfinished) is again


def test_sslscan_is_run_again_when_the_scan_is_quiet_and_keeps_what_it_had(tmp_path):
    slow = tool(tmp_path, GOOD + '\n[ -e "$0.quick" ] || exec sleep 5')
    m = module("sfp_tool_sslscan", sslscan_path=slow, timeout=1)
    m.handleEvent(ev("a.example.org"))
    assert m.sent == [] and list(m._unfinished) == ["a.example.org"]
    kept = dict(m._unfinished)
    with patch("modules.sfp_tool_sslscan.answering", return_value=[]):
        m.finish()                                              # not there any more: the first run's part is used
    assert len(m.sent) == 3
    m.sent.clear()
    m._unfinished = kept
    (tmp_path / "tool.quick").touch()
    with patch("modules.sfp_tool_sslscan.answering", return_value=["a.example.org"]):
        m.finish()
        m.finish()
    assert len(m.sent) == 3


def test_a_silent_server_is_not_one_with_every_protocol_off(tmp_path):
    m = module("sfp_tool_sslscan", sslscan_path=tool(tmp_path, 'sleep 0.3; echo "TLSv1.2   disabled"'))
    m.ANSWER_SECONDS = 0.1
    m.handleEvent(ev("a.example.org"))
    assert m.sent == [] and m._unfinished
    with patch("modules.sfp_tool_sslscan.answering", return_value=["a.example.org"]):
        m.finish()
    assert m.sent == [] and "does not answer" in m.error.call_args.args[0]


# -- sslcert ----------------------------------------------------------------------------------------------------------

def test_sslcert_asks_again_after_a_timeout_only():
    m = module("sfp_sslcert")
    m.sf.safeSSLSocket.side_effect = TimeoutError("timed out")
    m.handleEvent(ev("slow.example.org"))
    m.sf.safeSSLSocket.side_effect = ConnectionRefusedError("refused")
    m.handleEvent(ev("none.example.org"))
    assert list(m._no_answer) == [("slow.example.org", 443)]
    m.sf.safeSSLSocket.side_effect = None
    m.sf.parseCert.return_value = {"text": "cert", "issued": "CN=x"}
    with patch("modules.sfp_sslcert.answering", side_effect=lambda places: list(places)), \
            patch("modules.sfp_sslcert.SpiderFootHelpers.sslDerToPem", return_value="pem"):
        m.finish()
    assert ("TCP_PORT_OPEN", "slow.example.org:443") in m.sent and ("SSL_CERTIFICATE_RAW", "cert") in m.sent
    assert m.sf.safeSSLSocket.call_args.args == ("slow.example.org", 443, 20)


# -- spider -----------------------------------------------------------------------------------------------------------

def spider(pages):
    m = module("sfp_spider", _fetchtimeout=5, _useragent="x")
    m.getTarget = lambda: MagicMock(targetType="INTERNET_NAME")
    m.asked, m.crawled = [], []

    def fetch(url, **kw):
        m.asked.append((url, kw["timeout"]))
        code = pages.get(url)
        return {"content": "page" if code else None, "code": code}
    m.fetch_url = fetch
    m.spiderFrom = m.crawled.append
    return m


def test_the_spider_uses_https_where_plain_http_is_refused():
    pages = {"http://h.example.org:8443": "400", "https://h.example.org:8443": "200",
             "http://h.example.org:5001": "400", "https://h.example.org:5001": "200",
             "http://h.example.org:9000": "400"}
    m = spider(pages)
    for port in (8443, 5001, 9000):
        m.handleEvent(ev(f"h.example.org:{port}", "TCP_PORT_OPEN"))
    assert m.crawled == ["https://h.example.org:8443", "https://h.example.org:5001", "http://h.example.org:9000"]
    assert m.asked[0][0] == "https://h.example.org:8443"


def test_the_spider_asks_a_silent_site_once_more_at_the_end():
    pages = {}
    m = spider(pages)
    m.handleEvent(ev("h.example.org"))
    m.handleEvent(ev("h.example.org:8443", "TCP_PORT_OPEN"))
    m.handleEvent(ev("h.example.org:22", "TCP_PORT_OPEN"))
    assert m.crawled == []
    pages["https://h.example.org"] = "200"
    with patch("modules.sfp_spider.answering", return_value=["h.example.org"]) as there:
        m.finish()
        m.finish()
    assert there.call_args.args[0] == {"h.example.org": ("h.example.org", (443, 80)),
                                       "h.example.org:8443": ("h.example.org", (8443,))}
    assert m.crawled == ["https://h.example.org"] and m.asked[-1][1] == 20 and m.opts["_fetchtimeout"] == 5


# -- arjun ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("script,why", [
    ("echo \"AttributeError: 'dict' object has no attribute 'status_code'\" >&2; exit 1", "crashed on a page"),
    ("echo '[-] Skipped http://h/ due to errors'", "could not test the page"),
    ("echo '[-] Target has a rate limit in place, try --stable switch'; echo '[!] No parameters were discovered.'", "limit"),
])
def test_arjun_that_gave_up_is_tried_again_and_then_listed(tmp_path, script, why):
    m = module("sfp_tool_arjun", arjun_path=tool(tmp_path, script))
    e = ev("http://h.example.org:443/a", "LINKED_URL_INTERNAL")
    m._handle(e)
    assert why in m.info.call_args.args[0] and "https://h.example.org/a" in m.info.call_args.args[0] and m._missed
    late = m._next_missed()
    m._handle(late.event, late)
    assert why in m.error.call_args.args[0] and "not checked" in m.error.call_args.args[0] and m._tool_failures == 1


def test_arjun_on_something_that_is_no_page_is_not_a_failure(tmp_path):
    script = "echo \"[!] URL doesn't seem to be a webpage. Skipping.\"; echo '[-] Skipped http://h/ due to errors'"
    m = module("sfp_tool_arjun", arjun_path=tool(tmp_path, script))
    m._handle(ev("http://h.example.org/a", "LINKED_URL_INTERNAL"))
    assert not m._missed and m._tool_runs == 1 and not m.error.called
