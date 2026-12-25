"""sfp_tool_nikto: its own connection errors are failures, never findings (seen on 3 scans: 'Unable to connect to ...')."""
from __future__ import annotations

import threading
from unittest.mock import MagicMock, patch

import pytest

from modules.sfp_tool_nikto import _ERROR_LINE, sfp_tool_nikto
from spiderfoot import SpiderFootEvent


def make():
    m = sfp_tool_nikto()
    m.sf = MagicMock()
    m.opts = dict(sfp_tool_nikto.opts, catchall_filter=False)
    m.results = {}
    m._runs = 0
    m._again = {}
    m._spent = 0.0
    m._skipped = []
    m._reported = 0
    m._lock = threading.Lock()
    m._catchall = None
    m.errorState = False
    m.notifyListeners = MagicMock()
    m.checkForStop = MagicMock(return_value=False)
    m._find_binary = MagicMock(return_value="/usr/bin/nikto")
    m.error = MagicMock()
    m.info = MagicMock()
    m.__name__ = "sfp_tool_nikto"
    return m


def run(m, rows):
    """Run one server with a canned CSV report (host, ip, port, ref, method, uri, description)."""
    def fake(cmd, **kw):
        out = cmd[cmd.index("-o") + 1]
        with open(out, "w") as fh:
            fh.write('"Nikto - v2.5.0"\n')
            for uri, desc in rows:
                fh.write(f'"h","1.2.3.4","80","","GET","{uri}","{desc}"\n')
        return MagicMock(returncode=0, stdout="", stderr="")
    with patch("modules.sfp_tool_nikto.subprocess.run", side_effect=fake):
        m.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", "http://t.example/", "sfp_spider", None))
    return [(c.args[0].eventType, c.args[0].data) for c in m.notifyListeners.call_args_list]


@pytest.mark.parametrize("text", [
    "Unable to connect to 44.228.249.3:80.", "Unable to SSL-connect to host (timed out)", "No reply from testphp.vulnweb.com, aborting.",
    "Connection refused", "Could not resolve host", "Host appears down", "ERROR: Host maximum execution time of 300 seconds reached",
    "Network is unreachable",
])
def test_error_lines_are_recognised(text):
    assert _ERROR_LINE.match(text)


@pytest.mark.parametrize("text", [
    "The anti-clickjacking X-Frame-Options header is not present.", "Server may leak inodes via ETags", "/admin/: Admin login page found.",
    "Retrieved x-powered-by header: PHP/5.6.40", "Connection header is keep-alive",
])
def test_real_findings_are_not_mistaken_for_errors(text):
    assert not _ERROR_LINE.match(text)


def test_a_dead_server_produces_no_finding_and_says_so():
    m = make()
    events = run(m, [("/", "Unable to connect to 1.2.3.4:80.")])
    assert [e for e in events if e[0].startswith("VULNERABILITY")] == []
    assert any("could not test" in str(c.args[0]) and "not recorded as a finding" in str(c.args[0]) for c in m.info.call_args_list)
    assert not any("found 0 findings" in str(c.args[0]) for c in m.info.call_args_list)
    assert len(m._again) == 1                   # tried once more when the scan is quiet, see test_scan_pace.py


def test_real_findings_beside_an_error_line_are_kept():
    m = make()
    events = run(m, [("/", "Unable to connect to 1.2.3.4:80."), ("/admin/", "Admin login page found."),
                     ("/x", "The X-Frame-Options header is not present.")])
    assert len([e for e in events if e[0].startswith("VULNERABILITY") or e[0] == "INTERESTING_FILE"]) == 2


def test_finish_reports_the_servers_nikto_could_not_reach_once():
    m = make()
    run(m, [("/", "Unable to connect to 1.2.3.4:80.")])
    with patch.object(sfp_tool_nikto.__mro__[1], "finish", lambda self: None):
        m.finish()
        m.finish()
    msgs = [c.args[0] for c in m.error.call_args_list if "could not connect" in c.args[0]]
    assert len(msgs) == 1 and "1 web server" in msgs[0]


def test_zero_hosts_tested_is_not_zero_findings():
    m = make()
    with patch("modules.sfp_tool_nikto.subprocess.run", return_value=MagicMock(returncode=0, stdout="+ 0 host(s) tested\n", stderr="")):
        m.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", "http://t.example/", "sfp_spider", None))
    assert len(m._again) == 1
    assert not any("found 0 findings" in str(c.args[0]) for c in m.info.call_args_list)
