"""A check sslyze did not finish is run again, and named when it still does not finish."""
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from spiderfoot.scan_pace import CLOSED, SILENT
from test.unit.modules.test_failed_lookups_are_not_findings import ev, found, make

FAILED = {"status": "ERROR", "error_reason": "CONNECTIVITY_ISSUE", "result": None}
ROBOT = {"status": "COMPLETED", "result": {"robot_result": "VULNERABLE_WEAK_ORACLE"}}
HOST = "www.example.com"


def scan(*answers, state=SILENT):
    """Handle one name, then end the scan. Each answer is the scan_result of one run of sslyze (None: no connection)."""
    m = make("sfp_tool_sslyze")
    m._find_binary = MagicMock(return_value="/usr/bin/sslyze")
    m._run_again, m._no_connection, m._missed_checks = {}, [], {}
    m.noteGap = MagicMock()
    commands, left = [], list(answers)

    def fake(cmd, **kwargs):
        commands.append(cmd)
        with open(cmd[cmd.index("--json_out") + 1], "w") as f:
            json.dump({"server_scan_results": [{"scan_result": left.pop(0)}]}, f)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("modules.sfp_tool_sslyze.subprocess.run", side_effect=fake), \
            patch("modules.sfp_tool_sslyze.port_states", side_effect=lambda places: {p: state for p in places}):
        m.handleEvent(ev("INTERNET_NAME", HOST))
        m.finish()
    return commands, found(m), {c.args[0]: c.args[1] for c in m.noteGap.call_args_list}


def flags(cmd):
    return [a for a in cmd if a.startswith("--") and a not in ("--json_out", "--quiet")]


def test_only_the_failed_check_is_run_again():
    commands, events, gaps = scan({"robot": FAILED}, {"robot": ROBOT})
    assert flags(commands[1]) == ["--robot"]
    assert any("ROBOT" in data for _, data in events)
    assert not gaps


def test_a_check_that_fails_twice_is_named():
    commands, _, gaps = scan({"robot": FAILED}, {"robot": FAILED})
    assert len(commands) == 2
    assert f"{HOST} (ROBOT)" in gaps["checks"]


def test_a_refusal_without_a_client_certificate_is_not_run_again():
    refused = dict(FAILED, error_reason="CLIENT_CERTIFICATE_NEEDED")
    commands, _, gaps = scan({"robot": refused})
    assert len(commands) == 1
    assert f"{HOST} (ROBOT)" in gaps["checks"]


def test_a_server_that_never_connects_is_named():
    commands, _, gaps = scan(None, None)
    assert len(commands) == 2 and len(flags(commands[1])) == len(flags(commands[0]))
    assert HOST in gaps["connect"]


def test_a_closed_port_is_no_gap():
    commands, _, gaps = scan(None, state=CLOSED)
    assert len(commands) == 1 and not gaps
