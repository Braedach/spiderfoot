"""Cross-site scripting has no CVE, so dalfox must not label it as one."""
import json
from unittest.mock import MagicMock, patch

import pytest

from modules.sfp_tool_dalfox import sfp_tool_dalfox
from spiderfoot import SpiderFootEvent
from spiderfoot.db import SpiderFootDb
from spiderfoot.events.event_taxonomy import EventTaxonomy, RiskLevel


@pytest.mark.parametrize("finding,expected", [
    ({"type": "V", "severity": "Medium"}, "VULNERABILITY_HIGH"),
    ({"type": "R", "severity": "High"}, "VULNERABILITY_HIGH"),
    ({"type": "R", "severity": "Medium"}, "VULNERABILITY_GENERAL"),
])
def test_dalfox_event_types(finding, expected):
    m = sfp_tool_dalfox()
    m.sf = MagicMock()
    m.opts = dict(sfp_tool_dalfox.opts)
    m.results = {}
    m.errorState = False
    m.notifyListeners = MagicMock()
    m.checkForStop = lambda: False
    m.__name__ = "sfp_tool_dalfox"

    def run(cmd, **kwargs):
        with open(cmd[cmd.index("-o") + 1], "w") as f:
            f.write(json.dumps({"meta": {}}) + "\n" + json.dumps(dict(finding, param="q", inject_type="inHTML")))
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch.object(sfp_tool_dalfox, "_find_binary", return_value="/bin/dalfox"), \
            patch("modules.sfp_tool_dalfox.subprocess.run", side_effect=run):
        m.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", "http://h/s?q=1", "sfp_spider", None))

    assert [c.args[0].eventType for c in m.notifyListeners.call_args_list] == [expected]


def test_the_new_type_is_registered_as_high_and_named_without_cve():
    names = {row[0]: row[1] for row in SpiderFootDb.eventDetails}
    assert names["VULNERABILITY_HIGH"] == "Vulnerability - High"
    assert EventTaxonomy().get_risk("VULNERABILITY_HIGH") == RiskLevel.HIGH
