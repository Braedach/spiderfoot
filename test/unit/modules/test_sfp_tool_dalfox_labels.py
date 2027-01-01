"""Cross-site scripting has no CVE, so dalfox must not label it as one."""
import json
from unittest.mock import MagicMock, patch

import pytest

from modules.sfp_tool_dalfox import sfp_tool_dalfox
from spiderfoot import SpiderFootEvent
from spiderfoot.db import SpiderFootDb
from spiderfoot.events.event_indexer import INDEXABLE_TYPES
from spiderfoot.events.event_taxonomy import EventTaxonomy, RiskLevel
from spiderfoot.export.sarif_export import _SARIF_RULE_MAP as SARIF_RULES
from spiderfoot.export.stix_export import _EVENT_TYPE_MAP as STIX_TYPES
from spiderfoot.scan.asm import _RISK_EVENTS
from spiderfoot.scan.comparison import EVENT_CATEGORIES, EVENT_SEVERITY, ScanComparator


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


def test_scan_comparison_counts_it_as_a_vulnerability():
    found = {"type": "VULNERABILITY_HIGH", "data": "XSS in parameter 'q'", "module": "sfp_tool_dalfox"}
    diff = ScanComparator().compare([], [found]).to_dict()

    assert list(diff["categories"]) == ["vulnerabilities"]
    assert diff["diff_items"][0]["category"] == "vulnerabilities" and diff["diff_items"][0]["severity"] == "high"


@pytest.mark.parametrize("table", [
    [t for types in EVENT_CATEGORIES.values() for t in types], EVENT_SEVERITY, _RISK_EVENTS, STIX_TYPES,
    SARIF_RULES, INDEXABLE_TYPES,
], ids=["comparison-categories", "comparison-severity", "asm", "stix", "sarif", "indexer"])
def test_wherever_a_high_cve_counts_so_does_a_high_finding_without_one(table):
    assert "VULNERABILITY_CVE_HIGH" in table and "VULNERABILITY_HIGH" in table
