"""A private address is called "disclosed in public DNS" only when the public DNS gives it."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from modules.sfp_dnsresolve import sfp_dnsresolve
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.agents.report_generator import SYSTEM_PROMPT
from spiderfoot.scan import scope_policy
from spiderfoot.sflib import SpiderFoot

TLDS = ["// ===BEGIN ICANN DOMAINS===", "com", "// ===END ICANN DOMAINS==="]


def _found(public, internal=False):
    opts = {"_internettlds": TLDS, "_useragent": "t", "_fetchtimeout": 5}
    module = sfp_dnsresolve()
    module.__name__ = "sfp_dnsresolve"
    module.setup(SpiderFoot({**opts, "_dnsserver": ""}), opts)
    target = SpiderFootTarget("example.com", "INTERNET_NAME")
    target.scopePolicy = scope_policy.ScopePolicy(target, "enforce", resolver=lambda n: [], local_resolver=lambda n: [],
                                                   internal=internal)
    if public != "no resolver":
        target.scopePolicy.set_public_resolver(lambda name: public)
    module.setTarget(target)
    found = []
    module.notifyListeners = lambda e: found.append((e.eventType, e.data, e.sourceEvent.data))
    module.resolve_host = lambda name: ["10.0.0.5"]
    module.resolve_host6 = lambda name: []
    root = SpiderFootEvent("ROOT", "example.com", "", None)
    module.handleEvent(SpiderFootEvent("INTERNET_NAME", "nas.example.com", "sfp_other", root))
    return found


@pytest.mark.parametrize("public, confirmed", [
    (["10.0.0.5"], True),
    ([], False),                    # only this network's DNS knows the name
    (["203.0.113.4"], False),       # the internet gets another address
    (None, False),                  # the public DNS could not be asked
    ("no resolver", False),
])
def test_only_the_public_dns_confirms_it(public, confirmed):
    found = _found(public)
    assert ("INTERNAL_IP_ADDRESS", "10.0.0.5", "nas.example.com") in found       # the result is kept either way
    assert (("INTERNAL_IP_IN_PUBLIC_DNS", "nas.example.com resolves to 10.0.0.5", "10.0.0.5") in found) is confirmed


def test_the_two_findings_say_what_was_seen_and_the_report_is_told():
    rules = Path(__file__).parents[2] / "correlations"
    seen, confirmed = (yaml.safe_load((rules / name).read_text())["meta"]
                       for name in ("internal_host.yaml", "internal_host_public_dns.yaml"))
    assert "not confirmed from outside" in seen["description"] and "publicly" not in seen["description"]
    assert confirmed["risk"] == "MEDIUM"
    assert "INTERNAL_IP_IN_PUBLIC_DNS" in SYSTEM_PROMPT


@pytest.mark.parametrize("public, internal, marked", [
    ([], False, True), (["203.0.113.4"], False, False), (None, False, False), ("no resolver", False, False), ([], True, False),
])
def test_a_name_the_public_dns_does_not_know_is_marked_and_kept(public, internal, marked):
    found = _found(public, internal)
    assert (("INTERNET_NAME_INTERNAL_ONLY", "nas.example.com", "nas.example.com") in found) is marked
    assert [e for e in found if e[0] == "INTERNAL_IP_ADDRESS"]
