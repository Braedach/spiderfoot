"""An internal scan's own range reaches nmap (rc.61 to rc.66 it never did: the scan stopped at 2 events).

The scope gate in front of invasive modules asks SpiderFootTarget.matches() about every event. matches() knew that an
address inside a netblock target belongs to it, but not the target's own range (a CIDR value), so the NETBLOCK_OWNER
event of an internal scan was dropped for sfp_nmap before it arrived. The rc.64 test called handleEvent directly and
never went through the gate.
"""
from __future__ import annotations

import pytest

from spiderfoot.target import SpiderFootTarget
from spiderfoot.scan import scope_policy

NET = "10.20.30.0/24"


@pytest.fixture
def target():
    return SpiderFootTarget(NET, "NETBLOCK_OWNER")


@pytest.mark.parametrize("value,expected", [
    (NET, True),                 # the target's own range: the internal scan's NETBLOCK_OWNER event
    ("10.20.30.128/25", True),   # a smaller range inside it
    ("10.20.30.5", True),        # an address inside it (already worked)
    ("10.20.0.0/16", False),     # a larger range is not the target's
    ("10.20.31.0/24", False),    # a neighbouring range
    ("192.0.2.0/24", False),
    ("not/a/network", False),
])
def test_matches_a_range_inside_a_netblock_target(target, value, expected):
    assert target.matches(value, includeParents=True, includeChildren=True) is expected


def test_a_range_does_not_match_an_address_target():
    t = SpiderFootTarget("10.20.30.5", "IP_ADDRESS")
    assert t.matches(NET, includeParents=True, includeChildren=True) is False


def test_a_range_does_not_match_a_name_target():
    t = SpiderFootTarget("example.com", "INTERNET_NAME")
    assert t.matches(NET, includeParents=True, includeChildren=True) is False


def test_the_scope_policy_lets_nmap_have_the_internal_range(target):
    assert "sfp_nmap" in scope_policy.active_modules()
    policy = scope_policy.ScopePolicy(target, "enforce")
    assert policy.decide_event("NETBLOCK_OWNER", NET).allowed
    assert policy.decide_event("IP_ADDRESS", "10.20.30.7").allowed           # the live hosts nmap reports
    assert not policy.decide_event("IP_ADDRESS", "192.0.2.7").allowed        # outside the range: still refused
