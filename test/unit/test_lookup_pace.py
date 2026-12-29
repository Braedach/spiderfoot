"""Fewer DNS lookups at a time while many fail (docs/design/slow-down.md)."""
from __future__ import annotations

import dns.resolver
import pytest

from spiderfoot.sflib import name_lookup


@pytest.fixture(autouse=True)
def fresh():
    name_lookup._gate.reset()
    yield
    name_lookup._gate.reset()


def lookups(count, error=None):
    for _ in range(count):
        try:
            with name_lookup._gate:
                if error:
                    raise error
        except Exception:
            pass


def test_failures_halve_the_open_lookups_and_success_brings_them_back():
    lookups(100, dns.resolver.LifetimeTimeout(timeout=1, errors=[]))
    assert name_lookup.open_lookups() == 16
    for _ in range(5):
        lookups(100, OSError())
    assert name_lookup.open_lookups() == name_lookup.FEWEST_LOOKUPS
    lookups(100)
    assert name_lookup.open_lookups() == 8
    for _ in range(10):
        lookups(100)
    assert name_lookup.open_lookups() == name_lookup.MAX_LOOKUPS


def test_a_name_that_does_not_exist_is_an_answer():
    lookups(200, dns.resolver.NXDOMAIN())
    assert name_lookup.open_lookups() == name_lookup.MAX_LOOKUPS
