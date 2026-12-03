"""A module that stops with an error when its key is empty needs that key, so it must not say a key is optional
(FREE_NOAUTH_*): the profile filter trusts that label, and rc.62's domain scan ran sfp_criminalip, sfp_fofa and
sfp_abstractapi without keys and logged an error from each."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from spiderfoot import SpiderFootHelpers
from spiderfoot.scan.scan_profile import ScanProfile

_STOPS_WITHOUT_KEY = re.compile(r"self\.error\([^)]*did not set[^)]*API key[^)]*\)\s*\n\s*self\.errorState = True", re.S | re.I)


@pytest.fixture(scope="module")
def catalog():
    return SpiderFootHelpers.loadModulesAsDict("modules", ["sfp_template.py"])


def test_no_module_that_stops_without_its_key_says_the_key_is_optional(catalog):
    wrong = []
    for path in sorted(Path("modules").glob("sfp_*.py")):
        if not _STOPS_WITHOUT_KEY.search(path.read_text()):
            continue
        meta = (catalog.get(path.stem) or {}).get("meta") or {}
        if str((meta.get("dataSource") or {}).get("model") or "").startswith("FREE_NOAUTH"):
            wrong.append(path.stem)
    assert not wrong, f"these stop without a key but are labelled key-optional: {wrong}"


@pytest.mark.parametrize("name", ["sfp_criminalip", "sfp_fofa", "sfp_abstractapi", "sfp_etherscan", "sfp_opencorporates", "sfp_dnsdumpster",
                                  "sfp_telegram"])
def test_the_modules_the_rc62_scan_ran_without_keys_are_now_left_out_until_a_key_is_saved(catalog, name):
    assert name in ScanProfile.keyed_filter_modules(catalog, {name})


@pytest.mark.parametrize("name", ["sfp_botscout"])
def test_modules_that_really_work_without_a_key_still_run(catalog, name):
    assert name not in ScanProfile.keyed_filter_modules(catalog, {name})
