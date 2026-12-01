"""A rerun must run with the options the original scan ran with (a profile's settings), not the global defaults:
the rerun of an IP address scan once expanded across the provider's whole network."""
from spiderfoot.api.routers.scan import _config_from_scan


def _cfg():
    return {
        "_maxthreads": 24,
        "_scan_selection": "",
        "__modules__": {
            "sfp_ripe": {"opts": {"expandasnetblocks": True, "api_key": "CURRENT-KEY"}},
            "sfp_spamhaus": {"opts": {"netblocklookup": True, "subnetlookup": True, "maxnetblock": 24, "dqs_key": "CURRENT"}},
        },
    }


STORED = {
    "_modulesenabled": "sfp_ripe,sfp_spamhaus",
    "_maxthreads": "4",
    "_scan_selection": "Profile: IP Address Intelligence",
    "sfp_ripe:expandasnetblocks": "0",
    "sfp_ripe:api_key": "STALE-KEY",
    "sfp_spamhaus:netblocklookup": "0",
    "sfp_spamhaus:subnetlookup": "0",
    "sfp_spamhaus:maxnetblock": "16",
    "sfp_spamhaus:dqs_key": "STALE",
}


def test_profile_options_are_put_back_in_their_types():
    out = _config_from_scan(_cfg(), STORED)
    assert out["_maxthreads"] == 4 and isinstance(out["_maxthreads"], int)
    assert out["_scan_selection"] == "Profile: IP Address Intelligence"
    assert out["__modules__"]["sfp_ripe"]["opts"]["expandasnetblocks"] is False
    sp = out["__modules__"]["sfp_spamhaus"]["opts"]
    assert sp["netblocklookup"] is False and sp["subnetlookup"] is False and sp["maxnetblock"] == 16


def test_credentials_are_never_taken_from_the_old_scan():
    out = _config_from_scan(_cfg(), STORED)
    assert out["__modules__"]["sfp_ripe"]["opts"]["api_key"] == "CURRENT-KEY"
    assert out["__modules__"]["sfp_spamhaus"]["opts"]["dqs_key"] == "CURRENT"


def test_input_is_not_modified_and_unknown_options_ignored():
    cfg = _cfg()
    out = _config_from_scan(cfg, {**STORED, "sfp_gone:x": "1", "sfp_ripe:nothing": "1"})
    assert cfg["_maxthreads"] == 24 and cfg["__modules__"]["sfp_ripe"]["opts"]["expandasnetblocks"] is True
    assert "nothing" not in out["__modules__"]["sfp_ripe"]["opts"]
    assert "sfp_gone" not in out["__modules__"]


def test_empty_stored_config_changes_nothing():
    assert _config_from_scan(_cfg(), {}) == _cfg()
