"""The YouTube and Google Web Risk modules, with Google's answers mocked."""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from spiderfoot.scan.scan_profile import get_profile_manager

from test.unit.test_api_upgrades import _module, _send

CHANNEL = {"items": [{"snippet": {"title": "Jane", "publishedAt": "2015-03-02T10:00:00Z", "country": "AU",
                                  "description": "Contact jane@example.com"},
                      "statistics": {"subscriberCount": "12", "videoCount": "3", "viewCount": "400"}}]}


def test_youtube_reports_the_channel():
    m = _module("sfp_youtube", [("200", CHANNEL)], api_key="k")
    out = _send(m, "USERNAME", "janedoe")
    assert out["ACCOUNT_EXTERNAL_OWNED"] == "YouTube\n<SFURL>https://www.youtube.com/@janedoe</SFURL>"
    assert "name: Jane" in out["RAW_RIR_DATA"] and "jane@example.com" in out["RAW_RIR_DATA"]
    assert parse_qs(urlsplit(m.calls[0]).query)["forHandle"] == ["@janedoe"]
    assert "key" not in parse_qs(urlsplit(m.calls[0]).query)       # the key goes in a header, not the address


def test_youtube_reports_nothing_when_there_is_no_channel():
    m = _module("sfp_youtube", [("200", {"pageInfo": {"totalResults": 0}})], api_key="k")
    assert _send(m, "USERNAME", "nobody-here") == {} and not m.errorState


def test_youtube_skips_what_cannot_be_a_handle():
    m = _module("sfp_youtube", [("200", CHANNEL)], api_key="k")
    assert _send(m, "USERNAME", "Jane Doe") == {} and m.calls == []


def test_youtube_stops_when_refused():
    m = _module("sfp_youtube", [("403", {"error": {"errors": [{"reason": "quotaExceeded"}]}})], api_key="k")
    assert _send(m, "USERNAME", "janedoe") == {} and m.errorState


def test_webrisk_reports_a_listed_host():
    m = _module("sfp_googlewebrisk", [("200", {"threat": {"threatTypes": ["MALWARE"]}})], api_key="k")
    out = _send(m, "INTERNET_NAME", "bad.test")
    assert out["MALICIOUS_INTERNET_NAME"] == "Google Web Risk [bad.test] (MALWARE)"
    query = parse_qs(urlsplit(m.calls[0]).query)
    assert query["uri"] == ["http://bad.test/"] and "key" not in query
    assert query["threatTypes"] == ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]


def test_webrisk_reports_nothing_for_a_clean_host_and_stops_on_a_refused_key():
    clean = _module("sfp_googlewebrisk", [("200", {})], api_key="k")
    assert _send(clean, "IP_ADDRESS", "1.1.1.1") == {} and not clean.errorState
    refused = _module("sfp_googlewebrisk", [("403", {"error": {}})], api_key="k")
    assert _send(refused, "IP_ADDRESS", "1.1.1.1") == {} and refused.errorState


def test_profiles_name_youtube_where_usernames_are_followed():
    for name in ("email-address", "person-name"):
        assert "sfp_youtube" in get_profile_manager().get(name).optional_modules
    assert "sfp_googlewebrisk" in get_profile_manager().get("ip-address").optional_modules
