"""Phone lookups keep everything their services return: numverify, NeutrinoAPI, Twilio and IPQualityScore."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

import pytest

from modules.sfp_ipqualityscore import sfp_ipqualityscore
from modules.sfp_neutrinoapi import sfp_neutrinoapi
from modules.sfp_numverify import sfp_numverify
from modules.sfp_twilio import sfp_twilio
from spiderfoot import SpiderFootEvent, phone_facts
from spiderfoot.sflib import SpiderFoot

NUMBER = "+61412345678"


def _module(monkeypatch, cls, answers, **opts):
    """A set-up module whose web requests get the given answers ({url part: (code, body)}) and whose events are kept."""
    m = cls()
    m.__name__ = cls.__name__           # the module loader sets this
    m.setup(SpiderFoot({"_debug": False, "__logging": False}), {"_fetchtimeout": 5, "_useragent": "t", **opts})
    calls, out = [], []

    def fetch(url, headers=None, postData=None, **kw):
        calls.append({"url": url, "headers": headers or {}, "post": postData})
        for part, (code, body) in answers.items():
            if part in url:
                return {"code": str(code), "content": body if isinstance(body, str) else json.dumps(body), "headers": {}}
        return {"code": "404", "content": None, "headers": {}}

    monkeypatch.setattr(m, "fetch_url", fetch)
    monkeypatch.setattr(m, "notifyListeners", out.append)
    for name in ("info", "debug", "error"):
        monkeypatch.setattr(m, name, lambda *a, **k: None)
    return m, calls, out


def _phone_event(number=NUMBER):
    root = SpiderFootEvent("ROOT", number, "", "")
    return SpiderFootEvent("PHONE_NUMBER", number, "sfp_phone", root)


def _events(out):
    """{event type: [data, ...]} without the raw records."""
    found = {}
    for e in out:
        if e.eventType != "RAW_RIR_DATA":
            found.setdefault(e.eventType, []).append(e.data)
    return found


def _declared(module, out):
    produced = set(module.producedEvents())
    return {e.eventType for e in out} - produced


# ----------------------------------------------------------------------------------------- shared wording

@pytest.mark.parametrize("raw,expected", [
    ("mobile", "Mobile"), ("Wireless", "Mobile"), ("landline", "Fixed line"), ("fixed-line", "Fixed line"),
    ("Landline", "Fixed line"), ("VOIP", "VoIP"), ("fixedVoip", "VoIP (fixed)"), ("nonFixedVoip", "VoIP (non-fixed)"),
    ("tollFree", "Toll free"), ("Toll Free", "Toll free"), ("toll-free", "Toll free"), ("premium-rate", "Premium rate"),
    ("premium", "Premium rate"), ("sharedCost", "Shared cost"), ("uan", "Universal access number"),
    ("paging", "Pager"), ("satellite", "Satellite"), ("unknown", None), ("N/A", None), ("", None), (None, None),
    ("something new", "Something new"),
])
def test_line_types_are_said_in_one_set_of_words(raw, expected):
    assert phone_facts.line_type(raw) == expected


def test_formatting_is_removed_but_the_plus_is_kept():
    assert phone_facts.e164("+61 (412) 345-678") == "+61412345678"
    assert phone_facts.e164("0412 345 678") == "0412345678"
    assert phone_facts.clean("  Telstra   Corporation ") == "Telstra Corporation"
    assert phone_facts.clean("N/A") is None


# ----------------------------------------------------------------------------------------- numverify

NUMVERIFY_OK = {"valid": True, "number": "61412345678", "local_format": "0412345678",
                "international_format": "+61412345678", "country_prefix": "+61", "country_code": "AU",
                "country_name": "Australia", "location": "", "carrier": "Telstra Corporation Ltd",
                "line_type": "mobile"}


def test_numverify_keeps_the_line_type_and_carrier(monkeypatch):
    m, calls, out = _module(monkeypatch, sfp_numverify, {"apilayer.net": (200, NUMVERIFY_OK)}, api_key="k")
    monkeypatch.setattr("modules.sfp_numverify.time.sleep", lambda s: None)
    m.handleEvent(_phone_event("+61 412 345 678"))

    found = _events(out)
    assert found["PHONE_NUMBER_TYPE"] == ["Mobile"]
    assert found["PROVIDER_TELCO"] == ["Telstra Corporation Ltd"]
    assert found["GEOINFO"] == ["Australia"]
    assert parse_qs(urlparse(calls[0]["url"]).query)["number"] == ["61412345678"]
    assert json.loads(next(e.data for e in out if e.eventType == "RAW_RIR_DATA"))["line_type"] == "mobile"
    assert not _declared(m, out)


@pytest.mark.parametrize("raw,expected", [("toll_free", "Toll free"), ("special_services", "Special services"),
                                          ("landline", "Fixed line"), ("premium_rate", "Premium rate")])
def test_numverify_line_types(monkeypatch, raw, expected):
    m, _, out = _module(monkeypatch, sfp_numverify, {"apilayer.net": (200, {**NUMVERIFY_OK, "line_type": raw})},
                        api_key="k")
    monkeypatch.setattr("modules.sfp_numverify.time.sleep", lambda s: None)
    m.handleEvent(_phone_event())
    assert _events(out)["PHONE_NUMBER_TYPE"] == [expected]


def test_numverify_invalid_number_reports_nothing_but_the_record(monkeypatch):
    m, _, out = _module(monkeypatch, sfp_numverify, {"apilayer.net": (200, {
        "valid": False, "number": "6100", "country_code": "", "carrier": "", "line_type": None})}, api_key="k")
    monkeypatch.setattr("modules.sfp_numverify.time.sleep", lambda s: None)
    m.handleEvent(_phone_event("+6100"))
    assert [e.eventType for e in out] == ["RAW_RIR_DATA"]


def test_numverify_refused_key_in_the_body_stops_the_module(monkeypatch):
    # apilayer answers HTTP 200 and puts the error in the body
    body = {"success": False, "error": {"code": 101, "type": "invalid_access_key", "info": "You have not supplied a valid API Access Key."}}
    m, _, out = _module(monkeypatch, sfp_numverify, {"apilayer.net": (200, body)}, api_key="k")
    monkeypatch.setattr("modules.sfp_numverify.time.sleep", lambda s: None)
    m.handleEvent(_phone_event())
    assert m.errorState is True
    assert out == []


def test_numverify_other_errors_do_not_stop_the_module(monkeypatch):
    body = {"success": False, "error": {"code": 210, "type": "no_phone_number_provided"}}
    m, _, out = _module(monkeypatch, sfp_numverify, {"apilayer.net": (200, body)}, api_key="k")
    monkeypatch.setattr("modules.sfp_numverify.time.sleep", lambda s: None)
    m.handleEvent(_phone_event())
    assert m.errorState is False
    assert out == []


# ----------------------------------------------------------------------------------------- NeutrinoAPI

NEUTRINO_OK = {"valid": True, "type": "mobile", "international-calling-code": "61", "international-number": "+61412345678",
               "local-number": "0412 345 678", "location": "Australia", "country": "Australia", "country-code": "AU",
               "country-code3": "AUS", "currency-code": "AUD", "is-mobile": True, "prefix-network": "Telstra"}


def test_neutrino_keeps_network_and_line_type(monkeypatch):
    m, calls, out = _module(monkeypatch, sfp_neutrinoapi, {"phone-validate": (200, NEUTRINO_OK)}, user_id="u", api_key="k")
    m.handleEvent(_phone_event("+61 412-345-678"))

    found = _events(out)
    assert found["PROVIDER_TELCO"] == ["Telstra"]
    assert found["PHONE_NUMBER_TYPE"] == ["Mobile"]
    assert found["GEOINFO"] == ["Australia"]          # location and country are the same: said once
    assert calls[0]["post"]["number"] == "+61412345678"
    assert any(e.eventType == "RAW_RIR_DATA" for e in out)
    assert not _declared(m, out)


def test_neutrino_reports_the_record_even_without_a_location(monkeypatch):
    # Before, the record and everything else were dropped when Neutrino gave no location
    body = {**NEUTRINO_OK, "location": "", "country": "", "type": "fixed-line", "is-mobile": False,
            "prefix-network": ""}
    m, _, out = _module(monkeypatch, sfp_neutrinoapi, {"phone-validate": (200, body)}, user_id="u", api_key="k")
    m.handleEvent(_phone_event())
    assert _events(out) == {"PHONE_NUMBER_TYPE": ["Fixed line"]}
    assert any(e.eventType == "RAW_RIR_DATA" for e in out)


def test_neutrino_city_and_country(monkeypatch):
    body = {**NEUTRINO_OK, "location": "Perth", "type": "unknown", "is-mobile": True}
    m, _, out = _module(monkeypatch, sfp_neutrinoapi, {"phone-validate": (200, body)}, user_id="u", api_key="k")
    m.handleEvent(_phone_event())
    found = _events(out)
    assert found["GEOINFO"] == ["Perth, Australia"]
    assert found["PHONE_NUMBER_TYPE"] == ["Mobile"]   # "unknown" type, but Neutrino says it is a mobile


def test_neutrino_invalid_number(monkeypatch):
    m, _, out = _module(monkeypatch, sfp_neutrinoapi, {"phone-validate": (200, {"valid": False, "type": "unknown"})},
                        user_id="u", api_key="k")
    m.handleEvent(_phone_event())
    assert [e.eventType for e in out] == ["RAW_RIR_DATA"]


# ----------------------------------------------------------------------------------------- Twilio

def _twilio_body(**packages):
    body = {"calling_country_code": "61", "country_code": "AU", "phone_number": NUMBER, "national_format": "0412 345 678",
            "valid": True, "validation_errors": [], "caller_name": None, "sim_swap": None, "call_forwarding": None,
            "line_status": None, "line_type_intelligence": None, "identity_match": None, "reassigned_number": None,
            "sms_pumping_risk": None, "phone_number_quality_score": None, "pre_fill": None,
            "url": f"https://lookups.twilio.com/v2/PhoneNumbers/{NUMBER}"}
    body.update(packages)
    return body


LTI = {"mobile_country_code": "505", "mobile_network_code": "02", "carrier_name": "Optus Mobile Pty Ltd",
       "type": "mobile", "error_code": None}


def _fields(url):
    return parse_qs(urlparse(url).query).get("Fields", [""])[0].split(",")


def test_twilio_reports_the_current_carrier_and_line_type(monkeypatch):
    m, calls, out = _module(monkeypatch, sfp_twilio, {"lookups.twilio.com": (200, _twilio_body(line_type_intelligence=LTI))},
                            api_key_account_sid="AC1", api_key_auth_token="t")
    m.handleEvent(_phone_event("+61 412 345 678"))

    assert urlparse(calls[0]["url"]).path == "/v2/PhoneNumbers/%2B61412345678"
    # Caller name is only for US numbers, so it is not asked (or paid for) for an Australian one; line status is off
    assert _fields(calls[0]["url"]) == ["line_type_intelligence"]
    found = _events(out)
    assert found["PROVIDER_TELCO"] == ["Optus Mobile Pty Ltd"]
    assert found["PHONE_NUMBER_TYPE"] == ["Mobile"]
    assert "COMPANY_NAME" not in found and "HUMAN_NAME" not in found
    assert not _declared(m, out)


def test_twilio_us_number_asks_for_caller_name_and_tells_people_from_businesses(monkeypatch):
    us = "+14155552671"
    for caller_type, expected in (("CONSUMER", "HUMAN_NAME"), ("BUSINESS", "COMPANY_NAME"), (None, "COMPANY_NAME")):
        lti = {**LTI, "type": "nonFixedVoip", "carrier_name": "Twilio - SMS/MMS-SVR"}
        body = _twilio_body(phone_number=us, line_type_intelligence=lti,
                            caller_name={"caller_name": "JANE CITIZEN", "caller_type": caller_type, "error_code": None})
        m, calls, out = _module(monkeypatch, sfp_twilio, {"lookups.twilio.com": (200, body)},
                                api_key_account_sid="AC1", api_key_auth_token="t")
        m.handleEvent(_phone_event(us))
        assert _fields(calls[0]["url"]) == ["line_type_intelligence", "caller_name"]
        found = _events(out)
        assert found[expected] == ["JANE CITIZEN"]
        assert found["PHONE_NUMBER_TYPE"] == ["VoIP (non-fixed)"]
        assert not _declared(m, out)


def test_twilio_line_status_when_turned_on(monkeypatch):
    body = _twilio_body(line_type_intelligence=LTI, line_status={"status": "inactive", "error_code": None})
    m, calls, out = _module(monkeypatch, sfp_twilio, {"lookups.twilio.com": (200, body)},
                            api_key_account_sid="AC1", api_key_auth_token="t", line_status=True)
    m.handleEvent(_phone_event())
    assert _fields(calls[0]["url"]) == ["line_type_intelligence", "line_status"]
    assert _events(out)["DESCRIPTION_ABSTRACT"] == [
        "Twilio line status for +61412345678: Inactive, not assigned to any subscriber, or invalid."]


def test_twilio_all_packages_off_is_the_free_basic_lookup(monkeypatch):
    m, calls, out = _module(monkeypatch, sfp_twilio, {"lookups.twilio.com": (200, _twilio_body())},
                            api_key_account_sid="AC1", api_key_auth_token="t", line_type_intelligence=False,
                            caller_name=False)
    m.handleEvent(_phone_event("+14155552671"))
    assert "Fields" not in calls[0]["url"]
    assert [e.eventType for e in out] == ["RAW_RIR_DATA"]


def test_twilio_package_errors_are_not_reported_as_facts(monkeypatch):
    # Canadian numbers without Twilio's approval: the package comes back with error 60601 and no values
    body = _twilio_body(line_type_intelligence={"mobile_country_code": None, "mobile_network_code": None,
                                                "carrier_name": None, "type": None, "error_code": 60601})
    m, _, out = _module(monkeypatch, sfp_twilio, {"lookups.twilio.com": (200, body)},
                        api_key_account_sid="AC1", api_key_auth_token="t")
    m.handleEvent(_phone_event("+16135550123"))
    assert _events(out) == {}


def test_twilio_invalid_number_and_refused_key(monkeypatch):
    m, _, out = _module(monkeypatch, sfp_twilio, {"lookups.twilio.com": (200, _twilio_body(valid=False))},
                        api_key_account_sid="AC1", api_key_auth_token="t")
    m.handleEvent(_phone_event())
    assert out == []

    m, _, out = _module(monkeypatch, sfp_twilio, {"lookups.twilio.com": (401, {"code": 20003})},
                        api_key_account_sid="AC1", api_key_auth_token="t")
    m.handleEvent(_phone_event())
    assert m.errorState is True and out == []


# ----------------------------------------------------------------------------------------- IPQualityScore

IPQS_OK = {"message": "Phone is valid.", "success": True, "formatted": "+61412345678", "local_format": "0412 345 678",
           "valid": True, "fraud_score": 30, "recent_abuse": False, "VOIP": False, "prepaid": True, "risky": False,
           "active": True, "name": "Jane Citizen", "carrier": "Telstra", "line_type": "Wireless", "country": "AU",
           "region": "WA", "city": "Perth", "timezone": "Australia/Perth", "zip_code": "N/A",
           "accurate_country_code": True, "dialing_code": 61, "do_not_call": False, "leaked": True, "spammer": False,
           "active_status": "Active Line - High Confidence", "user_activity": "high",
           "associated_email_addresses": {"status": "Enterprise Plus or higher required.", "emails": ["jane@example.com", "N/A"]},
           "mnc": "01", "mcc": "505", "request_id": "abc", "tcpa_blacklist": False,
           "sms_pumping": {"risk_score": 0, "message": "", "velocity": "none"}}


def test_ipqs_keeps_carrier_owner_leak_and_flags(monkeypatch):
    m, calls, out = _module(monkeypatch, sfp_ipqualityscore, {"ipqualityscore.com": (200, IPQS_OK)}, api_key="k")
    m.handleEvent(_phone_event("+61 412 345 678"))

    assert urlparse(calls[0]["url"]).path == "/api/json/phone/k/+61412345678"
    found = _events(out)
    assert found["PROVIDER_TELCO"] == ["Telstra"]
    assert found["PHONE_NUMBER_TYPE"] == ["Mobile"]
    assert found["HUMAN_NAME"] == ["Jane Citizen"]
    assert found["PHONE_NUMBER_COMPROMISED"] == ["+61 412 345 678 [IPQualityScore - leaked data]"]
    assert found["EMAILADDR"] == ["jane@example.com"]
    assert found["GEOINFO"] == ["Perth, WA, AU"]                  # the "N/A" postcode is left out
    assert found["DESCRIPTION_ABSTRACT"] == [
        "IPQualityScore on +61 412 345 678 (fraud score 30): Active Line - High Confidence; prepaid, found in leaked data; "
        "user activity high."]
    assert "MALICIOUS_PHONE_NUMBER" not in found                   # score under the threshold, no abuse
    assert any(e.eventType == "RAW_RIR_DATA" for e in out)         # before, the record was kept only when malicious
    assert not _declared(m, out)


def test_ipqs_associated_emails_can_be_turned_off(monkeypatch):
    m, _, out = _module(monkeypatch, sfp_ipqualityscore, {"ipqualityscore.com": (200, IPQS_OK)}, api_key="k",
                        associated_emails=False)
    m.handleEvent(_phone_event())
    assert "EMAILADDR" not in _events(out)


def test_ipqs_spammer_is_malicious(monkeypatch):
    body = {**IPQS_OK, "spammer": True, "fraud_score": 40, "VOIP": True, "line_type": "VOIP", "name": "N/A",
            "carrier": "N/A", "leaked": False, "associated_email_addresses": {"status": "", "emails": []}}
    m, _, out = _module(monkeypatch, sfp_ipqualityscore, {"ipqualityscore.com": (200, body)}, api_key="k")
    m.handleEvent(_phone_event())
    found = _events(out)
    assert len(found["MALICIOUS_PHONE_NUMBER"]) == 1
    assert "SPAMMER: True" in found["MALICIOUS_PHONE_NUMBER"][0]
    assert found["PHONE_NUMBER_TYPE"] == ["VoIP"]
    for absent in ("PROVIDER_TELCO", "HUMAN_NAME", "PHONE_NUMBER_COMPROMISED", "EMAILADDR"):
        assert absent not in found


def test_ipqs_invalid_number_and_missing_score(monkeypatch):
    m, _, out = _module(monkeypatch, sfp_ipqualityscore, {"ipqualityscore.com": (200, {
        "success": True, "valid": False, "fraud_score": None, "carrier": "N/A", "line_type": "N/A"})}, api_key="k")
    m.handleEvent(_phone_event())
    assert [e.eventType for e in out] == ["RAW_RIR_DATA"]


def test_ipqs_ip_lookups_still_work_without_a_fraud_score(monkeypatch):
    # A missing fraud score used to raise a TypeError (None >= 85)
    m, _, out = _module(monkeypatch, sfp_ipqualityscore, {"ipqualityscore.com": (200, {
        "success": True, "fraud_score": None, "city": "Perth", "country_code": "AU"})}, api_key="k")
    root = SpiderFootEvent("ROOT", "203.0.113.5", "", "")
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "203.0.113.5", "sfp_dnsresolve", root))
    assert _events(out) == {"GEOINFO": ["Perth, AU "]}
