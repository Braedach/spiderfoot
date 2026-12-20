"""New Scan's "How to enter a target" examples and target badge agree with how the server reads a target.

frontend/src/lib/targetExamples.json holds the examples the page shows; each must be read by
SpiderFootHelpers.targetTypeFromString as the type it promises, or the example would start the wrong scan (or none).
frontend/src/__tests__/fixtures/targetTypeParity.json lists harder values; the frontend badge test uses the same file.
"""
import json
from pathlib import Path

import pytest

from spiderfoot.core.validation import ValidationUtils
from spiderfoot.helpers import SpiderFootHelpers

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = json.loads((ROOT / "frontend/src/lib/targetExamples.json").read_text())["groups"]
PARITY = json.loads((ROOT / "frontend/src/__tests__/fixtures/targetTypeParity.json").read_text())["cases"]


@pytest.mark.parametrize("example", [e for g in EXAMPLES for e in g["examples"]], ids=lambda e: e["value"])
def test_every_example_is_read_as_its_type(example):
    assert SpiderFootHelpers.targetTypeFromString(example["value"]) == example["server_type"]


def test_every_kind_of_target_has_an_example():
    types = {e["server_type"] for g in EXAMPLES for e in g["examples"]}
    assert types >= {"INTERNET_NAME", "IP_ADDRESS", "NETBLOCK_OWNER", "NETBLOCKV6_OWNER", "EMAILADDR", "PHONE_NUMBER",
                     "HUMAN_NAME", "USERNAME", "BGP_AS_OWNER", "BITCOIN_ADDRESS"}
    assert all(g["examples"] and g["tip"] for g in EXAMPLES)


@pytest.mark.parametrize("case", PARITY, ids=lambda c: c["value"])
def test_parity_fixture_matches_the_server(case):
    assert SpiderFootHelpers.targetTypeFromString(case["value"]) == case["server_type"]


@pytest.mark.parametrize("number", [
    "+1 (415) 555-2671",        # 17 characters, 11 digits: was refused because spaces and brackets counted
    "+61 (08) 9321 1234",
    "+44 (0) 20 7946 0958",
    "+61 412 345 678",
    "0412 345 678",
    "+61412345678",
    "1234567",                  # 7 digits, the minimum
    "+123456789012345",         # 15 digits, the E.164 maximum
])
def test_phone_length_counts_digits_not_formatting(number):
    assert SpiderFootHelpers.targetTypeFromString(number) == "PHONE_NUMBER"
    assert ValidationUtils.validate_target_value(number, "PHONE_NUMBER") == number.strip()


@pytest.mark.parametrize("value", ["+1234567890123456", "+61 412 345 678 9012 34", "12 34 56", "+61-41a-345"])
def test_phone_check_still_refuses_too_long_short_or_lettered(value):
    assert SpiderFootHelpers.targetTypeFromString(value) != "PHONE_NUMBER"
    with pytest.raises(ValueError):
        ValidationUtils.validate_target_value(value, "PHONE_NUMBER")


@pytest.mark.parametrize("target", ["AS64496", "as13335", "AS4200000000", "64496"])
def test_an_asn_with_or_without_as_is_an_asn(target):
    assert SpiderFootHelpers.targetTypeFromString(target) == "BGP_AS_OWNER"
    assert ValidationUtils.validate_target_value(target, "BGP_AS_OWNER") == target


def test_a_4_byte_asn_needs_as_in_front_because_a_bare_10_digit_number_is_a_phone_number():
    assert SpiderFootHelpers.targetTypeFromString("AS4200000000") == "BGP_AS_OWNER"
    assert SpiderFootHelpers.targetTypeFromString("4200000000") == "PHONE_NUMBER"


@pytest.mark.parametrize("value,expected", [
    ("AS64496", "64496"), ("as4200000000", "4200000000"), (" AS13335 ", "13335"), ("64496", "64496"),
])
def test_the_scan_seeds_the_asn_modules_with_the_number_alone(value, expected):
    from spiderfoot.scan.scanner import clean_target_value
    assert clean_target_value(value, "BGP_AS_OWNER") == expected


def test_as_is_kept_on_other_target_types():
    from spiderfoot.scan.scanner import clean_target_value
    assert clean_target_value("AS64496", "INTERNET_NAME") == "AS64496"


@pytest.mark.parametrize("name", [
    "John O'Brien", "Seán O\u2019Brien", "José García", "Zoë Müller", "Mary-Jane Smith", "J. R. Example",
    '"Siobhán Ní Bhriain"', "李 小龙", "Pat Example",
])
def test_names_with_apostrophes_hyphens_initials_and_accents_are_names(name):
    assert SpiderFootHelpers.targetTypeFromString(name) == "HUMAN_NAME"
    assert ValidationUtils.validate_target_value(name, "HUMAN_NAME") == name


@pytest.mark.parametrize("value", ["Pat Example 2", "exa mple.com", "Pat Example.com", "O'Brien", "Pat_Example Smith"])
def test_a_name_still_needs_two_words_of_letters(value):
    assert SpiderFootHelpers.targetTypeFromString(value) != "HUMAN_NAME"
