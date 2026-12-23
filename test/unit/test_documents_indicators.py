"""What is found in a document's text (spiderfoot/documents/indicators.py)."""
from __future__ import annotations

import time

import pytest

from spiderfoot.documents.indicators import MAX_PER_TYPE, find, limit


def test_the_usual_findings():
    got = find("Pat (Pat@Example.com, +61 8 9321 7300) runs vpn.example.com on 8.8.8.8 and 10.1.2.3, see "
               "https://Example.org/a?b=1). CVE-2024-3094, md5 9e107d9d372bb6826bd81d3542a419d6, 2001:4860:4860::8888.")
    assert got["email"] == ["pat@example.com"]
    assert got["domain"] == ["example.org", "example.com", "vpn.example.com"]
    assert got["ip"] == ["8.8.8.8", "2001:4860:4860::8888"]
    assert got["internal_ip"] == ["10.1.2.3"]
    assert got["url"] == ["https://Example.org/a?b=1"]
    assert got["phone"] == ["+61893217300"]
    assert got["cve"] == ["CVE-2024-3094"]
    assert got["hash"] == ["9e107d9d372bb6826bd81d3542a419d6"]


@pytest.mark.parametrize("text, kind, value", [
    ("hxxps://bad[.]example[.]com/x", "url", "https://bad.example.com/x"),
    ("bad(dot)example(dot)com", "domain", "bad.example.com"),
    ("pat[at]example[.]com", "email", "pat@example.com"),
    ("8[.]8[.]4[.]4", "ip", "8.8.4.4"),
    ("https://en.wikipedia.org/wiki/A_(b)", "url", "https://en.wikipedia.org/wiki/A_(b)"),
    ("pay 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa now", "bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
])
def test_defanged_and_awkward_values(text, kind, value):
    assert find(text)[kind] == [value]


@pytest.mark.parametrize("text", [
    "run setup.py then read notes.md and install.sh", "version 1.2.3.4.5 or v10.0.0.1", "at 12:30:45 on 01.02.2026",
    "std::vector and a.b.c", "00000000000000000000000000000000", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
    "host.notatld and http://localhost/", "127.0.0.1 0.0.0.0 255.255.255.255 224.0.0.1", "999.1.1.1",
])
def test_things_that_only_look_like_findings(text):
    assert find(text) == {}


def test_details_are_searched_and_the_position_is_kept():
    got = find("", {"Author": "pat@example.com", "Coordinates": "-31.95,115.86"})
    assert got["email"] == ["pat@example.com"] and got["coordinates"] == ["-31.95,115.86"]


def test_a_long_list_is_cut_and_says_so():
    found, notes = limit(find(" ".join(f"h{i}.example.com" for i in range(MAX_PER_TYPE + 50))))
    assert len(found["domain"]) == MAX_PER_TYPE and len(notes) == 1 and "host names" in notes[0]


@pytest.mark.parametrize("text", ["a." * 500_000, "a" * 1_000_000, "1.1.1." * 160_000, "a@" * 500_000, "+1 " * 300_000,
                                  "http://" * 140_000, "a:" * 500_000, "[.]" * 300_000, " " * 1_000_000, "(" * 1_000_000,
                                  "https://a" + ")" * 1900, ("https://a.com/" + ")" * 1900 + " ") * 500])
def test_hostile_text_takes_no_time(text):
    started = time.monotonic()
    find(text)
    assert time.monotonic() - started < 10
