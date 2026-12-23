"""sfp_document_analyzer: what a document's findings become in a scan. No database, no DNS."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from modules.sfp_document_analyzer import sfp_document_analyzer
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.sflib import SpiderFoot

DOC = "0" * 32
FOUND = {
    "domain": ["www.example.com", "gone.example.com", "other.test-site.net"], "ip": ["8.8.8.8", "2001:4860:4860::8888"],
    "internal_ip": ["10.1.2.3"], "email": ["pat@example.com", "info@example.com", "sam@test-site.net"],
    "url": ["https://www.example.com/a", "https://test-site.net/b"], "phone": ["+61893217300"], "cve": ["CVE-2024-3094"],
    "hash": ["9e107d9d372bb6826bd81d3542a419d6"], "coordinates": ["-31.95,115.86"],
}


class Store:
    documents: dict = {}

    def __init__(self, dbh):
        pass

    def get(self, doc_id):
        return self.documents.get(doc_id)

    def text(self, doc_id, limit):
        return "the text"


def run(target="example.com", kind="INTERNET_NAME", found=None, documents=DOC, **options):
    Store.documents = {DOC: {"name": "report.pdf", "kind_label": "PDF", "sha256": "ab" * 32,
                             "metadata": {"Author": "Pat Example"}, "indicators": FOUND if found is None else found}}
    module = sfp_document_analyzer()
    module.__name__ = "sfp_document_analyzer"
    sf = SpiderFoot({"_genericusers": "info,admin"})
    module.setup(sf, {"_genericusers": "info,admin", "_documents": documents, **options})
    module.setDbh(None)
    module.setTarget(SpiderFootTarget(target, kind))
    events, errors = [], []
    module.notifyListeners = events.append
    module.error = errors.append
    module.checkForStop = lambda: False
    with patch("modules.sfp_document_analyzer.DocumentStore", Store), \
            patch.object(SpiderFoot, "resolveHost", lambda self, h: [] if h.startswith("gone") else ["8.8.8.8"]), \
            patch.object(SpiderFoot, "resolveHost6", lambda self, h: []):
        module.handleEvent(SpiderFootEvent("ROOT", target, "", ""))
    return events, errors


def pairs(events):
    return {(e.eventType, e.data) for e in events}


def test_only_what_belongs_to_the_target_is_reported_as_the_targets():
    events, errors = run()
    assert not errors
    assert pairs(events) == {
        ("DOCUMENT_UPLOAD", f"report.pdf (PDF, SHA-256 {'ab' * 32})"), ("DOCUMENT_TEXT", "the text"),
        ("RAW_FILE_META_DATA", "Author: Pat Example"),
        ("INTERNET_NAME", "www.example.com"), ("INTERNET_NAME_UNRESOLVED", "gone.example.com"),
        ("AFFILIATE_INTERNET_NAME", "other.test-site.net"), ("AFFILIATE_IPADDR", "8.8.8.8"),
        ("AFFILIATE_IPV6_ADDRESS", "2001:4860:4860::8888"), ("INTERNAL_IP_ADDRESS", "10.1.2.3"),
        ("EMAILADDR", "pat@example.com"), ("EMAILADDR_GENERIC", "info@example.com"),
        ("AFFILIATE_EMAILADDR", "sam@test-site.net"), ("LINKED_URL_INTERNAL", "https://www.example.com/a"),
        ("LINKED_URL_EXTERNAL", "https://test-site.net/b"), ("PHONE_NUMBER", "+61893217300"),
        ("HASH", "9e107d9d372bb6826bd81d3542a419d6"), ("PHYSICAL_COORDINATES", "-31.95,115.86"),
    }


def test_every_event_type_is_declared():
    events, _ = run()
    assert {e.eventType for e in events} <= set(sfp_document_analyzer().producedEvents())


def test_a_mentioned_flaw_is_not_reported_as_the_targets():
    assert not any("CVE" in e.eventType or "CVE" in e.data for e in run()[0])


def test_unrelated_findings_can_be_left_out():
    types = {e.eventType for e in run(unrelated=False)[0]}
    assert "INTERNET_NAME" in types and "PHONE_NUMBER" not in types
    assert not any(t.startswith("AFFILIATE_") or t == "LINKED_URL_EXTERNAL" for t in types)


@pytest.mark.parametrize("target, kind", [("Pat Example", "HUMAN_NAME"), ("+61893217300", "PHONE_NUMBER")])
def test_nothing_is_called_the_targets_in_a_search_for_a_person(target, kind):
    types = {e.eventType for e in run(target, kind)[0]}
    assert not types & {"INTERNET_NAME", "IP_ADDRESS", "EMAILADDR", "LINKED_URL_INTERNAL"}


def test_the_address_searched_for_is_not_reported_again():
    events, _ = run("8.8.8.8", "IP_ADDRESS", found={"ip": ["8.8.8.8"]})
    assert {e.eventType for e in events} == {"DOCUMENT_UPLOAD", "DOCUMENT_TEXT", "RAW_FILE_META_DATA"}


def test_the_limit_per_kind():
    events, _ = run(found={"domain": [f"h{i}.example.com" for i in range(20)]}, max_per_type=5)
    assert sum(e.eventType == "INTERNET_NAME" for e in events) == 5


def test_a_deleted_document_is_an_error_and_no_document_is_not():
    events, errors = run(documents="f" * 32)
    assert not events and len(errors) == 1
    assert run(documents="") == ([], [])
