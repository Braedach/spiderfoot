from __future__ import annotations

"""SpiderFoot plug-in module: document_analyzer."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_document_analyzer
# Purpose:      Bring what was found in the documents attached to a scan into the scan.
#
# Author:       Van1sh
# Created:      2026-02-18
# Copyright:    (c) Van1sh  2026
# Licence:      MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent
from spiderfoot.documents.store import SCAN_KEY, DocumentStore, ids_of_scan
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.scan.scope_policy import PERSON_TARGETS
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed

MAX_TEXT = 200_000


class sfp_document_analyzer(SpiderFootAsyncPlugin):
    """Reports the text, the details and the addresses of the documents attached to the scan.

    A document is read when it is uploaded (spiderfoot/documents), so nothing is opened here. The server adds this module
    to every scan that has documents, whichever modules were chosen.
    """

    module_type = ModuleType(
        category=Category.CONTENT_ANALYSIS,
        contacts={Contact.DNS},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        "name": "Document Analyzer",
        "summary": "Finds host names, addresses, emails, links, hashes and phone numbers in the documents you attach to a scan.",
        "dataSource": {
            "website": None,
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": [],
            "description": "Reads documents you upload on the Documents page or on New Scan. Local processing, no outside "
                           "service.",
        },
    }

    opts = {
        "unrelated": True,
        "max_per_type": 100,
    }

    optdescs = {
        "unrelated": "Also report host names, addresses, emails and phone numbers that are not known to be the "
                     "target's? Names, addresses and emails are reported as affiliates. Other modules may look them up.",
        "max_per_type": "Report at most this many of each kind of finding per document. Every one may be looked up by "
                        "other modules, which uses their API quotas.",
    }

    results = None

    def setup(self, sfc, userOpts=None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["ROOT"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["DOCUMENT_UPLOAD", "DOCUMENT_TEXT", "RAW_FILE_META_DATA", "INTERNET_NAME", "INTERNET_NAME_UNRESOLVED",
                "AFFILIATE_INTERNET_NAME", "AFFILIATE_INTERNET_NAME_UNRESOLVED", "IP_ADDRESS", "IPV6_ADDRESS",
                "INTERNAL_IP_ADDRESS", "AFFILIATE_IPADDR", "AFFILIATE_IPV6_ADDRESS", "EMAILADDR", "EMAILADDR_GENERIC",
                "AFFILIATE_EMAILADDR", "LINKED_URL_INTERNAL", "LINKED_URL_EXTERNAL", "PHONE_NUMBER", "HASH",
                "BITCOIN_ADDRESS", "ETHEREUM_ADDRESS", "PHYSICAL_COORDINATES"]

    # ------------------------------------------------------------------------------------------ whose is it?

    def _in_target(self, value: str) -> bool:
        # For a person (a name, a phone number, a username) the target "matches" every value, so nothing can be said
        if self.getTarget().targetType in PERSON_TARGETS:
            return False
        return self.getTarget().matches(value, includeChildren=True, includeParents=False)

    def _event_type(self, kind: str, value: str) -> str | None:
        """The event type for a finding, or None when it is not reported.

        A document can name anybody. Only what belongs to the target is reported as the target's; the rest becomes an
        affiliate, which the active modules leave alone (docs/design/scope-guard.md).
        """
        unrelated = self.opts["unrelated"]
        if kind == "domain":
            ours = self._in_target(value)
            if not ours and not unrelated:
                return None
            resolves = self.sf.resolveHost(value) or self.sf.resolveHost6(value)
            return ("" if ours else "AFFILIATE_") + "INTERNET_NAME" + ("" if resolves else "_UNRESOLVED")
        if kind == "ip":
            v6 = ":" in value
            if self._in_target(value):
                return "IPV6_ADDRESS" if v6 else "IP_ADDRESS"
            return ("AFFILIATE_IPV6_ADDRESS" if v6 else "AFFILIATE_IPADDR") if unrelated else None
        if kind == "internal_ip":
            return "INTERNAL_IP_ADDRESS"
        if kind == "email":
            user, _, domain = value.partition("@")
            if self._in_target(domain) or value == self.getTarget().targetValue.lower():
                return "EMAILADDR_GENERIC" if user in self.opts.get("_genericusers", "").split(",") else "EMAILADDR"
            return "AFFILIATE_EMAILADDR" if unrelated else None
        if kind == "url":
            if self._in_target(self.sf.urlFQDN(value)):
                return "LINKED_URL_INTERNAL"
            return "LINKED_URL_EXTERNAL" if unrelated else None
        if kind == "phone" and not unrelated and value != self.getTarget().targetValue:
            return None
        # CVE numbers are not reported: a document that mentions a flaw does not say the target has it. They are listed
        # on the Documents page and are part of the document's text.
        return {"phone": "PHONE_NUMBER", "hash": "HASH", "bitcoin": "BITCOIN_ADDRESS", "ethereum": "ETHEREUM_ADDRESS",
                "coordinates": "PHYSICAL_COORDINATES"}.get(kind)

    # ------------------------------------------------------------------------------------------ the scan's documents

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report every document attached to the scan."""
        ids = ids_of_scan(self.opts.get(SCAN_KEY))
        if self.errorState or not ids:
            self.debug("No documents are attached to this scan.")
            return
        store = DocumentStore(self.__sfdb__)
        for doc_id in ids:
            if self.checkForStop():
                return
            document = store.get(doc_id)
            if document is None:
                self.error("A document attached to this scan has been deleted, so it was not analysed.")
                continue
            self._report(document, store.text(doc_id, MAX_TEXT), event)

    def _report(self, document: dict, text: str, root: SpiderFootEvent) -> None:
        name = document["name"]
        source = SpiderFootEvent("DOCUMENT_UPLOAD", f"{name} ({document['kind_label']}, SHA-256 {document['sha256']})",
                                 self.__name__, root)
        self.notifyListeners(source)
        if text:
            self.notifyListeners(SpiderFootEvent("DOCUMENT_TEXT", text, self.__name__, source))
        if document["metadata"]:
            details = "\n".join(f"{k}: {v}" for k, v in document["metadata"].items())
            self.notifyListeners(SpiderFootEvent("RAW_FILE_META_DATA", details, self.__name__, source))

        reported = 0
        for kind, values in document["indicators"].items():
            sent = 0
            for value in values:
                if self.checkForStop():
                    return
                if (kind, value) in self.results:
                    continue
                if sent >= int(self.opts["max_per_type"]):
                    self.info(f"{name}: only the first {sent} findings of the kind '{kind}' were reported "
                              "(option max_per_type).")
                    break
                self.results[(kind, value)] = True
                event_type = self._event_type(kind, value)
                if not event_type or value == root.data:
                    continue
                self.notifyListeners(SpiderFootEvent(event_type, value, self.__name__, source))
                sent += 1
            reported += sent
        self.info(f"{name}: {reported} findings reported.")


# End of sfp_document_analyzer class
