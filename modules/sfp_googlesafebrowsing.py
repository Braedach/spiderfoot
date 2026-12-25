from __future__ import annotations

"""SpiderFoot plug-in module: googlesafebrowsing."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_googlesafebrowsing
# Purpose:      SpiderFoot plug-in to check if the URL is included on any of the
#               Google Safe Browsing lists
#
# Author:      Filip Aleksić <faleksicdev@gmail.com>
#
# Created:     2020-08-18
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

from urllib.parse import urlencode

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


THREAT_TYPES = {1: "MALWARE", 2: "SOCIAL_ENGINEERING", 3: "UNWANTED_SOFTWARE", 4: "POTENTIALLY_HARMFUL_APPLICATION"}


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while pos < len(buf) and shift < 64:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise ValueError("truncated number")


def _fields(buf: bytes):
    """(field number, value) for each field of a protocol buffers message: an int or the field's bytes."""
    pos = 0
    while pos < len(buf):
        tag, pos = _varint(buf, pos)
        kind = tag & 7
        if kind == 0:
            value, pos = _varint(buf, pos)
        elif kind in (1, 2, 5):
            size, pos = _varint(buf, pos) if kind == 2 else (8 if kind == 1 else 4, pos)
            if pos + size > len(buf):
                raise ValueError("truncated field")
            value, pos = buf[pos:pos + size], pos + size
        else:
            raise ValueError(f"unknown field type {kind}")
        yield tag >> 3, value


def parse_threats(body: bytes) -> list:
    """The threats in a v5 SearchUrlsResponse (field 1: ThreatUrl {1: url, 2: threat types})."""
    threats = []
    for number, value in _fields(body):
        if number != 1 or not isinstance(value, bytes):
            continue
        url, types = "", []
        for field, item in _fields(value):
            if field == 1 and isinstance(item, bytes):
                url = item.decode("utf-8", errors="replace")
            elif field == 2 and isinstance(item, int):
                types.append(item)
            elif field == 2:  # packed
                pos = 0
                while pos < len(item):
                    number_, pos = _varint(item, pos)
                    types.append(number_)
        threats.append({"url": url, "threatTypes": [THREAT_TYPES.get(t, f"THREAT_TYPE_{t}") for t in types]})
    return threats


class sfp_googlesafebrowsing(SpiderFootAsyncPlugin):

    """Check if the URL is included on any of the Safe Browsing lists."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Google SafeBrowsing', 'https://developers.google.com/safe-browsing/reference', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        "name": "Google SafeBrowsing",
        "summary": "Check if the URL is included on any of the Safe Browsing lists. Free for non-commercial use only.",
        "dataSource": {
            "keyRecommendation": {
                "basis": "source",
                "reason": "Whether Google lists a site as dangerous, which makes browsers warn visitors away.",
                "plan": "Free, not for commercial use.",
            },
            "website": "https://developers.google.com/safe-browsing/reference",
            "model": "FREE_AUTH_UNLIMITED",
            "references": [
                "https://developers.google.com/safe-browsing/reference/rest/v5/urls/search"
            ],
            "apiKeyInstructions": [
                "The key is free, but Google allows the Safe Browsing API for non-commercial use only (commercial use needs Google's Web Risk API, which this module does not use)",
                "Visit https://console.developers.google.com/",
                "Register a free Google account or sign in",
                "Create or select existing Google Developer Console project",
                "Go to the Cloud Console API Library https://console.cloud.google.com/apis/library",
                "From the projects list, select the project you want to use",
                "In the API Library select 'Safe Browsing APIs'",
                "On the API page, click ENABLE",
                "Navigate to the APIs & Services→Credentials panel in Cloud Console",
                "Select Create credentials, then select API key from the dropdown menu",
                "The API key created dialog box displays your newly created key",
            ],
            "favIcon": "https://www.gstatic.com/devrel-devsite/prod/v1241c04ebcb2127897d6c18221acbd64e7ed5c46e5217fd83dd808e592c47bf6/developers/images/favicon.png",
            "logo": "https://developers.google.com/safe-browsing/images/SafeBrowsing_Icon.png",
            "description": "The Safe Browsing API (v5) lets your client applications check URLs "
            "against Google's constantly updated lists of unsafe web resources. "
            "Any URL found on a Safe Browsing list is considered unsafe.",
        },
    }

    opts = {"api_key": ""}

    optdescs = {
        "api_key": "Google Safe Browsing API key.",
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    SEARCH = "https://safebrowsing.googleapis.com/v5/urls:search"

    def _search_url(self, address: str, key: str) -> str:
        # v5 answers only in protocol buffers: asking for JSON gets "400 Unsupported Output Format"
        return f"{self.SEARCH}?{urlencode({'urls': address, 'key': key})}"

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address."""
        return http_check(self, self._search_url("http://example.com/", opt(self, "api_key")),
                          service="Google Safe Browsing", refused_codes=("400", "401", "403"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "INTERNET_NAME",
            "IP_ADDRESS",
            "AFFILIATE_INTERNET_NAME",
            "AFFILIATE_IPADDR",
            "CO_HOSTED_SITE",
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
            "RAW_RIR_DATA",
        ]

    def query(self, qry: str) -> list | None:
        """The threats Safe Browsing lists for a host name or address; None when there are none or it was not checked."""
        host = f"[{qry}]" if ":" in qry else qry
        url = self._search_url(f"http://{host}/", self.opts["api_key"])
        if self._scope_egress_blocked(url):
            return None
        # fetchBytes: the answer is binary, and fetch_url would decode it as text
        body = self.sf.fetchBytes(url, timeout=self.opts["_fetchtimeout"], useragent=self.opts["_useragent"])

        if body is None:
            # fetchBytes gives no reason, so ask once more for the status
            res = self.fetch_url(url, timeout=self.opts["_fetchtimeout"], useragent=self.opts["_useragent"]) or {}
            code = str(res.get("code") or "")
            reason = {"400": "refused the request (check the API key)", "401": "refused the API key",
                      "403": "refused the API key (is the Safe Browsing API enabled for it?)",
                      "429": "says the rate limit is reached"}.get(code, f"answered HTTP {code or 'nothing'}")
            self.error(f"Google Safe Browsing {reason}; {qry} was not checked.")
            self.errorState = True
            return None

        try:
            threats = parse_threats(body)
        except ValueError as e:
            self.error(f"Error reading the Google Safe Browsing answer, {qry} was not checked: {e}")
            return None

        if not threats:
            self.info("No Google Safe Browsing matches found for " + qry)
            return None
        return threats

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error(
                "You enabled sfp_googlesafebrowsing but did not set an API key!"
            )
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        evtType = ""
        if eventName in ["IP_ADDRESS", "AFFILIATE_IPADDR"]:
            if eventName == "IP_ADDRESS":
                evtType = "MALICIOUS_IPADDR"
            else:
                evtType = "MALICIOUS_AFFILIATE_IPADDR"

        if eventName in ["INTERNET_NAME", "CO_HOSTED_SITE", "AFFILIATE_INTERNET_NAME"]:
            if eventName == "INTERNET_NAME":
                evtType = "MALICIOUS_INTERNET_NAME"
            if eventName == "AFFILIATE_INTERNET_NAME":
                evtType = "MALICIOUS_AFFILIATE_INTERNET_NAME"
            if eventName == "CO_HOSTED_SITE":
                evtType = "MALICIOUS_COHOST"

        rec = self.query(eventData)

        if rec is None:
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", str(rec), self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(
            evtType, "Google SafeBrowsing [" +
            eventData + "]", self.__name__, event
        )
        self.notifyListeners(evt)


# End of sfp_googlesafebrowsing class
