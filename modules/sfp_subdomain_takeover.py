from __future__ import annotations

"""SpiderFoot plug-in module: subdomain_takeover."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_subdomain_takeover
# Purpose:     Check if affiliated subdomains are vulnerable to takeover
#              using the fingerprints.json list from subjack by haccer:
#              - https://github.com/haccer/subjack/master/fingerprints.json
#
# Author:      <bcoles@gmail.com>
#
# Created:     2020-06-21
# Copyright:   (c) bcoles 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import json
import re

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import kept_list
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_subdomain_takeover(SpiderFootAsyncPlugin):

    """Check if affiliated subdomains are vulnerable to takeover."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Subdomain Takeover Checker', 'https://github.com/EdOverflow/can-i-take-over-xyz', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Subdomain Takeover Checker",
        'summary': "Check if affiliated subdomains are vulnerable to takeover.",
        "dataSource": {
            "website": "https://github.com/EdOverflow/can-i-take-over-xyz",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/EdOverflow/can-i-take-over-xyz"],
            "description": "Detect potential subdomain takeover vulnerabilities via dangling CNAME records.",
        },
    }

    # Default options
    opts = {
        'cacheperiod': 24,
    }

    # Option descriptions
    optdescs = {
        'cacheperiod': "Hours to keep the downloaded fingerprint lists before fetching them again.",
    }

    results = None
    errorState = False
    fingerprints = dict()

    # Initialize module and module options
    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        # subjack moved its list into subjack/ (the old path now answers "404: Not Found"), and that 404
        # page was cached for 48 hours as if it were the list: the module stopped on every rc.62 scan. Only a list that
        # parses is cached now, and the cache key changed so an old cached 404 page is never read.
        self.fingerprints = None
        self._lists: dict = {}

    SUBJACK_URL = "https://raw.githubusercontent.com/haccer/subjack/master/subjack/fingerprints.json"
    # Maintained list of which services can be taken over (CC BY 4.0); it adds those subjack does not have
    XYZ_URL = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"

    def loadFingerprints(self) -> bool:
        """Read the lists at the first name that needs them, from the kept copies or downloaded.

        A list that was refused is not asked again this scan. One that did not answer is, and the other is used
        meanwhile. With neither, nothing is checked.
        """
        for name, label, url, parse, minimum in (
                ("subjack", "takeover_subjack", self.SUBJACK_URL, self._parse_fingerprints, 10),
                ("can-i-take-over-xyz", "takeover_xyz", self.XYZ_URL, self._parse_xyz, 5)):
            if self._lists.get(name) is not None:
                continue
            entries = kept_list.load(
                self, label, f"The {name} takeover fingerprint list", [url], self.opts["cacheperiod"], minimum,
                parse=lambda content, parse=parse: {json.dumps(d, sort_keys=True) for d in parse(content) or []})
            if entries is not None:
                self._lists[name] = [json.loads(entry) for entry in sorted(entries)]
            elif not self.answerMissing():
                self._lists[name] = []

        merged = self._merge(self._lists.get("subjack") or [], self._lists.get("can-i-take-over-xyz") or [])
        if merged:
            self.fingerprints = merged
            return True
        if len(self._lists) == 2:
            self.errorState = True
        return False

    @staticmethod
    def _merge(subjack: list, xyz: list) -> list:
        """subjack's entries, then can-i-take-over-xyz's for the services subjack does not name."""
        known = {c.lower().lstrip(".") for d in subjack for c in d["cname"]}
        merged = list(subjack)
        for d in xyz:
            cnames = [c for c in d["cname"] if c.lower().lstrip(".") not in known]
            if cnames:
                merged.append({**d, "cname": cnames})
        return merged

    @classmethod
    def _parse_xyz(cls, content) -> list | None:
        """The services marked vulnerable that can be matched, in subjack's shape. Their fingerprints are patterns."""
        data = cls._parse_fingerprints(content)
        if data is None:
            return None
        entries = []
        for d in data:
            text = html.unescape(str(d.get("fingerprint") or ""))
            # Some are matched by HTTP status alone, or name an address rather than a domain
            cnames = [c for c in d["cname"] if c and not c.replace(".", "").isdigit()]
            if not d.get("vulnerable") or not cnames or not text or text.startswith("HTTP_STATUS"):
                continue
            nxdomain = bool(d.get("nxdomain"))
            if not nxdomain:
                try:
                    re.compile(text)
                except re.error:
                    text = re.escape(text)
            entries.append({"service": d.get("service"), "cname": cnames, "nxdomain": nxdomain,
                            "pattern": None if nxdomain else text, "fingerprint": []})
        return entries or None

    @staticmethod
    def _parse_fingerprints(content) -> list | None:
        """The fingerprint list, or None when ``content`` is not one (a 404 page, an HTML error, nothing)."""
        try:
            data = json.loads(content) if isinstance(content, (str, bytes)) else content
        except (ValueError, TypeError):
            return None
        if not isinstance(data, list) or not data:
            return None
        if not all(isinstance(d, dict) and isinstance(d.get("cname"), list) for d in data):
            return None
        return data

    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["AFFILIATE_INTERNET_NAME", "AFFILIATE_INTERNET_NAME_UNRESOLVED"]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["AFFILIATE_INTERNET_NAME_HIJACKABLE"]

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if (self.fingerprints is None or len(self._lists) < 2) and not self.loadFingerprints():
            return                  # this name is taken up again later in the scan

        if eventName == "AFFILIATE_INTERNET_NAME":
            for data in self.fingerprints:
                if self.checkForStop():
                    return
                service = data.get("service")
                cnames = data.get("cname")
                fingerprints = data.get("fingerprint")
                nxdomain = data.get("nxdomain")

                if nxdomain:
                    continue

                for cname in cnames:
                    if cname.lower() not in eventData.lower():
                        continue

                    for proto in ["https", "http"]:
                        res = self.fetch_url(
                            f"{proto}://{eventData}/",
                            timeout=15,
                            visit=True,
                            useragent=self.opts['_useragent'],
                            verify=False
                        )
                        if not res:
                            continue
                        if not res['content']:
                            continue
                        pattern = data.get("pattern")
                        for fingerprint in ([pattern] if pattern else fingerprints):
                            if (re.search(fingerprint, res['content']) if pattern
                                    else fingerprint in res['content']):
                                self.info(
                                    f"{eventData} appears to be vulnerable to takeover on {service}")
                                evt = SpiderFootEvent(
                                    "AFFILIATE_INTERNET_NAME_HIJACKABLE", eventData, self.__name__, event)
                                self.notifyListeners(evt)
                                break

        if eventName == "AFFILIATE_INTERNET_NAME_UNRESOLVED":
            for data in self.fingerprints:
                if self.checkForStop():
                    return
                service = data.get("service")
                cnames = data.get("cname")
                nxdomain = data.get("nxdomain")

                if not nxdomain:
                    continue

                for cname in cnames:
                    if cname.lower() not in eventData.lower():
                        continue
                    self.info(
                        f"{eventData} appears to be vulnerable to takeover on {service}")
                    evt = SpiderFootEvent(
                        "AFFILIATE_INTERNET_NAME_HIJACKABLE", eventData, self.__name__, event)
                    self.notifyListeners(evt)

# End of sfp_subdomain_takeover class
