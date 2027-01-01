# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_ipapico_modern
# Purpose:     SpiderFoot plug-in to identify the Geo-location of IP addresses
#              using ipapi.co — MIGRATED to SpiderFootModernPlugin.
#
#              This module demonstrates the migration path from the legacy
#              SpiderFootPlugin to SpiderFootModernPlugin, using the extracted
#              HttpService instead of self.sf.fetchUrl().
#
# Original:    sfp_ipapico.py (Krishnasis Mandal)
# Migrated:    2025-07-08
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""
Migration notes (sfp_ipapico → sfp_ipapico_modern):

1. Base class changed: SpiderFootPlugin → SpiderFootModernPlugin
2. self.sf.fetchUrl() → self.fetch_url() (uses HttpService with fallback)
3. self.tempStorage() → self.tempStorage() (unchanged, inherited)
4. Added type hints for clarity
5. setup() calls super().setup() which wires services automatically
6. No other changes needed — the module is API-identical

Behavioral differences:
- HTTP requests are now instrumented with Prometheus metrics
- Requests go through HttpService which supports connection pooling
- If HttpService is not available, falls back to self.sf.fetchUrl()
"""

import time
from typing import Any
from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, error_field_judge, http_check, no_key, opt
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


def _coordinates(lat, lon) -> str | None:
    """``"lat,lon"`` when both are valid numbers inside the globe, else None."""
    try:
        la, lo = float(lat), float(lon)
    except (TypeError, ValueError):
        return None
    if not (-90 <= la <= 90 and -180 <= lo <= 180) or (la == 0 and lo == 0):
        return None
    return f"{la:.4f},{lo:.4f}"


class sfp_ipapico_modern(SpiderFootAsyncPlugin):

    """Queries ipapi.co to identify geolocation of IP Addresses """

    module_type = ModuleType(
        category=Category.REAL_WORLD,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.OPTIONAL, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('ipapi.co (Modern)', 'https://ipapi.co/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "ipapi.co (Modern)",
        'summary': "Queries ipapi.co to identify geolocation of IP Addresses "
                   "using ipapi.co API — modernized with service layer.",
        'dataSource': {
            'website': "https://ipapi.co/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://ipapi.co/api/",
                "https://ipapi.co/pricing/",
            ],
            'apiKeyInstructions': [
                "Optional. Without a key the module uses ipapi.co's anonymous allowance",
                "Visit https://ipapi.co/pricing/ and sign up for a plan (a trial is asked for from the same page)",
                "Copy the key from https://ipapi.co/account/ and enter it here",
            ],
            'favIcon': "https://ipapi.co/static/images/favicon.b64f1de785e1.ico",
            'logo': "https://ipapi.co/static/images/favicon.34f0ec468301.png",
            'description': "Powerful & Simple REST API for IP Address Geolocation. "
                           "ipapi.co provides a REST API to find the location "
                           "of an IP address.",
        }
    }

    opts: dict[str, Any] = {
        'api_key': '',
        'delay': 1.5,
        'cacheperiod': 24,
    }

    optdescs: dict[str, str] = {
        'api_key': "ipapi.co API key (optional; the lookups then count against your plan instead of the anonymous allowance).",
        'delay': "Seconds to wait after each lookup.",
        'cacheperiod': "Hours to keep an answer before asking again, so the allowance is not used twice.",
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        # Modern setup — wires HttpService, DnsService, etc. automatically
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False

    def _url(self, ip: str) -> str:
        key = opt(self, "api_key")
        return f"https://ipapi.co/{ip}/json/" + (f"?key={quote(key, safe='')}" if key else "")

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address (uses quota)."""
        if not opt(self, "api_key"):
            return no_key("Enter the ipapi.co API key.")
        return http_check(self, self._url("8.8.8.8"), service="ipapi.co", spends_quota=True,
                          judge=error_field_judge("ipapi.co"))

    def watchedEvents(self) -> list[str]:
        """Return the list of events this module watches."""
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
        ]

    def producedEvents(self) -> list[str]:
        """Return the list of events this module produces."""
        return [
            "GEOINFO",
            "PHYSICAL_COORDINATES",
            "RAW_RIR_DATA",
        ]

    def query(self, ip: str) -> dict | None:
        """Where ipapi.co puts an address; None, with the gap named, when it did not answer."""
        hours = max(0, int(float(self.opts.get('cacheperiod') or 0)))
        label = f"ipapico_{ip}"
        if hours:
            saved = self.sf.cacheGet(label, hours)
            if saved:
                return json_object(saved)

        res = self.fetch_url(self._url(ip), timeout=self.opts.get('_fetchtimeout', 15),
                             useragent=self.opts.get('_useragent', 'SpiderFoot'), use_cache=False) or {}
        time.sleep(float(self.opts.get('delay') or 0))
        code = str(res.get('code') or '')
        try:
            data = json_object(res.get('content') or '')
        except (TypeError, ValueError):
            data = None
        reason = str((data or {}).get('reason') or (data or {}).get('message') or '')

        if code in ('401', '403'):
            # a refused key, or (without one) the bot check in front of ipapi.co: every later request would fare the same
            why = "refused the API key" if opt(self, 'api_key') else "refused the request"
            gap = f"ipapi.co {why} (HTTP {code}), so the remaining addresses were not located."
            self.error(gap)
            self.noteGap("limit", gap, "unreachable")
            self.errorState = True
            return None
        if code == '429' or 'limit' in reason.lower():
            self.info(f"ipapi.co: {reason or 'request limit reached'} ({ip})")
            self.handleLater("rate-limited")
            return None
        if not data:
            self.info(f"ipapi.co gave an empty or unreadable answer for {ip} (HTTP {code or 'none'}).")
            self.handleLater()
            return None
        if data.get('error'):
            # such as "Reserved IP Address": an answer, with nothing to report
            self.info(f"ipapi.co: {reason or 'error'} ({ip})")
            return None
        if hours:
            self.sf.cachePut(label, res['content'])
        return data

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.query(eventData)

        if data is None:
            self.info("No results returned from ipapi.co")
            return

        if data.get('country'):
            location = ', '.join(filter(None, [
                data.get('city'),
                data.get('region'),
                data.get('region_code'),
                data.get('country_name'),
                data.get('country'),
            ]))

            evt = SpiderFootEvent('GEOINFO', location, self.__name__, event)
            self.notifyListeners(evt)

            # The map pins an address only when it has coordinates; the service returns them, so pass them on.
            coords = _coordinates(data.get('latitude'), data.get('longitude'))
            if coords:
                self.notifyListeners(SpiderFootEvent('PHYSICAL_COORDINATES', coords, self.__name__, event))

            evt = SpiderFootEvent(
                'RAW_RIR_DATA', str(data), self.__name__, event)
            self.notifyListeners(evt)
