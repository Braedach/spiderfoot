from __future__ import annotations

"""SpiderFoot plug-in module: netlas."""

# -------------------------------------------------------------------------------
# Name:        sfp_netlas
# Purpose:     What Netlas's own internet-wide scans saw on an IP address (open ports, services, reverse DNS,
#              location, network owner), from the Netlas Host Info API.
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_netlas(SpiderFootAsyncPlugin):
    """Open ports, services and ownership of an IP address from Netlas's scans (passive: Netlas, not this server,
    contacted the host)."""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.OPTIONAL, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Netlas', 'https://netlas.io/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        "name": "Netlas",
        "summary": "What Netlas's internet-wide scans saw on an IP address or domain: open ports and services, reverse "
                   "DNS, location and network owner. Passive: the data comes from Netlas, the target is not contacted. "
                   "Works without a key at a low rate; a free key raises the limits.",
        "dataSource": {
            "website": "https://netlas.io/",
            "model": "FREE_NOAUTH_LIMITED",
            "references": [
                "https://docs.netlas.io/api-reference/",
            ],
            "apiKeyInstructions": [
                "Register a free account at https://app.netlas.io/",
                "Open the profile page from the top-right menu: the API key is shown there",
                "Paste it into this module's API key setting (optional: the module also works without one, slower)",
            ],
            "favIcon": "https://netlas.io/favicon.ico",
            "logo": "https://netlas.io/favicon.ico",
            "description": "Netlas scans the internet and indexes what each address and domain answers: ports, "
                           "protocols, software, certificates, DNS and WHOIS.",
        },
    }

    # quota guard: the module waits out one 429 (Retry-After) before giving up
    quota_429_strikes = 2

    opts = {
        "api_key": "",
        "max_hosts": 50,
        "pause": 1,
    }

    optdescs = {
        "api_key": "Netlas API key (optional; sent as a Bearer token). Without one Netlas answers at a lower rate.",
        "max_hosts": "Most addresses and domains to look up in one scan. 0 = no limit.",
        "pause": "Seconds to wait between requests (Netlas allows 60 a minute).",
    }

    API = "https://app.netlas.io/api/host/"

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._lookups = 0
        self._limit_noted = False

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the account endpoint (no request credits used)."""
        return http_check(self, "https://app.netlas.io/api/users/current/", headers={"Accept": "application/json",
                          "Authorization": f"Bearer {opt(self, 'api_key')}"}, service="Netlas")

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["IP_ADDRESS", "IPV6_ADDRESS", "DOMAIN_NAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["RAW_RIR_DATA", "TCP_PORT_OPEN", "UDP_PORT_OPEN", "GEOINFO", "PHYSICAL_COORDINATES"]

    def _stop(self, message: str) -> None:
        self.error(message + " Nothing more is looked up with Netlas in this scan.")
        self.errorState = True

    def query(self, host: str) -> dict | None:
        """Host Info for one address or domain, or None (no data, or a failure that has been reported)."""
        limit = int(self.opts.get("max_hosts", 50) or 0)
        if limit and self._lookups >= limit:
            if not self._limit_noted:
                self._limit_noted = True
                self.info(f"Netlas: the limit of {limit} lookups for this scan is reached (option max_hosts).")
            return None
        self._lookups += 1
        headers = {"Accept": "application/json"}
        key = str(self.opts.get("api_key") or "").strip()
        if key:
            headers["Authorization"] = f"Bearer {key}"
        url = self.API + urllib.parse.quote(host, safe="") + "/"

        res = None
        for attempt in range(2):
            res = self.fetch_url(url, headers=headers, timeout=30, useragent=self.opts.get("_useragent", "SpiderFoot"))
            if str(res.get("code")) == "429" and attempt == 0:
                try:
                    hdrs = {str(k).lower(): v for k, v in (res.get("headers") or {}).items()}
                    wait = min(int(hdrs.get("retry-after", 10)), 60)
                except (TypeError, ValueError):
                    wait = 10
                time.sleep(wait)
                continue
            break
        time.sleep(float(self.opts.get("pause", 1) or 0))

        code = str(res.get("code"))
        if code == "200":
            try:
                data = json.loads(res.get("content") or "")
            except ValueError:
                self._stop("Netlas answered with something that is not JSON.")
                return None
            return data if isinstance(data, dict) else None
        if code in ("404", "204"):
            self.debug(f"Netlas has no data for {host}")
            return None
        if code in ("401", "403"):
            self._stop(f"Netlas refused the request (HTTP {code}): check the API key, or remove it to use the "
                       "keyless limit.")
            return None
        if code == "429":
            self._stop("Netlas is rate-limiting this server even after waiting.")
            return None
        self._stop(f"Netlas answered HTTP {code}.")
        return None

    @staticmethod
    def _summary(data: dict) -> dict:
        """The record without its biggest lists (an address can carry tens of thousands of co-hosted domains)."""
        out = {k: v for k, v in data.items() if k not in ("domains", "related_domains", "source")}
        for k in ("domains", "related_domains"):
            if isinstance(data.get(k), list):
                out[k + "_sample"] = data[k][:20]
        return out

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        host = str(event.data or "").strip()
        if not host or host in self.results:
            return
        self.results[host] = True

        data = self.query(host)
        if not data:
            return
        name = self.__class__.__name__
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(self._summary(data), default=str), name, event))

        if event.eventType in ("IP_ADDRESS", "IPV6_ADDRESS"):
            seen = set()
            for p in data.get("ports") or []:
                if not isinstance(p, dict) or not p.get("port"):
                    continue
                proto = str(p.get("prot4") or "tcp").lower()
                etype = "UDP_PORT_OPEN" if proto == "udp" else "TCP_PORT_OPEN"
                value = f"{host}:{p['port']}"
                if (etype, value) in seen:
                    continue
                seen.add((etype, value))
                self.notifyListeners(SpiderFootEvent(etype, value, name, event))

        geo = data.get("geo") if isinstance(data.get("geo"), dict) else {}
        place = ", ".join(str(x) for x in (geo.get("city"), geo.get("country")) if x)
        if place:
            self.notifyListeners(SpiderFootEvent("GEOINFO", place, name, event))
        loc = geo.get("location") if isinstance(geo.get("location"), dict) else {}
        if loc.get("lat") is not None and loc.get("lon") is not None:
            self.notifyListeners(SpiderFootEvent("PHYSICAL_COORDINATES", f"{loc['lat']}, {loc['lon']}", name, event))

# End of sfp_netlas class
