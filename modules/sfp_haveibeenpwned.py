from __future__ import annotations

"""SpiderFoot plug-in module: haveibeenpwned."""

# -------------------------------------------------------------------------------
# Name:         sfp_haveibeenpwned
# Purpose:      Query haveibeenpwned.com to see if an e-mail account has been hacked.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     19/02/2015
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time
from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_haveibeenpwned(SpiderFootAsyncPlugin):

    """Check HaveIBeenPwned.com for breaches of the target domain and its e-mail addresses."""

    module_type = ModuleType(
        category=Category.LEAKS_DUMPS_AND_BREACHES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.OPTIONAL, ('api_key',)),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.IDENTIFIER_CHECK,
        service=Service('HaveIBeenPwned', 'https://haveibeenpwned.com/', ReachOut.ONE, Cost.PAID),
    )

    meta = {
        'name': "HaveIBeenPwned",
        'summary': "Check HaveIBeenPwned.com for breaches of the target domain and its e-mail addresses.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'scans',
                'reason': "Which e-mail addresses were in which data breach. Without a key it only checks the "
                          "target's own website.",
                'plan': "Paid: from US$4.39 a month, billed yearly.",
            },
            'website': "https://haveibeenpwned.com/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://haveibeenpwned.com/API/v3",
                "https://haveibeenpwned.com/FAQs"
            ],
            'apiKeyInstructions': [
                "Visit https://haveibeenpwned.com/API/Key",
                "Register an account",
                "Visit https://haveibeenpwned.com/API/Key",
            ],
            'favIcon': "https://haveibeenpwned.com/favicon.ico",
            'logo': "https://haveibeenpwned.com/favicon.ico",
            'description': "Without a key: lists known breaches of the target's own website. With a paid key: checks "
                           "e-mail addresses and phone numbers found by the scan, their pastes, and (for domains verified "
                           "on your HIBP dashboard) every breached address on the domain. With a Pro subscription it "
                           "also lists, for verified domains, the addresses on the domain whose logins were captured "
                           "by infostealer malware and the websites they were captured for.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
        "domain_search": True,
        "stealer_logs": True,
        "stealer_website_logins": False,
    }

    # Option descriptions
    optdescs = {
        "api_key": "HaveIBeenPwned.com API key. Optional: without it only breaches of the target's own website are listed.",
        "domain_search": "With a key, list every breached address on the target domain (the domain must be verified on your HIBP dashboard).",
        "stealer_logs": "With a Pro subscription, list the addresses on the target domain whose logins were captured by infostealer "
                        "malware, and the websites each was captured for (the domain must be verified on your HIBP dashboard).",
        "stealer_website_logins": "With a Pro subscription, also list every address (any domain, customers included) whose login to the "
                                  "target's own website was captured by infostealer malware. Can be large.",
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.reported = set()         # "address [breach]" already reported, by either lookup
        self.errorState = False       # the key was rejected: no more authenticated requests
        self.noted_no_key = False
        self.stealer_access = None    # does the subscription include stealer logs? asked once, when needed

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.
    # What events is this module interested in for input
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the subscription status endpoint (no search used)."""
        return http_check(self, "https://haveibeenpwned.com/api/v3/subscription/status",
                          headers={"hibp-api-key": opt(self, "api_key"), "User-Agent": "SpiderFoot"}, service="Have I Been Pwned")

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "EMAILADDR", "PHONE_NUMBER"]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["EMAILADDR_COMPROMISED", "PHONE_NUMBER_COMPROMISED", "LEAKSITE_CONTENT", "LEAKSITE_URL", "RAW_RIR_DATA"]

    API = "https://haveibeenpwned.com/api/v3"

    def _get(self, path: str, authenticated: bool = True):
        """GET an API v3 path.  Returns ``(status, parsed JSON or None)``; honours ``Retry-After`` on 429."""
        headers = {"Accept": "application/json"}
        if authenticated:
            headers["hibp-api-key"] = self.opts["api_key"]

        status = ""
        for _ in range(3):
            if authenticated:
                time.sleep(1.5)       # stays inside the smallest plan's rate limit
            res = self.fetch_url(self.API + path, timeout=self.opts["_fetchtimeout"], useragent="SpiderFoot", headers=headers)
            status = str(res.get("code") or "")
            if status != "429":
                break
            if self.checkForStop():
                return status, None
            try:
                wait = int((res.get("headers") or {}).get("retry-after", 2))
            except (TypeError, ValueError):
                wait = 2
            time.sleep(min(max(wait, 1), 60))

        if status == "401":
            self.error("Failed to authenticate key with HaveIBeenPwned.com.")
            self.errorState = True
            return status, None
        if status != "200":
            if status not in ("403", "404"):
                self.error(f"HaveIBeenPwned.com answered HTTP {status or 'nothing'}; this lookup was skipped.")
            return status, None
        try:
            return status, json.loads(res["content"])
        except Exception as e:
            self.error(f"Error processing JSON response from HaveIBeenPwned: {e}")
            return status, None

    def query(self, qry: str) -> list | None:
        """Breaches containing an address or phone number (full breach records)."""
        data = self._get(f"/breachedaccount/{quote(qry, safe='')}?truncateResponse=false")[1]
        return data if isinstance(data, list) else None

    def queryPaste(self, qry: str) -> list | None:
        """Pastes containing an e-mail address."""
        data = self._get(f"/pasteaccount/{quote(qry, safe='')}")[1]
        return data if isinstance(data, list) else None

    @staticmethod
    def _describe(breach: dict) -> str:
        """One readable line about a breach record."""
        parts = [str(breach.get("Title") or breach.get("Name") or "unknown breach")]
        if breach.get("BreachDate"):
            parts.append(f"breached {breach['BreachDate']}")
        if breach.get("PwnCount"):
            parts.append(f"{breach['PwnCount']:,} accounts")
        if breach.get("DataClasses"):
            parts.append("exposed: " + ", ".join(breach["DataClasses"]))
        if breach.get("IsVerified") is False:
            parts.append("unverified")
        return "; ".join(parts)

    def _compromised(self, kind: str, value: str, site: str, parent: SpiderFootEvent) -> None:
        data = f"{value} [{site}]"
        if data.lower() in self.reported:
            return
        self.reported.add(data.lower())
        self.notifyListeners(SpiderFootEvent(kind, data, self.__name__, parent))

    def _stealer_logs_included(self) -> bool:
        """Ask the subscription status once whether the key's plan includes the stealer log APIs (Pro and up)."""
        if self.stealer_access is None:
            status, sub = self._get("/subscription/status")
            if isinstance(sub, dict):
                self.stealer_access = sub.get("IncludesStealerLogs") is True
                if not self.stealer_access:
                    self.info(f"HIBP stealer logs need a Pro subscription; this key's plan "
                              f"({sub.get('SubscriptionName') or 'unknown'}) does not include them.")
            else:
                # Status unknown: try the stealer log calls anyway; a 401/403 there is reported as usual.
                self.stealer_access = status != "401"
        return self.stealer_access

    def _handle_stealer_logs(self, domain: str, event: SpiderFootEvent) -> None:
        """Addresses on the domain caught by infostealer malware, and (optionally) captured logins to its website."""
        if not self._stealer_logs_included() or self.errorState:
            return

        status, found = self._get(f"/stealerLogsByEmailDomain/{quote(domain, safe='')}")
        if status == "403":
            self.info(f"HIBP stealer log search is not available for {domain}: verify the domain on your HIBP dashboard.")
        lines = []
        for alias, sites in (found.items() if isinstance(found, dict) else []):
            sites = [str(s) for s in sites if s] if isinstance(sites, list) else []     # a text is a message, not a site
            address = f"{alias}@{domain}"
            for site in sites:
                self._compromised("EMAILADDR_COMPROMISED", address, f"Stealer log: {site}", event)
            if sites:
                lines.append(f"{address}: {', '.join(sites)}")
        if lines:
            self.notifyListeners(SpiderFootEvent(
                "RAW_RIR_DATA", f"Have I Been Pwned stealer logs, addresses on {domain} and the websites their logins "
                f"were captured for:\n" + "\n".join(lines), self.__name__, event))

        if not self.opts.get("stealer_website_logins") or self.errorState:
            return
        status, found = self._get(f"/stealerLogsByWebsiteDomain/{quote(domain, safe='')}")
        if status == "403":
            self.info(f"HIBP stealer log website search is not available for {domain}: verify the domain on your HIBP dashboard.")
        addresses = [str(a) for a in found if "@" in str(a)] if isinstance(found, list) else []
        for address in addresses:
            self._compromised("EMAILADDR_COMPROMISED", address, f"Stealer log: {domain} login", event)
        if addresses:
            self.notifyListeners(SpiderFootEvent(
                "RAW_RIR_DATA", f"Have I Been Pwned stealer logs, {len(addresses):,} addresses whose logins to {domain} "
                f"were captured:\n" + "\n".join(addresses), self.__name__, event))

    def _handle_domain(self, event: SpiderFootEvent) -> None:
        domain = event.data.strip().lower().rstrip(".")

        # Free, no key: was this website itself breached?
        data = self._get(f"/breaches?domain={quote(domain, safe='')}", authenticated=False)[1]
        for breach in data if isinstance(data, list) else []:
            if isinstance(breach, dict):
                self.notifyListeners(SpiderFootEvent(
                    "LEAKSITE_CONTENT", f"Known breach of {domain} (Have I Been Pwned): {self._describe(breach)}",
                    self.__name__, event))

        if not self.opts["api_key"] or self.errorState:
            return
        if self.opts["domain_search"]:
            status, found = self._get(f"/breacheddomain/{quote(domain, safe='')}")
            if status == "403":
                self.info(f"HIBP domain search is not available for {domain}: verify the domain on your HIBP dashboard "
                          "(and check your plan covers its size).")
            for alias, breaches in (found.items() if isinstance(found, dict) else []):
                for site in breaches if isinstance(breaches, list) else []:     # a text is a message, not a breach
                    self._compromised("EMAILADDR_COMPROMISED", f"{alias}@{domain}", site, event)
        if self.opts.get("stealer_logs") and not self.errorState:
            self._handle_stealer_logs(domain, event)

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if f"{eventName}:{eventData}" in self.results:
            return
        self.results[f"{eventName}:{eventData}"] = True

        if eventName == "DOMAIN_NAME":
            self._handle_domain(event)
            return

        if self.errorState:
            return
        if not self.opts["api_key"]:
            if not self.noted_no_key:
                self.noted_no_key = True
                self.info("No HIBP API key: e-mail addresses and phone numbers are not checked (paid feature).")
            return

        breaches = [b for b in self.query(eventData) or [] if isinstance(b, dict) and b.get("Name")]
        kind = "EMAILADDR_COMPROMISED" if eventName == "EMAILADDR" else "PHONE_NUMBER_COMPROMISED"
        for breach in breaches:
            self._compromised(kind, eventData, breach["Name"], event)
        if breaches:
            lines = "\n".join(self._describe(b) for b in breaches)
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", f"Breaches containing {eventData}:\n{lines}",
                                                 self.__name__, event))

        # This API endpoint doesn't support phone numbers
        if eventName == "PHONE_NUMBER" or self.errorState:
            return
        pasteData = self.queryPaste(eventData)
        if pasteData is None:
            return

        sites = {
            "Pastebin": "https://pastebin.com/",
            "Pastie": "http://pastie.org/p/",
            "Slexy": "https://slexy.org/view/",
            "Ghostbin": "https://ghostbin.com/paste/",
            "JustPaste": "https://justpaste.it/",
        }
        links = set()
        for n in pasteData:
            try:
                source = n.get("Source")
                site = source
                if source in sites:
                    site = f"{sites[n.get('Source')]}{n.get('Id')}"
                    links.add(site)

            except Exception as e:
                self.debug(f"Unable to parse result from HaveIBeenPwned?: {e}")
                continue

        for link in links:
            try:
                self.debug("Found a link: " + link)

                if self.checkForStop():
                    return

                res = self.fetch_url(
                    link, timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'])

                if res['content'] is None:
                    self.debug(f"Ignoring {link} as no data returned")
                    continue

                if re.search(r"[^a-zA-Z\-\_0-9]" + re.escape(eventData) + r"[^a-zA-Z\-\_0-9]", res['content'], re.IGNORECASE) is None:
                    continue

                evt1 = SpiderFootEvent(
                    "LEAKSITE_URL", link, self.__name__, event)
                self.notifyListeners(evt1)

                evt2 = SpiderFootEvent(
                    "LEAKSITE_CONTENT", res['content'], self.__name__, evt1)
                self.notifyListeners(evt2)

            except Exception as e:
                self.debug(f"Unable to parse result from HaveIBeenPwned?: {e}")
                continue

# End of sfp_haveibeenpwned class
