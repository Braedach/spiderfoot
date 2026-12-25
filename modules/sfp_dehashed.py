from __future__ import annotations

"""SpiderFoot plug-in module: dehashed."""

# -------------------------------------------------------------------------------
# Name:        sfp_dehashed
# Purpose:     Gather breach data from Dehashed API.
#
# Author:      <krishnasis@hotmail.com>
#
# Created:     16-01-2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_dehashed(SpiderFootAsyncPlugin):
    """Breach records from DeHashed (API v2)."""

    __name__ = "sfp_dehashed"

    module_type = ModuleType(
        category=Category.LEAKS_DUMPS_AND_BREACHES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Dehashed', 'https://www.dehashed.com/', ReachOut.ONE, Cost.PAID),
    )

    meta = {
        'name': "Dehashed",
        'summary': "Breach records (email, password, hash, username, phone, address) from the DeHashed API v2. Needs a "
                   "DeHashed search subscription AND API credits; each request uses credits, so a per-scan limit applies.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'source',
                'reason': "Breach records with the passwords, user names, phones and addresses in them, where other "
                          "sources only name the breach.",
                'plan': "Paid: a subscription, about US$22 a month, plus API credits.",
            },
            'website': "https://www.dehashed.com/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://app.dehashed.com/documentation/api",
                "https://app.dehashed.com/documentation/search-guide",
            ],
            'apiKeyInstructions': [
                "Sign in at https://app.dehashed.com/",
                "Subscriptions: buy a Search subscription and API credits (both are needed for the API)",
                "Generate (or refresh) the API key on the Subscriptions page: keys made before the v2 API no longer work",
                "Paste the key into this module's API key setting",
            ],
            'favIcon': "https://www.dehashed.com/assets/img/favicon.ico",
            'logo': "https://www.dehashed.com/assets/img/logo.png",
            'description': "DeHashed indexes breached and leaked records and returns the record itself (which "
            "email, username, password or hash, phone and address leaked, and from which source).",
        }
    }

    # Default options
    # quota guard: DeHashed's 429 is its 20-a-second ceiling, which fetch_url waits out
    quota_429_strikes = 2

    opts = {
        'api_key': '',
        'per_page': 1000,
        'max_pages': 1,
        'max_requests': 10,
        'pause': 1,
    }

    # Option descriptions
    optdescs = {
        'api_key': "DeHashed API key (v2). Keys made before the v2 API must be refreshed on the Subscriptions page.",
        'per_page': "Records per request (1 to 10,000).",
        'max_pages': "Most pages to fetch for one email address or domain.",
        'max_requests': "Most API requests in one scan (each uses DeHashed credits). 0 = no limit.",
        'pause': "Seconds to wait between requests.",
    }

    API = "https://api.dehashed.com/v2/search"

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._requests = 0
        self._limit_noted = False

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one search limited to a single result (uses one search credit)."""
        import json
        return http_check(self, "https://api.dehashed.com/v2/search", method="POST",
                          data=json.dumps({"query": "domain:example.com", "page": 1, "size": 1}),
                          headers={"Accept": "application/json", "Content-Type": "application/json",
                                   "Dehashed-Api-Key": opt(self, "api_key")}, service="DeHashed", spends_quota=True,
                          limited_codes=("402", "429"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "EMAILADDR"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ['EMAILADDR', 'EMAILADDR_COMPROMISED', 'PASSWORD_COMPROMISED', 'HASH_COMPROMISED', 'RAW_RIR_DATA']

    @staticmethod
    def _search_query(event: SpiderFootEvent) -> str | None:
        """The DeHashed query (search guide syntax) for an event, or None."""
        value = str(event.data or "").strip().replace('"', '')
        if len(value) < 4 or len(value) > 200:          # the API rejects queries under 4 or over 255 characters
            return None
        if event.eventType == "EMAILADDR":
            return f"email:{value}"
        if event.eventType == "DOMAIN_NAME":
            return f"email_domain:{value}"          # everyone with an address at the domain
        return None

    def _stop(self, message: str) -> None:
        self.error(message)
        self.errorState = True

    def query(self, search: str, page: int) -> dict | None:
        """One search request. None on any failure (the reason is logged once and the module stops)."""
        limit = int(self.opts.get('max_requests', 10) or 0)
        if limit and self._requests >= limit:
            if not self._limit_noted:
                self._limit_noted = True
                self.info(f"DeHashed: the limit of {limit} requests for this scan is reached (option max_requests); "
                          "further addresses are not searched.")
            return None
        self._requests += 1
        body = {"query": search, "page": page, "size": max(1, min(int(self.opts.get('per_page', 1000)), 10000)),
                "de_dupe": True, "regex": False, "wildcard": False}
        headers = {"Accept": "application/json", "Content-Type": "application/json",
                   "Dehashed-Api-Key": str(self.opts.get('api_key') or "").strip()}

        res = self.fetch_url(self.API, postData=json.dumps(body), headers=headers, timeout=30,
                             useragent=self.opts.get('_useragent', 'SpiderFoot')) or {}
        time.sleep(float(self.opts.get('pause', 1) or 0))

        code = str(res.get('code'))
        if code == "200" and self.answerMissing():
            self._requests -= 1                         # refused in an ordinary answer: it may be asked again
            return None
        if code == "200":
            try:
                data = json.loads(res.get('content') or "")
            except ValueError:
                self._stop("DeHashed answered with something that is not JSON. Nothing more is searched.")
                return None
            if isinstance(data, dict) and 'balance' in data:
                self.debug(f"DeHashed credits left: {data.get('balance')}")
            return data if isinstance(data, dict) else None
        if code == "None" or code == "429":
            self._requests -= 1                     # not answered, so it cost no credit: it may be asked again
        reason = {
            "400": "DeHashed refused the request (often an API key made before the v2 API: refresh it on the "
                   "Subscriptions page and enter the new one).",
            "401": "DeHashed refused the key: the API needs a search subscription AND API credits.",
            "403": "DeHashed: not enough API credits.",
            "429": "DeHashed is rate-limiting this address.",
        }.get(code, f"DeHashed answered HTTP {code}.")
        self._stop(reason + " Nothing more is searched with DeHashed in this scan.")
        return None

    @staticmethod
    def _values(row: dict, key: str) -> list[str]:
        """A v2 field as a list of strings (v2 returns lists; omitted when empty)."""
        v = row.get(key)
        if v is None:
            return []
        if isinstance(v, list):
            return [str(x) for x in v if x not in (None, "")]
        return [str(v)] if str(v) else []

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        eventData = event.data

        if event.module == self.__class__.__name__ or self.errorState:
            return
        if eventData in self.results:
            return
        self.results[eventData] = True

        if not str(self.opts.get('api_key') or "").strip():
            self._stop("You enabled sfp_dehashed but did not set a DeHashed API key; nothing was searched.")
            return

        search = self._search_query(event)
        if not search:
            return

        emitted = set()
        for page in range(1, max(1, int(self.opts.get('max_pages', 1))) + 1):
            if self.checkForStop() or self.errorState:
                return
            data = self.query(search, page)
            if not data:
                return
            entries = data.get('entries') or []
            for row in entries:
                if self.checkForStop():
                    return
                source = str(row.get('database_name') or 'Unknown')
                emails = self._values(row, 'email')
                passwords = self._values(row, 'password')
                hashes = self._values(row, 'hashed_password')
                for email in emails:
                    if eventName == "EMAILADDR" and email.lower() != str(eventData).lower():
                        continue                    # a record that also lists other addresses: keep only the target's
                    key = f"{email}|{source}"
                    if key in emitted:
                        continue
                    emitted.add(key)
                    parent = event
                    if eventName == "DOMAIN_NAME":
                        parent = SpiderFootEvent("EMAILADDR", email, self.__name__, event)
                        if email not in emitted:
                            emitted.add(email)
                            self.notifyListeners(parent)
                    self.notifyListeners(SpiderFootEvent('EMAILADDR_COMPROMISED', f"{email} [{source}]", self.__name__, parent))
                    for pw in passwords:
                        self.notifyListeners(SpiderFootEvent('PASSWORD_COMPROMISED', f"{email}:{pw} [{source}]", self.__name__, parent))
                    for h in hashes:
                        self.notifyListeners(SpiderFootEvent('HASH_COMPROMISED', f"{email}:{h} [{source}]", self.__name__, parent))
                    self.notifyListeners(SpiderFootEvent('RAW_RIR_DATA', json.dumps(row, default=str), self.__name__, parent))
            total = int(data.get('total') or 0)
            if page * int(self.opts.get('per_page', 1000)) >= total:
                break

# End of sfp_dehashed class
