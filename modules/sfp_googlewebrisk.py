"""SpiderFoot plug-in module: Google Web Risk."""

from __future__ import annotations

import json
from urllib.parse import urlencode

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

THREAT_TYPES = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")

# watched event -> what a listed one is reported as
MALICIOUS = {
    "INTERNET_NAME": "MALICIOUS_INTERNET_NAME",
    "IP_ADDRESS": "MALICIOUS_IPADDR",
    "AFFILIATE_INTERNET_NAME": "MALICIOUS_AFFILIATE_INTERNET_NAME",
    "AFFILIATE_IPADDR": "MALICIOUS_AFFILIATE_IPADDR",
    "CO_HOSTED_SITE": "MALICIOUS_COHOST",
}


class sfp_googlewebrisk(SpiderFootAsyncPlugin):

    """Check hosts and addresses against Google Web Risk, the commercial-use version of Safe Browsing."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Google Web Risk', 'https://cloud.google.com/web-risk', ReachOut.ONE, Cost.PAID),
    )

    meta = {
        'name': "Google Web Risk",
        'summary': "Check hosts and addresses against Google's Web Risk lists of unsafe sites. Needs Google Cloud billing.",
        'dataSource': {
            'website': "https://cloud.google.com/web-risk",
            'model': "COMMERCIAL_ONLY",
            'references': ["https://cloud.google.com/web-risk/docs/lookup-api"],
            'apiKeyInstructions': [
                "Web Risk is allowed for commercial use but needs a Google Cloud project with billing turned on; check Google's pricing page for the free allowance",
                "Visit https://console.cloud.google.com/ and create or select a project with billing",
                "In the API Library enable 'Web Risk API'",
                "Under APIs & Services, Credentials, create an API key",
            ],
            'description': "Web Risk checks addresses against Google's lists of malware, social engineering and "
            "unwanted software sites.",
        },
    }

    opts = {'api_key': ''}

    optdescs = {'api_key': "Google Cloud API key with the Web Risk API enabled."}

    results = None
    errorState = False

    SEARCH = "https://webrisk.googleapis.com/v1/uris:search"

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return list(MALICIOUS)

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [*MALICIOUS.values(), "RAW_RIR_DATA"]

    def _search_url(self, address: str) -> str:
        return f"{self.SEARCH}?{urlencode([('uri', address)] + [('threatTypes', t) for t in THREAT_TYPES])}"

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address."""
        return http_check(self, self._search_url("http://example.com/"), headers={"X-Goog-Api-Key": opt(self, "api_key")},
                          service="Google Web Risk", spends_quota=True, refused_codes=("400", "401", "403"))

    def query(self, qry: str) -> dict | None:
        """The threat Web Risk lists for a host name or address; None when there is none or it was not checked."""
        host = f"[{qry}]" if ":" in qry else qry
        res = self.fetch_url(self._search_url(f"http://{host}/"), headers={"X-Goog-Api-Key": self.opts["api_key"]},
                             timeout=self.opts.get("_fetchtimeout", 15),
                             useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
        code = str(res.get("code") or "")

        if code != "200":
            reason = {"400": "refused the request (check the API key)", "401": "refused the API key",
                      "403": "refused the API key (is the Web Risk API enabled, with billing?)",
                      "429": "says the rate limit is reached"}.get(code, f"answered HTTP {code or 'nothing'}")
            self.error(f"Google Web Risk {reason}; {qry} was not checked.")
            self.errorState = True
            return None

        try:
            threat = json.loads(res.get("content") or "{}").get("threat")
        except (ValueError, AttributeError) as e:
            self.error(f"Error reading the Google Web Risk answer, {qry} was not checked: {e}")
            return None

        if not threat:
            self.info(f"No Google Web Risk matches found for {qry}")
            return None
        return threat

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Check each host or address once per scan."""
        if self.errorState:
            return

        if not self.opts["api_key"]:
            self.error("You enabled sfp_googlewebrisk but did not set an API key!")
            self.errorState = True
            return

        value = event.data
        if value in self.results:
            return
        self.results[value] = True

        threat = self.query(value)
        if not threat:
            return

        name = getattr(self, '__name__', self.__class__.__name__)
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", str(threat), name, event))
        types = ", ".join(threat.get("threatTypes") or []) if isinstance(threat, dict) else ""
        label = f"Google Web Risk [{value}]" + (f" ({types})" if types else "")
        self.notifyListeners(SpiderFootEvent(MALICIOUS[event.eventType], label, name, event))

# End of sfp_googlewebrisk class
