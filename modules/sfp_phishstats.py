from __future__ import annotations

"""SpiderFoot plug-in module: PhishStats."""

# -------------------------------------------------------------------------------
# Name:        sfp_phishstats
# Purpose:     Search PhishStats (https://phishstats.info) for phishing pages on
#              the target's addresses and domains, and pages that imitate them.
#              Brought back with the service's new API address, which
#              boredchilada/spiderfoot-revival also uses.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
from urllib.parse import urlsplit

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, http_check, no_key, opt
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_records
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

API = "https://api.phishstats.info/api/phishing"
SITE = "https://phishstats.info/"
PAGE = 100          # the most the service gives in one answer
SHOWN = 10          # addresses of phishing pages written into one finding


class sfp_phishstats(SpiderFootAsyncPlugin):
    """Report phishing pages on the target's addresses and domains, and pages that imitate them."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.OPTIONAL, ('api_key',)),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('PhishStats', 'https://phishstats.info/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "PhishStats",
        'summary': "Report phishing pages on the target's addresses and domains, and pages that imitate them.",
        'dataSource': {
            'website': SITE,
            'model': "FREE_NOAUTH_LIMITED",
            'references': [f"{SITE}api-docs", f"{SITE}terms"],
            'apiKeyInstructions': [
                f"Optional. Without a key PhishStats allows 50 lookups a day; visit {SITE}api-docs",
                "Register for a free key (150 lookups a day) and enter it here",
            ],
            'favIcon': f"{SITE}favicon.ico",
            'logo': f"{SITE}favicon.ico",
            'description': "PhishStats collects phishing pages with their addresses. Its terms allow security "
            "research and do not allow passing its raw data on.",
        },
    }

    opts = {
        'api_key': '',
        'check_affiliates': False,
        'delay': 3,
        'cacheperiod': 24,
    }

    optdescs = {
        'api_key': "PhishStats API key (optional; raises the daily allowance from 50 to 150 lookups).",
        'check_affiliates': "Also check affiliate addresses. Each is one lookup of the daily allowance.",
        'delay': "Seconds between lookups (the service allows 20 a minute without a key).",
        'cacheperiod': "Hours to keep an answer before asking again.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["IP_ADDRESS", "DOMAIN_NAME", "AFFILIATE_IPADDR"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["MALICIOUS_IPADDR", "BLACKLISTED_IPADDR", "MALICIOUS_AFFILIATE_IPADDR",
                "BLACKLISTED_AFFILIATE_IPADDR", "MALICIOUS_INTERNET_NAME", "BLACKLISTED_INTERNET_NAME",
                "MALICIOUS_AFFILIATE_INTERNET_NAME", "BLACKLISTED_AFFILIATE_INTERNET_NAME", "RAW_RIR_DATA"]

    def _headers(self) -> dict:
        key = opt(self, "api_key")
        return {"Accept": "application/json", **({"X-API-Key": key} if key else {})}

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of one record."""
        if not opt(self, "api_key"):
            return no_key("Enter the PhishStats API key.")
        return http_check(self, f"{API}?_size=1", headers=self._headers(), service="PhishStats")

    def query(self, where: str) -> list | None:
        """The newest records matching a filter; None, with the gap named, if PhishStats did not answer."""
        label = f"phishstats_{where}"
        saved = self.sf.cacheGet(label, max(1, int(float(self.opts.get("cacheperiod") or 24))))
        if saved:
            return json_records(saved)

        time.sleep(float(self.opts.get("delay") or 0))
        res = self.fetch_url(f"{API}?_where={where}&_sort=-date&_size={PAGE}", headers=self._headers(),
                             timeout=max(30, self.opts.get('_fetchtimeout', 15)),
                             useragent=self.opts.get('_useragent', 'SpiderFoot')) or {}
        code = str(res.get("code") or "")
        if code in ("401", "402", "403", "429"):
            why = {"429": "the request limit is reached", "402": "the daily allowance is used up"}.get(
                code, "the request was refused")
            gap = f"PhishStats says {why} (HTTP {code}), so the remaining names and addresses were not checked."
            self.error(gap)
            self.noteGap("limit", gap, "quota" if code in ("402", "429") else "unreachable")
            self.errorState = True
            return None
        records = None
        if code == "200" and str(res.get("content") or "").strip():
            try:
                records = json_records(res.get("content") or "")
            except ValueError:
                records = None
        if records is None:
            self.error(f"PhishStats answered HTTP {code or 'nothing'}; one lookup was not made.")
            self.noteGap("answer", "Some PhishStats lookups got no usable answer.")
            return None
        keep = [{k: r.get(k) for k in ("url", "ip", "date", "score", "title")} for r in records]
        self.sf.cachePut(label, json.dumps(keep))
        return keep

    @staticmethod
    def _host(url: str) -> str:
        try:
            return (urlsplit(url or "").hostname or "").lower()
        except ValueError:
            return ""

    def report(self, what: str, subject: str, records: list, kind: str, parent: SpiderFootEvent) -> None:
        """One finding for a subject: how many pages, the newest of them, and a link."""
        urls = list(dict.fromkeys(r.get("url") or "" for r in records))
        dates = sorted(str(r.get("date") or "")[:10] for r in records if r.get("date"))
        count = f"{len(urls)}" if len(records) < PAGE else f"at least {len(urls)}"
        lines = [f"PhishStats: {count} phishing page(s) {what} [{subject}]"]
        if dates:
            lines.append(f" - Reported between {dates[0]} and {dates[-1]}")
        lines.extend(f" - {url}" for url in urls[:SHOWN])
        lines.append(f"<SFURL>{SITE}</SFURL>")
        text = "\n".join(lines)
        for prefix in ("MALICIOUS_", "BLACKLISTED_"):
            self.notifyListeners(SpiderFootEvent(prefix + kind, text, self.__class__.__name__, parent))

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Look an address or a domain up once per scan."""
        if self.errorState:
            return
        affiliate = event.eventType == "AFFILIATE_IPADDR"
        if affiliate and not self.opts.get("check_affiliates"):
            return
        value = event.data.strip().lower()
        if not value or value in self.results or any(c in value for c in "(),~&#? "):
            return
        self.results[value] = True
        name = self.__class__.__name__

        if event.eventType != "DOMAIN_NAME":
            records = self.query(f"(ip,eq,{value})")
            if records:
                self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(records), name, event))
                self.report("on this address", value, records,
                            "AFFILIATE_IPADDR" if affiliate else "IPADDR", event)
            return

        records = self.query(f"(url,like,~{value}~)")
        if not records:
            return
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(records), name, event))
        own, others = [], {}
        for record in records:
            host = self._host(record.get("url"))
            if host == value or host.endswith("." + value):
                own.append(record)
            elif host:
                others.setdefault(host, []).append(record)
        if own:
            self.report("on the target's own domain", value, own, "INTERNET_NAME", event)
        # a page elsewhere whose address contains the domain: imitating it, or carrying it to a victim
        for host, pages in others.items():
            self.report(f"elsewhere with {value} in the address", host, pages, "AFFILIATE_INTERNET_NAME", event)

# End of sfp_phishstats class
