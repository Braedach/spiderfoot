"""SpiderFoot plug-in module: Ransomware.live leak-site listings."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlencode, urlsplit

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, classify, http_check, no_key, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

API = "https://api-pro.ransomware.live"
SITE = "https://www.ransomware.live"

# Legal-form words left out when two organisation names are compared ("Acme Pty Ltd" is "Acme").
LEGAL_FORMS = {
    "inc", "incorporated", "ltd", "limited", "llc", "llp", "lp", "plc", "pty", "corp", "corporation", "co",
    "company", "gmbh", "ag", "sa", "sas", "sarl", "srl", "spa", "bv", "nv", "oy", "ab", "as", "kk", "the", "group",
}

# The answers spell some victim fields two ways: /victims/search still uses the older names.
FIELDS = {"victim": ("victim", "post_title"), "group": ("group", "group_name"),
          "attacked": ("attackdate", "published"), "discovered": ("discovered",)}

TARGET_EVENTS = ("INTERNET_NAME", "DOMAIN_NAME", "COMPANY_NAME")
AFFILIATE_EVENTS = ("AFFILIATE_DOMAIN_NAME", "AFFILIATE_COMPANY_NAME")


def _field(record: dict, name: str) -> str:
    for key in FIELDS[name]:
        value = record.get(key)
        if value:
            return str(value).strip()
    return ""


def _host(value: str) -> str:
    """The host name in a website field ("https://www.acme.com/x" is acme.com), lower case."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    host = urlsplit(value if "://" in value else "//" + value).hostname or ""
    return host[4:] if host.startswith("www.") else host


def _name_key(value: str) -> str:
    """An organisation name reduced for comparison: lower case, no punctuation, no legal-form words."""
    words = re.findall(r"[0-9a-z]+", (value or "").lower().replace("&", " and "))
    while words and words[-1] in LEGAL_FORMS:
        words.pop()
    while words and words[0] == "the":
        words.pop(0)
    return " ".join(words)


def _is_domain(term: str) -> bool:
    return " " not in term.strip() and "." in term.strip(". ")


def _date(value: str) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


class sfp_ransomware_live(SpiderFootAsyncPlugin):

    """Report when the target, or a supplier you list, is named on a ransomware group's leak site."""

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
        service=Service('Ransomware.live', 'https://www.ransomware.live/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Ransomware.live",
        'summary': "Report when the target's domain or organisation name, or a supplier you list, is named on a "
                   "ransomware group's leak site, with the group and the dates.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'source',
                'reason': "Whether the organisation, or a supplier you list, is named on a ransomware group's leak "
                          "site.",
                'plan': "Free; commercial use needs their approval.",
            },
            'website': "https://www.ransomware.live/",
            'model': "FREE_AUTH_LIMITED",
            'references': ["https://www.ransomware.live/api", "https://api-pro.ransomware.live/docs",
                           "https://www.ransomware.live/t&c"],
            'apiKeyInstructions': [
                "Visit https://my.ransomware.live and create an account",
                "Create an API PRO key (free; 500,000 calls a month, fair use)",
                "Enter it here. Commercial use needs the written approval of Ransomware.live first (see its terms)",
            ],
            'description': "Ransomware.live watches the leak sites of hundreds of ransomware and extortion groups "
            "and records each organisation they name, with the group, the date the listing was seen and the date "
            "of the attack when the group gives one. Source: Ransomware.live.",
        },
    }

    opts = {
        'api_key': '',
        'suppliers': '',
        'check_affiliates': False,
        'max_age_days': 0,
    }

    optdescs = {
        'api_key': "Ransomware.live API PRO key (free at my.ransomware.live).",
        'suppliers': "Suppliers and partners to check as well, separated by commas: domains (supplier.com) or "
                     "organisation names (Supplier Pty Ltd). Checked once per scan.",
        'check_affiliates': "Also check affiliate domains and company names the scan finds. Each is one lookup.",
        'max_age_days': "Report only listings seen in the last this many days (0 reports every listing).",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self.suppliersChecked = False

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return list(TARGET_EVENTS + AFFILIATE_EVENTS)

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["DARKNET_MENTION_CONTENT", "RAW_RIR_DATA"]

    def _headers(self) -> dict:
        return {"X-API-KEY": opt(self, "api_key"), "Accept": "application/json"}

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: Ransomware.live's key check, which answers {"status": "valid"}."""
        if not opt(self, "api_key"):
            return no_key("Enter the Ransomware.live API PRO key.")

        def judge(body):
            status = str(body.get("status") or "").lower() if isinstance(body, dict) else ""
            if status in ("invalid", "expired", "revoked", "error"):
                return classify("Ransomware.live", f"key {status}")
            return None
        return http_check(self, f"{API}/validate", headers=self._headers(), service="Ransomware.live", judge=judge)

    def search(self, term: str) -> list | None:
        """The listings Ransomware.live finds for a term (it matches victim names and websites); None on failure."""
        res = self.fetch_url(f"{API}/victims/search?{urlencode({'q': term})}", headers=self._headers(),
                             timeout=self.opts.get("_fetchtimeout", 15),
                             useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
        code = str(res.get("code") or "")
        if code in ("401", "403"):
            self.error(f"Ransomware.live refused the API key (HTTP {code}); {term} and the names after it were not "
                       "checked.")
            self.errorState = True
            return None
        if code == "429":
            self.error(f"Ransomware.live says the key's fair-use limit is reached (HTTP 429); {term} and the names "
                       "after it were not checked.")
            self.errorState = True
            return None
        if code == "404":
            return []
        if code != "200":
            self.error(f"Ransomware.live answered HTTP {code or 'nothing'}; {term} was not checked.")
            return None
        try:
            body = json.loads(res.get("content") or "{}")
        except ValueError:
            self.error(f"Ransomware.live gave an answer that is not JSON; {term} was not checked.")
            return None
        if isinstance(body, list):
            return [r for r in body if isinstance(r, dict)]
        if isinstance(body, dict):
            for key in ("victims", "results", "data"):
                if isinstance(body.get(key), list):
                    return [r for r in body[key] if isinstance(r, dict)]
            return []
        return []

    @staticmethod
    def matches(term: str, record: dict) -> bool:
        """Whether a listing is about the term itself, not just a name that contains it."""
        victim = _field(record, "victim")
        if _is_domain(term):
            domain = _host(term)
            for host in (_host(record.get("website") or record.get("domain") or ""), _host(victim)):
                if host and (host == domain or host.endswith("." + domain)):
                    return True
            return False
        key = _name_key(term)
        return bool(key) and _name_key(victim) == key

    def _recent(self, record: dict) -> bool:
        days = int(self.opts.get("max_age_days") or 0)
        if days <= 0:
            return True
        seen = _date(_field(record, "discovered")) or _date(_field(record, "attacked"))
        return seen is None or seen >= datetime.now(timezone.utc) - timedelta(days=days)

    @staticmethod
    def describe(record: dict, why: str) -> str:
        victim = _field(record, "victim") or "(unnamed)"
        group = _field(record, "group") or "an unknown group"
        lines = [f"Ransomware.live: {victim} is listed on the leak site of {group}", f" - Matched: {why}"]
        discovered, attacked = _field(record, "discovered"), _field(record, "attacked")
        if discovered:
            lines.append(f" - Listing seen: {discovered}")
        if attacked and attacked != discovered:
            lines.append(f" - Attack date given: {attacked}")
        for label, key in (("Website", "website"), ("Country", "country"), ("Sector", "activity")):
            if record.get(key):
                lines.append(f" - {label}: {record[key]}")
        link = record.get("permalink") or SITE
        if not record.get("permalink") and _field(record, "group"):
            link = f"{SITE}/group/{quote(group.lower(), safe='')}"
        lines.append(f"<SFURL>{link}</SFURL>")
        lines.append("Source: Ransomware.live")
        return "\n".join(lines)

    def check(self, term: str, why: str, parent: SpiderFootEvent) -> None:
        """Look a domain or name up once per scan and report each listing about it."""
        term = term.strip()
        lookup = _host(term) if _is_domain(term) else term
        if not lookup or lookup.lower() in self.results:
            return
        self.results[lookup.lower()] = True

        found = self.search(lookup)
        if not found:
            return
        name = getattr(self, '__name__', self.__class__.__name__)
        hits = [r for r in found if self.matches(lookup, r) and self._recent(r)]
        if not hits:
            self.debug(f"Ransomware.live: {len(found)} listings mention {lookup}, none of them is about it")
            return
        seen = set()
        for record in hits:
            ident = record.get("id") or (_field(record, "victim"), _field(record, "group"))
            if ident in seen:
                continue
            seen.add(ident)
            slim = {k: v for k, v in record.items() if k not in ("infostealer", "screenshot", "press", "description")}
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(slim), name, parent))
            self.notifyListeners(SpiderFootEvent("DARKNET_MENTION_CONTENT", self.describe(record, why), name,
                                                 parent))

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Check the target's domain and names, the suppliers listed, and affiliates when asked."""
        if self.errorState:
            return
        if not opt(self, "api_key"):
            self.error("You enabled sfp_ransomware_live but did not set an API key!")
            self.errorState = True
            return

        if not self.suppliersChecked:
            self.suppliersChecked = True
            for supplier in (s for s in str(self.opts.get("suppliers") or "").split(",") if s.strip()):
                if self.errorState:
                    return
                self.check(supplier, f"supplier {supplier.strip()}", event)

        if event.eventType in AFFILIATE_EVENTS and not self.opts.get("check_affiliates"):
            return
        if event.eventType == "INTERNET_NAME":
            # host names are many; only the scan's own target is looked up (its domain arrives as DOMAIN_NAME)
            target = self.getTarget()
            if not target or event.data.lower() != str(target.targetValue).lower():
                return
        if self.errorState:
            return
        kind = "affiliate" if event.eventType in AFFILIATE_EVENTS else "target"
        self.check(event.data, f"{kind} {event.data}", event)

# End of sfp_ransomware_live class
