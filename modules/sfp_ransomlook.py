from __future__ import annotations

"""SpiderFoot plug-in module: RansomLook leak-site listings."""

# -------------------------------------------------------------------------------
# Name:        sfp_ransomlook
# Purpose:     Check if the target is named on a ransomware group's leak site, in
#              the listings collected by RansomLook (https://www.ransomlook.io),
#              CC BY 4.0. The idea of an sfp_ransomlook module comes from
#              boredchilada/spiderfoot-revival; the matching here is new.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import kept_list
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.victim_match import host_of, is_domain, name_key
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

SITE = "https://www.ransomlook.io"
# every listing RansomLook holds (the first are from 2020): title, group and the date it was seen
LIST_URL = f"{SITE}/api/posts?days=5000"

TARGET_EVENTS = ("INTERNET_NAME", "DOMAIN_NAME", "COMPANY_NAME")
AFFILIATE_EVENTS = ("AFFILIATE_DOMAIN_NAME", "AFFILIATE_COMPANY_NAME")


def parse_posts(content: str) -> set[str]:
    """One line for each listing (title, group, date seen), tab-separated. Empty if this is not the list."""
    try:
        body = json.loads(content or "")
    except ValueError:
        return set()
    posts = body.get("posts") if isinstance(body, dict) else body
    lines = set()
    for post in posts if isinstance(posts, list) else []:
        if not isinstance(post, dict):
            continue
        fields = [" ".join(str(post.get(k) or "").split()) for k in ("post_title", "group_name", "discovered")]
        if fields[0]:
            lines.add("\t".join(fields))
    return lines


def _seen(value: str) -> datetime | None:
    try:
        when = datetime.fromisoformat(value.strip().replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


class sfp_ransomlook(SpiderFootAsyncPlugin):
    """Report when the target, or a supplier you list, is named on a ransomware group's leak site."""

    module_type = ModuleType(
        category=Category.LEAKS_DUMPS_AND_BREACHES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('RansomLook', 'https://www.ransomlook.io', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "RansomLook",
        'summary': "Report when the target's domain or organisation name, or a supplier you list, is named on a "
                   "ransomware group's leak site.",
        'dataSource': {
            'website': SITE,
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [f"{SITE}/doc/", f"{SITE}/about"],
            'favIcon': f"{SITE}/favicon.ico",
            'logo': f"{SITE}/logo.png",
            'description': "RansomLook watches the leak sites of ransomware and extortion groups and records each "
            "organisation they name. Its whole list is downloaded and compared here, so no name is sent to it. "
            "Data: RansomLook (ransomlook.io), licensed CC BY 4.0.",
        },
    }

    opts = {
        'suppliers': '',
        'check_affiliates': False,
        'max_age_days': 0,
        'cacheperiod': 6,
    }

    optdescs = {
        'suppliers': "Suppliers and partners to check as well, separated by commas: domains (supplier.com) or "
                     "organisation names (Supplier Pty Ltd). Checked once per scan.",
        'check_affiliates': "Also check affiliate domains and company names the scan finds.",
        'max_age_days': "Report only listings seen in the last this many days (0 reports every listing).",
        'cacheperiod': "Hours to keep the downloaded list before fetching it again.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module. The list is fetched when there is first a name to check."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self.suppliersChecked = False
        self._index: tuple[dict, dict] | None = None

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return list(TARGET_EVENTS + AFFILIATE_EVENTS)

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["DARKNET_MENTION_CONTENT", "RAW_RIR_DATA"]

    def index(self) -> tuple[dict, dict] | None:
        """The listings by each domain a title is at or under, and by organisation name. None if not readable."""
        if self._index is None:
            lines = kept_list.load(self, "ransomlook_posts", "RansomLook's list of leak-site listings", [LIST_URL],
                                   self.opts["cacheperiod"], 1000, parse=parse_posts)
            if not lines:
                self.errorState = True
                return None
            domains, names = {}, {}
            for line in lines:
                fields = line.split("\t")
                if len(fields) != 3:
                    continue
                title = fields[0]
                if is_domain(title):
                    labels = host_of(title).split(".")
                    for start in range(len(labels) - 1):
                        domains.setdefault(".".join(labels[start:]), []).append(fields)
                key = name_key(title)
                if key:
                    names.setdefault(key, []).append(fields)
            self._index = (domains, names)
        return self._index

    def check(self, term: str, why: str, parent: SpiderFootEvent) -> None:
        """Report each listing about a domain or an organisation name, once per scan."""
        term = term.strip()
        lookup = host_of(term) if is_domain(term) else term
        if not lookup or lookup.lower() in self.results:
            return
        self.results[lookup.lower()] = True

        index = self.index()
        if index is None:
            return
        domains, names = index
        hits = domains.get(lookup, []) if is_domain(term) else names.get(name_key(lookup), [])
        days = int(self.opts.get("max_age_days") or 0)
        since = datetime.now(timezone.utc) - timedelta(days=min(days, 36500)) if days > 0 else None
        name = self.__class__.__name__
        for title, group, discovered in sorted(hits, key=lambda h: h[2], reverse=True):
            seen = _seen(discovered)
            if since and seen and seen < since:
                continue
            record = {"post_title": title, "group_name": group, "discovered": discovered}
            text = (f"RansomLook: {title} is listed on the leak site of {group or 'an unknown group'}\n"
                    f" - Matched: {why}\n - Listing seen: {discovered or 'not said'}\n"
                    f"<SFURL>{SITE}/group/{quote(group, safe='')}</SFURL>\nSource: RansomLook (CC BY 4.0)")
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(record), name, parent))
            self.notifyListeners(SpiderFootEvent("DARKNET_MENTION_CONTENT", text, name, parent))

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Check the target's domain and names, the suppliers listed, and affiliates when asked."""
        if self.errorState:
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

# End of sfp_ransomlook class
