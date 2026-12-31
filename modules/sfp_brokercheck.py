from __future__ import annotations

"""SpiderFoot plug-in module: FINRA BrokerCheck records (United States)."""

# -------------------------------------------------------------------------------
# Name:        sfp_brokercheck
# Purpose:     Look a company or person name up in FINRA BrokerCheck, the register
#              of US brokers, brokerage firms and investment advisers
#              (https://brokercheck.finra.org). The idea of an sfp_brokercheck
#              module comes from nmadd57/spiderfoot-revival; this one is written
#              afresh.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.register_lookup import lookup
from spiderfoot.plugins.victim_match import name_key
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

API = "https://api.brokercheck.finra.org/search"
SITE = "https://brokercheck.finra.org"
TERMS = ("https://www.finra.org/investors/investing/working-with-investment-professional/about-brokercheck/"
         "permitted-uses")
ROWS = 50
MAX_MATCHES = 10


def clean(value) -> str:
    return " ".join(str(value or "").split())


def firm_matches(wanted: str, source: dict) -> bool:
    names = [source.get("firm_name"), *(source.get("firm_other_names") or [])]
    return any(name_key(str(n or "")) == name_key(wanted) for n in names)


def person_matches(wanted: str, source: dict) -> bool:
    """The same first and last name, with or without the middle one."""
    first, middle, last = (clean(source.get(f"ind_{k}name")) for k in ("first", "middle", "last"))
    names = [f"{first} {last}", f"{first} {middle} {last}", *(source.get("ind_other_names") or [])]
    return any(name_key(str(n or "")) == name_key(wanted) for n in names)


def address_of(source: dict) -> str:
    """A firm's office address; FINRA sends it as JSON inside the JSON."""
    for field in ("firm_address_details", "firm_ia_address_details"):
        try:
            office = json.loads(source.get(field) or "{}").get("officeAddress") or {}
            parts = [clean(office.get(k)) for k in ("street1", "street2", "city", "state", "postalCode", "country")]
        except (ValueError, TypeError, AttributeError):
            continue
        if any(parts):
            return ", ".join(filter(None, parts))
    return ""


class sfp_brokercheck(SpiderFootAsyncPlugin):
    """Look a company or person name up in FINRA BrokerCheck (US brokers, firms and advisers)."""

    module_type = ModuleType(
        category=Category.PUBLIC_REGISTRIES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('FINRA BrokerCheck', 'https://brokercheck.finra.org', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "FINRA BrokerCheck (US)",
        'summary': "US source. Look a company or person name up among US brokers, brokerage firms and investment "
                   "advisers: registration status, employer, office and whether disclosures are on file.",
        'dataSource': {
            'website': SITE,
            'model': "FREE_NOAUTH_LIMITED",
            'references': [TERMS, "https://www.finra.org/investors/investing/working-with-investment-professional/"
                                  "about-brokercheck"],
            'favIcon': f"{SITE}/favicon.ico",
            'logo': f"{SITE}/favicon.ico",
            'description': "BrokerCheck is the US Financial Industry Regulatory Authority's register of brokers, firms "
            "and investment advisers. FINRA's terms permit its use only for investor protection, academic, "
            "compliance, regulatory, personal and professional purposes, forbid unsolicited marketing, and set "
            f"conditions on passing the data on: {TERMS}",
        },
    }

    opts = {
        'check_affiliates': False,
    }

    optdescs = {
        'check_affiliates': "Also look up affiliate company names the scan finds.",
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
        return ["COMPANY_NAME", "HUMAN_NAME", "AFFILIATE_COMPANY_NAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["RAW_RIR_DATA", "PHYSICAL_ADDRESS"]

    def search(self, kind: str, name: str) -> list | None:
        """The records of exactly this name among the first results; None if the search failed."""
        url = f"{API}/{kind}?query={quote(name.lower())}&rows={ROWS}"
        body = lookup(self, "FINRA BrokerCheck", f"finra_{kind}_{name.lower()}", url,
                      lambda b: isinstance(b.get("hits"), dict) and isinstance(b["hits"].get("hits"), list),
                      self.opts.get("_useragent", "SpiderFoot"))
        if body is None:
            return None
        matches = person_matches if kind == "individual" else firm_matches
        sources = [h.get("_source") for h in body["hits"]["hits"] if isinstance(h, dict)]
        total = body["hits"].get("total")
        if isinstance(total, int) and total > ROWS:
            self.noteGap("page", f"FINRA BrokerCheck had {total} results for {name}; the first {ROWS} were compared.",
                         "own-limit")
        return [s for s in sources if isinstance(s, dict) and matches(name, s)]

    def describe(self, kind: str, source: dict, asked: str) -> str:
        if kind == "individual":
            who = " ".join(filter(None, (clean(source.get(f"ind_{k}name")) for k in ("first", "middle", "last"))))
            number, flags = clean(source.get("ind_source_id")), ("ind_bc_disclosure_fl",)
            employers = {
                ", ".join(filter(None, (clean(e.get(k)) for k in ("firm_name", "branch_city", "branch_state"))))
                for e in source.get("ind_current_employments") or [] if isinstance(e, dict)}
            rows = [("Broker status", clean(source.get("ind_bc_scope"))),
                    ("Adviser status", clean(source.get("ind_ia_scope"))),
                    ("Works for", "; ".join(sorted(filter(None, employers))))]
        else:
            who = clean(source.get("firm_name"))
            number, flags = clean(source.get("firm_source_id")), ("firm_disclosure_fl", "firm_ia_disclosure_fl")
            rows = [("Broker status", clean(source.get("firm_scope"))),
                    ("Adviser status", clean(source.get("firm_ia_scope"))),
                    ("Office", address_of(source))]
        said = [clean(source.get(f)).upper() for f in flags]
        disclosures = "yes, see the record" if "Y" in said else ("none flagged" if "N" in said else "")
        rows = [("Matched", asked), ("CRD number", number), *rows, ("Disclosures on file", disclosures)]
        page = f"{SITE}/{'individual' if kind == 'individual' else 'firm'}/summary/{quote(number)}"
        return (f"FINRA BrokerCheck (US): {who}\n" + "".join(f" - {k}: {v}\n" for k, v in rows if v)
                + f"<SFURL>{page}</SFURL>\nSource: FINRA BrokerCheck, subject to its terms of use: {TERMS}")

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Search firms for a company name, individuals for a person's name."""
        if self.errorState:
            return
        if event.eventType == "AFFILIATE_COMPANY_NAME" and not self.opts.get("check_affiliates"):
            return
        kind = "individual" if event.eventType == "HUMAN_NAME" else "firm"
        asked = " ".join(str(event.data or "").split())
        key = f"{kind} {name_key(asked)}"
        # one word is not a person's name
        if len(name_key(asked)) < 3 or (kind == "individual" and " " not in name_key(asked)) or key in self.results:
            return
        self.results[key] = True

        found = self.search(kind, asked)
        if not found:
            return
        if len(found) > MAX_MATCHES:
            self.noteGap("many", f"FINRA BrokerCheck has {len(found)} records named {asked}; {MAX_MATCHES} are shown.",
                         "own-limit")
        name = self.__class__.__name__
        for source in found[:MAX_MATCHES]:
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", self.describe(kind, source, asked), name, event))
            if event.eventType == "COMPANY_NAME" and address_of(source):
                self.notifyListeners(SpiderFootEvent("PHYSICAL_ADDRESS", address_of(source), name, event))

# End of sfp_brokercheck class
