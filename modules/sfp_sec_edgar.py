from __future__ import annotations

"""SpiderFoot plug-in module: SEC EDGAR filer records (United States)."""

# -------------------------------------------------------------------------------
# Name:        sfp_sec_edgar
# Purpose:     Look a company or person name up among the filers of the US
#              Securities and Exchange Commission (https://www.sec.gov/edgar).
#              The idea of an sfp_sec_edgar module comes from
#              nmadd57/spiderfoot-revival; this one is written afresh.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import time
from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.register_lookup import lookup
from spiderfoot.plugins.victim_match import name_key
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

SEARCH_URL = "https://efts.sec.gov/LATEST/search-index?keysTyped="
RECORD_URL = "https://data.sec.gov/submissions/CIK{}.json"
FILER_URL = "https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={}"
MAX_FILERS = 5


def filer_key(entity: str) -> str:
    """A filer's name reduced for comparison: without the ticker "(TSLA)" or state "/DE/" the SEC adds."""
    entity = re.sub(r"(\s*\([^()]*\))+\s*$", "", entity or "")
    entity = re.sub(r"\s*[/\\][A-Za-z]{2,3}[/\\]?\s*$", "", entity)
    return name_key(entity)


def same_person(wanted: str, entity: str) -> bool:
    """The SEC writes people surname first ("Cook Timothy D"): the same words in any order, plus initials."""
    want, have = name_key(wanted).split(), filer_key(entity).split()
    if len(want) < 2:
        return False
    for word in want:
        if word not in have:
            return False
        have.remove(word)
    return all(len(word) == 1 for word in have)


class sfp_sec_edgar(SpiderFootAsyncPlugin):
    """Look a company or person name up among the US Securities and Exchange Commission's filers."""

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
        service=Service('US SEC EDGAR', 'https://www.sec.gov/edgar', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "SEC EDGAR (US)",
        'summary': "US source. Look a company or person name up among the filers of the US Securities and Exchange "
                   "Commission: registered name, former names, addresses, tickers and latest filings.",
        'dataSource': {
            'website': "https://www.sec.gov/edgar",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': ["https://www.sec.gov/search-filings/edgar-application-programming-interfaces",
                           "https://www.sec.gov/about/webmaster-frequently-asked-questions#developers"],
            'favIcon': "https://www.sec.gov/favicon.ico",
            'logo': "https://www.sec.gov/favicon.ico",
            'description': "EDGAR holds what companies and people have filed with the US securities regulator. It only "
            "knows those that had to file: US-listed companies, their officers and large shareholders, and funds. "
            "Free; the SEC allows 10 requests a second and asks callers to give a contact email.",
        },
    }

    opts = {
        'contact_email': '',
        'check_affiliates': False,
        'delay': 0.2,
    }

    optdescs = {
        'contact_email': "An email address sent to the SEC with each request, as it asks of automated callers. "
                         "Blank sends none.",
        'check_affiliates': "Also look up affiliate company names the scan finds.",
        'delay': "Seconds to wait before each request (the SEC allows 10 a second).",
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

    def ask(self, label: str, url: str, usable) -> dict | None:
        time.sleep(float(self.opts.get("delay") or 0))
        email = str(self.opts.get("contact_email") or "").strip()
        agent = f"SpiderFoot {email}".strip()  # the SEC turns away a library's default User-Agent
        return lookup(self, "SEC EDGAR", label, url, usable, agent)

    def filers(self, name: str, person: bool) -> list | None:
        """The (CIK, name) of each filer of exactly this name; None if the search failed."""
        body = self.ask(f"sec_search_{name.lower()}", SEARCH_URL + quote(name.lower()),
                        lambda b: isinstance(b.get("hits"), dict) and isinstance(b["hits"].get("hits"), list))
        if body is None:
            return None
        found = []
        for hit in body["hits"]["hits"]:
            if not isinstance(hit, dict) or not isinstance(hit.get("_source"), dict):
                continue
            cik, entity = str(hit.get("_id") or ""), str(hit["_source"].get("entity") or "")
            matches = same_person(name, entity) if person else filer_key(entity) == name_key(name)
            if cik.isdigit() and matches:
                found.append((int(cik), entity))
        return found

    def report(self, cik: int, record: dict, asked: str, address_too: bool, parent: SpiderFootEvent) -> None:
        def text(value) -> str:
            return " ".join(str(value or "").split())

        addresses = record.get("addresses") if isinstance(record.get("addresses"), dict) else {}
        business = addresses.get("business") if isinstance(addresses.get("business"), dict) else {}
        address = ", ".join(filter(None, (text(business.get(k)) for k in
                                          ("street1", "street2", "city", "stateOrCountry", "zipCode"))))
        former = [text(n.get("name")) for n in record.get("formerNames") or [] if isinstance(n, dict)]
        recent = (record.get("filings") or {}).get("recent") or {}
        filings = [f"{form} on {date}" for form, date in
                   list(zip(recent.get("form") or [], recent.get("filingDate") or []))[:5]]
        tickers = [text(t) for t in record.get("tickers") or [] if t]
        rows = (
            ("Matched", asked), ("CIK", cik), ("Kind of filer", text(record.get("entityType"))),
            ("Industry", text(record.get("sicDescription"))), ("Tickers", ", ".join(tickers)),
            ("Exchanges", ", ".join(text(x) for x in record.get("exchanges") or [] if x)),
            ("Incorporated in", text(record.get("stateOfIncorporation"))),
            ("Former names", "; ".join(filter(None, former))), ("Business address", address),
            ("Phone", text(record.get("phone"))), ("Website", text(record.get("website"))),
            ("Latest filings", "; ".join(filings)),
        )
        said = f"SEC EDGAR (US): {text(record.get('name'))}\n" + "".join(f" - {k}: {v}\n" for k, v in rows if v)
        name = self.__class__.__name__
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", f"{said}<SFURL>{FILER_URL.format(cik)}</SFURL>",
                                             name, parent))
        if address and address_too:
            self.notifyListeners(SpiderFootEvent("PHYSICAL_ADDRESS", address, name, parent))

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Search for the name, then read the record of each filer that has exactly that name."""
        if self.errorState:
            return
        if event.eventType == "AFFILIATE_COMPANY_NAME" and not self.opts.get("check_affiliates"):
            return
        person = event.eventType == "HUMAN_NAME"
        asked = " ".join(str(event.data or "").split())
        key = (person, name_key(asked))
        if len(key[1]) < 3 or str(key) in self.results:
            return
        self.results[str(key)] = True

        found = self.filers(asked, person)
        if not found:
            return
        if len(found) > MAX_FILERS:
            self.noteGap("many", f"SEC EDGAR lists more than {MAX_FILERS} filers named {asked}; only {MAX_FILERS} "
                         "were read.", "own-limit")
        for cik, _ in found[:MAX_FILERS]:
            if self.errorState:
                return
            record = self.ask(f"sec_record_{cik}", RECORD_URL.format(f"{cik:010d}"), lambda b: bool(b.get("name")))
            if record:
                # a person's filing address is usually their company's, so only a company's is reported as an address
                self.report(cik, record, asked, event.eventType == "COMPANY_NAME", event)

# End of sfp_sec_edgar class
