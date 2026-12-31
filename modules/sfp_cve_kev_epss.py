from __future__ import annotations

"""SpiderFoot plug-in module: which CVEs found are being exploited."""

# -------------------------------------------------------------------------------
# Name:        sfp_cve_kev_epss
# Purpose:     For each CVE a scan finds, say whether CISA records it as exploited
#              (Known Exploited Vulnerabilities, CC0) and how likely FIRST's EPSS
#              model thinks exploitation is in the next 30 days. The idea of an
#              EPSS module comes from cbxss/spiderfoot; the code here is new.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import kept_list
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
EPSS_PAGE = "https://www.first.org/epss/"
EPSS_BATCH = 50

_CVE = re.compile(r"CVE-\d{4}-\d{4,19}", re.IGNORECASE)


def parse_kev(content: str) -> set[str]:
    """One line for each CVE in the catalogue (CVE, date added, ransomware use). Empty if this is not the catalogue."""
    try:
        entries = json.loads(content or "").get("vulnerabilities")
    except (ValueError, AttributeError):
        return set()
    lines = set()
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and _CVE.fullmatch(str(entry.get("cveID") or "")):
            lines.add("\t".join((entry["cveID"].upper(), str(entry.get("dateAdded") or ""),
                                 str(entry.get("knownRansomwareCampaignUse") or ""))))
    return lines


class sfp_cve_kev_epss(SpiderFootAsyncPlugin):
    """Say which of the CVEs found are being exploited, and how likely that is for the others."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('CISA KEV and FIRST EPSS', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "CVE exploitation (CISA KEV and EPSS)",
        'summary': "For each CVE a scan finds, say whether it is known to be exploited and how likely exploitation is.",
        'dataSource': {
            'website': KEV_PAGE,
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': ["https://github.com/cisagov/kev-data", "https://www.first.org/epss/api"],
            'favIcon': "https://www.cisa.gov/favicon.ico",
            'logo': "https://www.first.org/favicon.ico",
            'description': "CISA's Known Exploited Vulnerabilities catalogue lists flaws attackers have used. FIRST's "
            "Exploit Prediction Scoring System (EPSS) estimates the chance that a flaw is exploited in the next 30 "
            "days. The catalogue is downloaded and compared here; CVE numbers, and nothing about the target, are sent "
            "to FIRST for the EPSS scores. EPSS data from FIRST (first.org/epss).",
        },
    }

    opts = {
        'epss': True,
        'epss_threshold': 50,
        'cacheperiod': 24,
    }

    optdescs = {
        'epss': "Ask FIRST for the EPSS score of each CVE found.",
        'epss_threshold': "A CVE with at least this EPSS chance (percent) is reported as a finding, like a known "
                          "exploited one.",
        'cacheperiod': "Hours to keep the downloaded catalogue and the scores before fetching them again.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module. The catalogue is fetched when there is first a CVE to check."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self._kev: dict | None = None
        self._kev_read = False
        self._epss_failed = False

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM",
                "VULNERABILITY_CVE_LOW", "VULNERABILITY_GENERAL"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["VULNERABILITY_GENERAL", "RAW_RIR_DATA"]

    def kev(self) -> dict | None:
        """CVE to (date added, ransomware use), or None if the catalogue could not be read."""
        if not self._kev_read:
            self._kev_read = True
            lines = kept_list.load(self, "cisa_kev_cves", "CISA's catalogue of exploited flaws",
                                   [KEV_URL, KEV_MIRROR_URL], self.opts["cacheperiod"], 500, parse=parse_kev)
            if lines:
                self._kev = {f[0]: (f[1], f[2]) for f in (line.split("\t") for line in lines) if len(f) == 3}
        return self._kev

    def epss(self, cves: list[str]) -> dict:
        """CVE to (chance, percentile), from the kept answers or FIRST. A CVE with no score is left out."""
        scores, ask = {}, []
        hours = max(1, int(float(self.opts.get("cacheperiod") or 24)))
        for cve in cves:
            saved = self.sf.cacheGet(f"epss_{cve}", hours)
            if not saved:
                ask.append(cve)
            elif saved != "none":
                chance, percentile = saved.split()
                scores[cve] = (float(chance), float(percentile))
        for start in range(0, len(ask), EPSS_BATCH):
            batch = ask[start:start + EPSS_BATCH]
            res = self.fetch_url(EPSS_URL + ",".join(batch), timeout=max(30, self.opts.get('_fetchtimeout', 15)),
                                 useragent=self.opts.get('_useragent', 'SpiderFoot')) or {}
            rows = None
            if str(res.get("code")) == "200":
                try:
                    rows = json_object(res.get("content") or "").get("data")
                except ValueError:
                    rows = None
            if not isinstance(rows, list):
                gap = (f"FIRST's EPSS scores could not be read (HTTP {res.get('code') or 'no answer'}), so some CVEs "
                       "have no exploitation likelihood.")
                if not self._epss_failed:
                    self.error(gap)
                self._epss_failed = True
                self.noteGap("epss", gap)
                continue
            found = {}
            for row in rows:
                try:
                    found[str(row["cve"]).upper()] = (float(row["epss"]), float(row["percentile"]))
                except (KeyError, TypeError, ValueError):
                    continue
            for cve in batch:
                self.sf.cachePut(f"epss_{cve}", "{} {}".format(*found[cve]) if cve in found else "none")
            scores.update(found)
        return scores

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report on each CVE named in a finding, once per scan."""
        if self.errorState or event.module == self.__class__.__name__:
            return
        cves = [c for c in dict.fromkeys(m.upper() for m in _CVE.findall(event.data)) if c not in self.results]
        if not cves:
            return
        for cve in cves:
            self.results[cve] = True

        kev = self.kev()
        scores = self.epss(cves) if self.opts.get("epss") else {}
        threshold = float(self.opts.get("epss_threshold") or 0) / 100

        for cve in cves:
            listed = kev.get(cve) if kev else None
            score = scores.get(cve)
            if not listed and not score:
                continue
            lines = []
            if listed:
                added, ransomware = listed
                lines.append(f"{cve}: known to be exploited (CISA KEV{', added ' + added if added else ''})")
                if ransomware.lower() == "known":
                    lines.append(" - Used in ransomware campaigns")
            else:
                lines.append(f"{cve}: not in CISA's list of exploited flaws" if kev is not None
                             else f"{cve}: CISA's list of exploited flaws could not be read")
            if score:
                lines.append(f" - EPSS: {score[0] * 100:.1f}% chance of exploitation in the next 30 days "
                             f"(higher than {score[1] * 100:.0f}% of scored CVEs)")
            lines.append(f"<SFURL>{KEV_PAGE if listed else EPSS_PAGE}</SFURL>")
            likely = bool(score) and threshold > 0 and score[0] >= threshold
            kind = "VULNERABILITY_GENERAL" if listed or likely else "RAW_RIR_DATA"
            self.notifyListeners(SpiderFootEvent(kind, "\n".join(lines), self.__class__.__name__, event))

# End of sfp_cve_kev_epss class
