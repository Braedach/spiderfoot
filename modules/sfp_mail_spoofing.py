from __future__ import annotations

"""SpiderFoot plug-in module: whether a domain's email can be spoofed."""

# -------------------------------------------------------------------------------
# Name:        sfp_mail_spoofing
# Purpose:     Check the target domain's SPF, DMARC and DKIM records. The idea of
#              such a check comes from TeraByteCoder/spiderfoot-revival
#              (sfp_dnschecker); the code here is new.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

import dns.resolver

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.sflib import dns_retry
from spiderfoot.sflib.dns_override import scan_resolver
from spiderfoot.module_type import (
    Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed,
)

# DKIM keys are published under a name the sender chooses, so only common names can be tried. Finding none says nothing.
SELECTORS = ("default", "selector1", "selector2", "google", "k1", "k2", "s1", "s2", "mail", "dkim", "smtp", "mandrill",
             "zoho", "protonmail", "fm1", "mxvault")


def tags(record: str) -> dict:
    """The tags of a DMARC or DKIM record ("v=DMARC1; p=none" is {"v": "DMARC1", "p": "none"})."""
    pairs = (part.split("=", 1) for part in record.split(";") if "=" in part)
    return {k.strip().lower(): v.strip() for k, v in pairs}


def spf_problem(records: list[str]) -> str:
    """What is wrong with the SPF records of a domain; empty if nothing is."""
    if not records:
        return "no SPF record, so any server can send mail that claims to come from it"
    if len(records) > 1:
        return f"{len(records)} SPF records; receivers treat that as an error and apply none of them"
    terms = records[0].lower().split()
    if any(t in ("+all", "all") for t in terms):
        return "the SPF record allows every server to send for it (+all)"
    if "?all" in terms:
        return "the SPF record is neutral about other servers (?all), which stops nobody"
    if not any(t.endswith("all") and len(t) <= 4 for t in terms) and not any(t.startswith("redirect=") for t in terms):
        return "the SPF record does not say what to do with other servers (no \"all\")"
    return ""


def dmarc_problem(records: list[str]) -> str:
    """What is wrong with the DMARC records of a domain; empty if nothing is."""
    if not records:
        return "no DMARC record, so receivers are not told to refuse mail that fails SPF and DKIM"
    if len(records) > 1:
        return f"{len(records)} DMARC records; receivers apply none of them"
    found = tags(records[0])
    policy = found.get("p", "").lower()
    if policy == "none":
        return "the DMARC policy is p=none: spoofed mail is reported but still delivered"
    if policy not in ("quarantine", "reject"):
        return "the DMARC record has no valid policy (p=)"
    if re.fullmatch(r"\d+", found.get("pct", "")) and int(found["pct"]) < 100:
        return f"the DMARC policy {policy} is applied to only {found['pct']}% of failing mail"
    return ""


class sfp_mail_spoofing(SpiderFootAsyncPlugin):
    """Check whether mail that claims to come from the target's domain would be refused."""

    module_type = ModuleType(
        category=Category.DNS,
        contacts={Contact.DNS},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "Email spoofing protection (SPF, DMARC, DKIM)",
        'summary': "Check the target domain's SPF, DMARC and DKIM records and report what lets mail be spoofed.",
    }

    opts = {
        'dkim': True,
    }

    optdescs = {
        'dkim': "Look for DKIM keys under common selector names.",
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
        return ["DOMAIN_NAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["VULNERABILITY_GENERAL", "DNS_TEXT", "RAW_DNS_RECORDS"]

    def txt(self, name: str) -> list[str] | None:
        """The TXT records at a name ([] if there are none), or None if DNS did not answer."""
        try:
            answer = dns_retry.ask(name, lambda: scan_resolver(timeout=30).resolve(name, "TXT"))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except Exception as e:
            gap = f"The TXT records of {name} could not be looked up ({type(e).__name__}), so they were not judged."
            self.error(gap)
            self.noteGap(name, gap)
            return None
        return [b"".join(record.strings).decode("utf-8", "replace") for record in answer]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Judge the records of one domain, once per scan."""
        domain = event.data.strip().lower().rstrip(".")
        if self.errorState or not domain or domain in self.results:
            return
        self.results[domain] = True
        name = self.__class__.__name__
        problems = []

        root = self.txt(domain)
        spf = None if root is None else [r for r in root if r.lower() == "v=spf1" or r.lower().startswith("v=spf1 ")]
        if spf is not None and spf_problem(spf):
            problems.append(spf_problem(spf))

        records = self.txt(f"_dmarc.{domain}")
        dmarc = None if records is None else [r for r in records if tags(r).get("v", "").upper() == "DMARC1"]
        if dmarc is not None:
            for record in dmarc:
                self.notifyListeners(SpiderFootEvent("DNS_TEXT", f"_dmarc.{domain}: {record}", name, event))
            if dmarc_problem(dmarc):
                problems.append(dmarc_problem(dmarc))

        dkim = []
        if self.opts.get("dkim"):
            for selector in SELECTORS:
                if self.checkForStop():
                    return
                records = self.txt(f"{selector}._domainkey.{domain}")
                if records is None:
                    break
                if any(tags(r).get("p") for r in records):
                    dkim.append(selector)

        if spf is None and dmarc is None:
            return
        summary = [f"Email records of {domain}",
                   f" - SPF: {'not checked' if spf is None else ' | '.join(spf) or 'none'}",
                   f" - DMARC: {'not checked' if dmarc is None else ' | '.join(dmarc) or 'none'}"]
        if self.opts.get("dkim"):
            summary.append(f" - DKIM keys under common selector names: {', '.join(dkim) or 'none found'}")
        self.notifyListeners(SpiderFootEvent("RAW_DNS_RECORDS", "\n".join(summary), name, event))
        for problem in problems:
            self.notifyListeners(SpiderFootEvent("VULNERABILITY_GENERAL",
                                                 f"Email spoofing [{domain}]: {problem}", name, event))

# End of sfp_mail_spoofing class
