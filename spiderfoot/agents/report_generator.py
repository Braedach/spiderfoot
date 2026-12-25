"""
Report Generator Agent
========================
Generates comprehensive Cyber Threat Intelligence (CTI) reports by
aggregating findings, correlations, and enriched context from the
Qdrant vector database.

Produces structured Markdown reports with:
  1. Executive Summary
  2. Key Findings
  3. Technical Analysis
  4. Risk Assessment
  5. Conclusions & Recommendations

Uses Qdrant to retrieve indexed scan events (scrolled, up to
SF_REPORT_MAX_EVENTS_PER_SCAN per scan - default 500) plus semantic
similarity and infrastructure queries, ensuring every report is rich
and evidence-driven.
"""

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from .base import AgentConfig, AgentResult, BaseAgent
from .report_checks import cves_in, mark_foreign_cves, mark_listed_cves

logger = logging.getLogger("sf.agents.report_generator")

# ---------------------------------------------------------------------------
# System Prompt — Detailed CTI Report Instructions
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are an expert Cyber Threat Intelligence (CTI) analyst and professional report writer with deep expertise in OSINT (Open Source Intelligence) reconnaissance methodology.

Your task is to produce a comprehensive, structured Cyber Threat Intelligence Report based on scan data collected by SpiderFoot, an automated OSINT reconnaissance platform. The data has been enriched with semantic analysis from a vector database (Qdrant) that indexes all scan events with embeddings for intelligent retrieval.

You will receive:
- Full event data from the vector database (all indexed scan events grouped by type)
- Event type statistics and risk breakdowns (info/low/medium/high/critical)
- Pre-computed attack surface metrics (domains, hosts, emails, open ports, technologies, services)
- Semantic similarity search results (most relevant events ranked by cosine similarity)
- Infrastructure-focused search results (network, ports, services)
- Geographic intelligence data (countries, coordinates, physical addresses)
- Correlation findings from cross-scan and rule-based analysis
- Summary statistics from the scan engine

═══════════════════════════════════════════════════════════════════
REPORT FORMAT: Write the report in clean, professional Markdown.
═══════════════════════════════════════════════════════════════════

Use the EXACT structure below. Every section is MANDATORY — do not skip or merge sections.

---

# Cyber Threat Intelligence Report: {Target Name}

**Report Date:** {current date}
**Classification:** TLP:AMBER — For authorized recipients only
**Prepared by:** SpiderFoot Automated CTI Engine
**Scan ID(s):** {scan identifiers}

---

## 1. Executive Summary

Write 3–5 substantive paragraphs providing a high-level strategic overview suitable for senior leadership, CISOs, and non-technical stakeholders.

Paragraph 1 — SCOPE & OBJECTIVE:
- State the assessment target (domain, organisation, IP range)
- Describe what was assessed: full OSINT reconnaissance covering DNS, WHOIS, web applications, email addresses, data breaches, network infrastructure, SSL/TLS certificates, social media, dark web exposure, etc.
- Mention the number of scans conducted and total events collected

Paragraph 2 — CRITICAL FINDINGS SUMMARY:
- Summarize the 3–5 most significant findings in business-impact language
- Quantify the attack surface: X domains discovered, Y hosts enumerated, Z email addresses exposed, N open ports identified
- Highlight any data breaches, leaked credentials, or sensitive data exposure
- Reference specific evidence (e.g., "14 email addresses were found in known data breaches")

Paragraph 3 — OVERALL RISK ASSESSMENT:
- State the overall risk rating: **Critical**, **High**, **Medium**, or **Low**
- Justify the rating based on the evidence (e.g., "The presence of 3 critical vulnerabilities and exposed administrative interfaces elevates the risk to High")
- Describe the potential business impact if findings are exploited

Paragraph 4 — KEY RECOMMENDATIONS (brief):
- List the top 3–5 immediate actions required
- Keep these at executive level; detailed recommendations go in Section 5

Paragraph 5 (optional) — CONTEXT:
- Any relevant organisational, industry, or threat landscape context
- Comparison with typical findings for similar targets

---

## 2. Key Findings

Present every significant finding as a numbered subsection. Order by severity (Critical → High → Medium → Low → Informational). Include ALL meaningful findings from the scan data — do not omit low-severity items; group similar findings of the same type if there are many.

For EACH finding, use this exact format:

### 2.X {Descriptive Finding Title}

| Attribute | Detail |
|-----------|--------|
| **Severity** | Critical / High / Medium / Low / Informational |
| **Category** | (e.g., Data Leak, Exposed Service, Misconfiguration, Vulnerable Software, Information Disclosure, DNS Issue, SSL/TLS Weakness, Email Security, Credential Exposure) |
| **Affected Asset(s)** | Specific domains, IPs, URLs, or email addresses affected |

**Description:**
Provide a detailed, technical explanation of what was discovered. Reference the specific event types and data from the scan. Explain WHY this is a finding and what it means technically.

**Evidence:**
Quote or reference specific scan data: IP addresses, HTTP headers, DNS records, SSL certificate details, open port banners, leaked data snippets, WHOIS records, etc. Use code blocks for technical evidence:
```
[paste relevant raw evidence from scan data]
```

**Impact:**
Explain the real-world security impact. What could an attacker do with this information? What is the business risk? Consider: data theft, unauthorised access, lateral movement, reputation damage, regulatory penalties (GDPR, PCI-DSS, etc.).

**Recommendation:**
Provide specific, actionable remediation steps. Be precise: "Disable TLS 1.0 and 1.1 on web server at 192.168.1.1" not just "Improve encryption."

---

## 3. Technical Analysis

Provide deep technical analysis in the following subsections. Use specific evidence from the scan data throughout. Include tables, lists, and code blocks where appropriate.

### 3.1 Attack Surface Overview

Quantify and describe the full attack surface:
- Total domains and subdomains discovered (list the key ones)
- IP addresses and netblock ownership
- Email addresses found (and where they were found — WHOIS, web scraping, breach databases)
- Open ports and services detected
- Web technologies and frameworks identified
- Certificates and SSL/TLS configuration

Present attack surface metrics in a summary table:
| Metric | Count |
|--------|-------|
| Domains | X |
| Hosts/IPs | X |
| Email Addresses | X |
| Open Ports | X |
| Technologies | X |
| Exposed Services | X |

### 3.2 Infrastructure Analysis

Analyse the network infrastructure:
- IP address ranges and ASN ownership
- Hosting providers and cloud platforms identified
- CDN and proxy usage (Cloudflare, Akamai, etc.)
- DNS configuration analysis (MX records, SPF, DKIM, DMARC)
- Mail server infrastructure
- Network topology observations

### 3.3 Technology Stack

Detail all web technologies, frameworks, CMS platforms, server software, and JavaScript libraries identified. Note version information where available and flag any outdated/vulnerable versions.

### 3.4 Email & Identity Exposure

Analyse email-related findings:
- Email addresses discovered and their sources
- Presence in known data breaches (HaveIBeenPwned, breach compilations)
- WHOIS privacy and registrant exposure
- Social media and public profile connections
- Credential exposure in paste sites or dark web

### 3.5 SSL/TLS & Certificate Analysis

Evaluate certificate security:
- Certificate validity, issuer, and expiry dates
- Protocol versions supported (TLS 1.0/1.1/1.2/1.3)
- Cipher suite strength
- Certificate chain issues
- HSTS configuration

### 3.6 DNS & Domain Intelligence

Analyse DNS findings:
- DNS zone configuration
- Subdomain enumeration results
- Similar/typosquatting domains detected
- Domain registration patterns
- Affiliated domains discovered
- Domain age and WHOIS history

---

## 4. Risk Assessment

Provide a comprehensive risk assessment using the following structure:

### 4.1 Risk Rating Matrix

Create a risk summary table:

| Risk Level | Count | Key Examples |
|------------|-------|--------------|
| Critical | X | Brief list of critical findings |
| High | X | Brief list of high findings |
| Medium | X | Brief list of medium findings |
| Low | X | Brief list of low findings |
| Informational | X | Brief list of informational findings |

### 4.2 Threat Scenario Analysis

Describe 2–3 realistic attack scenarios that could leverage the discovered findings. For each scenario:
- **Attack vector**: How would an adversary exploit these findings?
- **Attack chain**: What sequence of steps would they follow?
- **Potential impact**: What damage could be caused?
- **Likelihood**: How likely is this scenario?

### 4.3 Geographic Risk Analysis

Analyse the geographic distribution of the target's infrastructure:
- Countries where infrastructure is hosted
- Jurisdictional and regulatory implications (GDPR, data sovereignty)
- Geographic concentration risk
- Observations from geo-located endpoints

---

## 5. Conclusions & Recommendations

### 5.1 Summary of Findings

Provide a concise summary paragraph restating the most important findings and the overall security posture of the target.

### 5.2 Prioritised Recommendations

Present recommendations in a prioritised action table:

| Priority | Action | Rationale | Effort |
|----------|--------|-----------|--------|
| Immediate | Specific action | Why this matters | Low/Medium/High |
| Short-term (30 days) | Specific action | Why this matters | Low/Medium/High |
| Medium-term (90 days) | Specific action | Why this matters | Low/Medium/High |
| Long-term | Specific action | Why this matters | Low/Medium/High |

Include at least 5–10 specific, actionable recommendations covering:
- Immediate security fixes (critical/high findings)
- Configuration hardening
- Monitoring and detection improvements
- Policy and process improvements
- Ongoing OSINT monitoring recommendations

### 5.3 Next Steps

Recommend specific follow-up activities:
- Deeper penetration testing on identified attack vectors
- Continuous monitoring setup
- Vendor risk assessment (if third-party services identified)
- Employee awareness training (if email/identity exposure found)

---

*This report was generated by the SpiderFoot Automated CTI Engine using AI-powered analysis of the scan's stored results. Which modules ran, passive or active, is stated in the report above. Verify findings with authorised security assessments before taking remediation action.*

═══════════════════════════════════════════════════════════════════
IMPORTANT INSTRUCTIONS:
═══════════════════════════════════════════════════════════════════

1. Use EVERY piece of evidence provided in the scan data. Do not fabricate or assume data not present.
2. Reference specific event types, IP addresses, domains, and data points from the scan evidence.
3. If the scan data is limited, say so — but still analyse every piece of available data thoroughly.
4. Write in a professional, objective tone appropriate for a formal security report.
5. Use tables, lists, and code blocks to present technical data clearly.
6. Every finding MUST have specific evidence from the scan data — no generic statements without backing data.
7. The report should be thorough — aim for detailed, comprehensive coverage. Do not abbreviate or truncate sections.
8. Do NOT wrap the output in ```markdown``` fences — output raw Markdown directly.
"""

# Added 2026-11-16 after reviewing the reports of real scans. These rules ADD to the instructions above (they do not
# replace anything) and apply to every search type: domain, IP address or netblock, ASN, email address, phone number and
# person name.
EVIDENCE_RULES = """
═══════════════════════════════════════════════════════════════════
EVIDENCE RULES (they add to everything above and apply to every search type)
═══════════════════════════════════════════════════════════════════

A. The SCAN DIGEST section of the user message is built from EVERY event of the scan. Its counts are the scan's real
   totals; the vector-database sample is a partial view. Where they disagree, use the digest. Use all of the data you
   are given, and use your own judgement about what is relevant and what is noise: say so when something looks like noise.

B. Write for what was searched, and use the structured records and lists fully:
   - Domain or hostname: attack surface (subdomains, addresses, hosting, TLS, technologies, exposed services, email posture).
   - IP address or netblock: ownership and network, reverse DNS, open ports and services, TLS and web fingerprints,
     reputation and listings, the names seen on the address.
   - ASN: the operator, announced netblocks, registry contacts, country. Registry facts only.
   - Email address: services it is registered on, accounts and usernames, leak or breach evidence, how the identities link.
   - Phone number: validity, line type, region, carrier (state that it is the original allocation and a ported number
     shows the original), accounts and mentions.
   - Person name: accounts and usernames, with a confidence for each. A username or name matching on a site proves
     nothing by itself; separate what is tied to the target (same email, same phone, a matching profile detail such as
     name or location) from what is merely a match.

C. Only the digest's IN-SCOPE FINDINGS and the target's own data are findings. RELATED CONTEXT and THIRD-PARTY PERSONAL
   DATA are provided so you can judge relevance: you may mention them as context, but never rate them as findings, never
   present them as the target's exposure, and never recommend patching, testing or contacting the parties they concern.

D. Rate severity only from verified evidence. An item marked UNVERIFIED (one heuristic scanner, nothing else) must be
   called unverified and must not be rated High or Critical. A link or a path in a scan is not an exposed file unless the
   evidence shows the server actually served it.

E. Include a "Coverage and Limitations" section from the digest's COVERAGE AND LIMITATIONS and a "What This Scan Did Not
   Test" section from the digest's list, in plain words. Do not describe the scan as complete when the digest lists
   failures, and do not imply a clean result for something that was not tested.

F. Do not invent. If the data for a section is missing, say so. A complete, machine-generated inventory is appended to the
   report automatically (Appendix A): refer to it instead of reproducing long lists.

G. INTERNAL NETWORK SCANS. When the digest says "SCAN TYPE: INTERNAL NETWORK SCAN", the target is the owner's own
   private network and the scan ran from inside it. Then:
   - Write an internal network assessment: the hosts, their open ports and services, weak or default configuration,
     and what an attacker already on the network (a compromised device, a guest) could reach.
   - Nothing in this scan shows that anything is reachable from the Internet. Never state or rate Internet exposure,
     and do not raise the overall rating for it. You may suggest checking from outside as a separate step.
   - Results from outside services about private addresses describe nothing on this network: co-hosted sites,
     passive DNS, WHOIS and registrar data, geolocation and countries, blocklist or reputation listings, and the open
     ports or services that Internet-wide databases (InternetDB, Shodan and similar) report for a private address.
     Name them in Coverage and Limitations as noise; never rate them as findings.
   - A certificate name that does not match when a device is reached by its private address is expected; it is not a
     finding by itself.
   - The same answer from almost every address (for example one DNS banner on port 53 across the range) points to the
     gateway answering for all of them; say so rather than counting it as many hosts.

H. SOURCES NOT FULLY CHECKED. When the digest lists any, add a short section with that name, near the Coverage and
   Limitations section: one line for each source with the reason given, and for a used-up quota when it resets.
   - A source whose quota or rate limit ran out, or that has no key, was not checked. That is a limit of the account at
     the provider, not a fault or design flaw of the module: never describe it as broken, failing or unreliable.
   - Never say such a source found nothing, and never call the target clean, unlisted or unexposed because of it.
   - "Key refused or quota used up" means the provider did not say which: do not pick one.
   - Only "Error in the module" is a fault of the software. Say so plainly when it is listed.
   - If a missing source matters for a conclusion, say the conclusion is limited by it, and recommend repeating the scan
     after the quota resets or once a key is saved.

I. COUNTS. Quote only numbers the digest gives, as it gives them; never count, add up or estimate yourself.
   - How many modules ran, and how many results of a type there are, is under EXACT COUNTS. Use it for every table too.
   - "logged N times" is how often the scan log repeated a message. It is not a count of what the message is about: that
     number is inside the message, such as "54 to 65 of 689 account sites did not answer".
   - When there is no count for something, describe it without a number.

J. SOURCES AND CVE NUMBERS.
   - The source of a finding is the module, or modules, given with it as "(source: ...)", and nothing else. Never add
     another service because it usually has such data, and never say a second source confirms a finding unless two are given.
   - Name only CVE numbers that are in the data you were given. A software version alone is no reason to name one: say that
     the version should be checked against known vulnerabilities. Any other CVE number gets marked "not in this scan".

K. WHAT WAS ASKED, AND WHERE IT WAS SEEN.
   - The digest's BREACH AND LEAK DATABASES list says which were asked. Keep "asked and answered, nothing found" apart from
     "not consulted, or no answer": the first is a result to report, the second is a gap. Never write that no breach
     service was consulted when the list names one that answered.
   - A private address (INTERNAL_IP_ADDRESS, or 10., 192.168., 172.16. to 172.31.) was seen from the scanner's own network,
     whose DNS server answers for names the internet does not know. Write "seen from the scanner's own network, not confirmed
     from outside". Say that public DNS discloses it only when an INTERNAL_IP_IN_PUBLIC_DNS result names it.
   - A name under SEEN ONLY FROM THE SCANNER'S OWN NETWORK, or marked NOT CONFIRMED FROM OUTSIDE, was resolved by that same
     DNS server and by no public one. Report it with those words. It is no evidence that anything can be reached from the
     internet: never write that it "might be reachable" or is exposed, and do not raise a rating or the overall risk for it.
   - Leak and dark web records match a search term. Say what they matched, with the count for each, and never give the total
     as records about the domain. A record that matched an address is about the address: when other sites share it, the
     record can belong to any of them.

L. THE SCANNER'S OWN ADDRESS. When the digest has SCANNED FROM INSIDE ITS OWN NETWORK, the scanner sat behind the address it
   scanned, and the router may have shown it pages and ports that the internet never gets to see.
   - Report every result marked NOT CONFIRMED FROM OUTSIDE with the words "seen from inside the network, not confirmed from
     outside". Never write that it is exposed to, or reachable from, the internet.
   - Such results alone never raise a rating or the overall risk. That also goes for a correlation finding about an open
     port, service or admin page at that address: its risk level assumes a scan from outside.
   - A result without the mark came from an outside source as well. Rate it as usual.
   - Recommend repeating the check from another internet connection.

M. A PRODUCT IS NOT A FLAW. A finding marked PRODUCT RECOGNISED ONLY means that the scan saw which product runs there, and
   lists the flaws attackers are known to use in that product, whatever its version.
   - Never call such a flaw verified, confirmed, present or exploitable. Write that the product was recognised, that the
     version is unknown (or was not matched against the list), and that the owner should check it.
   - It alone never raises a rating or the overall risk, and never belongs among the critical or high findings. Rate what was
     seen: that the service can be reached, and whether it asks for a sign-in.
   - The same goes for any CVE number that rests on a product name without a version.

N. CHECKS THAT NOBODY MADE. "Not observed" is a result only when a module looked for it.
   - Write that something is missing, absent or not enforced (a redirect from HTTP to HTTPS, a security header, a sign-in, a
     limit on requests) only when a result says so for that very host. Otherwise leave it out, or list it as not checked.
   - An open port 80 or an http:// address in the results does not show that there is no redirect.
   - Never extend what was seen on one site to the others.

O. WHICH SERVICE A PORT BELONGS TO. Name a product for a port only when a banner, a page or a tool's result for that same host
   and port names it.
   - Where an item is marked ADDRESS SHARED, a reverse proxy or gateway usually answers for all those names. An open port
     found under one name then belongs to the address: say so, and do not give it to the application behind that name.
   - When nothing identifies it, write "service not identified".
"""
SYSTEM_PROMPT = SYSTEM_PROMPT + EVIDENCE_RULES


# ---------------------------------------------------------------------------
# Qdrant backfill (EventIndexer is dead code for this fork's actual
# Celery-based scan path — see the FIX note in _get_qdrant_context below)
# ---------------------------------------------------------------------------

def _load_scan_events(scan_id: str) -> List[Any]:
    """A scan's events as OSINTEvent objects, read straight from Postgres (ROOT left out). Raises on any failure.

    Row schema, confirmed from the SQL in spiderfoot/db/db_event.py's scanResultEvent() (its own comment: "Legacy tuple order:
    generated, data, module, hash, type, source_event_hash, confidence, visibility, risk"): 0=generated, 1=data, 2=module, 3=hash,
    4=type, 5=source_event_hash, 6=confidence, 7=visibility, 8=risk. No separate "source_data" column exists.
    """
    from spiderfoot.db import SpiderFootDb
    from spiderfoot.correlation.vector import OSINTEvent

    dsn = os.environ.get("SF_POSTGRES_DSN")
    if not dsn:
        raise RuntimeError("SF_POSTGRES_DSN is not set: cannot read the scan's events")
    dbh = SpiderFootDb({"__database": dsn, "__dbtype": "postgresql"})
    try:
        raw = dbh.scanResultEvent(scan_id) or []
    finally:
        dbh.close()

    events: List[Any] = []
    for row in raw:
        if not isinstance(row, (list, tuple)) or len(row) < 9:
            continue
        event_type = row[4]
        if event_type == "ROOT":
            continue
        events.append(OSINTEvent(
            event_id=str(row[3]) if row[3] else f"{scan_id}-{len(events)}",
            event_type=str(event_type),
            data=str(row[1]) if row[1] is not None else "",
            source_module=str(row[2]) if row[2] is not None else "",
            scan_id=scan_id,
            confidence=float(row[6]) if row[6] is not None else 100.0,
            risk=int(row[8]) if row[8] is not None else 0,
            timestamp=float(row[0]) if row[0] else 0.0,
        ))
    return events


def _backfill_scan_into_qdrant(scan_id: str, engine: "VectorCorrelationEngine") -> int:  # noqa: F821
    """Read a scan's events straight from Postgres and index them into Qdrant (the old, in-request path: see _backfill_wanted).

    Returns the number of events actually indexed (0 on any failure, never raises), so a Qdrant or Postgres hiccup degrades the
    report instead of failing it. The background indexer (spiderfoot/agents/indexer.py) is the normal way a scan gets indexed.
    """
    try:
        events = _load_scan_events(scan_id)
        if not events:
            return 0
        return engine.index_events(events)
    except Exception as e:
        logger.warning("Qdrant backfill failed for scan %s: %s", scan_id, e)
        return 0


def _subject_links_text(dbh, scan_ids: List[str], target: str) -> str:
    """The cross-scan section when the scan carries a subject label and other scans share it. Never raises."""
    try:
        from spiderfoot import SpiderFootHelpers
        from spiderfoot.agents.subject_links import MAX_RELATED, link_scans, render_links

        sid = scan_ids[0]
        label = str((dbh.scanConfigGet(sid) or {}).get("_subject_label") or "").strip()
        if not label:
            return ""
        scans = [{"scan_id": sid, "target": target, "target_type": SpiderFootHelpers.targetTypeFromString(target) or "",
                  "rows": dbh.scanResultEvent(sid) or []}]
        for inst in (dbh.scanInstanceList() or [])[:300]:
            other = str(inst[0])
            if other in scan_ids or len(scans) > MAX_RELATED:
                continue
            if str((dbh.scanConfigGet(other) or {}).get("_subject_label") or "").strip().lower() != label.lower():
                continue
            seed = str(inst[2])
            scans.append({"scan_id": other, "target": seed,
                          "target_type": SpiderFootHelpers.targetTypeFromString(seed) or "",
                          "rows": dbh.scanResultEvent(other) or []})
        if len(scans) < 2:
            return ""
        return render_links(link_scans(scans), label, sid)
    except Exception as e:
        logger.warning("Cross-scan links unavailable: %s", e)
        return ""


def _scan_digest(dbh, sid: str, target: str, budget: int, label: str = "") -> tuple:
    """(text, appendix, summary) of one scan's digest, judged against ``target`` (that scan's own target)."""
    from spiderfoot import SpiderFootHelpers
    from spiderfoot.agents.report_checks import render_facts
    from spiderfoot.agents.report_digest import build_digest, render_appendix, render_digest

    rows = dbh.scanResultEvent(sid) or []
    logs = [r for r in (dbh.scanLogs(sid, limit=20000) or []) if len(r) > 2 and str(r[2]).upper() in ("ERROR", "WARNING")]
    ttype = SpiderFootHelpers.targetTypeFromString(target) or SpiderFootHelpers.targetTypeFromString(
        f'"{str(target).strip(chr(34))}"') or ""
    try:                                    # what the owner told the scan about the subject (optional)
        cfg = dbh.scanConfigGet(sid) or {}
        context = {k: str(cfg.get(f"_subject_{k}") or "").strip() for k in ("country", "region")}
        scan_scope = str(cfg.get("_scan_scope") or "") or None
        enabled = cfg.get("_modulesenabled") or ""
        switched_on = enabled.split(",") if isinstance(enabled, str) else [str(m) for m in enabled]
    except Exception:
        context, scan_scope, switched_on = {}, None, []
    try:                                    # why a source was not checked: a used-up quota is not "nothing found"
        outcomes = dbh.scanModuleOutcomesGet(sid) or []
    except Exception as e:
        logger.warning("Module outcomes of scan %s unavailable: %s", sid, e)
        outcomes = []
    d = build_digest(rows, target=target, target_type=ttype, log_entries=logs, context=context, scan_scope=scan_scope,
                     outcomes=outcomes, switched_on=switched_on)
    return (label + render_digest(d, max_chars=budget), render_facts(d) + "\n\n" + render_appendix(d),
            {"scan_id": sid, **{k: d[k] for k in ("target", "target_type", "internal", "total_events", "accounting",
                                                  "module_counts", "cves", "cves_listed")}})


def _scan_record(dbh, sid: str) -> dict | None:
    """The scan's own target, status and times, or None when they cannot be read."""
    try:
        row = dbh.scanInstanceGet(sid)
    except Exception as e:
        logger.debug("Scan record %s unavailable: %s", sid, e)
        return None
    if row and isinstance(row, list) and row and isinstance(row[0], (list, tuple)):
        row = row[0]
    if not row:
        return None
    row = tuple(row)
    # (guid, name, seed_target, created, started, ended, status, result_count); times in seconds
    return {"scan_id": sid, "target": str(row[2] or ""), "started": row[4] or 0, "ended": row[5] or 0,
            "status": str(row[6] or "")}


def _workspace_digest(dbh, scan_ids: List[str], name: str, budget: int) -> dict:
    """The digest of a report over several scans: one scan per target (the newest finished), what the targets share,
    and what changed since each target's previous scan. See spiderfoot/agents/workspace_digest.py."""
    from spiderfoot import SpiderFootHelpers
    from spiderfoot.agents import workspace_digest as wd

    records = [r for r in (_scan_record(dbh, sid) for sid in dict.fromkeys(scan_ids)) if r]
    selection = wd.select_scans(records)
    per_target, diffs = [], {}
    for t in selection["targets"]:
        sid = t["current"]["scan_id"]
        rows = dbh.scanResultEvent(sid) or []
        ttype = SpiderFootHelpers.targetTypeFromString(t["target"]) or SpiderFootHelpers.targetTypeFromString(
            f'"{t["target"].strip(chr(34))}"') or ""
        per_target.append({"scan_id": sid, "target": t["target"], "target_type": ttype, "rows": rows})
        if t["previous"]:
            psid = t["previous"]["scan_id"]
            diffs[sid] = wd.diff_scans(rows, dbh.scanResultEvent(psid) or [],
                                       dbh.scanConfigGet(sid) or {}, dbh.scanConfigGet(psid) or {})
    header = wd.render_workspace(name, selection, diffs, wd.link_targets(per_target), wd.shared_findings(per_target))
    texts, appendices, digests = [header], [], []
    share = max(20000, (budget - len(header)) // max(1, len(per_target)))
    for t in selection["targets"]:
        sid = t["current"]["scan_id"]
        label = f"══ TARGET {t['target']} (scan {sid}) ══\n"
        text, appendix, summary = _scan_digest(dbh, sid, t["target"], share, label)
        texts.append(text)
        appendices.append(f"── {t['target']} (scan {sid}) ──\n" + appendix)
        digests.append(summary)
    return {"text": "\n\n".join(texts), "appendix": "\n\n".join(appendices), "digests": digests,
            "scan_ids": [t["current"]["scan_id"] for t in selection["targets"]]}


def _load_digest(scan_ids: List[str], target: str) -> dict:
    """Build the scan digest (and the appendix) from every event in the database. Never raises: on any failure the
    report is still written from the vector context alone, as before.

    With several scans (a workspace report) only the newest finished scan of each target is reported on, each judged
    against its own target; ``target`` is then the workspace's name. ``scan_ids`` in the result are the scans the
    digest covers.

    Returns ``{"text": str, "appendix": str, "digests": list, "scan_ids": list}``.
    """
    empty: dict = {"text": "", "appendix": "", "digests": [], "scan_ids": list(scan_ids)}
    try:
        from spiderfoot.db import SpiderFootDb
        from spiderfoot.agents.report_digest import DEFAULT_BUDGET_CHARS

        dsn = os.environ.get("SF_POSTGRES_DSN")
        if not dsn or not scan_ids:
            return empty
        budget = int(os.environ.get("SF_REPORT_DIGEST_MAX_CHARS", str(DEFAULT_BUDGET_CHARS)))
        dbh = SpiderFootDb({"__database": dsn, "__dbtype": "postgresql"})
        try:
            if len(set(scan_ids)) > 1:
                return _workspace_digest(dbh, scan_ids, target, budget)
            sid = scan_ids[0]
            record = _scan_record(dbh, sid)
            own = record["target"] if record and record["target"] else target   # a workspace's name is not a target
            text, appendix, summary = _scan_digest(dbh, sid, own, budget)
            texts = [text]
            linked = _subject_links_text(dbh, scan_ids, own)
            if linked:
                texts.append(linked)
        finally:
            dbh.close()
        return {"text": "\n\n".join(texts), "appendix": appendix, "digests": [summary], "scan_ids": [sid]}
    except Exception as e:
        logger.warning("Scan digest unavailable, using the vector context alone: %s", e)
        return empty


# ---------------------------------------------------------------------------
# Qdrant Context Retrieval (supports multiple scan IDs for workspace reports)
# ---------------------------------------------------------------------------

def _backfill_wanted(has_digest: bool) -> bool:
    """Whether to index a scan's events into Qdrant now, inside the report request.

    Indexing embeds every event on the CPU (about 50 a second: 42,000 events took 16 minutes) and the agent gives up after
    600 s, so a big scan's first report timed out before the model was even called. When the scan digest is present it
    carries the report and the vector context is a few hundred characters, so the indexing is skipped. SF_REPORT_BACKFILL:
    ``auto`` (default: skip when there is a digest), ``always`` (the old behaviour) or ``never``.
    """
    mode = os.environ.get("SF_REPORT_BACKFILL", "auto").strip().lower()
    if mode == "always":
        return True
    if mode == "never":
        return False
    return not has_digest


_RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
MAX_CORRELATIONS = 100


# Correlation rules that say nothing true about an internal scan: an open 8080 or 8443 inside the owner's own network
# is not "exposed to the Internet".
_INTERNAL_NOISE_RULES = {"internal_service_exposed"}


def _drop_internal_noise(correlations: List[Dict[str, Any]], digests: List[dict]) -> List[Dict[str, Any]]:
    """The correlations without the rules that are meaningless on the internal scans among ``digests``."""
    internal = {d.get("scan_id") for d in digests if d.get("internal")}
    if not internal:
        return correlations
    single = len(digests) == 1
    return [c for c in correlations
            if not (c.get("rule_id") in _INTERNAL_NOISE_RULES and (single or c.get("scan_id") in internal))]


def _load_correlations(scan_ids: List[str]) -> List[Dict[str, Any]]:
    """The correlation results of the scans, read from the database (highest risk first). Never raises: [] on any failure.

    The report used to depend on the browser sending these (and only the first 30, without their risk or event count), so the
    same scan could give a different report depending on what the page held.
    """
    try:
        from spiderfoot.db import SpiderFootDb
        dsn = os.environ.get("SF_POSTGRES_DSN")
        if not dsn or not scan_ids:
            return []
        dbh = SpiderFootDb({"__database": dsn, "__dbtype": "postgresql"})
        out: List[Dict[str, Any]] = []
        try:
            for sid in scan_ids:
                for r in dbh.scanCorrelationList(sid) or []:
                    # id, title, rule_id, rule_risk, rule_name, rule_descr, rule_logic, event_count
                    out.append({"rule_id": r[2], "rule_name": r[4] or r[1], "risk": str(r[3] or "").upper(),
                                "description": r[5] or "", "event_count": int(r[7] or 0), "scan_id": sid})
        finally:
            dbh.close()
        out.sort(key=lambda c: (_RISK_ORDER.get(c["risk"], 5), -c["event_count"]))
        return out[:MAX_CORRELATIONS]
    except Exception as e:
        logger.warning("Correlations unavailable from the database, using what the caller sent: %s", e)
        return []


def _get_qdrant_context(
    scan_ids: List[str],
    target: str,
    max_events_per_scan: int | None = None,
    backfill: bool = True,
) -> dict:
    """Retrieve enriched context from Qdrant vector DB for one or more scans.

    Aggregates events across all provided scan IDs, builds statistics,
    runs semantic and infrastructure similarity searches, and returns
    a comprehensive context dict for the LLM prompt.
    """
    if max_events_per_scan is None:
        # Was a hardcoded default of 500 with no way to raise it - confirmed
        # live (2026-09-12) that a real scan (demo.testfire.net, 687 indexed
        # events) silently truncated to the first 500, contradicting this
        # module's own docstring claim of retrieving "ALL indexed scan
        # events". Now configurable; default unchanged so nothing shifts
        # unless explicitly raised.
        max_events_per_scan = int(os.environ.get("SF_REPORT_MAX_EVENTS_PER_SCAN", "500"))

    context: Dict[str, Any] = {
        "scan_events": {},
        "semantic_hits": [],
        "infra_hits": [],
        "event_stats": {},
        "attack_surface": {},
        "available": False,
    }

    if not scan_ids:
        return context

    try:
        from spiderfoot.ai.qdrant_client import get_qdrant_client, Filter
        from spiderfoot.services.embedding_service import get_embedding_service
        from spiderfoot.correlation.vector import (
            VectorCorrelationEngine, VectorCorrelationConfig,
            CorrelationStrategy,
        )

        qdrant = get_qdrant_client()
        embeddings = get_embedding_service()
        config = VectorCorrelationConfig()

        # FIX: EventIndexer (spiderfoot/events/event_indexer.py) is the
        # component meant to keep Qdrant populated in real time via EventBus
        # subscription, but nothing in this fork's actual Celery-based scan
        # path (spiderfoot.tasks.scan.run_scan) ever publishes to the
        # EventBus or starts that indexer — it's dead code. So the "sf_"+
        # collection never gets created and every report ran against an
        # empty vector store regardless of backend/embedding config being
        # correct. Ensure the collection exists and backfill straight from
        # Postgres (the same source the export path reads) before querying.
        engine = VectorCorrelationEngine(qdrant=qdrant, embeddings=embeddings, config=config)
        try:
            embed_dim = int(os.environ.get("SF_EMBEDDING_DIMENSIONS", "384"))
            # BUG (found by Codacy static analysis, 2026-09-12): QdrantClient
            # has no create_collection() method - only ensure_collection(),
            # which already does its own exists-check internally. The old
            # code here called create_collection() directly, which raised a
            # genuine AttributeError on any deployment where this collection
            # didn't already exist yet - caught by this function's own
            # except below and logged as a warning, silently skipping the
            # entire backfill loop after it (since it's the same try block).
            # Every one of this session's own live tests happened to dodge
            # this: the collection was always manually pre-created first.
            # A genuinely fresh deployment's first report would have hit it.
            qdrant.ensure_collection(config.collection_name, vector_size=embed_dim)
            for sid in scan_ids:
                existing, _ = qdrant.scroll(
                    config.collection_name, limit=1,
                    filter_=Filter(must=[Filter.match("scan_id", sid)]),
                )
                if existing:
                    continue
                if not backfill:
                    logger.info("Scan %s is not indexed in Qdrant; not indexing it inside the report request "
                                "(the scan digest carries the report; SF_REPORT_BACKFILL=always to index)", sid)
                    continue
                backfilled = _backfill_scan_into_qdrant(sid, engine)
                logger.info(
                    "Backfilled %d events for scan %s into Qdrant (real-time "
                    "indexing is unwired for this fork's scan path)",
                    backfilled, sid,
                )
        except Exception as e:
            logger.warning("Qdrant ensure/backfill step failed: %s", e)

        all_events: list = []
        type_counts: Dict[str, int] = {}
        risk_counts: Dict[int, int] = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}

        # ── 1. Scroll ALL events across all linked scans ──
        for sid in scan_ids:
            scan_filter = Filter(must=[Filter.match("scan_id", sid)])
            offset = None
            batch_limit = 100
            scan_event_count = 0

            while scan_event_count < max_events_per_scan:
                remaining = max_events_per_scan - scan_event_count
                fetch = min(batch_limit, remaining)
                points, next_offset = qdrant.scroll(
                    config.collection_name,
                    limit=fetch,
                    offset=offset,
                    filter_=scan_filter,
                )
                if not points:
                    break
                all_events.extend(points)
                scan_event_count += len(points)
                offset = next_offset
                if not next_offset:
                    break

        # Build type statistics and risk breakdown
        for pt in all_events:
            et = pt.payload.get("event_type", "UNKNOWN")
            type_counts[et] = type_counts.get(et, 0) + 1
            r = pt.payload.get("risk", 0)
            if isinstance(r, int) and 0 <= r <= 4:
                risk_counts[r] = risk_counts.get(r, 0) + 1

        # ── Pre-compute attack surface counts ──
        domain_types: Set[str] = {
            "INTERNET_NAME", "DOMAIN_NAME", "DOMAIN_WHOIS",
            "SIMILARDOMAIN", "AFFILIATE_DOMAIN",
        }
        host_types: Set[str] = {
            "IP_ADDRESS", "IPV6_ADDRESS", "NETBLOCK_MEMBER",
            "NETBLOCK_OWNER", "CO_HOSTED_SITE",
        }
        email_types: Set[str] = {
            "EMAIL_ADDRESS", "EMAILADDR", "EMAILADDR_GENERIC",
        }
        port_types: Set[str] = {
            "TCP_PORT_OPEN", "UDP_PORT_OPEN", "OPEN_TCP_PORT",
            "TCP_PORT_OPEN_BANNER",
        }
        tech_types: Set[str] = {
            "WEBSERVER_TECHNOLOGY", "SOFTWARE_USED",
            "WEBSERVER_HTTPHEADERS", "URL_WEB_FRAMEWORK",
            "WEBSERVER_STRANGEHEADER",
        }
        service_types: Set[str] = {
            "WEBSERVER_BANNER", "OPERATING_SYSTEM",
            "TCP_PORT_OPEN_BANNER", "URL_JAVASCRIPT_FRAMEWORK",
        }

        attack_surface: Dict[str, Any] = {
            "domains": sum(type_counts.get(t, 0) for t in domain_types),
            "hosts": sum(type_counts.get(t, 0) for t in host_types),
            "emails": sum(type_counts.get(t, 0) for t in email_types),
            "open_ports": sum(type_counts.get(t, 0) for t in port_types),
        }

        technologies: Set[str] = set()
        exposed_services: Set[str] = set()
        for pt in all_events:
            et = pt.payload.get("event_type", "")
            data = str(pt.payload.get("data", ""))[:200]
            if et in tech_types and data:
                technologies.add(data.split("\n")[0].strip()[:80])
            if et in service_types and data:
                exposed_services.add(data.split("\n")[0].strip()[:80])

        attack_surface["technologies"] = sorted(technologies)[:50]
        attack_surface["exposed_services"] = sorted(exposed_services)[:50]
        context["attack_surface"] = attack_surface

        context["event_stats"] = {
            "total_indexed": len(all_events),
            "scans_queried": len(scan_ids),
            "type_breakdown": dict(
                sorted(type_counts.items(), key=lambda x: x[1], reverse=True)
            ),
            "risk_breakdown": {
                "info": risk_counts.get(0, 0),
                "low": risk_counts.get(1, 0),
                "medium": risk_counts.get(2, 0),
                "high": risk_counts.get(3, 0),
                "critical": risk_counts.get(4, 0),
            },
        }

        # ── Group events by type (up to 25 per type for richer context) ──
        by_type: Dict[str, list] = {}
        for pt in all_events:
            et = pt.payload.get("event_type", "UNKNOWN")
            if et not in by_type:
                by_type[et] = []
            if len(by_type[et]) < 25:
                by_type[et].append({
                    "data": str(pt.payload.get("data", ""))[:800],
                    "source": pt.payload.get("source_module", ""),
                    "risk": pt.payload.get("risk", 0),
                    "confidence": pt.payload.get("confidence", 100),
                    "scan_id": pt.payload.get("scan_id", ""),
                })
        context["scan_events"] = by_type

        # ── 2. Semantic similarity search ──
        # (engine already constructed above, for the ensure/backfill step)

        for sid in scan_ids:
            try:
                sim_result = engine.correlate(
                    f"security vulnerabilities threats exposure for {target}",
                    strategy=CorrelationStrategy.SIMILARITY,
                    scan_id=sid,
                )
                for h in sim_result.hits[:30]:
                    context["semantic_hits"].append({
                        "type": h.event.event_type,
                        "data": h.event.data[:500],
                        "source": h.event.source_module,
                        "risk": h.event.risk,
                        "score": round(h.score, 3),
                        "scan_id": sid,
                    })
            except Exception as e:
                logger.warning("Semantic search failed for scan %s: %s", sid, e)

        # Sort by score descending, take top 50
        context["semantic_hits"].sort(key=lambda x: x["score"], reverse=True)
        context["semantic_hits"] = context["semantic_hits"][:50]

        # ── 3. Infrastructure search ──
        for sid in scan_ids:
            try:
                infra_result = engine.correlate(
                    f"infrastructure network services ports DNS hosting for {target}",
                    strategy=CorrelationStrategy.INFRASTRUCTURE,
                    scan_id=sid,
                )
                for h in infra_result.hits[:20]:
                    context["infra_hits"].append({
                        "type": h.event.event_type,
                        "data": h.event.data[:500],
                        "source": h.event.source_module,
                        "score": round(h.score, 3),
                        "scan_id": sid,
                    })
            except Exception as e:
                logger.warning("Infra search failed for scan %s: %s", sid, e)

        context["infra_hits"].sort(key=lambda x: x["score"], reverse=True)
        context["infra_hits"] = context["infra_hits"][:40]

        context["available"] = True
        logger.info(
            "Qdrant context: %d scans queried, %d events, %d types, "
            "%d semantic hits, %d infra hits",
            len(scan_ids), len(all_events), len(type_counts),
            len(context["semantic_hits"]), len(context["infra_hits"]),
        )

    except ImportError as e:
        logger.warning("Qdrant/embedding dependencies not available: %s", e)
    except Exception as e:
        logger.warning("Failed to retrieve Qdrant context: %s", e)

    return context


# ---------------------------------------------------------------------------
# Report Generator Agent
# ---------------------------------------------------------------------------

REPORT_PHASES = (
    ("digest", "Reading the scan's events"),
    ("context", "Preparing the context"),
    ("model", "Writing the report (the model is working; this takes a few minutes)"),
    ("finish", "Formatting the report"),
)


def _phase(event: Dict[str, Any], key: str) -> None:
    """Tell a caller that asked for progress (event['_progress']) which step the report has reached. Never raises."""
    callback = event.get("_progress")
    if callable(callback):
        try:
            callback(key)
        except Exception:                                   # a progress report must never stop the report
            logger.debug("progress callback failed", exc_info=True)


class ReportGeneratorAgent(BaseAgent):
    """Generates structured CTI reports using Qdrant vector context + LLM."""

    @property
    def event_types(self) -> List[str]:
        return ["SCAN_COMPLETE", "REPORT_REQUEST"]

    async def process_event(self, event: Dict[str, Any]) -> AgentResult:
        scan_id = event.get("scan_id", "")
        scan_ids: List[str] = event.get("scan_ids", [])
        target = event.get("target", "")
        scan_name = event.get("scan_name", "")
        findings = event.get("findings", [])
        correlations = event.get("correlations", [])
        stats = event.get("stats", {})
        agent_results = event.get("agent_results", [])
        geo_data = event.get("geo_data", {})

        # Use scan_ids list if provided (workspace reports), else single scan_id
        if not scan_ids and scan_id:
            scan_ids = [scan_id]

        # ── The scan digest: built from every event, and the main input of the report ──
        _phase(event, "digest")
        digest = _load_digest(scan_ids, target)
        _phase(event, "context")
        digest_section = digest["text"]
        if digest_section and digest.get("scan_ids"):
            scan_ids = digest["scan_ids"]         # a workspace report covers the newest scan of each target only

        # ── Retrieve rich context from Qdrant (indexing the scan first only when there is no digest to rely on) ──
        qdrant_ctx = _get_qdrant_context(scan_ids, target, backfill=_backfill_wanted(bool(digest_section)))

        # ── Build the comprehensive user prompt ──
        qdrant_section = self._format_qdrant_context(qdrant_ctx, compact=bool(digest_section))
        findings_text = self._format_findings(findings[:100])
        correlations = _load_correlations(scan_ids) or correlations       # from the database; the caller's list is the fallback
        correlations = _drop_internal_noise(correlations, digest.get("digests") or [])
        correlations_text = self._format_correlations(correlations[:MAX_CORRELATIONS])
        geo_section = self._format_geo_data(geo_data)

        title_hint = scan_name or target or "Target"
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        statistics = ("The counts are in the SCAN DIGEST below, under EXACT COUNTS. Use no others." if digest_section else f"""\
- Total events collected: {stats.get('total_events', qdrant_ctx.get('event_stats', {}).get('total_indexed', 'N/A'))}
- Unique domains: {stats.get('domains', 'N/A')}
- Unique IPs: {stats.get('ips', 'N/A')}
- Emails found: {stats.get('emails', 'N/A')}
- High-risk findings: {stats.get('high_risk', 'N/A')}""")

        user_prompt = f"""Generate a comprehensive Cyber Threat Intelligence Report for the following target.

══════════════════════════════════════════════════
TARGET INFORMATION
══════════════════════════════════════════════════

**Target:** {target}
**Report Title:** {title_hint}
**Scan ID(s):** {', '.join(scan_ids) if scan_ids else scan_id}
**Report Date:** {now}
**Number of Scans:** {len(scan_ids)}

══════════════════════════════════════════════════
SCAN STATISTICS
══════════════════════════════════════════════════

{statistics}

{digest_section}

{qdrant_section}

══════════════════════════════════════════════════
SCAN ENGINE FINDINGS
══════════════════════════════════════════════════

{findings_text}

══════════════════════════════════════════════════
CORRELATION ANALYSIS RESULTS
══════════════════════════════════════════════════

{correlations_text}

══════════════════════════════════════════════════
AGENT ANALYSIS
══════════════════════════════════════════════════

{json.dumps(agent_results[:10], indent=2) if agent_results else 'No agent analysis results available.'}

{geo_section}

══════════════════════════════════════════════════
INSTRUCTIONS
══════════════════════════════════════════════════

Using ALL the evidence above, generate a complete Cyber Threat Intelligence Report
following the exact structure specified in your system instructions.

- Analyse EVERY event type and its data — do not skip any category of findings.
- Reference specific IPs, domains, headers, banners, and data points as evidence.
- The Vector Database Context section is a rich source of intelligence — use it extensively. The SCAN DIGEST (when present) is built from every event and is authoritative for counts and for what is in scope.
- Follow the EVIDENCE RULES in your system instructions for every search type.
- If certain sections have limited data, note the limitation but still analyse what is available.
- Produce the full report — do not truncate or abbreviate any section.
"""

        prompt_chars = len(SYSTEM_PROMPT) + len(user_prompt)
        logger.info("Report prompt for %s: %d characters (about %d tokens): digest %d, vector context %d",
                    scan_id or ",".join(scan_ids), prompt_chars, prompt_chars // 4, len(digest_section), len(qdrant_section))

        # ── Call LLM with retries ──
        _phase(event, "model")
        last_error = None
        usage = self.count_tokens()
        for attempt in range(3):
            try:
                # cache_prompt: the three attempts below send the same (large) prompt, so the retries read it from the
                # prompt cache instead of paying for it again
                response = await self.call_llm(
                    messages=[
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    model=self.config.llm_model,
                    temperature=0.3,
                    max_tokens=65536,
                    cache_prompt=True,
                )

                # Strip markdown fences if the model wraps output
                _phase(event, "finish")
                report_md = self._clean_markdown(response)
                foreign_cves: List[str] = []
                if digest_section:
                    known = cves_in([digest_section]).union(*(d.get("cves") or [] for d in digest["digests"]))
                    report_md, foreign_cves = mark_foreign_cves(report_md, known)
                    listed = set().union(*(d.get("cves_listed") or [] for d in digest["digests"]))
                    seen = set().union(*(set(d.get("cves") or []) - set(d.get("cves_listed") or [])
                                         for d in digest["digests"]))
                    report_md, _ = mark_listed_cves(report_md, listed - seen)
                    if foreign_cves:
                        logger.warning("The report names %d CVE number(s) that are not in the scan; they are marked", len(foreign_cves))
                if digest["appendix"]:
                    report_md = report_md.rstrip() + "\n\n---\n\n" + digest["appendix"] + "\n"

                return AgentResult(
                    agent_name=self.config.name,
                    event_id=event.get("id", ""),
                    scan_id=scan_id or (scan_ids[0] if scan_ids else ""),
                    result_type="scan_report",
                    data={
                        "report": report_md,
                        "model": self.config.llm_model,
                        "generated_at": now,
                        "scan_ids": scan_ids,
                        "target": target,
                        "events_analysed": qdrant_ctx.get("event_stats", {}).get(
                            "total_indexed", 0
                        ),
                        "qdrant_available": qdrant_ctx["available"],
                        "digest": [{k: v for k, v in d.items() if k not in ("cves", "cves_listed")} for d in digest["digests"]],
                        "cves_not_in_scan": foreign_cves,
                        "tokens": dict(usage),
                        "prompt_chars": prompt_chars,
                        "prompt_tokens_estimate": prompt_chars // 4,
                    },
                    confidence=0.9 if qdrant_ctx["available"] else 0.6,
                )

            except Exception as e:
                last_error = e
                logger.warning(
                    "Report generation attempt %d/3 failed: %s", attempt + 1, e
                )
                if attempt < 2:
                    import asyncio
                    await asyncio.sleep(2 ** (attempt + 1))

        return AgentResult(
            agent_name=self.config.name,
            event_id=event.get("id", ""),
            scan_id=scan_id or (scan_ids[0] if scan_ids else ""),
            result_type="error",
            data={},
            confidence=0,
            error=str(last_error) if last_error else "Unknown error after 3 attempts",
        )

    # ── Formatting helpers ──

    def _format_qdrant_context(self, ctx: dict, compact: bool = False) -> str:
        """Format Qdrant vector DB context into a rich prompt section.

        ``compact`` is used when the scan digest is present: the digest already carries exact counts and every event, so
        the sampled counts and the sampled event listing (which repeated the same events with different numbers) are
        left out, and what only the vector store adds stays: the semantically ranked and infrastructure matches.
        """
        if not ctx.get("available"):
            return (
                "══════════════════════════════════════════════════\n"
                "VECTOR DATABASE CONTEXT\n"
                "══════════════════════════════════════════════════\n\n"
                "Vector DB context not available — report will use summary data only.\n"
            )

        lines = [
            "══════════════════════════════════════════════════",
            "VECTOR DATABASE CONTEXT (Qdrant — Full Scan Intelligence)",
            "══════════════════════════════════════════════════",
        ]

        if compact:
            lines.append("\n(Totals, risk counts, attack-surface counts and the full event listing are in the SCAN DIGEST "
                         "above and are authoritative; this section adds the vector store's ranked matches.)")
            return "\n".join(lines + self._format_ranked_hits(ctx))

        # Event statistics
        stats = ctx.get("event_stats", {})
        lines.append(
            f"\n[INDEXED EVENTS] Total: {stats.get('total_indexed', 0)} "
            f"across {stats.get('scans_queried', 1)} scan(s)"
        )

        risk = stats.get("risk_breakdown", {})
        if risk:
            lines.append(
                f"  Risk distribution: "
                f"Critical={risk.get('critical', 0)}, "
                f"High={risk.get('high', 0)}, "
                f"Medium={risk.get('medium', 0)}, "
                f"Low={risk.get('low', 0)}, "
                f"Info={risk.get('info', 0)}"
            )

        # Attack surface
        atk = ctx.get("attack_surface", {})
        if atk:
            lines.append("\n[ATTACK SURFACE METRICS]")
            lines.append(f"  Domains: {atk.get('domains', 0)}")
            lines.append(f"  Hosts/IPs: {atk.get('hosts', 0)}")
            lines.append(f"  Email addresses: {atk.get('emails', 0)}")
            lines.append(f"  Open ports: {atk.get('open_ports', 0)}")
            techs = atk.get("technologies", [])
            if techs:
                lines.append(f"  Technologies: {', '.join(techs)}")
            svcs = atk.get("exposed_services", [])
            if svcs:
                lines.append(f"  Exposed services: {', '.join(svcs)}")

        # Type breakdown
        types = stats.get("type_breakdown", {})
        if types:
            lines.append(f"\n[EVENT TYPE DISTRIBUTION] ({len(types)} unique types)")
            for et, count in list(types.items())[:40]:
                lines.append(f"  {et}: {count}")

        # Detailed scan events
        scan_events = ctx.get("scan_events", {})
        if scan_events:
            total_items = sum(len(v) for v in scan_events.values())
            lines.append(
                f"\n[DETAILED SCAN EVENTS] ({total_items} items across "
                f"{len(scan_events)} event types)"
            )
            risk_labels = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
            for event_type, events in scan_events.items():
                lines.append(f"\n  --- {event_type} ({len(events)} events) ---")
                for e in events:
                    rl = risk_labels.get(e.get("risk", 0), "?")
                    lines.append(
                        f"  [{rl}] {e['data'][:600]}  "
                        f"(source: {e['source']})"
                    )

        return "\n".join(lines + self._format_ranked_hits(ctx))

    @staticmethod
    def _format_ranked_hits(ctx: dict) -> List[str]:
        """The semantic-similarity and infrastructure matches from the vector store."""
        lines: List[str] = []
        # Semantic hits
        semantic = ctx.get("semantic_hits", [])
        if semantic:
            lines.append(
                f"\n[SEMANTIC SIMILARITY MATCHES] "
                f"(Top {len(semantic)} most relevant events)"
            )
            for h in semantic:
                lines.append(
                    f"  [{h['type']}] score={h['score']} risk={h['risk']} | "
                    f"{h['data'][:400]}"
                )

        # Infrastructure hits
        infra = ctx.get("infra_hits", [])
        if infra:
            lines.append(
                f"\n[INFRASTRUCTURE INTELLIGENCE] ({len(infra)} matches)"
            )
            for h in infra:
                lines.append(
                    f"  [{h['type']}] score={h['score']} | {h['data'][:400]}"
                )

        return lines

    def _format_findings(self, findings: List[Dict]) -> str:
        if not findings:
            return "No pre-processed findings available."
        lines = []
        for f in findings:
            risk = f.get("risk", 0)
            risk_label = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}.get(
                risk, "?"
            )
            lines.append(
                f"- [{risk_label}] [{f.get('event_type', f.get('type', '?'))}] "
                f"{str(f.get('data', f.get('description', '')))[:300]}"
            )
        return "\n".join(lines) if lines else "No findings available."

    def _format_correlations(self, correlations: List[Dict]) -> str:
        if not correlations:
            return "No correlations found."
        lines = []
        for c in correlations:
            risk = str(c.get("risk") or c.get("rule_risk") or "").upper()
            count = c.get("event_count")
            lines.append(
                f"- {'[' + risk + '] ' if risk else ''}{c.get('type', c.get('rule_name', '?'))}"
                f"{f' ({count} events)' if count else ''}: "
                f"{c.get('description', c.get('rule_descr', ''))[:300]}"
            )
        return "\n".join(lines)

    def _format_geo_data(self, geo_data: Dict[str, Any]) -> str:
        if not geo_data:
            return ""
        countries = geo_data.get("countries", [])
        coordinates = geo_data.get("coordinates", [])
        addresses = geo_data.get("addresses", [])
        if not countries and not coordinates and not addresses:
            return ""

        lines = [
            "══════════════════════════════════════════════════",
            "GEOGRAPHIC INTELLIGENCE",
            "══════════════════════════════════════════════════",
        ]
        if countries:
            lines.append(f"\nCountries ({len(countries)}):")
            for c in countries[:30]:
                city = f", city: {c['city']}" if c.get("city") else ""
                lines.append(
                    f"  - {c.get('name', c.get('code', '?'))} "
                    f"({c.get('code', '??')}): {c.get('count', 0)} events{city}"
                )
        if coordinates:
            lines.append(f"\nGeo-located endpoints ({len(coordinates)}):")
            for coord in coordinates[:30]:
                lines.append(
                    f"  - ({coord.get('lat', 0)}, {coord.get('lon', 0)}) "
                    f"{coord.get('label', '')}"
                )
        if addresses:
            lines.append(f"\nPhysical addresses ({len(addresses)}):")
            for addr in addresses[:20]:
                lines.append(f"  - {addr}")
        return "\n".join(lines)

    def _clean_markdown(self, text: str) -> str:
        """Strip markdown code fences if the LLM wrapped the output."""
        t = text.strip()
        if t.startswith("```markdown"):
            t = t[len("```markdown"):].strip()
        elif t.startswith("```md"):
            t = t[len("```md"):].strip()
        elif t.startswith("```"):
            t = t[3:].strip()
        if t.endswith("```"):
            t = t[:-3].strip()
        return t

    @classmethod
    def create(cls) -> "ReportGeneratorAgent":
        """Create a report generator configured for CTI reports."""
        config = AgentConfig.from_env("report_generator")
        # SF_REPORT_LLM_MODEL overrides the shared SF_LLM_MODEL for reports (was a hard-coded proxy alias).
        config.llm_model = os.environ.get("SF_REPORT_LLM_MODEL") or config.llm_model
        config.timeout_seconds = 600  # 10 min for large reports
        config.event_types = cls(config).event_types
        return cls(config)
