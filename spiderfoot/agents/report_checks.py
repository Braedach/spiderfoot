"""What code, not the model, says in an AI report (docs/guide/results.md, "The AI report").

A model repeats numbers and sources from memory of a long prompt, and sometimes adds its own. The section written here
holds the scan's exact counts, the sources that were not fully checked and where the main findings come from, so a reader
always has the real ones in the report itself. CVE numbers the scan does not contain are marked where the model wrote them.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

FACTS_TITLE = "## Scan facts (written by SpiderFoot from the scan data, not by the AI model)"
FACTS_INTRO = "Where the report above differs from this section, this section is right."

SOURCED_PREFIXES = ("VULNERABILITY_", "MALICIOUS_", "BLACKLISTED_", "DEFACED_")
SOURCED_TYPES = ("TCP_PORT_OPEN", "UDP_PORT_OPEN")
MAX_SOURCED = 60
MAX_ITEM_CHARS = 120
MAX_INSIDE = 150

# Models also write the number with non-breaking hyphens or dashes
_DASH = "[-\u2010\u2011\u2012\u2013]"
_CVE = re.compile(rf"CVE{_DASH}(\d{{4}}){_DASH}(\d{{4,}})", re.IGNORECASE)
_NOT_IN_SCAN = " (not in this scan)"
_ONLY_LISTED = " (listed for the product, not confirmed)"
# Modules that recognise a product and add the flaws attackers use in it, whatever its version
LISTING_MODULES = frozenset({"sfp_ai_exposure", "sfp_edge_gateway"})
_WRITTEN_CVE = re.compile(rf"(?<![\w/=?&%.#-]){_CVE.pattern}(?!\w|{re.escape(_NOT_IN_SCAN)}|{re.escape(_ONLY_LISTED)})", re.IGNORECASE)


def cves_in(texts: Iterable[str]) -> set[str]:
    """Every CVE number in the texts, in its usual spelling."""
    return {f"CVE-{year}-{number}" for text in texts for year, number in _CVE.findall(str(text))}


def mark_foreign_cves(report: str, known: Iterable[str]) -> tuple[str, list[str]]:
    """The report with every CVE number that is not among ``known`` marked, and the list of those numbers.

    Marked, not removed: a CVE named as background can be of use, but nobody may take it for a result of the scan.
    """
    known = set(known)
    foreign: set[str] = set()

    def mark(m: re.Match) -> str:
        cve = f"CVE-{m.group(1)}-{m.group(2)}"
        if cve in known:
            return m.group(0)
        foreign.add(cve)
        return m.group(0) + _NOT_IN_SCAN

    marked = _WRITTEN_CVE.sub(mark, report)
    if not foreign:
        return report, []
    names = sorted(foreign)
    note = (f"> **Check:** the AI model named {len(names)} CVE number(s) that this scan did not find: {', '.join(names)}. "
            "They are marked in the text. Do not treat them as results of the scan.")
    title, _, rest = marked.partition("\n")
    return (f"{title}\n\n{note}\n{rest}" if title.startswith("# ") else f"{note}\n\n{marked}"), names


def mark_listed_cves(report: str, listed: Iterable[str]) -> tuple[str, list[str]]:
    """The report with every CVE of ``listed`` marked: the scan knows it only from a list of flaws in a product it recognised."""
    listed = set(listed)
    named: set[str] = set()

    def mark(m: re.Match) -> str:
        cve = f"CVE-{m.group(1)}-{m.group(2)}"
        if cve not in listed:
            return m.group(0)
        named.add(cve)
        return m.group(0) + _ONLY_LISTED

    return _WRITTEN_CVE.sub(mark, report), sorted(named)


def module_counts_text(counts: dict) -> str:
    """The module counts of a scan in one sentence, or '' when the scan has none (nothing recorded, no results)."""
    if not counts.get("gave_results") and not counts.get("switched_on"):
        return ""
    parts = [f"{counts['switched_on']} modules were switched on"] if counts.get("switched_on") else []
    parts.append(f"{counts['gave_results']} gave results")
    if counts.get("recorded"):
        parts.append(f"{counts['finished']} finished their work, with or without results")
        parts.append(f"{counts['not_fully_checked']} could not check their source in full (some of these gave results too)")
    return "; ".join(parts) + "."


def inside_lines(inside: dict[str, str], rest: str) -> list[str]:
    """The names only the scanner's network knows. A wildcard in its DNS can make that thousands, so the list has an end."""
    lines = [f"- {name}: {why}" for name, why in sorted(inside.items())[:MAX_INSIDE]]
    return lines + ([f"- and {len(inside) - MAX_INSIDE} more: {rest}"] if len(inside) > MAX_INSIDE else [])


def own_address_lines(d: dict) -> list[str]:
    """What a scan of the scanner's own public address means for its results ([] for any other scan)."""
    own = d.get("scanned_from_inside") or []
    if not own:
        return []
    items = [it for found in (d.get("inventory") or {}).values() for it in found]
    names = d.get("scanned_names") or []
    marked = sum(1 for it in items if it.get("inside"))
    return [f"- The scanner sits behind {', '.join(own)}"
            + (f", where these names lead too: {', '.join(names[:20])}{' and others' if len(names) > 20 else ''}" if names else "")
            + ". Its own connections did not come from the internet, and a router may answer them as it answers a device at home.",
            f"- {marked} of {len(items)} findings were seen only that way. They are marked \"not confirmed from outside\"."]


def render_facts(d: dict) -> str:
    """The facts section of one scan, from its digest (``build_digest``)."""
    out = [FACTS_TITLE, "", FACTS_INTRO, ""]
    out.append(f"- **Results stored:** {d['total_events']}, of {len(d['type_counts'])} types")
    counted = module_counts_text(d["module_counts"])
    if counted:
        out.append(f"- **Modules:** {counted}")

    out += ["", "### Sources not fully checked (finding nothing from these means nothing)", ""]
    if d.get("modules_total"):
        out += [f"- {line}" for line in d["gaps"]] or ["None: every module finished its work."]
    else:
        out.append("Not recorded for this scan, which was made with an earlier version. The scan log may name sources that failed.")

    sourced = [(etype, item) for etype, items in sorted(d["inventory"].items())
               if etype in SOURCED_TYPES or etype.startswith(SOURCED_PREFIXES) for item in items]
    if sourced:
        out += ["", "### Which module reported each open port, vulnerability and listing", ""]
        for etype, item in sourced[:MAX_SOURCED]:
            text = item["data"] if len(item["data"]) <= MAX_ITEM_CHARS else item["data"][:MAX_ITEM_CHARS] + "…"
            out.append(f"- {etype}: {text} [{', '.join(item['modules'])}]")
        if len(sourced) > MAX_SOURCED:
            out.append(f"- and {len(sourced) - MAX_SOURCED} more, with their modules in Appendix A.1")

    listed = d.get("cves_listed") or []
    if listed:
        out += ["", "### Flaws listed for a product, not confirmed", "",
                "The scan recognised a product and lists the flaws that attackers are known to use in it. It did not find that "
                f"the installed version has them: {', '.join(listed[:MAX_SOURCED])}"
                + (f" and {len(listed) - MAX_SOURCED} more" if len(listed) > MAX_SOURCED else "") + "."]

    leaks = d.get("leaks_by_match") or {}
    if leaks:
        out += ["", "### What the leak and dark web records matched", "", "| Type | Matched | Records |", "|---|---|---|"]
        out += [f"| {etype} | {m['value']} ({m['note']}) | {m['count']} |".replace("\n", " ")
                for etype, found in sorted(leaks.items()) for m in found[:MAX_SOURCED]]
        out += [f"| {etype} | {len(found) - MAX_SOURCED} other values | {sum(m['count'] for m in found[MAX_SOURCED:])} |"
                for etype, found in sorted(leaks.items()) if len(found) > MAX_SOURCED]
    inside = d.get("seen_only_inside") or {}
    if inside:
        out += ["", "### Names seen only from the scanner's own network, not confirmed from outside", ""]
        out += inside_lines(inside, "Appendix A.1 marks them")

    if d.get("scanned_from_inside"):
        out += ["", "### Scanned from inside its own network, not confirmed from outside", "", *own_address_lines(d)]

    if d["type_counts"]:
        out += ["", "### Results of each type", "", "| Type | Results | Different values |", "|---|---|---|"]
        out += [f"| {etype} | {n} | {distinct} |" for etype, n, distinct in d["type_counts"]]
    return "\n".join(out)
