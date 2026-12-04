# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         spiderfoot.agents.workspace_digest
# Purpose:      What a report over several scans (a workspace) needs beyond the digest of each scan: which scan stands
#               for each target, what the targets have in common, and what changed since each target's previous scan.
# Created:      2026-12-04
# Licence:      MIT
# -------------------------------------------------------------------------------
"""Workspace report inputs.

A workspace holds several scans, often several of the same target over time (a phone number, an email address and a
name scanned again every month). The report must not read three runs of the same scan as three findings, so:

* **one scan per target**: the newest finished scan of each target is the one reported on;
* **across targets**: identifiers (email addresses, phone numbers, usernames, names, accounts) and other findings that
  more than one target's scan found are listed once, with the targets that found them;
* **over time**: each target's reported scan is compared with its previous finished scan, and what is new and what is
  no longer found is listed. Older scans are used for nothing else.

Pure functions over scan records and event rows: no database, no network, no model.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable

from spiderfoot.agents.subject_links import KINDS, link_scans

_DATA, _MODULE, _TYPE = 1, 2, 4

FINISHED = "FINISHED"
ENDED_EARLY = frozenset({"ABORTED", "ERROR-FAILED", "FAILED"})

# Not compared over time: raw records, page content and link lists change on every run and say nothing new.
DIFF_SKIP = frozenset({
    "ROOT", "HASH", "LINKED_URL_INTERNAL", "LINKED_URL_EXTERNAL", "URL_STATIC", "URL_JAVASCRIPT", "URL_FORM",
    "URL_JAVA_APPLET", "URL_FLASH", "URL_WEB_FRAMEWORK", "TARGET_WEB_CONTENT", "TARGET_WEB_CONTENT_TYPE",
    "TARGET_WEB_COOKIE", "WEBSERVER_HTTPHEADERS", "HTTP_CODE", "SEARCH_ENGINE_WEB_CONTENT", "DNS_TEXT", "DNS_SPF",
    "PGP_KEY", "SSL_CERTIFICATE_RAW", "BASE64_DATA", "JUNK_FILE", "AFFILIATE_WEB_CONTENT",
})
DIFF_SKIP_PREFIXES = ("RAW_",)
SHARED_SKIP = DIFF_SKIP | {"INTERNET_NAME_UNRESOLVED", "GEOINFO", "COUNTRY_NAME"} | frozenset(KINDS)  # identifiers: subject_links

MAX_CHANGES_PER_DIRECTION = 40   # new (or gone) items listed per target; the rest are counted
MAX_SHARED = 120                 # findings shared by targets, listed (identifiers are listed by subject_links' own cap)


def target_key(target: str) -> str:
    """The same target typed differently (quotes, spacing, case) is one target."""
    return " ".join(str(target or "").strip().strip('"').split()).lower()


def _when(ts) -> str:
    try:
        t = float(ts or 0)
    except (TypeError, ValueError):
        return "unknown date"
    if t <= 0:
        return "unknown date"
    if t > 1e11:                                     # milliseconds
        t /= 1000
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def select_scans(scans: Iterable[dict]) -> dict:
    """Pick the scan that stands for each target.

    ``scans``: ``{"scan_id", "target", "status", "started", "ended"}`` each (times in seconds or milliseconds).

    Returns ``{"targets": [...], "running": [...]}``. Each target entry is ``{"target", "current", "previous",
    "partial", "older"}``: ``current`` is the newest FINISHED scan (or, when none finished, the newest scan that ended
    early, with ``partial`` true); ``previous`` the finished scan before it; ``older`` the ids of the rest. Scans still
    running are listed in ``running`` and used for nothing.
    """
    groups: dict[str, list[dict]] = {}
    running: list[dict] = []
    for s in scans:
        status = str(s.get("status") or "").upper()
        if status != FINISHED and status not in ENDED_EARLY:
            running.append(s)
            continue
        groups.setdefault(target_key(s.get("target", "")), []).append(s)

    def newest_first(s: dict):
        return (float(s.get("ended") or 0) or float(s.get("started") or 0), str(s.get("scan_id")))

    out = []
    for key, items in groups.items():
        items.sort(key=newest_first, reverse=True)
        finished = [s for s in items if str(s.get("status") or "").upper() == FINISHED]
        current = finished[0] if finished else items[0]
        previous = finished[1] if len(finished) > 1 and current is finished[0] else None
        used = {current.get("scan_id"), previous.get("scan_id") if previous else None}
        out.append({
            "target": current.get("target", ""),
            "current": current,
            "previous": previous,
            "partial": current not in finished,
            "older": [s.get("scan_id") for s in items if s.get("scan_id") not in used],
        })
    out.sort(key=lambda t: target_key(t["target"]))
    return {"targets": out, "running": running}


def _norm(etype: str, data) -> str:
    text = " ".join(str(data or "").split())
    if etype in ("ACCOUNT_EXTERNAL_OWNED", "SOCIAL_MEDIA"):
        m = re.search(r"<SFURL>(.*?)</SFURL>", str(data or ""))
        if m:
            text = re.sub(r"^https?://(www\.)?", "", m.group(1).strip().lower()).rstrip("/")
    return text[:500].lower()


def _skip(etype: str, skip: frozenset) -> bool:
    return etype in skip or etype.startswith(DIFF_SKIP_PREFIXES)


def findings(rows: Iterable[tuple], skip: frozenset = DIFF_SKIP) -> dict[tuple[str, str], str]:
    """``(type, normalised data) -> data as written`` for every comparable finding of one scan."""
    out: dict[tuple[str, str], str] = {}
    for r in rows or []:
        if not isinstance(r, (list, tuple)) or len(r) <= _TYPE:
            continue
        etype = str(r[_TYPE])
        if _skip(etype, skip):
            continue
        key = _norm(etype, r[_DATA])
        if key:
            out.setdefault((etype, key), " ".join(str(r[_DATA]).split())[:280])
    return out


def _modules(cfg: dict | None) -> set[str]:
    mods = (cfg or {}).get("_modulesenabled") or []
    if isinstance(mods, str):
        mods = mods.split(",")
    return {m.strip() for m in mods if str(m).strip()}


def diff_scans(current_rows, previous_rows, current_cfg: dict | None = None, previous_cfg: dict | None = None) -> dict:
    """What the current scan found that the previous one did not (``new``), and the reverse (``gone``)."""
    cur, prev = findings(current_rows), findings(previous_rows)
    new_keys = sorted(set(cur) - set(prev))
    gone_keys = sorted(set(prev) - set(cur))
    mods_now, mods_before = _modules(current_cfg), _modules(previous_cfg)
    return {
        "new": [(k[0], cur[k]) for k in new_keys],
        "gone": [(k[0], prev[k]) for k in gone_keys],
        "same": len(set(cur) & set(prev)),
        "modules_added": sorted(mods_now - mods_before) if mods_now and mods_before else [],
        "modules_removed": sorted(mods_before - mods_now) if mods_now and mods_before else [],
    }


def shared_findings(per_target: list[dict]) -> list[dict]:
    """Findings (other than the identifiers subject_links handles) that more than one target's scan found.

    ``per_target``: ``{"target", "rows"}`` each. Returns ``{"type", "value", "targets"}`` items, most widely found first.
    """
    seen: dict[tuple[str, str], dict] = {}
    for t in per_target:
        for (etype, key), value in findings(t.get("rows") or [], SHARED_SKIP).items():
            entry = seen.setdefault((etype, key), {"type": etype, "value": value, "targets": []})
            if t["target"] not in entry["targets"]:
                entry["targets"].append(t["target"])
    shared = [e for e in seen.values() if len(e["targets"]) >= 2]
    shared.sort(key=lambda e: (-len(e["targets"]), e["type"], e["value"].lower()))
    return shared


def _bar(title: str) -> list[str]:
    return ["══════════════════════════════════════════════════", title,
            "══════════════════════════════════════════════════"]


def render_workspace(name: str, selection: dict, diffs: dict[str, dict], links: dict | None,
                     shared: list[dict]) -> str:
    """The workspace sections of the report prompt: coverage, what the targets share, and what changed."""
    targets = selection["targets"]
    by_scan = {t["current"]["scan_id"]: t["target"] for t in targets}
    lines = _bar(f"WORKSPACE: {name} ({len(targets)} target{'s' if len(targets) != 1 else ''})")
    lines += ["This report covers the newest finished scan of each target below; each target's digest follows "
              "under its own heading. Older scans of a target are used only to say what changed since its previous "
              "scan. A finding repeated across runs of the same target is one finding, not several.", ""]
    for t in targets:
        cur, prev = t["current"], t["previous"]
        line = f"  {t['target']}: scan {cur['scan_id']}, ended {_when(cur.get('ended'))}"
        if t["partial"]:
            line += f" (status {cur.get('status')}: it did not finish, so its results are incomplete)"
        line += f"; previous: scan {prev['scan_id']}, {_when(prev.get('ended'))}" if prev else "; no earlier finished scan"
        if t["older"]:
            line += f"; {len(t['older'])} older scan(s) not used"
        lines.append(line)
    if selection.get("running"):
        lines.append("")
        lines.append("Still running, not included: " + ", ".join(
            f"{s.get('target', '')} (scan {s.get('scan_id')})" for s in selection["running"]))
    lines.append("")

    lines += _bar("ACROSS THE TARGETS")
    lines.append("An item found from two or more of these targets ties them together and is stronger evidence than an "
                 "item found once. Items found from one target only are in that target's digest.")
    lines.append("")
    any_link = False
    if links:
        for tl in links.get("target_links", []):
            any_link = True
            lines.append(f"  {tl['kind']} {tl['value']} (a target here) was found by the scan of "
                         f"{by_scan.get(tl['found_in'], tl['found_in'])}")
        for e in links.get("shared", []):
            any_link = True
            lines.append(f"  {e['kind']}: {e['value']}  [found from: "
                         f"{', '.join(by_scan.get(s, s) for s in e['scans'])}]")
        extra = links.get("shared_total", 0) - len(links.get("shared", []))
        if extra > 0:
            lines.append(f"  (and {extra} more shared identifiers)")
    for e in shared[:MAX_SHARED]:
        any_link = True
        lines.append(f"  {e['type']}: {e['value']}  [found from: {', '.join(e['targets'])}]")
    if len(shared) > MAX_SHARED:
        lines.append(f"  (and {len(shared) - MAX_SHARED} more findings shared by targets)")
    if not any_link:
        lines.append("  Nothing was found from more than one target.")
    lines.append("")

    lines += _bar("WHAT CHANGED SINCE EACH TARGET'S PREVIOUS SCAN")
    lines.append("Compared finding by finding (page content, link lists and raw records left out). 'No longer found' "
                 "means the newer scan did not report it: the item may be gone, or the source may not have answered "
                 "this time (see that target's scan log section). Treat it as a lead, not a fact.")
    lines.append("")
    for t in targets:
        if not t["previous"]:
            lines.append(f"  {t['target']}: first finished scan, nothing to compare.")
            continue
        d = diffs.get(t["current"]["scan_id"]) or {}
        new, gone = d.get("new", []), d.get("gone", [])
        lines.append(f"  {t['target']} (since {_when(t['previous'].get('ended'))}): {len(new)} new, "
                     f"{len(gone)} no longer found, {d.get('same', 0)} unchanged")
        if d.get("modules_added") or d.get("modules_removed"):
            lines.append(f"    The two scans ran different modules (added: {', '.join(d.get('modules_added', [])) or 'none'}; "
                         f"removed: {', '.join(d.get('modules_removed', [])) or 'none'}): a change may come from that.")
        for label, items in (("new", new), ("no longer found", gone)):
            for etype, value in items[:MAX_CHANGES_PER_DIRECTION]:
                lines.append(f"    {label}: {etype}: {value}")
            if len(items) > MAX_CHANGES_PER_DIRECTION:
                lines.append(f"    ({len(items) - MAX_CHANGES_PER_DIRECTION} more {label})")
    return "\n".join(lines)


def link_targets(per_target: list[dict]) -> dict:
    """subject_links over the reported scan of each target (``{"scan_id", "target", "target_type", "rows"}``)."""
    return link_scans(per_target) if len(per_target) >= 2 else {"scans": [], "target_links": [], "shared": [],
                                                               "shared_total": 0}
