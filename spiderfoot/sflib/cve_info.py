"""Severity and description of a CVE, from CIRCL and NVD.

CIRCL answers with the CVE Program's own record (CVE JSON 5). Its scores sit in the containers of the CVE's owner (cna) and
of the enrichers (adp, such as CISA), and older or fresh CVEs can have none. NVD is then asked for the score. NVD answers
many CVEs in one request, but without a key it allows 5 requests in 30 seconds, so requests to it are spaced out for the
whole process.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from typing import Any, NamedTuple

log = logging.getLogger("spiderfoot.sflib.cve_info")

CIRCL_URL = "https://cve.circl.lu/api/cve/{}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds={}"

# NVD accepts 100 names in one request; some records are over 50 KB
NVD_BATCH = 50
# One badly formed name makes NVD refuse the whole request
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,19}")

# Seconds between two requests to NVD: 5 in 30 seconds without a key, 50 with one
NVD_PAUSE = 6.0
NVD_PAUSE_WITH_KEY = 0.6
# NVD answers 403 or 429 when it is asked too often; its window is 30 seconds
NVD_RETRY_AFTER = 30.0
# After this many failures in a row NVD is left alone for a while, so that a scan does not wait for it at every CVE
NVD_MAX_FAILURES = 3
NVD_REST = 600.0

# The newest CVSS 3 score first: it is the one most services show. CVSS 4 and 2 use other scales, so they come after.
_CVE5_METRICS = ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0")
_NVD_METRICS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")

_sleep = time.sleep
_nvd_lock = threading.Lock()
_nvd_next = 0.0
_nvd_failures = 0


class CveInfo(NamedTuple):
    """What one source says about a CVE; None where it says nothing."""

    score: float | None = None
    summary: str | None = None
    rejected: bool = False


def _score(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def rating(score: float | None) -> str | None:
    """LOW, MEDIUM, HIGH or CRITICAL for a CVSS score."""
    if score is None or score < 0:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    return "MEDIUM" if score >= 4.0 else "LOW"


def _english(texts: list | None) -> str | None:
    """The English one of CVE descriptions (``en``, ``en-US``)."""
    return next((str(t["value"]).strip() for t in texts or [] if str(t.get("lang", "")).lower().startswith("en") and t.get("value")), None)


def read_circl(data: Any) -> CveInfo:
    """A CIRCL answer: CVE JSON 5, or the flat format (``cvss``, ``summary``) it used before."""
    if not isinstance(data, dict):
        return CveInfo()
    if "containers" not in data:
        score = _score(data.get("cvss"))
        return CveInfo(score if score is not None else _score(data.get("cvss3")), data.get("summary") or None)
    containers = data.get("containers") or {}
    cna = containers.get("cna") or {}
    if (data.get("cveMetadata") or {}).get("state") == "REJECTED":
        return CveInfo(summary=_english(cna.get("rejectedReasons")), rejected=True)
    metrics = [m for box in (cna, *(containers.get("adp") or [])) for m in box.get("metrics") or []]
    scores = (_score((m.get(version) or {}).get("baseScore")) for version in _CVE5_METRICS for m in metrics)
    return CveInfo(next((s for s in scores if s is not None), None), _english(cna.get("descriptions")))


def read_nvd(data: Any) -> dict[str, CveInfo]:
    """An NVD 2.0 answer, by CVE. NVD's own score (Primary) goes before one it passes on."""
    found = {}
    for item in (data.get("vulnerabilities") if isinstance(data, dict) else None) or []:
        cve = item.get("cve") or {}
        metrics = cve.get("metrics") or {}
        rows = [row for key in _NVD_METRICS for row in sorted(metrics.get(key) or [], key=lambda r: r.get("type") != "Primary")]
        scores = (_score((row.get("cvssData") or {}).get("baseScore")) for row in rows)
        found[cve.get("id")] = CveInfo(next((s for s in scores if s is not None), None), _english(cve.get("descriptions")),
                                       cve.get("vulnStatus") == "Rejected")
    return found


def _json(res: dict | None) -> Any:
    if not res or str(res.get("code")) != "200" or not res.get("content"):
        return None
    content = res["content"]
    return json.loads(content) if isinstance(content, (str, bytes)) else content


def ask_circl(cve_id: str, fetch: Callable[..., dict | None]) -> CveInfo:
    """CIRCL's record of a CVE."""
    try:
        return read_circl(_json(fetch(CIRCL_URL.format(cve_id))))
    except Exception as e:
        log.debug("CIRCL lookup failed for %s: %s", cve_id, e)
        return CveInfo()


def ask_nvd(cve_ids: list[str], fetch: Callable[..., dict | None], key: str = "") -> dict[str, CveInfo]:
    """NVD's records of these CVEs, no faster than NVD allows. CVEs that NVD does not know are left out."""
    names = [c for c in cve_ids if _CVE_ID.fullmatch(c)]
    found: dict[str, CveInfo] = {}
    for start in range(0, len(names), NVD_BATCH):
        found.update(read_nvd(_nvd_request(",".join(names[start:start + NVD_BATCH]), fetch, key)))
    return found


def _nvd_request(names: str, fetch: Callable[..., dict | None], key: str) -> Any:
    """The parsed answer, or None when NVD does not give one."""
    global _nvd_next, _nvd_failures
    pause = NVD_PAUSE_WITH_KEY if key else NVD_PAUSE
    extra = {"headers": {"apiKey": key}} if key else {}
    with _nvd_lock:     # one at a time: the allowance is for the whole address, not for each module
        if _nvd_failures >= NVD_MAX_FAILURES:
            if time.monotonic() < _nvd_next:
                return None
            _nvd_failures = 0
        res = None
        for attempt in range(2):
            wait = _nvd_next - time.monotonic()
            if wait > 0:
                _sleep(wait)
            try:
                res = fetch(NVD_URL.format(names), **extra)
                data = _json(res)
            except Exception as e:
                log.debug("NVD lookup failed: %s", e)
                res = data = None
            _nvd_next = time.monotonic() + pause
            if data is not None:
                _nvd_failures = 0
                return data
            if str((res or {}).get("code")) not in ("403", "429") or attempt:
                break
            _nvd_next = time.monotonic() + NVD_RETRY_AFTER
        _nvd_failures += 1
        if _nvd_failures >= NVD_MAX_FAILURES:
            _nvd_next = time.monotonic() + NVD_REST
            log.warning("NVD does not answer (HTTP %s): CVE ratings come from CIRCL alone for the next %d minutes",
                        (res or {}).get("code") or "none", NVD_REST // 60)
        return None


def look_up(cve_ids: list[str], sources: list[str], fetch: Callable[..., dict | None], nvd_key: str = "") -> dict[str, CveInfo]:
    """Ask the sources in order for every CVE that has no score yet. The first description found is kept."""
    known = {c: CveInfo() for c in cve_ids}
    for source in sources:
        missing = [c for c, info in known.items() if info.score is None and not info.rejected]
        if source == "nist":
            found = ask_nvd(missing, fetch, nvd_key)
        elif source == "circl":
            found = {c: ask_circl(c, fetch) for c in missing}
        else:
            log.debug("Unknown CVE source: %s", source)
            continue
        for cve_id, info in found.items():
            if cve_id in known:
                known[cve_id] = info._replace(summary=known[cve_id].summary or info.summary)
    return known
