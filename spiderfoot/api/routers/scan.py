"""
Scan router — all endpoints delegate to ``ScanService``.

Cycle 27 migrated 5 core endpoints.  Cycle 29 completes the migration
of all 25 endpoints, eliminating every raw ``SpiderFootDb`` call.
"""

from __future__ import annotations

import asyncio
import csv
import json
import logging
import re
import multiprocessing as mp
import re as _re
import time
from copy import deepcopy
from io import BytesIO, StringIO

import openpyxl
from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field
from typing import Literal

from spiderfoot import SpiderFootHelpers
from spiderfoot.scan.scanner import startSpiderFootScanner
from spiderfoot.scan.scan_service_facade import ScanService, ScanServiceError
from spiderfoot.sflib.core import SpiderFoot

from ..dependencies import get_app_config, with_fresh_settings, get_api_key, optional_auth, get_scan_service, safe_filename, SafeId
from ..pagination import PaginationParams, paginate
from ..schemas import (
    ScanCreateResponse,
    ScanDeleteResponse,
    ScanStopResponse,
    ScanMetadataResponse,
    ScanNotesResponse,
    ScanRerunResponse,
    ScanCloneResponse,
    ScanTagsResponse,
    MessageResponse,
)

# Scan lifecycle hooks — best-effort, non-blocking
try:
    from spiderfoot.scan.scan_hooks import get_scan_hooks
    _hooks = get_scan_hooks()
except Exception as e:
    _hooks = None  # type: ignore[assignment]

router = APIRouter()
log = logging.getLogger(__name__)

api_key_dep = Depends(get_api_key)
optional_auth_dep = Depends(optional_auth)


# -----------------------------------------------------------------------
# Request models
# -----------------------------------------------------------------------

class ScanRequest(BaseModel):
    """Data model for a scan creation request."""
    name: str = Field(..., description="Name of the scan", min_length=1, max_length=256)
    target: str = Field(..., description="Target for the scan", min_length=1, max_length=1024)
    modules: list[str] | None = Field(None, description="List of module names to run")
    type_filter: list[str] | None = Field(None, description="List of event types to include")
    engine: str | None = Field(None, description="Scan engine profile name (from /api/v1/engines)")
    profile: str | None = Field(None, description="Scan profile name (e.g. 'tools-only', 'quick-recon')")
    selection: str | None = Field(
        None, max_length=80,
        description="How the module list was chosen (e.g. 'Use case: Footprint'); shown in Scan Settings",
    )
    stealth_level: str | None = Field(
        None,
        description="Stealth level: none, low, medium, high, maximum (maps to paranoid)",
    )
    subject_country: str | None = Field(
        None, max_length=80,
        description="Optional: the country the subject of a person search is based in. Used only to weigh the accounts "
                    "found (a site for another country counts against a match); never sent to any service.",
    )
    subject_region: str | None = Field(
        None, max_length=120,
        description="Optional: the city or state the subject is based in. Used only to weigh the accounts found.",
    )
    subject_label: str | None = Field(
        None, max_length=80,
        description="Optional: a short label shared by the scans that are about the same subject (a name search, an "
                    "email search and a phone search of one person). The report of each then also sees the others and "
                    "says what they confirm about each other. Stays in this installation.",
    )
    request_headers: list[str] | None = Field(
        None, max_length=5,
        description="Optional, for a profile that requires authorisation: request headers ('Name: value', for example "
                    "'Cookie: session=...' or 'Authorization: Bearer ...') the active tools send to the target so the "
                    "logged-in part of the application is tested. A credential: held in Redis for the scan, never "
                    "stored with it or logged, and gone when the scan has started.",
    )
    scope: Literal["external", "internal"] = Field(
        "external",
        description="External (the default): a target on the internet. Internal: a target on this network. Decides "
                    "which modules can work on it, which DNS server the scan uses, and the scope guard's rules.",
    )
    authorised_to_test: bool | None = Field(
        None,
        description="Required (true) to start a profile that tests the target actively, such as 'web-app-test': the "
                    "person starting the scan states that they are authorised to test the target.",
    )


ACTIVE_TEST_TARGET_TYPES = frozenset({"INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS"})


def _require_test_authorisation(profile, scan_request: "ScanRequest") -> None:
    """Refuse to start an active-testing profile unless the request states authorisation and the target can be tested.

    Raises HTTPException(422). The statement is recorded with the scan (``_authorised_to_test``) so the record shows who
    said what and when.
    """
    if not getattr(profile, "requires_authorisation", False):
        return
    if scan_request.authorised_to_test is not True:
        raise HTTPException(
            status_code=422,
            detail=f"The '{profile.name}' profile tests the target actively. Confirm that you are authorised to test "
                   "this target (authorised_to_test = true) to start it.",
        )
    from spiderfoot import SpiderFootHelpers
    import re
    target = (scan_request.target or "").strip()
    ttype = "BGP_AS_OWNER" if re.fullmatch(r"(?i)AS\d+", target) else SpiderFootHelpers.targetTypeFromString(target)
    if ttype not in ACTIVE_TEST_TARGET_TYPES:
        raise HTTPException(
            status_code=422,
            detail=f"The '{profile.name}' profile tests a web application: the target must be a domain name or an IP "
                   f"address, not a {ttype or 'value of unknown type'}.",
        )


def _stash_request_headers(profile, scan_request: "ScanRequest", scan_id: str) -> None:
    """Validate the optional authentication headers and hand them to Redis (never to the database or the task arguments)."""
    if not scan_request.request_headers:
        return
    from spiderfoot import auth_headers
    if not getattr(profile, "requires_authorisation", False):
        raise HTTPException(status_code=422, detail="request_headers is only accepted for a profile that tests the "
                                                    "target actively and requires authorisation.")
    try:
        headers = auth_headers.parse_headers(scan_request.request_headers)
    except auth_headers.HeaderError as e:
        raise HTTPException(status_code=422, detail=e.safe_message) from e
    if not auth_headers.stash(scan_id, headers):
        raise HTTPException(status_code=503, detail="The credential store (Redis) is not available, so the headers "
                                                    "cannot be held safely. Start the scan without them or retry.")


def invasive_modules(names) -> list[str]:
    """The modules of ``names`` whose declared type is invasive (they probe the target the way an attacker would)."""
    from spiderfoot.scan.scan_profile import module_traits
    return sorted(n for n in names if "invasive" in module_traits(n))


def _apply_token_module_limit(request: Request, modules: list, explicit: bool) -> list:
    """An access token with a module list may only start scans with those modules (see auth/token_restrictions.py)."""
    user = getattr(request.state, "user", None)
    if user is None or not getattr(user, "api_key_id", ""):
        return modules
    from spiderfoot.auth import token_restrictions as tr
    run, refused = tr.filter_modules(user.metadata or {}, list(modules), explicit)
    if refused:
        raise HTTPException(status_code=403, detail="This access token may not use these modules: " + ", ".join(sorted(refused)),
                            headers={"X-Token-Restriction": "allowed_modules"})
    return run


def _require_authorisation_for_invasive(modules, scan_request: "ScanRequest") -> None:
    """Refuse to start a scan that would run an invasive module unless the request states authorisation.

    Whatever chose the modules (a search, a profile, all modules, required data, a hand-picked list or an engine file),
    the module types decide. Raises HTTPException(422) naming the modules.
    """
    found = invasive_modules(modules)
    if found and scan_request.authorised_to_test is not True:
        raise HTTPException(
            status_code=422,
            detail=f"This scan would run {len(found)} invasive module(s) ({', '.join(found)}), which probe the target "
                   "for weaknesses. Confirm that you are authorised to test this target (authorised_to_test = true) "
                   "to start it.",
        )


def _authorisation_record(scan_request: "ScanRequest") -> dict:
    """What the person starting the scan stated about being authorised, kept with the scan (empty when nothing was stated)."""
    if scan_request.authorised_to_test is True:
        from datetime import datetime, timezone
        return {"_authorised_to_test": True, "_authorised_to_test_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    return {}


def _subject_context(scan_request: "ScanRequest") -> dict:
    """Scan configuration entries for what the owner told the scan about the subject (empty when nothing was given).

    Stored with the scan, so the report can weigh each account found by where the subject is. Nothing here is sent to any
    data source.
    """
    out: dict[str, str] = {}
    for field, key in (("subject_country", "_subject_country"), ("subject_region", "_subject_region"),
                       ("subject_label", "_subject_label")):
        value = " ".join(str(getattr(scan_request, field, "") or "").split())
        if value:
            out[key] = value[:120]
    return out


class ScheduleCreateRequest(BaseModel):
    """Request to create a recurring scan schedule."""
    name: str = Field(..., description="Schedule name")
    target: str = Field(..., description="Scan target")
    interval_minutes: int = Field(0, ge=0, description="Run every N minutes (0 = one-shot)")
    run_at: float | None = Field(None, description="Unix timestamp for one-shot execution")
    modules: list[str] | None = Field(None, description="Module list")
    type_filter: list[str] | None = Field(None, description="Event type filter")
    max_runs: int = Field(0, ge=0, description="Max runs (0 = unlimited)")
    description: str = ""
    tags: list[str] | None = None


# -----------------------------------------------------------------------
# Scan Profiles
# -----------------------------------------------------------------------

def _get_all_modules_dict() -> dict:
    """Build the all_modules dict needed by ScanProfile.resolve_modules()."""
    config = get_app_config()
    sf = SpiderFoot(config.get_config())
    return sf.getModules()


def _configured_modules() -> set[str]:
    """Names of the modules whose API key (or other credential) is saved in the live configuration."""
    from spiderfoot.scan.scan_profile import modules_with_credentials
    try:
        return modules_with_credentials(get_app_config().get_config().get("__modules__"))
    except Exception as e:
        log.warning("Could not read which modules have credentials saved: %s", e)
        return set()


def _profile_to_dict(p, all_modules: dict, configured: set[str] | None = None) -> dict:
    """Serialize a ScanProfile, resolving effective modules.

    ``modules`` is what a scan started now would run: the profile's own modules plus those of its optional
    (keyed) modules whose credentials are saved.
    """
    resolved = p.resolve_modules(all_modules, configured)
    optional = p.optional_candidates(all_modules)
    return {
        "name": p.name,
        "display_name": p.display_name,
        "description": p.description,
        "category": p.category.value if hasattr(p.category, "value") else str(p.category),
        "module_count": len(resolved),
        "modules": resolved,
        "optional_total": len(optional),
        "optional_active": [m for m in optional if m in resolved],
        "optional_inactive": [m for m in optional if m not in resolved],
        "tags": p.tags,
        "max_threads": p.max_threads,
        "timeout_minutes": p.timeout_minutes,
        "disable_expansion": getattr(p, "disable_expansion", False),
        "requires_authorisation": getattr(p, "requires_authorisation", False),
    }


def _with_module_option_overrides(sf_config: dict, overrides: dict) -> dict:
    """A copy of the scan configuration with per-module option values applied (the profile's settings).

    Only options the module actually has are set; unknown modules are ignored.
    """
    import copy
    modules_cfg = copy.deepcopy(sf_config.get("__modules__") or {})
    for mod_name, values in overrides.items():
        cfg = modules_cfg.get(mod_name)
        if isinstance(cfg, dict):
            cfg.setdefault("opts", {}).update(values)
    return {**sf_config, "__modules__": modules_cfg}



# Global options a scan's own start sets (a profile's, the scope guard, stealth). Everything else global (database, Redis,
# LLM and storage settings) stays as it is now: an old scan must not put back an old infrastructure setting.
_RESTORED_GLOBALS = frozenset({"_maxthreads", "_scan_selection", "_scan_scope", "_scope_guard_mode", "_stealth_level", "_cdn_asn_check"})

_CREDENTIAL_OPT = re.compile(r"(api[_-]?key|apikey|_token$|^token$|_secret|secret$|password|pwd$|_key$)", re.IGNORECASE)


def _as_stored_type(current, value: str):
    """A stored (text) option value in the type the option currently has (the same rules as ``configUnserialize``)."""
    if isinstance(current, list):
        # Lists are stored comma-joined. Restoring one as a string broke the crawler on rc.59: its start list
        # "http://,https://" was walked character by character and every page request went to "h<address>".
        if not current:
            return current
        text = str(value)
        if isinstance(current[0], int):
            try:
                return [int(x) for x in text.split(",")] if text else []
            except ValueError:
                return current
        return text.split(",") if text else []
    if isinstance(current, bool):
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if isinstance(current, int):
        try:
            return int(value)
        except (TypeError, ValueError):
            return current
    if isinstance(current, float):
        try:
            return float(value)
        except (TypeError, ValueError):
            return current
    return value


def _config_from_scan(sf_config: dict, scanconfig: dict) -> dict:
    """The current configuration with the options the original scan ran with put back.

    A rerun used to start from the current global defaults and only reuse the module list, so everything the original
    scan was started with (a profile's settings: no netblock or subnet expansion, no ASN expansion, 4 threads) was lost
    and the new scan expanded across the whole network that owns the target. Options are restored from what the scan
    stored. Credentials are not: the current key is used, never a stale or since-removed one.
    """
    import copy
    cfg = copy.deepcopy(sf_config)
    modules_cfg = cfg.get("__modules__") or {}
    for key, value in (scanconfig or {}).items():
        if key == "_modulesenabled":
            continue
        if ":" in key:
            mod, opt = key.split(":", 1)
            if _CREDENTIAL_OPT.search(opt):
                continue
            opts = (modules_cfg.get(mod) or {}).get("opts")
            if isinstance(opts, dict) and opt in opts:
                opts[opt] = _as_stored_type(opts[opt], value)
        elif key in _RESTORED_GLOBALS:
            cfg[key] = _as_stored_type(cfg.get(key), value)
    return cfg


def _needs_fresh_authorisation(scanconfig: dict) -> bool:
    """True for a scan that was started with the "authorised to test" confirmation, or that ran an invasive module.

    A statement of authorisation belongs to one start; a rerun must not reuse it silently. A scan from before every
    invasive module needed the confirmation is caught by its module list.
    """
    cfg = scanconfig or {}
    if str(cfg.get("_authorised_to_test", "")).strip().lower() in ("1", "true", "yes", "on"):
        return True
    return bool(invasive_modules(str(cfg.get("_modulesenabled") or "").split(",")))


def _reliable_modules(sf: SpiderFoot, names: list[str]) -> list[str]:
    """Drop the modules whose type is unreliable from an automatically built list (a profile or an explicit module
    list can still name them)."""
    from spiderfoot.scan.scan_profile import module_traits
    loaded = sf.opts.get("__modules__") or {}
    return [n for n in names if "unreliable" not in module_traits(n, loaded.get(n))]


def _modules_for_required_data(sf: SpiderFoot, event_types: list[str]) -> list[str]:
    """Modules needed to produce the given data types.

    Starts with every module that produces one of the types, then keeps adding the modules that
    produce what those modules need as input, until nothing new is added (the classic SpiderFoot
    "by required data" selection). Error-prone and deprecated modules are left out.
    """
    selected = set(_reliable_modules(sf, sf.modulesProducing(list(event_types))))
    frontier = set(selected)
    while frontier:
        needed = [e for e in sf.eventsToModules(list(frontier)) if e not in ("*", "ROOT")]
        found = set(_reliable_modules(sf, sf.modulesProducing(needed))) if needed else set()
        frontier = found - selected
        selected |= frontier
    return sorted(selected)


@router.get("/scan-profiles", summary="List available scan profiles")
def list_scan_profiles(api_key: str = api_key_dep):
    """Return all built-in and custom scan profiles."""
    try:
        from spiderfoot.scan.scan_profile import get_profile_manager
        pm = get_profile_manager()
        all_modules = _get_all_modules_dict()
        configured = _configured_modules()
        profiles = [_profile_to_dict(p, all_modules, configured) for p in pm.list_profiles()]
        return {"profiles": profiles, "total": len(profiles)}
    except Exception as e:
        log.warning("Failed to load scan profiles: %s", e)
        return {"profiles": [], "total": 0}


@router.get("/search-types", summary="The searches offered on the New Scan page, each with its profile")
def list_search_types(api_key: str = api_key_dep):
    """Domain, IP address, email address, phone number, person name and ASN, each mapped to the profile it runs.

    ``target_types`` are the SpiderFoot target types a search accepts; ``profile_info`` is what a scan started now
    would run (including the keyed modules whose credentials are saved).
    """
    try:
        from spiderfoot.scan.scan_profile import SEARCH_TYPES, get_profile_manager
        pm = get_profile_manager()
        all_modules = _get_all_modules_dict()
        configured = _configured_modules()
        out = []
        for st in SEARCH_TYPES:
            p = pm.get(st["profile"])
            out.append({**st, "profile_info": _profile_to_dict(p, all_modules, configured) if p else None})
        return {"search_types": out, "total": len(out)}
    except Exception as e:
        log.warning("Failed to load search types: %s", e)
        return {"search_types": [], "total": 0}


@router.get("/scan-profiles/{profile_name}", summary="Get a specific scan profile")
def get_scan_profile(profile_name: str, api_key: str = api_key_dep):
    """Return details of a specific scan profile."""
    try:
        from spiderfoot.scan.scan_profile import get_profile_manager
        pm = get_profile_manager()
        p = pm.get(profile_name)
        if not p:
            raise HTTPException(status_code=404, detail=f"Profile '{profile_name}' not found")
        all_modules = _get_all_modules_dict()
        result = _profile_to_dict(p, all_modules, _configured_modules())
        result["select_all"] = p.select_all
        result["include_traits"] = p.include_traits
        result["exclude_traits"] = p.exclude_traits
        result["include_categories"] = p.include_categories
        return result
    except HTTPException:
        raise
    except Exception as e:
        log.warning("Failed to load scan profile '%s': %s", profile_name, e)
        raise HTTPException(status_code=500, detail="Failed to load profile")


# -----------------------------------------------------------------------
# Background task helper
# -----------------------------------------------------------------------

def start_scan_background(
    scan_id: str,
    scan_name: str,
    target: str,
    target_type: str,
    modules: list,
    type_filter: list,
    config: dict,
    stealth_level: str | None = None,
) -> None:
    """Launch a SpiderFoot scan for the given target and modules.

    NOTE: This is intentionally a sync function (not async) so that FastAPI's
    BackgroundTasks runs it in a thread pool instead of blocking the event loop.
    """
    dispatch_scan(scan_id, scan_name, target, target_type, modules, config, stealth_level)


def dispatch_scan(
    scan_id: str,
    scan_name: str,
    target: str,
    target_type: str,
    modules: list,
    config: dict,
    stealth_level: str | None = None,
) -> str:
    """Hand a scan to an executor that is isolated from the API workers.

    Prefers the Celery ``scan`` queue. If Celery cannot take it, the scan runs
    in its own detached process. A scan is never run inside an API worker: the
    uvicorn supervisor SIGKILLs a worker that is slow to answer its health
    ping, and that used to take any scan running in it down silently.

    Returns "celery" or "process".
    """
    celery_error = None
    try:
        from spiderfoot.celery_app import is_celery_available
        if is_celery_available():
            from spiderfoot.tasks.scan import run_scan
            kwargs = {
                "scan_name": scan_name,
                "scan_id": scan_id,
                "target_value": target,
                "target_type": target_type,
                "module_list": modules,
                "global_opts": config,
            }
            if stealth_level:
                kwargs["stealth_level"] = stealth_level
            run_scan.apply_async(kwargs=kwargs, task_id=scan_id, queue="scan")
            log.info("Scan %s dispatched to Celery worker (stealth=%s)", scan_id, stealth_level or "none")
            return "celery"
        celery_error = "broker unreachable (see sf.celery warning)"
    except Exception as e:
        celery_error = f"{type(e).__name__}: {e}"

    log.warning("Celery dispatch unavailable for scan %s (%s) - running it in a detached process", scan_id, celery_error)
    if stealth_level:
        from spiderfoot.recon.stealth_integration import engine_level
        config = {**config, "_stealth_level": engine_level(stealth_level)}
    _spawn_isolated_scan(scan_id, scan_name, target, target_type, modules, config)
    return "process"


def _spawn_isolated_scan(
    scan_id: str, scan_name: str, target: str, target_type: str, modules: list, config: dict,
) -> None:
    """Run a scan in a new session-leader process that outlives the API worker."""
    import json
    import subprocess
    import sys
    import threading

    payload = json.dumps({
        "scan_name": scan_name, "scan_id": scan_id, "target": target,
        "target_type": target_type, "modules": modules, "config": config,
    }, default=str)
    proc = subprocess.Popen(
        [sys.executable, "-m", "spiderfoot.scan.isolated_runner"],
        stdin=subprocess.PIPE, start_new_session=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(payload.encode())
    proc.stdin.close()
    # Reap the child when it exits so it does not linger as a zombie.
    threading.Thread(target=proc.wait, daemon=True, name=f"scan-wait-{scan_id}").start()
    log.info("Scan %s started in detached process pid=%d", scan_id, proc.pid)


# -----------------------------------------------------------------------
# Static routes (MUST come before parameterized routes)
# -----------------------------------------------------------------------


MAX_MULTI_SCAN_IDS = 50  # hard cap on multi-scan batch endpoints
_SAFE_ID_RE = _re.compile(r"^[a-zA-Z0-9_\-]{1,64}$")


def _validate_multi_ids(raw: str) -> list[str]:
    """Split comma-separated IDs, validate each against SafeId pattern."""
    parts = [s.strip() for s in raw.split(",") if s.strip()]
    if len(parts) > MAX_MULTI_SCAN_IDS:
        raise HTTPException(
            status_code=400,
            detail=f"Too many scan IDs (max {MAX_MULTI_SCAN_IDS})",
        )
    for sid in parts:
        if not _SAFE_ID_RE.match(sid):
            raise HTTPException(status_code=422, detail=f"Invalid scan ID: {sid!r}")
    return parts


@router.get("/scans/export-multi")
async def export_scan_json_multi(
    ids: str,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> StreamingResponse:
    """Export event results for multiple scans as JSON."""
    id_parts = _validate_multi_ids(ids)
    scaninfo: list = []
    scan_name = ""

    for scan_id in id_parts:
        record = svc.get_scan(scan_id)
        if record is None:
            continue
        scan_name = record.name
        for row in svc.get_events(scan_id):
            if row[4] == "ROOT":
                continue
            lastseen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
            event_data = str(row[1]).replace("<SFURL>", "").replace("</SFURL>", "")
            scaninfo.append({
                "data": event_data,
                "event_type": row[4],
                "module": str(row[3]),
                "source_data": str(row[2]),
                "false_positive": row[13] if len(row) > 13 else None,
                "last_seen": lastseen,
                "scan_name": record.name,
                "scan_target": record.target,
            })

    id_list = id_parts
    if len(id_list) > 1 or not scan_name:
        fname = "SpiderFoot.json"
    else:
        fname = f"{scan_name}-SpiderFoot.json"

    return StreamingResponse(
        iter([json.dumps(scaninfo, ensure_ascii=False)]),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={safe_filename(fname)}", "Pragma": "no-cache"},
    )


@router.get("/scans/viz-multi")
async def export_scan_viz_multi(
    ids: str,
    gexf: str = "1",
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> Response:
    """Export entities from multiple scans in GEXF format."""
    if not ids:
        raise HTTPException(status_code=400, detail="No scan IDs provided")

    id_parts_viz = _validate_multi_ids(ids)

    data: list = []
    roots: list = []
    scan_name = ""

    for scan_id in id_parts_viz:
        record = svc.get_scan(scan_id)
        if record is None:
            continue
        data += svc.get_events(scan_id, filter_fp=True)
        roots.append(record.target)
        scan_name = record.name

    if not data:
        raise HTTPException(status_code=404, detail="No data found for these scans")

    if gexf == "0":
        raise HTTPException(status_code=501, detail="Graph JSON for multi-scan not implemented")

    id_list = id_parts_viz
    fname = (
        f"{scan_name}-SpiderFoot.gexf"
        if len(id_list) == 1 and scan_name
        else "SpiderFoot.gexf"
    )
    gexf_data = SpiderFootHelpers.buildGraphGexf(roots, "SpiderFoot Export", data)
    return Response(
        gexf_data,
        media_type="application/gexf",
        headers={"Content-Disposition": f"attachment; filename={safe_filename(fname)}", "Pragma": "no-cache"},
    )


@router.post("/scans/rerun-multi")
async def rerun_scan_multi(
    ids: str,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Rerun multiple scans."""
    config = get_app_config()
    cfg = deepcopy(config.get_config())
    dbh = svc.dbh
    new_scan_ids: list = []

    id_parts_rerun = _validate_multi_ids(ids)

    for scan_id in id_parts_rerun:
        record = svc.get_scan(scan_id)
        if record is None:
            continue
        scanconfig = dbh.scanConfigGet(scan_id)
        if not record.target or not scanconfig:
            continue
        if _needs_fresh_authorisation(scanconfig):
            continue          # an actively-testing scan needs its authorisation confirmed again: not rerun in bulk
        modlist = scanconfig["_modulesenabled"].split(",")
        if "sfp__stor_stdout" in modlist:
            modlist.remove("sfp__stor_stdout")
        target_type = SpiderFootHelpers.targetTypeFromString(record.target)
        if target_type is None:
            continue
        new_scan_id = SpiderFootHelpers.genScanInstanceId()
        try:
            dispatch_scan(new_scan_id, record.name, record.target, target_type, modlist, _config_from_scan(cfg, scanconfig))
        except Exception as e:
            continue
        while dbh.scanInstanceGet(new_scan_id) is None:
            await asyncio.sleep(1)
        new_scan_ids.append(new_scan_id)

    return {"new_scan_ids": new_scan_ids, "message": f"{len(new_scan_ids)} scans rerun started"}


# -----------------------------------------------------------------------
# Bulk operations
# -----------------------------------------------------------------------

class BulkScanRequest(BaseModel):
    """Request body for bulk scan operations."""
    scan_ids: list[str] = Field(..., description="List of scan IDs to operate on", min_length=1, max_length=100)


@router.post("/scans/bulk/stop")
async def bulk_stop_scans(
    request: BulkScanRequest,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Stop multiple scans in one request."""
    results = {"stopped": [], "not_found": [], "already_finished": [], "errors": []}
    for scan_id in request.scan_ids:
        try:
            record = svc.get_scan(scan_id)
            if record is None:
                results["not_found"].append(scan_id)
                continue
            status = record.status if hasattr(record, "status") else str(record)
            if status in (DB_STATUS_FINISHED, DB_STATUS_ABORTED, DB_STATUS_ERROR_FAILED):
                results["already_finished"].append(scan_id)
                continue
            svc.stop_scan(scan_id)
            results["stopped"].append(scan_id)
            if _hooks:
                try:
                    _hooks.on_stopped(scan_id)
                except Exception as e:
                    log.debug("on_stopped hook failed for scan %s: %s", scan_id, e)
        except Exception as e:
            log.error("Bulk stop failed for %s: %s", scan_id, e)
            results["errors"].append({"scan_id": scan_id, "error": "Operation failed"})
    return {
        **results,
        "summary": {
            "stopped": len(results["stopped"]),
            "not_found": len(results["not_found"]),
            "already_finished": len(results["already_finished"]),
            "errors": len(results["errors"]),
        },
    }


@router.post("/scans/bulk/delete")
async def bulk_delete_scans(
    request: BulkScanRequest,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Delete multiple scans in one request."""
    results = {"deleted": [], "not_found": [], "errors": []}
    for scan_id in request.scan_ids:
        try:
            record = svc.get_scan(scan_id)
            if record is None:
                results["not_found"].append(scan_id)
                continue
            svc.delete_scan(scan_id)
            _unlink_deleted_scan(scan_id)
            results["deleted"].append(scan_id)
            if _hooks:
                try:
                    _hooks.on_deleted(scan_id)
                except Exception as e:
                    log.debug("on_deleted hook failed for scan %s: %s", scan_id, e)
        except Exception as e:
            log.error("Bulk delete failed for %s: %s", scan_id, e)
            results["errors"].append({"scan_id": scan_id, "error": "Operation failed"})
    return {
        **results,
        "summary": {
            "deleted": len(results["deleted"]),
            "not_found": len(results["not_found"]),
            "errors": len(results["errors"]),
        },
    }


@router.post("/scans/bulk/archive")
async def bulk_archive_scans(
    request: BulkScanRequest,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Archive multiple scans in one request."""
    results = {"archived": [], "not_found": [], "errors": []}
    for scan_id in request.scan_ids:
        try:
            record = svc.get_scan(scan_id)
            if record is None:
                results["not_found"].append(scan_id)
                continue
            svc.archive(scan_id)
            results["archived"].append(scan_id)
            if _hooks:
                try:
                    _hooks.on_archived(scan_id)
                except Exception as e:
                    log.debug("on_archived hook failed for scan %s: %s", scan_id, e)
        except Exception as e:
            log.error("Bulk archive failed for %s: %s", scan_id, e)
            results["errors"].append({"scan_id": scan_id, "error": "Operation failed"})
    return {
        **results,
        "summary": {
            "archived": len(results["archived"]),
            "not_found": len(results["not_found"]),
            "errors": len(results["errors"]),
        },
    }


# -----------------------------------------------------------------------
# Recurring scan schedules
# -----------------------------------------------------------------------

@router.get("/scans/schedules")
async def list_schedules(api_key: str = optional_auth_dep) -> dict:
    """List all recurring scan schedules."""
    try:
        from spiderfoot.scan.recurring_schedule import get_recurring_scheduler
        scheduler = get_recurring_scheduler()
        schedules = scheduler.list_all()
        return {
            "schedules": [s.to_dict() for s in schedules],
            "count": len(schedules),
            "stats": scheduler.stats(),
        }
    except Exception as e:
        log.error("Failed to list schedules: %s", e)
        raise HTTPException(status_code=500, detail="Failed to list schedules") from e


@router.post("/scans/schedules", status_code=201)
async def create_schedule(
    body: ScheduleCreateRequest,
    api_key: str = api_key_dep,
) -> dict:
    """Create a new recurring scan schedule."""
    if not body.interval_minutes and not body.run_at:
        raise HTTPException(
            status_code=422,
            detail="Either interval_minutes (>0) or run_at must be provided",
        )
    try:
        from spiderfoot.scan.recurring_schedule import get_recurring_scheduler
        scheduler = get_recurring_scheduler()
        schedule = scheduler.add_schedule(
            name=body.name,
            target=body.target,
            interval_minutes=body.interval_minutes,
            run_at=body.run_at,
            modules=body.modules,
            type_filter=body.type_filter,
            max_runs=body.max_runs,
            description=body.description,
            tags=body.tags,
        )
        return {
            "schedule_id": schedule.schedule_id,
            "message": "Schedule created",
            **schedule.to_dict(),
        }
    except Exception as e:
        log.error("Failed to create schedule: %s", e)
        raise HTTPException(status_code=500, detail="Failed to create schedule") from e


@router.get("/scans/schedules/{schedule_id}")
async def get_schedule(schedule_id: str, api_key: str = optional_auth_dep) -> dict:
    """Get details of a specific scan schedule."""
    from spiderfoot.scan.recurring_schedule import get_recurring_scheduler
    scheduler = get_recurring_scheduler()
    s = scheduler.get(schedule_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return s.to_dict()


@router.delete("/scans/schedules/{schedule_id}")
async def delete_schedule(schedule_id: str, api_key: str = api_key_dep) -> dict:
    """Delete a scan schedule."""
    from spiderfoot.scan.recurring_schedule import get_recurring_scheduler
    scheduler = get_recurring_scheduler()
    if not scheduler.remove(schedule_id):
        raise HTTPException(status_code=404, detail="Schedule not found")
    return {"schedule_id": schedule_id, "message": "Schedule deleted"}


@router.post("/scans/schedules/{schedule_id}/pause")
async def pause_schedule(schedule_id: str, api_key: str = api_key_dep) -> dict:
    """Pause a recurring scan schedule."""
    from spiderfoot.scan.recurring_schedule import get_recurring_scheduler
    scheduler = get_recurring_scheduler()
    if not scheduler.pause(schedule_id):
        raise HTTPException(status_code=404, detail="Schedule not found or not active")
    return {"schedule_id": schedule_id, "status": "paused"}


@router.post("/scans/schedules/{schedule_id}/resume")
async def resume_schedule(schedule_id: str, api_key: str = api_key_dep) -> dict:
    """Resume a paused scan schedule."""
    from spiderfoot.scan.recurring_schedule import get_recurring_scheduler
    scheduler = get_recurring_scheduler()
    if not scheduler.resume(schedule_id):
        raise HTTPException(status_code=404, detail="Schedule not found or not paused")
    s = scheduler.get(schedule_id)
    return {
        "schedule_id": schedule_id,
        "status": "active",
        "next_run_at": s.next_run_at if s else None,
    }


# -----------------------------------------------------------------------
# Parameterized (CRUD + lifecycle) routes
# -----------------------------------------------------------------------


@router.get("/scans")
async def list_scans(
    params: PaginationParams = Depends(),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """List all scans with pagination."""
    try:
        records = svc.list_scans()
        dicts = [r.to_dict() for r in records]
        return paginate(dicts, params)
    except Exception as e:
        log.error("Failed to list scans: %s", e)
        raise HTTPException(status_code=500, detail="Failed to list scans") from e


@router.get("/scans/search")
async def search_scans(
    q: str | None = Query(None, description="Filter by name, target or scan ID (substring match)"),
    target: str | None = Query(None, description="Filter by target (substring match)"),
    status: str | None = Query(None, description="Filter by status (RUNNING, FINISHED, ABORTED, etc.)"),
    tag: str | None = Query(None, description="Filter by tag"),
    started_after: str | None = Query(None, description="Scans started after this ISO timestamp"),
    started_before: str | None = Query(None, description="Scans started before this ISO timestamp"),
    module: str | None = Query(None, description="Scans that used this module"),
    sort_by: str | None = Query("started", description="Sort field: started, target, status"),
    sort_order: str | None = Query("desc", description="Sort order: asc or desc"),
    limit: int = Query(50, ge=1, le=500, description="Max results"),
    offset: int = Query(0, ge=0, description="Offset for pagination"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Search and filter scans by target, status, tags, date range, and module.

    Returns matching scans with facets (status counts, target summary).
    """
    try:
        records = svc.list_scans()
        dicts = [r.to_dict() for r in records]
        metadata = svc.all_metadata() if tag else {}
        modules_of = svc.all_modules() if module else {}

        # Apply filters
        filtered = []
        for s in dicts:
            if q and not any(q.lower() in str(s.get(k) or "").lower() for k in ("name", "target", "scan_id")):
                continue

            # Target substring match
            if target:
                scan_target = str(s.get("target", s.get("name", "")))
                if target.lower() not in scan_target.lower():
                    continue

            # Status match
            if status:
                scan_status = str(s.get("status", "")).upper()
                if scan_status != status.upper():
                    continue

            # Tag match
            if tag:
                scan_tags = metadata.get(s.get("scan_id"), {}).get(_TAGS_KEY, [])
                if tag.lower() not in [t.lower() for t in scan_tags]:
                    continue

            # Date range
            scan_started = s.get("started", s.get("created", 0))
            if started_after:
                try:
                    from datetime import datetime
                    threshold = datetime.fromisoformat(started_after.replace("Z", "+00:00")).timestamp()
                    if isinstance(scan_started, (int, float)) and scan_started < threshold:
                        continue
                except (ValueError, TypeError):
                    pass

            if started_before:
                try:
                    from datetime import datetime
                    threshold = datetime.fromisoformat(started_before.replace("Z", "+00:00")).timestamp()
                    if isinstance(scan_started, (int, float)) and scan_started > threshold:
                        continue
                except (ValueError, TypeError):
                    pass

            # Module filter
            if module and module not in modules_of.get(s.get("scan_id"), []):
                continue

            filtered.append(s)

        # Build facets before pagination
        status_counts: dict = {}
        for s in filtered:
            st = str(s.get("status", "UNKNOWN")).upper()
            status_counts[st] = status_counts.get(st, 0) + 1

        # Sort
        sort_key = sort_by if sort_by in ("started", "target", "status") else "started"
        reverse = sort_order != "asc"
        filtered.sort(
            key=lambda s: s.get(sort_key, s.get("created", "")),
            reverse=reverse,
        )

        # Pagination
        total = len(filtered)
        page = filtered[offset : offset + limit]

        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "scans": page,
            "facets": {
                "status": status_counts,
            },
        }
    except Exception as e:
        log.error("Failed to search scans: %s", e)
        raise HTTPException(status_code=500, detail="Failed to search scans") from e


@router.post("/scans", status_code=201, response_model=ScanCreateResponse)
async def create_scan(
    request: Request,
    scan_request: ScanRequest,
    background_tasks: BackgroundTasks,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanCreateResponse:
    """Create and start a new scan."""
    try:
        config = with_fresh_settings(get_app_config())   # not the cached copy: a setting saved a moment ago must reach this scan
        scan_id = SpiderFootHelpers.genScanInstanceId()
        target_type = SpiderFootHelpers.targetTypeFromString(scan_request.target)
        if not target_type:
            raise HTTPException(status_code=422, detail="Invalid target")

        sf = SpiderFoot(config.get_config())
        sf_config = config.get_config()
        selection = "All modules"

        # If an engine profile is specified, load it and merge settings
        if scan_request.engine:
            try:
                from spiderfoot.scan.scan_engine import ScanEngineLoader
                loader = ScanEngineLoader()
                engine = loader.load(scan_request.engine)
                modules = engine.get_enabled_modules()
                sf_config = engine.to_sf_config(sf_config)
                selection = f"Engine: {scan_request.engine}"
                log.info("Using scan engine '%s' for scan %s", scan_request.engine, scan_id)
            except Exception as e:
                log.warning("Invalid engine configuration: %s", e)
                raise HTTPException(status_code=422, detail="Invalid engine configuration")
        elif scan_request.profile:
            # Load modules from a scan profile (e.g. "tools-only", "quick-recon")
            try:
                from spiderfoot.scan.scan_profile import get_profile_manager, modules_with_credentials
                pm = get_profile_manager()
                profile = pm.get(scan_request.profile)
                if not profile:
                    raise HTTPException(
                        status_code=422,
                        detail=f"Unknown scan profile: '{scan_request.profile}'",
                    )
                all_mods = _get_all_modules_dict()
                _require_test_authorisation(profile, scan_request)
                _stash_request_headers(profile, scan_request, scan_id)
                modules = profile.resolve_modules(all_mods, modules_with_credentials(sf_config.get("__modules__")))
                # A profile is more than a module list: apply its settings to this scan only. Its per-module options
                # (and, for the IP and ASN profiles, the switching off of neighbour expansion) used to be ignored here.
                sf_config = {**sf_config, **(profile.option_overrides or {})}
                module_overrides = profile.module_option_overrides(all_mods, modules)
                if module_overrides:
                    sf_config = _with_module_option_overrides(sf_config, module_overrides)
                if profile.max_threads:
                    sf_config["_maxthreads"] = int(profile.max_threads)
                selection = f"Profile: {profile.display_name}"
                log.info(
                    "Using scan profile '%s' (%d modules) for scan %s",
                    scan_request.profile, len(modules), scan_id,
                )
            except HTTPException:
                raise
            except Exception as e:
                log.warning("Invalid scan profile: %s", e)
                raise HTTPException(status_code=422, detail="Invalid scan profile")
        elif scan_request.modules:
            modules = list(scan_request.modules)
            selection = scan_request.selection or f"Custom module list ({len(modules)} modules)"
        elif scan_request.type_filter:
            # "By Required Data": run the modules that can produce the requested data types.
            modules = _modules_for_required_data(sf, scan_request.type_filter)
            if not modules:
                raise HTTPException(status_code=422, detail="No module produces the requested data types")
            selection = f"Required data: {len(scan_request.type_filter)} types"
        else:
            # "All modules": everything that is reliable. Includes active tools and dark-web modules.
            modules = _reliable_modules(sf, sf.modulesProducing(["*"]))
            selection = "All modules"

        # Rule 2 of docs/modules/classification.md: an automatic selection follows the target. An internal target leaves
        # out the modules that only work on public targets, a public one those that only work on an internal network.
        # A module list the person picked (or an engine file) is used as it is.
        internal = scan_request.scope == "internal"
        sf_config = {**sf_config, "_scan_scope": scan_request.scope}
        if not (scan_request.engine or scan_request.modules):
            from spiderfoot.scan.scan_profile import apply_reach_rule
            modules, left_out = apply_reach_rule(sf_config.get("__modules__") or {}, modules, internal)
            if left_out["modules"]:
                log.info("Scan %s leaves out %d module(s): %s (%s)", scan_id, len(left_out["modules"]),
                         left_out["reason"], ", ".join(left_out["modules"]))
                sf_config = {**sf_config, "_reach_left_out": ",".join(left_out["modules"])}

        # Recorded with the scan's configuration so Scan Settings can show how it was launched.
        sf_config = {**sf_config, "_scan_selection": "".join(c for c in selection if c.isprintable())[:120],
                     **_subject_context(scan_request), **_authorisation_record(scan_request)}

        if not modules:
            modules = ["sfp__stor_db"]

        # Always ensure storage modules are included
        # sfp__stor_db watches all events and stores results to the database
        # It won't appear in modulesProducing() since it doesn't produce events
        for storage_mod in ["sfp__stor_db"]:
            if storage_mod not in modules:
                modules.append(storage_mod)

        modules = _apply_token_module_limit(request, modules, bool(scan_request.modules or scan_request.engine))
        _require_authorisation_for_invasive(modules, scan_request)

        try:
            svc.create_scan(scan_id, scan_request.name, scan_request.target)
        except Exception as e:
            log.error("Failed to create scan instance: %s", e)
            raise HTTPException(
                status_code=500, detail="Unable to create scan instance in database"
            ) from e

        background_tasks.add_task(
            start_scan_background,
            scan_id,
            scan_request.name,
            scan_request.target,
            target_type,
            modules,
            scan_request.type_filter,
            sf_config,
            stealth_level=scan_request.stealth_level,
        )
        return ScanCreateResponse(
            id=scan_id,
            name=scan_request.name,
            target=scan_request.target,
            status=DB_STATUS_STARTING,
            message="Scan created and starting",
        )
    except HTTPException:
        raise
    except Exception as e:
        log.error("Failed to create scan: %s", e)
        raise HTTPException(status_code=500, detail="Failed to create scan") from e
    finally:
        if _hooks:
            try:
                _hooks.on_created(scan_id, scan_request.name, scan_request.target)
            except Exception as e:
                log.debug("on_created hook failed for scan %s: %s", scan_id, e)


# NOTE: declared before /scans/{scan_id} so the parameterized route (scan_id is
# a SafeId, which also matches the literal "compare") does not shadow it.
# Starlette matches routes in declaration order.
@router.get("/scans/compare")
async def compare_scans(
    scan_a: str = Query(..., description="First scan ID"),
    scan_b: str = Query(..., description="Second scan ID"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Compare two scans and return the diff of their findings.

    Returns event types and data that are:
    - **only_in_a**: found in scan A but not scan B
    - **only_in_b**: found in scan B but not scan A
    - **common**: found in both scans

    Useful for tracking changes between re-scans of the same target.
    """
    # Verify both scans exist
    rec_a = svc.get_scan(scan_a)
    rec_b = svc.get_scan(scan_b)
    if rec_a is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_a}' not found")
    if rec_b is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_b}' not found")

    try:
        # Get events for both scans
        events_a = svc.get_events(scan_a) or []
        events_b = svc.get_events(scan_b) or []

        # Build sets of (eventType, data) tuples for comparison
        def _event_key(e):
            if isinstance(e, dict):
                return (e.get("type", e.get("eventType", "")), str(e.get("data", "")))
            if isinstance(e, (list, tuple)):            # a database row: (generated, data, module, hash, type, ...)
                return (str(e[4]), str(e[1]))
            return (getattr(e, "eventType", ""), str(getattr(e, "data", "")))

        set_a = {_event_key(e) for e in events_a}
        set_b = {_event_key(e) for e in events_b}

        only_a = set_a - set_b
        only_b = set_b - set_a
        common = set_a & set_b

        # Group by event type
        def _group_by_type(items):
            grouped = {}
            for etype, data in items:
                grouped.setdefault(etype, []).append(data)
            return grouped

        # Type-level summary
        types_a = {t for t, _ in set_a}
        types_b = {t for t, _ in set_b}

        return {
            "scan_a": {"id": scan_a, "total_events": len(events_a)},
            "scan_b": {"id": scan_b, "total_events": len(events_b)},
            "summary": {
                "only_in_a": len(only_a),
                "only_in_b": len(only_b),
                "common": len(common),
                "new_event_types_in_b": sorted(types_b - types_a),
                "removed_event_types_in_b": sorted(types_a - types_b),
            },
            "diff": {
                "only_in_a": _group_by_type(sorted(only_a)[:500]),
                "only_in_b": _group_by_type(sorted(only_b)[:500]),
            },
        }
    except Exception as e:
        log.error("Failed to compare scans %s vs %s: %s", scan_a, scan_b, e)
        raise HTTPException(status_code=500, detail="Scan comparison failed") from e


@router.get("/scans/{scan_id}")
async def get_scan(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get scan details."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    result = record.to_dict()
    try:
        result["state_machine"] = svc.get_scan_state(scan_id)
    except Exception as e:
        log.debug("Failed to retrieve state machine for scan %s: %s", scan_id, e)
    return result


# -----------------------------------------------------------------------
# Scan result / event data endpoints (consumed by WebUI)
# -----------------------------------------------------------------------


@router.get("/scans/{scan_id}/events")
async def get_scan_events(
    scan_id: SafeId,
    event_type: str = Query(None, description="Filter by event type"),
    filter_fp: bool = Query(False, description="Filter false positives"),
    q: str | None = Query(None, max_length=500, description="Text in the data, the module or the source data"),
    correlation_id: str | None = Query(None, max_length=64, description="Only the results behind this correlation"),
    limit: int | None = Query(None, ge=1, le=5000, description="Results per page; without it, all results at once"),
    offset: int = Query(0, ge=0, description="Results to skip"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get scan result events as JSON.

    With ``limit``, ``q`` or ``correlation_id`` the answer is one page (200 results unless ``limit`` says otherwise),
    ``total`` counts every match, and each result also has ``source_data`` and ``false_positive``.
    """
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if limit or q or correlation_id:
        rows, total = svc.get_events_page(
            scan_id, eventType=event_type or "", query=q or "", filterFp=filter_fp,
            correlationId=correlation_id or "", limit=limit or 200, offset=offset)
        keys = ("generated", "data", "module", "hash", "type", "source_event_hash", "confidence", "visibility", "risk",
                "false_positive", "source_data")
        events = [dict(zip(keys, row)) for row in rows]
        for event in events:
            event["false_positive"] = bool(event["false_positive"])
        return {"events": events, "total": total}
    rows = svc.get_events(scan_id, event_type=event_type or "ALL", filter_fp=filter_fp)
    events = []
    for row in rows:
        # DB returns: (generated, data, module, hash, type, source_event_hash, confidence, visibility, risk)
        events.append({
            "generated": row[0] if len(row) > 0 else 0,
            "data": row[1] if len(row) > 1 else "",
            "module": row[2] if len(row) > 2 else "",
            "hash": row[3] if len(row) > 3 else "",
            "type": row[4] if len(row) > 4 else "",
            "source_event_hash": row[5] if len(row) > 5 else "ROOT",
            "confidence": row[6] if len(row) > 6 else 100,
            "visibility": row[7] if len(row) > 7 else 100,
            "risk": row[8] if len(row) > 8 else 0,
        })
    return {"events": events, "total": len(events)}


@router.get("/scans/{scan_id}/summary")
async def get_scan_summary(
    scan_id: SafeId,
    by: str = Query("type", description="Group by: type, module, entity"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get scan result summary grouped by type/module/entity."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    rows = svc.get_result_summary(scan_id, by)
    # DB returns: (type/module/data, event_descr, last_in, total, utotal)
    summary = []
    for row in rows:
        summary.append({
            "key": row[0] if len(row) > 0 else "",
            "description": row[1] if len(row) > 1 else "",
            "last_in": row[2] if len(row) > 2 else 0,
            "total": row[3] if len(row) > 3 else 0,
            "unique_total": row[4] if len(row) > 4 else 0,
        })
    # Also produce a simple dict form for the WebUI client
    summary_dict = {row[0]: row[3] for row in rows if len(row) > 3}
    return {"summary": summary_dict, "details": summary, "total_types": len(summary)}


@router.get("/scans/{scan_id}/logs")
async def get_scan_logs(
    scan_id: SafeId,
    limit: int = Query(None, description="Max log entries"),
    offset: int = Query(0, description="Offset (fromRowId)"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get scan log entries."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    rows = svc.get_scan_logs(scan_id, limit=limit, from_row_id=offset)
    # DB returns: (generated, component, type, message, rowid)
    logs = []
    for row in rows:
        logs.append({
            "generated": row[0] if len(row) > 0 else 0,
            "component": row[1] if len(row) > 1 else "",
            "type": row[2] if len(row) > 2 else "",
            "message": row[3] if len(row) > 3 else "",
            "rowid": row[4] if len(row) > 4 else 0,
        })
    return {"logs": logs, "total": len(logs)}


@router.get("/scans/{scan_id}/history")
async def get_scan_history(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get scan result history (counts over time)."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    rows = svc.get_result_history(scan_id)
    # DB returns: (hourmin, type, count)
    history = []
    for row in rows:
        history.append({
            "time": row[0] if len(row) > 0 else "",
            "type": row[1] if len(row) > 1 else "",
            "count": row[2] if len(row) > 2 else 0,
        })
    return {"history": history}


@router.get("/scans/{scan_id}/events/unique")
async def get_scan_events_unique(
    scan_id: SafeId,
    event_type: str = Query("ALL", description="Filter by event type"),
    filterfp: bool = Query(False, description="Filter false positives"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get unique scan result events."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    rows = svc.get_unique_events(scan_id, event_type, filterfp)
    # DB returns: (data, type, count)
    events = []
    for row in rows:
        events.append({
            "data": row[0] if len(row) > 0 else "",
            "type": row[1] if len(row) > 1 else "",
            "count": row[2] if len(row) > 2 else 0,
        })
    return {"events": events, "total": len(events)}


@router.get("/scans/{scan_id}/correlations")
async def get_scan_correlations(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get scan correlations."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    rows = svc.get_correlations(scan_id)
    correlations = []
    for row in rows:
        if isinstance(row, dict):
            correlations.append(row)
        elif isinstance(row, (list, tuple)):
            # DB returns: id, title, rule_id, rule_risk, rule_name,
            #             rule_descr, rule_logic, event_count
            correlations.append({
                "id": row[0] if len(row) > 0 else "",
                "title": row[1] if len(row) > 1 else "",
                "rule_id": row[2] if len(row) > 2 else "",
                "rule_risk": row[3] if len(row) > 3 else "",
                "rule_name": row[4] if len(row) > 4 else "",
                "rule_descr": row[5] if len(row) > 5 else "",
                "rule_logic": row[6] if len(row) > 6 else "",
                "event_count": row[7] if len(row) > 7 else 0,
            })
    return {"correlations": correlations, "total": len(correlations)}


@router.get("/scans/{scan_id}/correlations/summary")
async def get_scan_correlation_summary(
    scan_id: SafeId,
    by: str = Query("risk", description="Group by: rule or risk"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get scan correlation summary."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    try:
        rows = svc.get_correlation_summary(scan_id, by)
        summary = []
        for row in rows:
            if isinstance(row, dict):
                summary.append(row)
            elif isinstance(row, (list, tuple)):
                if by == "risk":
                    summary.append({
                        "risk": row[0] if len(row) > 0 else "",
                        "total": row[1] if len(row) > 1 else 0,
                    })
                else:
                    summary.append({
                        "rule_id": row[0] if len(row) > 0 else "",
                        "rule_name": row[1] if len(row) > 1 else "",
                        "risk": row[2] if len(row) > 2 else "",
                        "description": row[3] if len(row) > 3 else "",
                        "total": row[4] if len(row) > 4 else 0,
                    })
        return {"summary": summary, "total": len(summary)}
    except Exception as e:
        log.debug("Correlation summary unavailable for %s: %s", scan_id, e)
        return {"summary": [], "total": 0}


@router.post("/scans/{scan_id}/correlations/run")
async def run_scan_correlations(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Run correlation rules against a scan's results.

    Loads all YAML correlation rules from the ``correlations/`` directory,
    executes them via ``RuleExecutor``, and stores matched correlations
    in ``tbl_scan_correlation_results``.
    """
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        import os
        from spiderfoot.correlation.rule_executor import RuleExecutor

        # Load rules
        rules_dir = os.environ.get("SF_CORRELATION_RULES_DIR", "correlations")
        rules: list[dict] = []
        if os.path.isdir(rules_dir):
            try:
                from spiderfoot.correlation.rule_loader import RuleLoader
                loader = RuleLoader(rules_dir)
                rules = loader.load_rules()
            except ImportError:
                rules = SpiderFootHelpers.loadCorrelationRulesRaw(rules_dir) or []

        if not rules:
            return {"message": "No correlation rules found", "results": 0}

        # Get a DB handle for the executor
        dbh = svc._dbh if hasattr(svc, '_dbh') else None
        if dbh is None:
            try:
                from spiderfoot import SpiderFootDb
                db_path = os.environ.get("SF_DATABASE", "spiderfoot.db")
                dbh = SpiderFootDb({"__database": db_path}, init=True)
            except Exception as exc:
                log.error("Cannot get DB handle for correlations: %s", exc)
                raise HTTPException(status_code=500, detail="DB unavailable") from exc

        executor = RuleExecutor(dbh, rules, scan_ids=[scan_id])
        raw_results = executor.run()

        total = sum(
            rule_results.get("correlations_created", 0)
            for rule_results in raw_results.values()
            if isinstance(rule_results, dict)
        )

        return {
            "message": f"Correlation complete for scan {scan_id}",
            "rules_evaluated": len(rules),
            "results": total,
        }

    except HTTPException:
        raise
    except Exception as e:
        log.error("Correlation run failed for %s: %s", scan_id, e, exc_info=True)
        raise HTTPException(status_code=500, detail="Correlation analysis failed") from e


# -----------------------------------------------------------------------
# IaC generation endpoint (Phase 2 — Steps 75-76)
# -----------------------------------------------------------------------

class IaCRequest(BaseModel):
    """Request body for IaC generation."""
    provider: str = Field("aws", description="Cloud provider: aws, azure, gcp, digitalocean, vmware")
    include_terraform: bool = Field(True, description="Include Terraform configs")
    include_ansible: bool = Field(True, description="Include Ansible playbook")
    include_docker: bool = Field(True, description="Include Docker Compose")
    include_packer: bool = Field(False, description="Include Packer configs")
    validate: bool = Field(True, description="Run schema validation on output")
    use_agent: bool = Field(False, description="Use LLM agent to validate and repair generated IaC")
    agent_max_iterations: int = Field(3, ge=1, le=5, description="Max LLM repair iterations (1-5)")


@router.post("/scans/{scan_id}/iac")
async def generate_iac(
    scan_id: SafeId,
    request: IaCRequest = Body(default=IaCRequest()),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Generate Infrastructure as Code from scan results.

    Extracts discovered services, ports, and infrastructure from scan events,
    then generates validated Terraform, Ansible, and Docker Compose configs
    that replicate the target's infrastructure.
    """
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        from spiderfoot.iac.target_replication import (
            CloudProvider,
            TargetProfileExtractor,
            TargetReplicator,
        )
        from spiderfoot.iac.schema_validation import validate_iac_bundle

        # Map string to CloudProvider enum
        provider_map = {p.value.lower(): p for p in CloudProvider}
        provider_str = request.provider.lower()
        if provider_str not in provider_map:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown provider '{request.provider}'. "
                       f"Supported: {', '.join(provider_map.keys())}",
            )
        provider = provider_map[provider_str]

        # Get scan events
        events = svc.get_events(scan_id)
        if not events:
            return {
                "scan_id": scan_id,
                "message": "No events found — run a scan first",
                "bundle": {},
                "validation": [],
            }

        # Convert DB rows to dicts for the extractor
        event_dicts = []
        for ev in events:
            if isinstance(ev, dict):
                event_dicts.append(ev)
            elif isinstance(ev, (list, tuple)) and len(ev) >= 5:
                event_dicts.append({
                    "type": ev[4] if len(ev) > 4 else "",
                    "data": ev[1] if len(ev) > 1 else "",
                    "module": ev[2] if len(ev) > 2 else "",
                    "source": ev[5] if len(ev) > 5 else "",
                })

        # Extract target profile from events
        extractor = TargetProfileExtractor()
        for ev in event_dicts:
            extractor.ingest(ev)
        profile = extractor.build()

        # Generate IaC bundle
        replicator = TargetReplicator(profile, provider=provider)
        bundle = replicator.generate()

        # Filter bundle by request flags
        filtered = {}
        if request.include_terraform and "terraform" in bundle:
            filtered["terraform"] = bundle["terraform"]
        if request.include_ansible and "ansible" in bundle:
            filtered["ansible"] = bundle["ansible"]
        if request.include_docker and "docker" in bundle:
            filtered["docker"] = bundle["docker"]
        if request.include_packer and "packer" in bundle:
            filtered["packer"] = bundle["packer"]
        if "docs" in bundle:
            filtered["docs"] = bundle["docs"]

        # Validate if requested
        validation_results = []
        if request.validate:
            raw_results = validate_iac_bundle(filtered)
            validation_results = [r.to_dict() for r in raw_results]

        all_valid = all(v.get("valid", True) for v in validation_results)
        agent_result_dict: dict = {}
        manual_fixes_required: dict[str, list[str]] = {}

        # Run LLM agent for repair if requested
        if request.use_agent:
            try:
                from spiderfoot.iac.iac_agent import IaCAgent
                from spiderfoot.ai.llm_client import LLMClient, LLMConfig
                llm_config = LLMConfig.from_env()
                llm_client = LLMClient(llm_config)
                # Hard cap at MAX_REPAIR_CYCLES; user value capped inside IaCAgent.__init__
                agent = IaCAgent(llm_client, max_iterations=request.agent_max_iterations)
                agent_result = agent.validate_and_repair(filtered, profile)
                filtered = agent_result.bundle
                agent_result_dict = agent_result.to_dict()
                manual_fixes_required = agent_result.unresolved_errors
                # Re-run deterministic validation on the (possibly repaired) bundle
                if request.validate:
                    raw_results = validate_iac_bundle(filtered)
                    validation_results = [r.to_dict() for r in raw_results]
                    all_valid = not manual_fixes_required and all(
                        v.get("valid", True) for v in validation_results
                    )
            except Exception as agent_exc:
                log.warning("IaC agent failed, returning unrepaired bundle: %s", agent_exc)
                agent_result_dict = {"error": str(agent_exc)}

        # Build the human-readable manual-fix advisory
        manual_fix_advisory: list[str] = []
        for fname, errs in manual_fixes_required.items():
            manual_fix_advisory.append(
                f"{fname}: {len(errs)} error(s) could not be resolved automatically "
                f"after {request.agent_max_iterations} repair cycle(s):"
            )
            for e in errs:
                manual_fix_advisory.append(f"  • {e}")

        return {
            "scan_id": scan_id,
            "provider": request.provider,
            "profile_summary": {
                "ip_count": len(profile.ip_addresses),
                "port_count": len(profile.open_ports),
                "service_count": len(profile.services),
                "web_server": profile.web_server,
                "os_detected": profile.operating_system,
            },
            "files": {
                category: list(files.keys())
                for category, files in filtered.items()
                if isinstance(files, dict)
            },
            "validation": validation_results,
            "all_valid": all_valid,
            "agent": agent_result_dict,
            # Errors the agent could not fix — require human attention
            "manual_fixes_required": manual_fixes_required,
            "manual_fix_advisory": manual_fix_advisory,
            "bundle": filtered,
        }

    except HTTPException:
        raise
    except Exception as e:
        log.error("IaC generation failed for %s: %s", scan_id, e, exc_info=True)
        raise HTTPException(status_code=500, detail="IaC generation failed") from e


def _unlink_deleted_scan(scan_id: str) -> None:
    """A deleted scan leaves its workspaces, and their cross-scan correlations are recalculated."""
    try:
        from spiderfoot.workspace import unlink_scan_from_workspaces
        from ..dependencies import get_app_config
        unlink_scan_from_workspaces(get_app_config().get_config(), scan_id)
    except Exception as e:
        log.warning("Could not update the workspaces of deleted scan %s: %s", scan_id, e)


@router.delete("/scans/{scan_id}", response_model=ScanDeleteResponse)
async def delete_scan(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanDeleteResponse:
    """Delete a scan."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    svc.delete_scan(scan_id)
    _unlink_deleted_scan(scan_id)
    if _hooks:
        try:
            _hooks.on_deleted(scan_id)
        except Exception as e:
            log.debug("on_deleted hook failed for scan %s: %s", scan_id, e)
    return ScanDeleteResponse()


@router.delete("/scans/{scan_id}/full", response_model=MessageResponse)
async def delete_scan_full(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> MessageResponse:
    """Delete a scan and all related data."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    svc.delete_scan_full(scan_id)
    _unlink_deleted_scan(scan_id)
    return MessageResponse(message="Scan and all related data deleted successfully")


@router.post("/scans/{scan_id}/stop", response_model=ScanStopResponse)
async def stop_scan(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanStopResponse:
    """Stop a running scan with state-machine validation."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    try:
        new_status = svc.stop_scan(scan_id)
        if _hooks:
            try:
                _hooks.on_aborted(scan_id, reason="API stop request")
            except Exception as e:
                log.debug("on_aborted hook failed for scan %s: %s", scan_id, e)
        return ScanStopResponse(message="Scan stopped successfully", status=new_status)
    except ScanServiceError as e:
        log.warning("Scan operation conflict: %s", e)
        raise HTTPException(status_code=409, detail="Scan operation conflict") from e


@router.post("/scans/{scan_id}/retry")
async def retry_scan(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Retry a failed or aborted scan by creating a new scan with the same configuration.

    The original scan is preserved for reference.  A new scan is created
    with the same target, modules, and configuration, and optionally
    started immediately.
    """
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan_dict = record.to_dict()
    status = str(scan_dict.get("status", "")).upper()

    # Only allow retry of non-running scans
    if status in (DB_STATUS_RUNNING, DB_STATUS_STARTING, DB_STATUS_STARTED):
        raise HTTPException(
            status_code=409,
            detail=f"Cannot retry a scan in '{status}' state — stop it first",
        )

    try:
        from spiderfoot import SpiderFootHelpers

        # Get the original scan config
        dbh = svc._dbh if hasattr(svc, '_dbh') else None
        scan_config = {}
        original_target = scan_dict.get("target", scan_dict.get("name", ""))
        original_modules = scan_dict.get("modules", [])

        if dbh and hasattr(dbh, 'scanConfigGet'):
            try:
                scan_config = dbh.scanConfigGet(scan_id) or {}
            except Exception as e:
                log.debug("Failed to retrieve scan config for %s: %s", scan_id, e)

        new_scan_id = SpiderFootHelpers.genScanInstanceId()

        # Create the new scan entry
        if dbh and hasattr(dbh, 'scanInstanceCreate'):
            scan_name = f"{scan_dict.get('name', original_target)} (Retry)"
            dbh.scanInstanceCreate(new_scan_id, scan_name, original_target)
            if scan_config:
                dbh.scanConfigSet(new_scan_id, scan_config)

        # Copy metadata (including tags, annotations) from original
        try:
            original_meta = svc.get_metadata(scan_id) or {}
            if original_meta:
                retry_meta = dict(original_meta)
                retry_meta["_retry_of"] = scan_id
                retry_meta["_retry_reason"] = status
                svc.set_metadata(new_scan_id, retry_meta)
        except Exception as e:
            log.debug("Failed to copy metadata from scan %s to %s: %s", scan_id, new_scan_id, e)

        if _hooks:
            try:
                _hooks.on_created(new_scan_id, original_target)
            except Exception as e:
                log.debug("on_created hook failed for retry scan %s: %s", new_scan_id, e)

        return {
            "original_scan_id": scan_id,
            "original_status": status,
            "new_scan_id": new_scan_id,
            "target": original_target,
            "message": "New scan created from original configuration. Start it with POST /scans/{id}/start.",
        }
    except HTTPException:
        raise
    except Exception as e:
        log.error("Failed to retry scan %s: %s", scan_id, e)
        raise HTTPException(status_code=500, detail="Failed to retry scan") from e


# -----------------------------------------------------------------------
# Export endpoints
# -----------------------------------------------------------------------


_EXPORT_HEADINGS = ["Updated", "Type", "Module", "Source", "F/P", "Data"]


def _export_rows(svc: ScanService, scan_id: str, events: list, all_events: list | None = None) -> list[list]:
    """The rows of a results download: Updated, Type, Module, Source, F/P, Data.

    Each event row is (generated, data, module, hash, type, source_event_hash, confidence, visibility, risk), the 9
    columns scanResultEvent() and search() select. Source is the data of the result this one was found from (the
    target for the first results), as in upstream's download. It used to hold the module name, with the event hash
    under Module. ``all_events`` is every event of the scan, to look the sources up in; it is read when not given.
    The F/P column stays empty: neither query selects the false positive flag.
    """
    if all_events is None:
        all_events = svc.get_events(scan_id, "ALL")
    source_data = {str(r[3]): str(r[1]) for r in all_events if len(r) > 3}
    rows = []
    for row in events:
        if row[4] == "ROOT":
            continue
        updated = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[0]))
        source = source_data.get(str(row[5]), str(row[5]))
        clean = lambda v: str(v).replace("<SFURL>", "").replace("</SFURL>", "")  # noqa: E731
        rows.append([updated, str(row[4]), str(row[2]), clean(source), "", clean(row[1])])
    return rows


@router.get("/scans/{scan_id}/events/export")
async def export_scan_event_results(
    scan_id: SafeId,
    event_type: str = None,
    filetype: str = "csv",
    dialect: str = "excel",
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> StreamingResponse:
    """Export scan event result data as CSV or Excel."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    data = svc.get_events(scan_id, event_type if event_type else "ALL")
    rows = _export_rows(svc, scan_id, data, all_events=None if event_type else data)

    headings = _EXPORT_HEADINGS

    if filetype.lower() in ("xlsx", "excel"):
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "EventResults"
        ws.append(headings)
        for r in rows:
            ws.append(r)
        with BytesIO() as f:
            wb.save(f)
            f.seek(0)
            return StreamingResponse(
                iter([f.read()]),
                media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers={
                    "Content-Disposition": f"attachment; filename={safe_filename(f'SpiderFoot-{scan_id}-eventresults.xlsx')}",
                    "Pragma": "no-cache",
                },
            )

    if filetype.lower() == "csv":
        fileobj = StringIO()
        parser = csv.writer(fileobj, dialect=dialect)
        parser.writerow(headings)
        for r in rows:
            parser.writerow(r)
        fileobj.seek(0)
        return StreamingResponse(
            iter([fileobj.getvalue()]),
            media_type="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename={safe_filename(f'SpiderFoot-{scan_id}-eventresults.csv')}",
                "Pragma": "no-cache",
            },
        )

    if filetype.lower() == "json":
        json_rows = []
        for r in rows:
            json_rows.append({
                "updated": r[0],
                "type": r[1],
                "module": r[2],
                "source": r[3],
                "false_positive": r[4],
                "data": r[5],
            })
        payload = json.dumps({
            "scan_id": scan_id,
            "total": len(json_rows),
            "events": json_rows,
        }, indent=2)
        return Response(
            content=payload,
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename={safe_filename(f'SpiderFoot-{scan_id}-eventresults.json')}",
                "Pragma": "no-cache",
            },
        )

    if filetype.lower() == "gexf":
        # Redirect to the viz endpoint which handles GEXF generation
        return await export_scan_viz(scan_id, gexf="1", api_key=api_key, svc=svc)

    raise HTTPException(status_code=400, detail="Invalid export filetype.")


@router.get("/scans/{scan_id}/search/export")
async def export_scan_search_results(
    scan_id: SafeId,
    event_type: str = None,
    value: str = None,
    filetype: str = "csv",
    dialect: str = "excel",
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> StreamingResponse:
    """Export search result data as CSV or Excel."""
    found = [row for row in svc.search_events(scan_id, event_type=event_type or "", value=value or "") if len(row) >= 9]
    data = _export_rows(svc, scan_id, found)

    headings = _EXPORT_HEADINGS

    if not data:
        raise HTTPException(status_code=404, detail="No search results found for this scan")

    if filetype.lower() in ("xlsx", "excel"):
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "SearchResults"
        ws.append(headings)
        for r in data:
            ws.append(r)
        with BytesIO() as f:
            wb.save(f)
            f.seek(0)
            return StreamingResponse(
                iter([f.read()]),
                media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers={
                    "Content-Disposition": f"attachment; filename={safe_filename(f'SpiderFoot-{scan_id}-searchresults.xlsx')}",
                    "Pragma": "no-cache",
                },
            )

    if filetype.lower() == "csv":
        fileobj = StringIO()
        parser = csv.writer(fileobj, dialect=dialect)
        parser.writerow(headings)
        for r in data:
            parser.writerow(r)
        fileobj.seek(0)
        return StreamingResponse(
            iter([fileobj.getvalue()]),
            media_type="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename={safe_filename(f'SpiderFoot-{scan_id}-searchresults.csv')}",
                "Pragma": "no-cache",
            },
        )

    raise HTTPException(status_code=400, detail="Invalid export filetype.")


@router.get("/scans/{scan_id}/viz")
async def export_scan_viz(
    scan_id: SafeId,
    gexf: str = "0",
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> Response:
    """Export entities from scan results for visualising (GEXF/graph)."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    events = svc.get_events(scan_id, filter_fp=True)

    if not events:
        payload = json.dumps({"nodes": [], "edges": []})
        return Response(payload, media_type="application/json")

    root = record.target

    # Build event-type → category lookup
    event_type_categories: dict[str, str] = {}
    try:
        dbh = svc._ensure_dbh()
        et_list = dbh.eventTypes()
        if et_list:
            for et in et_list:
                if isinstance(et, (list, tuple)):
                    if len(et) >= 4:
                        event_type_categories[et[1]] = et[3]
                    elif len(et) >= 2:
                        event_type_categories[et[0]] = et[1] if len(et) > 1 else "DATA"
                elif isinstance(et, dict):
                    event_type_categories[et.get("event", "")] = et.get("event_type", "DATA")
    except Exception:
        pass

    # Build hash → data-value mapping for parent resolution
    hash_to_data: dict[str, str] = {}
    for row in events:
        row = list(row) if isinstance(row, tuple) else row
        event_hash = row[3] if len(row) > 3 else ""
        event_data = row[1] if len(row) > 1 else ""
        if event_hash:
            hash_to_data[event_hash] = event_data

    # Transform 9-col DB rows → 15-col format expected by buildGraphData
    extended_data = []
    for row in events:
        row = list(row) if isinstance(row, tuple) else row
        generated = row[0] if len(row) > 0 else 0
        data_val = row[1] if len(row) > 1 else ""
        module = row[2] if len(row) > 2 else ""
        event_hash = row[3] if len(row) > 3 else ""
        event_type = row[4] if len(row) > 4 else ""
        source_hash = row[5] if len(row) > 5 else "ROOT"
        confidence = row[6] if len(row) > 6 else 100
        visibility = row[7] if len(row) > 7 else 100
        risk = row[8] if len(row) > 8 else 0

        source_data = hash_to_data.get(source_hash, "ROOT") if source_hash != "ROOT" else root
        category = event_type_categories.get(event_type, "DATA")

        extended_data.append((
            generated,    # 0
            data_val,     # 1 — entity value
            source_data,  # 2 — parent entity value
            module,       # 3
            event_type,   # 4
            source_hash,  # 5
            confidence,   # 6
            visibility,   # 7
            event_hash,   # 8 — event ID
            0,            # 9 — false_positive
            risk,         # 10
            category,     # 11 — ENTITY/INTERNAL/DESCRIPTOR/DATA
            "",           # 12
            "",           # 13
            "",           # 14
        ))

    if gexf == "0":
        graph_json = SpiderFootHelpers.buildGraphJson([root], extended_data)
        return Response(graph_json, media_type="application/json")

    fname = f"{record.name}-SpiderFoot.gexf" if record.name else "SpiderFoot.gexf"
    gexf_data = SpiderFootHelpers.buildGraphGexf([root], "SpiderFoot Export", extended_data)
    return Response(
        gexf_data,
        media_type="application/gexf",
        headers={"Content-Disposition": f"attachment; filename={safe_filename(fname)}", "Pragma": "no-cache"},
    )


@router.get("/scans/{scan_id}/logs/export")
async def export_scan_logs(
    scan_id: SafeId,
    dialect: str = "excel",
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> StreamingResponse:
    """Export scan logs as CSV."""
    try:
        data = svc.get_scan_logs(scan_id)
    except Exception as e:
        log.debug("Failed to export scan logs for %s: %s", scan_id, e)
        raise HTTPException(status_code=404, detail="Scan ID not found") from e

    if not data:
        raise HTTPException(status_code=404, detail="No scan logs found")

    fileobj = StringIO()
    parser = csv.writer(fileobj, dialect=dialect)
    parser.writerow(["Date", "Component", "Type", "Event", "Event ID"])
    for row in data:
        parser.writerow([str(x) for x in row])
    fileobj.seek(0)
    return StreamingResponse(
        iter([fileobj.getvalue()]),
        media_type="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename={safe_filename(f'SpiderFoot-{scan_id}.log.csv')}",
            "Pragma": "no-cache",
        },
    )


@router.get("/scans/{scan_id}/timeline")
async def get_scan_timeline(
    scan_id: SafeId,
    limit: int = Query(200, ge=1, le=5000, description="Max timeline entries"),
    event_type: str | None = Query(None, description="Filter by event type"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Get a chronological timeline of events for a scan.

    Returns events ordered by timestamp with module attribution,
    useful for understanding scan progression and discovery order.
    """
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        events = svc.get_events(scan_id) or []

        timeline = []
        for row in events:
            if isinstance(row, dict):
                et = row.get("type", row.get("eventType", ""))
                data = str(row.get("data", ""))
                module = row.get("module", "")
                ts = row.get("generated", row.get("lastSeen", 0))
            elif isinstance(row, (list, tuple)):
                ts = row[0] if len(row) > 0 else 0
                data = str(row[1]) if len(row) > 1 else ""
                module = str(row[3]) if len(row) > 3 else ""
                et = str(row[4]) if len(row) > 4 else ""
            else:
                continue

            if et == "ROOT":
                continue
            if event_type and et != event_type:
                continue

            # Clean up SFURL markers
            data = data.replace("<SFURL>", "").replace("</SFURL>", "")

            timeline.append({
                "timestamp": ts,
                "event_type": et,
                "data": data[:500],  # Truncate large data
                "module": module,
            })

        # Sort by timestamp (ascending = chronological)
        timeline.sort(key=lambda e: e["timestamp"])
        timeline = timeline[:limit]

        # Summary statistics
        type_counts = {}
        module_counts = {}
        for entry in timeline:
            type_counts[entry["event_type"]] = type_counts.get(entry["event_type"], 0) + 1
            module_counts[entry["module"]] = module_counts.get(entry["module"], 0) + 1

        return {
            "scan_id": scan_id,
            "total_events": len(events),
            "timeline_entries": len(timeline),
            "timeline": timeline,
            "summary": {
                "event_types": dict(sorted(type_counts.items(), key=lambda x: -x[1])),
                "modules": dict(sorted(module_counts.items(), key=lambda x: -x[1])),
                "first_event": timeline[0]["timestamp"] if timeline else None,
                "last_event": timeline[-1]["timestamp"] if timeline else None,
            },
        }
    except Exception as e:
        log.error("Failed to get scan timeline for %s: %s", scan_id, e)
        raise HTTPException(status_code=500, detail="Failed to build scan timeline") from e


@router.get("/scans/{scan_id}/dedup")
async def detect_duplicate_events(
    scan_id: SafeId,
    threshold: int = Query(2, ge=2, le=100, description="Min occurrences to flag as duplicate"),
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Detect duplicate events in scan results.

    Finds events with identical (event_type, data) pairs across modules,
    helping identify redundant data collection and module overlap.
    """
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        events = svc.get_events(scan_id) or []

        # Build fingerprint → occurrences map
        fingerprints: dict = {}  # (event_type, data_hash) → list of sources
        for row in events:
            if isinstance(row, dict):
                et = row.get("type", row.get("eventType", ""))
                data = str(row.get("data", ""))
                module = row.get("module", "")
            elif isinstance(row, (list, tuple)):
                data = str(row[1]) if len(row) > 1 else ""
                module = str(row[3]) if len(row) > 3 else ""
                et = str(row[4]) if len(row) > 4 else ""
            else:
                continue

            if et == "ROOT":
                continue

            key = (et, data[:500])
            if key not in fingerprints:
                fingerprints[key] = []
            fingerprints[key].append(module)

        # Filter to duplicates only
        duplicates = []
        for (et, data_preview), modules in fingerprints.items():
            if len(modules) >= threshold:
                duplicates.append({
                    "event_type": et,
                    "data": data_preview[:200],
                    "occurrences": len(modules),
                    "modules": list(set(modules)),
                })

        duplicates.sort(key=lambda d: -d["occurrences"])

        total_events = len(events)
        total_dup_events = sum(d["occurrences"] for d in duplicates)

        return {
            "scan_id": scan_id,
            "total_events": total_events,
            "unique_fingerprints": len(fingerprints),
            "duplicate_groups": len(duplicates),
            "duplicate_event_count": total_dup_events,
            "dedup_ratio": round(1 - len(fingerprints) / max(total_events, 1), 4),
            "duplicates": duplicates[:200],
        }
    except Exception as e:
        log.error("Failed to detect duplicates for %s: %s", scan_id, e)
        raise HTTPException(status_code=500, detail="Failed to detect duplicates") from e


@router.get("/scans/{scan_id}/correlations/export")
async def export_scan_correlations(
    scan_id: SafeId,
    filetype: str = "csv",
    dialect: str = "excel",
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> StreamingResponse:
    """Export scan correlation data as CSV or Excel."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        data = svc.get_correlations(scan_id)
    except Exception as e:
        raise HTTPException(status_code=404, detail="Scan ID not found")

    headings = ["ID", "Title", "Rule ID", "Risk", "Rule Name", "Description", "Logic", "Events"]

    if filetype.lower() in ("xlsx", "excel"):
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Correlations"
        ws.append(headings)
        for row in data:
            if isinstance(row, (list, tuple)):
                ws.append(list(row))
            elif isinstance(row, dict):
                ws.append([row.get(h.lower().replace(" ", "_"), "") for h in headings])
        with BytesIO() as f:
            wb.save(f)
            content = f.getvalue()
        return StreamingResponse(
            iter([content]),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={
                "Content-Disposition": f"attachment; filename={safe_filename(f'SpiderFoot-{scan_id}-correlations.xlsx')}",
                "Pragma": "no-cache",
            },
        )

    if filetype.lower() == "csv":
        fileobj = StringIO()
        parser = csv.writer(fileobj, dialect=dialect)
        parser.writerow(headings)
        for row in data:
            if isinstance(row, dict):
                parser.writerow([str(row.get(h.lower().replace(" ", "_"), "")) for h in headings])
            else:
                parser.writerow([str(x) for x in row])
        fileobj.seek(0)
        return StreamingResponse(
            iter([fileobj.getvalue()]),
            media_type="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename={safe_filename(f'SpiderFoot-{scan_id}-correlations.csv')}",
                "Pragma": "no-cache",
            },
        )

    raise HTTPException(status_code=400, detail="Invalid export filetype.")


# -----------------------------------------------------------------------
# Lifecycle (rerun, clone)
# -----------------------------------------------------------------------


@router.get("/scans/{scan_id}/options")
async def get_scan_options(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
    config=Depends(get_app_config),
) -> dict:
    """Return configuration used for the specified scan."""
    ret = svc.get_scan_options(scan_id, config.get_config())
    return ret


@router.post("/scans/{scan_id}/rerun", response_model=ScanRerunResponse)
async def rerun_scan(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanRerunResponse:
    """Rerun a scan."""
    config = get_app_config()
    cfg = deepcopy(config.get_config())
    dbh = svc.dbh

    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Invalid scan ID.")
    if not record.target:
        raise HTTPException(status_code=400, detail=f"Scan {scan_id} has no target defined.")

    scanconfig = dbh.scanConfigGet(scan_id)
    if not scanconfig:
        raise HTTPException(status_code=400, detail=f"Error loading config from scan: {scan_id}")
    if _needs_fresh_authorisation(scanconfig):
        raise HTTPException(
            status_code=422,
            detail="This scan tested its target actively and was started with a confirmation that you are authorised to "
                   "test it. A rerun does not reuse that confirmation: start it again from New Scan and confirm again.",
        )
    cfg = _config_from_scan(cfg, scanconfig)

    modlist = scanconfig["_modulesenabled"].split(",")
    if "sfp__stor_stdout" in modlist:
        modlist.remove("sfp__stor_stdout")

    target_type = SpiderFootHelpers.targetTypeFromString(record.target)
    if not target_type:
        target_type = SpiderFootHelpers.targetTypeFromString(f'"{record.target}"')
    if not target_type:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot determine target type for scan rerun. Target '{record.target}' is not recognized.",
        )

    scantarget = record.target
    if target_type not in ("HUMAN_NAME", "BITCOIN_ADDRESS"):
        scantarget = scantarget.lower()

    new_scan_id = SpiderFootHelpers.genScanInstanceId()
    try:
        dispatch_scan(new_scan_id, record.name, scantarget, target_type, modlist, cfg)
    except Exception as e:
        log.error("Scan rerun failed for %s: %s", new_scan_id, e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to start scan rerun")

    while dbh.scanInstanceGet(new_scan_id) is None:
        await asyncio.sleep(1)

    return ScanRerunResponse(new_scan_id=new_scan_id)


@router.post("/scans/{scan_id}/clone", response_model=ScanCloneResponse)
async def clone_scan(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanCloneResponse:
    """Clone a scan configuration (without running it)."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Invalid scan ID.")

    dbh = svc.dbh
    scanconfig = dbh.scanConfigGet(scan_id)
    if not scanconfig:
        raise HTTPException(status_code=400, detail=f"Error loading config from scan: {scan_id}")

    modlist = scanconfig["_modulesenabled"].split(",")
    if "sfp__stor_stdout" in modlist:
        modlist.remove("sfp__stor_stdout")

    target_type = SpiderFootHelpers.targetTypeFromString(record.target)
    if not target_type:
        target_type = SpiderFootHelpers.targetTypeFromString(f'"{record.target}"')
    if not target_type:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot determine target type for scan clone. Target '{record.target}' is not recognized.",
        )

    scantarget = record.target
    if target_type not in ("HUMAN_NAME", "BITCOIN_ADDRESS"):
        scantarget = scantarget.lower()

    new_scan_id = SpiderFootHelpers.genScanInstanceId()
    try:
        dbh.scanInstanceCreate(new_scan_id, f"{record.name} (Clone)", scantarget)
        dbh.scanConfigSet(new_scan_id, scanconfig)
    except Exception as e:
        log.error("Scan clone failed for %s: %s", new_scan_id, e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to clone scan") from e

    return ScanCloneResponse(new_scan_id=new_scan_id)


# -----------------------------------------------------------------------
# Event annotations (per-result notes/comments)
# -----------------------------------------------------------------------

_ANNOTATIONS_KEY = "_annotations"


@router.get("/scans/{scan_id}/annotations")
async def list_event_annotations(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """List all event annotations for a scan.

    Annotations are operator notes attached to individual scan result
    events, identified by result ID.
    """
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    meta = svc.get_metadata(scan_id) or {}
    annotations = meta.get(_ANNOTATIONS_KEY, {})
    return {
        "scan_id": scan_id,
        "total": len(annotations),
        "annotations": annotations,
    }


@router.put("/scans/{scan_id}/annotations/{result_id}")
async def set_event_annotation(
    scan_id: SafeId,
    result_id: str,
    note: str = Body(..., embed=True, max_length=2000),
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Add or update an annotation on a specific scan result event.

    Args:
        result_id: The unique ID of the scan result event.
        note: The annotation text (max 2000 chars).
    """
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    import time as _time
    meta = svc.get_metadata(scan_id) or {}
    annotations = meta.get(_ANNOTATIONS_KEY, {})

    is_new = result_id not in annotations
    annotations[result_id] = {
        "note": note.strip(),
        "updated_at": _time.time(),
    }
    meta[_ANNOTATIONS_KEY] = annotations
    svc.set_metadata(scan_id, meta)

    return {
        "scan_id": scan_id,
        "result_id": result_id,
        "action": "created" if is_new else "updated",
        "annotation": annotations[result_id],
    }


@router.delete("/scans/{scan_id}/annotations/{result_id}")
async def delete_event_annotation(
    scan_id: SafeId,
    result_id: str,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Remove an annotation from a scan result event."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    meta = svc.get_metadata(scan_id) or {}
    annotations = meta.get(_ANNOTATIONS_KEY, {})

    if result_id not in annotations:
        raise HTTPException(status_code=404, detail="Annotation not found")

    del annotations[result_id]
    meta[_ANNOTATIONS_KEY] = annotations
    svc.set_metadata(scan_id, meta)

    return {"scan_id": scan_id, "result_id": result_id, "deleted": True}


# -----------------------------------------------------------------------
# Results management
# -----------------------------------------------------------------------


@router.post("/scans/{scan_id}/results/falsepositive")
async def set_results_false_positive(
    scan_id: SafeId,
    resultids: list[str] = Body(...),
    fp: str = Body(...),
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Set a batch of results as false positive or not."""
    if fp not in ("0", "1"):
        raise HTTPException(status_code=400, detail="No FP flag set or not set correctly.")

    try:
        return svc.set_false_positive(scan_id, resultids, fp)
    except ScanServiceError as e:
        log.warning("Scan data not found: %s", e)
        raise HTTPException(status_code=404, detail="Scan data not found") from e


@router.post("/scans/{scan_id}/clear", response_model=MessageResponse)
async def clear_scan(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> MessageResponse:
    """Remove all results/events for a scan, keeping the scan entry."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if record.status.upper() in ("RUNNING", "STARTING", "STARTED", "ABORT-REQUESTED"):
        raise HTTPException(status_code=409, detail="The scan is still running: stop it before clearing its results")
    try:
        svc.clear_results(scan_id)
        return MessageResponse(message="Scan results cleared (scan entry retained)")
    except Exception as e:
        log.error("Failed to clear scan %s: %s", scan_id, e)
        raise HTTPException(status_code=500, detail="Failed to clear scan results") from e


# -----------------------------------------------------------------------
# Metadata / notes / archive
# -----------------------------------------------------------------------


@router.get("/scans/{scan_id}/metadata", response_model=ScanMetadataResponse)
async def get_scan_metadata(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanMetadataResponse:
    """Get scan metadata."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanMetadataResponse(metadata=svc.get_metadata(scan_id))


@router.patch("/scans/{scan_id}/metadata")
async def update_scan_metadata(
    scan_id: SafeId,
    metadata: dict = Body(...),
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Update scan metadata (key/value pairs)."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if not isinstance(metadata, dict):
        raise HTTPException(status_code=422, detail="Metadata must be a dictionary")
    svc.set_metadata(scan_id, metadata)
    return {"success": True, "metadata": metadata}


@router.get("/scans/{scan_id}/notes", response_model=ScanNotesResponse)
async def get_scan_notes(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanNotesResponse:
    """Get scan notes/comments."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanNotesResponse(notes=svc.get_notes(scan_id))


@router.patch("/scans/{scan_id}/notes")
async def update_scan_notes(
    scan_id: SafeId,
    notes: str = Body(...),
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> dict:
    """Update scan notes/comments."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    svc.set_notes(scan_id, notes)
    return {"success": True, "notes": notes}


@router.post("/scans/{scan_id}/archive", response_model=MessageResponse)
async def archive_scan(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> MessageResponse:
    """Archive a scan."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    svc.archive(scan_id)
    if _hooks:
        try:
            _hooks.on_archived(scan_id)
        except Exception as e:
            logging.debug("Hook callback error", exc_info=True)
    return MessageResponse(message="Scan archived")


@router.post("/scans/{scan_id}/unarchive", response_model=MessageResponse)
async def unarchive_scan(
    scan_id: SafeId,
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> MessageResponse:
    """Unarchive a scan."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    svc.unarchive(scan_id)
    if _hooks:
        try:
            _hooks.on_unarchived(scan_id)
        except Exception as e:
            logging.debug("Hook callback error", exc_info=True)
    return MessageResponse(message="Scan unarchived")


# -----------------------------------------------------------------------
# Scan tags / labels
# -----------------------------------------------------------------------

_TAGS_KEY = "_tags"


@router.get("/scans/{scan_id}/tags", response_model=ScanTagsResponse)
async def get_scan_tags(
    scan_id: SafeId,
    api_key: str = optional_auth_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanTagsResponse:
    """Get all tags for a scan."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    meta = svc.get_metadata(scan_id) or {}
    tags = meta.get(_TAGS_KEY, [])
    return ScanTagsResponse(scan_id=scan_id, tags=tags)


@router.put("/scans/{scan_id}/tags", response_model=ScanTagsResponse)
async def set_scan_tags(
    scan_id: SafeId,
    tags: list[str] = Body(..., description="Complete list of tags to set"),
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanTagsResponse:
    """Replace all tags for a scan."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    # Normalize: strip, lowercase, deduplicate, remove empty
    clean = sorted({t.strip().lower() for t in tags if t.strip()})
    if len(clean) > 50:
        raise HTTPException(status_code=422, detail="Maximum 50 tags per scan")
    meta = svc.get_metadata(scan_id) or {}
    meta[_TAGS_KEY] = clean
    svc.set_metadata(scan_id, meta)
    return ScanTagsResponse(scan_id=scan_id, tags=clean, message="Tags updated")


@router.post("/scans/{scan_id}/tags", response_model=ScanTagsResponse)
async def add_scan_tags(
    scan_id: SafeId,
    tags: list[str] = Body(..., description="Tags to add"),
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanTagsResponse:
    """Add tags to a scan (merges with existing)."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    meta = svc.get_metadata(scan_id) or {}
    existing = set(meta.get(_TAGS_KEY, []))
    new_tags = {t.strip().lower() for t in tags if t.strip()}
    merged = sorted(existing | new_tags)
    if len(merged) > 50:
        raise HTTPException(status_code=422, detail="Maximum 50 tags per scan")
    meta[_TAGS_KEY] = merged
    svc.set_metadata(scan_id, meta)
    added = sorted(new_tags - existing)
    return ScanTagsResponse(
        scan_id=scan_id, tags=merged,
        message=f"Added {len(added)} tag(s)" if added else "No new tags added",
    )


@router.delete("/scans/{scan_id}/tags", response_model=ScanTagsResponse)
async def remove_scan_tags(
    scan_id: SafeId,
    tags: list[str] = Body(..., description="Tags to remove"),
    api_key: str = api_key_dep,
    svc: ScanService = Depends(get_scan_service),
) -> ScanTagsResponse:
    """Remove specific tags from a scan."""
    record = svc.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    meta = svc.get_metadata(scan_id) or {}
    existing = set(meta.get(_TAGS_KEY, []))
    to_remove = {t.strip().lower() for t in tags if t.strip()}
    remaining = sorted(existing - to_remove)
    removed = sorted(existing & to_remove)
    meta[_TAGS_KEY] = remaining
    svc.set_metadata(scan_id, meta)
    return ScanTagsResponse(
        scan_id=scan_id, tags=remaining,
        message=f"Removed {len(removed)} tag(s)" if removed else "No matching tags found",
    )
from spiderfoot.scan.scan_state_map import (
    DB_STATUS_ABORTED,
    DB_STATUS_ERROR_FAILED,
    DB_STATUS_FINISHED,
    DB_STATUS_RUNNING,
    DB_STATUS_STARTED,
    DB_STATUS_STARTING,
)


# -----------------------------------------------------------------------
# Scan comparison
# -----------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Stealth stats endpoints (wires stealth_integration.py into the API)
# ---------------------------------------------------------------------------


@router.get(
    "/scans/{scan_id}/stealth-stats",
    summary="Get stealth statistics for a scan",
    tags=["stealth"],
)
async def get_scan_stealth_stats(
    scan_id: SafeId,
    _auth=Depends(optional_auth),
):
    """Return stealth metrics for a running or recently completed scan.

    Provides detection events, request counts per domain, proxy chain
    health, and overall stealth effectiveness metrics collected by the
    :class:`StealthFetchMiddleware` during the scan.
    """
    try:
        from spiderfoot.recon.stealth_integration import get_scan_context
        ctx = get_scan_context(scan_id)
        if ctx is None:
            raise HTTPException(
                status_code=404,
                detail="No stealth context found for this scan — "
                       "the scan may not be running, may have completed, "
                       "or was started without stealth enabled.",
            )
        return {"scan_id": scan_id, "stealth": ctx.get_stats()}
    except HTTPException:
        raise
    except Exception as e:
        log.error("Failed to get stealth stats for %s: %s", scan_id, e)
        raise HTTPException(status_code=500, detail="Failed to retrieve stealth stats") from e


@router.get(
    "/stealth-stats",
    summary="Get stealth statistics for all active scans",
    tags=["stealth"],
)
async def get_all_stealth_stats(
    _auth=Depends(optional_auth),
):
    """Return stealth metrics for all currently running scans.

    Useful for the operations dashboard to monitor stealth effectiveness
    across all active scans.
    """
    try:
        from spiderfoot.recon.stealth_integration import get_all_scan_stats
        stats = get_all_scan_stats()
        return {"active_scans": len(stats), "scans": stats}
    except Exception as e:
        log.error("Failed to get all stealth stats: %s", e)
        raise HTTPException(status_code=500, detail="Failed to retrieve stealth stats") from e
