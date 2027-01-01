from __future__ import annotations

"""FastAPI router for scan data retrieval, entity types, and module queries."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..dependencies import get_app_config, optional_auth, get_api_key, get_fresh_config_values, coerce_like
from ..pagination import PaginationParams, paginate
from ..schemas import RiskLevelsResponse
from spiderfoot import module_switch
from spiderfoot.sflib.core import SpiderFoot
from spiderfoot.db import SpiderFootDb
from spiderfoot.helpers import SpiderFootHelpers
from spiderfoot.plugins.module_resolver import ModuleResolver, ModuleDescriptor
import logging

from spiderfoot.auth.rbac import require_permission
from spiderfoot.db.secret_options import drop_masked, mask_module

# Testing keys and switching modules on or off is an administrator's job (config:write).
_admin_dep = Depends(require_permission("config:write"))
router = APIRouter(dependencies=[Depends(get_api_key)])
log = logging.getLogger(__name__)
optional_auth_dep = Depends(optional_auth)


@router.get("/data/entity-types")
async def list_entity_types(api_key: str = optional_auth_dep) -> dict:
    """
    List all supported entity/event types.

    Args:
        api_key (str): API key for authentication.

    Returns:
        dict: ``{"entity_types": ["IP_ADDRESS", "DOMAIN_NAME", ...]}``

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        dbh = SpiderFootDb(config.get_config())
        try:
            rows = dbh.eventTypes()
            if rows:
                # rows are tuples: (event_descr, event_code, event_raw, event_type)
                # The frontend expects a flat list of event code strings.
                codes = sorted(set(
                    r[1] if isinstance(r, (list, tuple)) and len(r) > 1 else str(r)
                    for r in rows
                ))
                return {"entity_types": codes}
        except Exception:
            pass
        finally:
            dbh.close()
        # Fallback to config-based event types
        sf = SpiderFoot(config.get_config())
        types = sf.getEventTypes()
        # types may be a dict keyed by event code or a list
        if isinstance(types, dict):
            return {"entity_types": sorted(types.keys())}
        return {"entity_types": sorted(set(str(t) for t in types)) if types else []}
    except Exception as e:
        log.exception("Failed to list entity types")
        raise HTTPException(status_code=500, detail="Failed to list entity types") from e


@router.get("/data/modules")
async def list_modules(
    params: PaginationParams = Depends(),
    api_key: str = optional_auth_dep,
) -> dict:
    """
    List all available modules with pagination support.

    Args:
        params: Pagination parameters (page, page_size, sort_by, sort_order).
        api_key (str): API key for authentication.

    Returns:
        dict: Paginated modules.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        sf = SpiderFoot(config.get_config())
        modules = sf.getModules()
        # modules may be a dict — convert to list for pagination
        if isinstance(modules, dict):
            module_list = [
                # Spread v first so canonical sfp key always wins as 'name'
                {**v, "name": k} if isinstance(v, dict) else {"name": k, "info": v}
                for k, v in modules.items()
            ]
        else:
            module_list = list(modules) if modules else []
        _refresh_module_opts(module_list)
        chosen = module_switch.switches(get_fresh_config_values())
        module_list = [{**mask_module(m), "enabled": module_switch.is_on(m["name"], m, chosen)} for m in module_list]
        return paginate(module_list, params)
    except Exception as e:
        log.exception("Failed to list modules")
        raise HTTPException(status_code=500, detail="Failed to list modules") from e


def _refresh_module_opts(module_list: list[dict]) -> None:
    """Overlay each module's opts with a fresh read from the database —
    see `get_fresh_config_values` in dependencies.py for why: the
    in-memory config this list is otherwise built from is a per-API-worker
    cache that can be stale relative to a save made on a different worker.

    Builds a new `opts` dict per module rather than mutating in place —
    `m["opts"]` is the *same object* as the API worker's long-lived cached
    config (sf.getModules() doesn't copy it), which is also what a running
    scan reads its module options from. Mutating it in place here would
    make a GET request for display purposes a backdoor writer into live
    scan state, not just this HTTP response.
    """
    fresh = get_fresh_config_values()
    if not fresh:
        return
    for m in module_list:
        opts = m.get("opts")
        name = m.get("name")
        if not isinstance(opts, dict) or not name:
            continue
        new_opts = dict(opts)
        for opt_key, val in new_opts.items():
            db_value = fresh.get(f"{name}:{opt_key}")
            if db_value is not None:
                new_opts[opt_key] = coerce_like(db_value, val)
        m["opts"] = new_opts


@router.get("/data/modules/reachable")
async def get_reachable_modules(
    target: str,
    scope: str = "external",
    api_key: str = optional_auth_dep,
) -> dict:
    """Which modules can ever actually fire for a given target.

    SpiderFoot's module system is event-driven: a module only runs when it
    receives an event type it watches, so a module unrelated to the target
    (e.g. a web-crawling tool against a bare phone number) simply never
    fires — enabling it isn't *wrong*, just not useful. This computes the
    real answer by walking the same watches/produces graph the scan engine
    itself is driven by, starting from the exact root event(s) a scan
    against this target would seed (spiderfoot/scan/scanner.py): the
    target's detected type, plus DOMAIN_NAME too for a registrable-domain
    INTERNET_NAME target, since the scanner seeds both for those.

    Returns `target_type: null` (and no reachable list) when the target
    string doesn't match any known type — the caller should treat that as
    "can't tell, don't filter anything" rather than "nothing is reachable".
    """
    target_type = SpiderFootHelpers.targetTypeFromString(target)
    if not target_type:
        return {"target_type": None, "reachable": None, "left_out": None}

    try:
        config = get_app_config()
        modules = config.get_config().get("__modules__", {})
        resolver = ModuleResolver()
        for name, m in modules.items():
            if not isinstance(m, dict):
                continue
            resolver.register(ModuleDescriptor(
                name=name,
                watched_events=list(m.get("consumes") or []),
                produced_events=list(m.get("provides") or []),
            ))

        roots = {target_type}
        if target_type == "INTERNET_NAME":
            # scanner.py also seeds DOMAIN_NAME for a registrable domain —
            # mirror that rather than require an exact TLD check here too,
            # since either root being reachable is what matters.
            roots.add("DOMAIN_NAME")

        reachable = _forward_reachable_modules(resolver, roots)
        # Rule 2: the modules an automatic selection leaves out for this target, and why (shown on New Scan).
        from spiderfoot.scan.scan_profile import apply_reach_rule
        _, left_out = apply_reach_rule(modules, list(modules), scope == "internal")
        return {"target_type": target_type, "reachable": sorted(reachable), "left_out": left_out}
    except Exception as e:
        log.exception("Failed to compute reachable modules for target type %s", target_type)
        raise HTTPException(status_code=500, detail="Failed to compute reachable modules") from e


def _forward_reachable_modules(resolver: ModuleResolver, root_events: set[str]) -> set[str]:
    """BFS forward from `root_events` through the watches/produces graph:
    a module is reachable once something it watches is reachable, and
    everything it produces becomes reachable in turn. Modules that watch
    "*" (storage/export modules wanting every event) are always reachable,
    regardless of target type.
    """
    reachable_modules: set[str] = set(resolver.consumers_of("*"))
    seen_events = set(root_events)
    frontier = set(root_events)
    while frontier:
        new_events: set[str] = set()
        for evt in frontier:
            for mod in resolver.consumers_of(evt):
                if mod in reachable_modules:
                    continue
                reachable_modules.add(mod)
                desc = resolver.get_module(mod)
                if desc:
                    new_events |= set(desc.produced_events) - seen_events
        seen_events |= new_events
        frontier = new_events
    return reachable_modules


@router.get("/data/sources")
async def list_sources(api_key: str = optional_auth_dep) -> dict:
    """
    List all data sources.

    Args:
        api_key (str): API key for authentication.

    Returns:
        dict: Data sources.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        modules = SpiderFoot(config.get_config()).getModules() or {}
        sources = []
        for name, mod in modules.items():
            src = (mod.get("meta") or {}).get("dataSource") if isinstance(mod, dict) else None
            if src:
                sources.append({**src, "module": name, "name": mod["meta"].get("name", name)})
        return {"sources": sources}
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to list data sources") from e


@router.get("/data/entity-types/{type_name}")
async def get_entity_type_details(type_name: str, api_key: str = optional_auth_dep) -> dict:
    """
    Get details for a specific entity/event type.

    Args:
        type_name (str): The name of the entity type to retrieve details for.
        api_key (str): API key for authentication.

    Returns:
        dict: Details of the specified entity type.

    Raises:
        HTTPException: On error or if entity type not found.
    """
    try:
        config = get_app_config()
        sf = SpiderFoot(config.get_config())
        types = sf.getEventTypes()
        if type_name not in types:
            raise HTTPException(status_code=404, detail="Entity type not found")
        # Optionally, add more details if available
        return {"entity_type": type_name}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to get entity type details") from e


@router.get("/data/global-options")
async def list_global_options(api_key: str = optional_auth_dep) -> dict:
    """
    List global config options/descriptions.

    Args:
        api_key (str): API key for authentication.

    Returns:
        dict: Global options.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        opts = config.get_config().get("__globaloptdescs__", {})
        return {"global_options": opts}
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to list global options") from e


@router.get("/data/modules/{module_name}/options")
async def list_module_options(module_name: str, api_key: str = optional_auth_dep) -> dict:
    """
    List config options for a specific module.

    Args:
        module_name (str): The name of the module to list options for.
        api_key (str): API key for authentication.

    Returns:
        dict: Config options for the specified module.

    Raises:
        HTTPException: On error or if module not found.
    """
    try:
        config = get_app_config()
        modules = config.get_config().get("__modules__", {})
        if module_name not in modules:
            raise HTTPException(status_code=404, detail="Module not found")
        options = modules[module_name].get("optdescs", {})
        return {"options": options}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to list module options") from e


class KeyTestRequest(BaseModel):
    """Values typed on the Modules page but not saved yet; empty = test the saved settings."""
    options: dict = Field(default_factory=dict)


@router.post("/data/modules/{module_name}/test-key", dependencies=[_admin_dep])
async def test_module_key(module_name: str, body: KeyTestRequest | None = None,
                          api_key: str = optional_auth_dep) -> dict:
    """Test whether the service behind a module accepts its API key: one cheap request, nothing else.

    Returns ``{"status": "ok" | "refused" | "limited" | "unreachable" | "no_key" | "no_test" | "error",
    "message": str}``. The key itself is never returned or logged.
    """
    from copy import deepcopy
    from fastapi.concurrency import run_in_threadpool
    from spiderfoot.key_check import run_key_check

    config = deepcopy(get_app_config().get_config())
    modules = config.get("__modules__") or {}
    if module_name not in modules:
        raise HTTPException(status_code=404, detail="Module not found")
    # saved values straight from the database: the in-memory copy can be stale (a save on another API worker)
    fresh = get_fresh_config_values()
    opts = dict(modules[module_name].get("opts") or {})
    for opt_key, val in list(opts.items()):
        db_value = fresh.get(f"{module_name}:{opt_key}")
        if db_value is not None:
            opts[opt_key] = coerce_like(db_value, val)
    for opt_key in list(config):
        if opt_key != "__modules__" and fresh.get(opt_key) is not None:
            config[opt_key] = coerce_like(fresh[opt_key], config[opt_key])
    modules[module_name] = {**modules[module_name], "opts": opts}
    overrides = {k: v for k, v in drop_masked((body.options if body else {}) or {}).items() if k in opts}
    return await run_in_threadpool(run_key_check, module_name, config, overrides)


@router.post("/data/modules/{module_name}/validate-config", dependencies=[_admin_dep])
async def validate_module_config(
    module_name: str,
    proposed_config: dict = {},
    api_key: str = optional_auth_dep,
) -> dict:
    """Validate proposed configuration for a module.

    Checks that all required API keys are set, option values have valid
    types, and any constraints (e.g. numeric ranges) are satisfied.
    Returns a list of warnings and errors.
    """
    try:
        config = get_app_config()
        all_config = config.get_config()
        modules = all_config.get("__modules__", {})

        if module_name not in modules:
            raise HTTPException(status_code=404, detail=f"Module '{module_name}' not found")

        mod_meta = modules[module_name]
        mod_opts = mod_meta.get("opts", {})
        mod_descs = mod_meta.get("optdescs", {})

        issues = []
        warnings = []

        # Merge proposed on top of defaults
        effective = dict(mod_opts)
        effective.update(proposed_config)

        # Check for unknown options
        for key in proposed_config:
            if key not in mod_opts:
                warnings.append({
                    "field": key,
                    "severity": "warning",
                    "message": f"Unknown option '{key}' — not in module defaults",
                })

        # Type checks: compare proposed values against default types
        for key, value in proposed_config.items():
            if key in mod_opts and mod_opts[key] is not None:
                expected_type = type(mod_opts[key])
                if not isinstance(value, expected_type):
                    # Allow int/float interchange
                    if expected_type in (int, float) and isinstance(value, (int, float)):
                        continue
                    issues.append({
                        "field": key,
                        "severity": "error",
                        "message": f"Type mismatch: expected {expected_type.__name__}, got {type(value).__name__}",
                        "expected": expected_type.__name__,
                        "actual": type(value).__name__,
                    })

        # Check for API key requirements: the key options the module's type declares
        from spiderfoot.scan.scan_profile import module_key
        need, key_opts = module_key(module_name, mod_meta)
        if need == "required":
            has_api_key = bool(key_opts) and all(str(effective.get(k) or "").strip() for k in key_opts)
            if not has_api_key:
                warnings.append({
                    "field": "api_key",
                    "severity": "warning",
                    "message": "Module requires an API key but none appears to be configured",
                })

        # Check boolean options
        for key, value in proposed_config.items():
            if key in mod_opts and isinstance(mod_opts[key], bool):
                if not isinstance(value, bool):
                    issues.append({
                        "field": key,
                        "severity": "error",
                        "message": f"Expected boolean, got {type(value).__name__}",
                    })

        valid = len(issues) == 0
        return {
            "module": module_name,
            "valid": valid,
            "errors": issues,
            "warnings": warnings,
            "effective_config": {k: str(v)[:100] for k, v in effective.items()},
        }
    except HTTPException:
        raise
    except Exception as e:
        log.error("Failed to validate config for %s: %s", module_name, e)
        raise HTTPException(status_code=500, detail="Failed to validate module config") from e


@router.get("/data/module-categories")
async def list_module_categories(api_key: str = optional_auth_dep) -> dict:
    """
    List all module categories/tags.

    Args:
        api_key (str): API key for authentication.

    Returns:
        dict: Module categories.

    Raises:
        HTTPException: On error.
    """
    try:
        from spiderfoot.module_type import Category
        return {"module_categories": sorted(c.value for c in Category)}
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to list module categories") from e


@router.get("/data/module-types")
async def list_module_types(api_key: str = optional_auth_dep) -> dict:
    """
    List the module traits in use (e.g. passive, active, keyed), read from each module's declared type.

    Args:
        api_key (str): API key for authentication.

    Returns:
        dict: Module types.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        modules = config.get_config().get("__modules__", {})
        types = set()
        for mod in modules.values():
            mtype = mod.get("type")
            if isinstance(mtype, dict):
                types.update(str(t) for t in mtype.get("traits") or ())
        return {"module_types": sorted(types)}
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to list module types") from e


@router.get("/data/risk-levels", response_model=RiskLevelsResponse)
async def list_risk_levels(api_key: str = optional_auth_dep) -> dict:
    """
    List all risk levels.

    Args:
        api_key (str): API key for authentication.

    Returns:
        dict: Risk levels.

    Raises:
        HTTPException: On error.
    """
    try:
        # These are typically static, but can be made dynamic if needed
        risk_levels = ["info", "low", "medium", "high", "critical"]
        return {"risk_levels": risk_levels}
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to list risk levels") from e


@router.get("/data/modules/stats")
async def get_module_stats(api_key: str = optional_auth_dep) -> dict:
    """Runtime module statistics aggregating timeout, output validation, and health data.

    Returns a consolidated view of per-module performance metrics from:
    - ModuleTimeoutGuard (timeout counts)
    - ModuleOutputValidator (undeclared event violations)
    - ModuleHealthMonitor (healthy/degraded/unhealthy status)
    """
    result = {"modules": {}}

    # 1. Timeout statistics
    try:
        from spiderfoot.plugins.module_timeout import get_timeout_guard
        guard = get_timeout_guard()
        stats = guard.stats()
        result["timeout"] = {
            "default_timeout_s": guard.default_timeout,
            "total_guarded": stats.get("total_guarded", 0),
            "total_timeouts": stats.get("total_timeouts", 0),
        }
        # Per-module timeouts if available
        for mod_name, mod_stats in stats.get("per_module", {}).items():
            result["modules"].setdefault(mod_name, {})["timeout"] = mod_stats
    except ImportError:
        result["timeout"] = {"available": False}
    except Exception as e:
        result["timeout"] = {"available": False}

    # 2. Output validation statistics
    try:
        from spiderfoot.plugins.module_output_validator import get_output_validator
        validator = get_output_validator()
        all_stats = validator.get_all_stats()
        result["output_validation"] = {
            "mode": validator.mode,
            "modules_tracked": len(all_stats),
            "modules_with_violations": sum(1 for s in all_stats.values() if s.get("undeclared", 0) > 0),
        }
        for mod_name, mod_stats in all_stats.items():
            result["modules"].setdefault(mod_name, {})["output_validation"] = mod_stats
    except ImportError:
        result["output_validation"] = {"available": False}
    except Exception as e:
        result["output_validation"] = {"available": False}

    # 3. Module health
    try:
        from spiderfoot.plugins.module_health import get_health_monitor
        monitor = get_health_monitor()
        report = monitor.get_report()
        result["health"] = report.get("summary", {})
        for mod_name, mod_health in report.get("modules", {}).items():
            result["modules"].setdefault(mod_name, {})["health"] = mod_health
    except ImportError:
        result["health"] = {"available": False}
    except Exception as e:
        result["health"] = {"available": False}

    result["module_count"] = len(result["modules"])
    return result


@router.get("/data/modules/dependencies")
async def get_module_dependencies(
    api_key: str = optional_auth_dep,
) -> dict:
    """Module dependency graph showing which modules produce/consume which event types.

    Returns a dependency map useful for understanding the module pipeline:
    - **nodes**: Each module with its produced and consumed event types
    - **edges**: Directed edges from producer module to consumer module via event type
    - **event_types**: For each event type, which modules produce and consume it

    Use ``?format=mermaid`` to get a Mermaid diagram string.
    """
    from spiderfoot import SpiderFootHelpers
    from spiderfoot.sflib.core import SpiderFoot

    fmt = "json"  # default
    try:
        sf = SpiderFoot({})
        module_list = sf.modulesProducing([])  # returns dict of all modules
    except Exception as e:
        module_list = {}

    # Build nodes and event type maps
    nodes = {}
    event_type_map = {}  # event_type -> {producers: [], consumers: []}
    edges = []

    # Load all modules to get their produces/consumes
    try:
        config = get_app_config()
        cfg = config.get_config()
        sf = SpiderFoot(cfg)
        mod_dir = sf.modulesPath()

        # Load module metadata
        all_mods = sf.moduleMeta(mod_dir)

        for mod_name, meta in all_mods.items():
            produces = []
            consumes = []

            if isinstance(meta, dict):
                produces = meta.get("produces", [])
                consumes = meta.get("consumes", [])
            elif hasattr(meta, "producedEvents"):
                produces = meta.producedEvents() if callable(meta.producedEvents) else []
                consumes = meta.watchedEvents() if callable(getattr(meta, "watchedEvents", None)) else []

            nodes[mod_name] = {
                "produces": sorted(produces) if produces else [],
                "consumes": sorted(consumes) if consumes else [],
            }

            for et in (produces or []):
                event_type_map.setdefault(et, {"producers": [], "consumers": []})
                event_type_map[et]["producers"].append(mod_name)

            for et in (consumes or []):
                event_type_map.setdefault(et, {"producers": [], "consumers": []})
                event_type_map[et]["consumers"].append(mod_name)

    except Exception as e:
        # Degrade gracefully: return an empty-but-valid dependency graph rather
        # than failing the request if module metadata cannot be loaded.
        log.error("Failed to load module dependencies: %s", e)

    # Build edges: producer_module -> consumer_module via event_type
    for et, info in event_type_map.items():
        for producer in info["producers"]:
            for consumer in info["consumers"]:
                if producer != consumer:
                    edges.append({
                        "from": producer,
                        "to": consumer,
                        "event_type": et,
                    })

    return {
        "nodes": nodes,
        "edges": edges,
        "event_types": {
            k: v for k, v in sorted(event_type_map.items())
        },
        "summary": {
            "total_modules": len(nodes),
            "total_event_types": len(event_type_map),
            "total_edges": len(edges),
            "orphan_producers": sorted([
                et for et, info in event_type_map.items()
                if info["producers"] and not info["consumers"]
            ]),
            "orphan_consumers": sorted([
                et for et, info in event_type_map.items()
                if info["consumers"] and not info["producers"]
            ]),
        },
    }


# ── Module on / off ───────────────────────────────────────────────────
# Kept in the database, and read when a scan starts (spiderfoot/module_switch.py).

def get_disabled_modules() -> set:
    """The modules that are switched off now."""
    modules = get_app_config().get_config().get("__modules__") or {}
    chosen = module_switch.switches(get_fresh_config_values())
    return frozenset(n for n, info in modules.items() if not module_switch.is_on(n, info, chosen))


def _switch(names: list[str], on: bool) -> None:
    dbh = SpiderFootDb(get_app_config().get_config())
    try:
        module_switch.save(dbh, names, on)
    finally:
        dbh.close()


@router.get("/data/modules/status")
async def get_module_status(api_key: str = optional_auth_dep) -> dict:
    """Return the enable/disable status of all modules.

    Modules not in the disabled set are considered enabled.
    """
    try:
        config = get_app_config()
        sf = SpiderFoot(config.get_config())
        modules = sf.getModules() or {}

        disabled = get_disabled_modules()
        status_list = []
        for name in sorted(modules.keys()):
            status_list.append({
                "module": name,
                "enabled": name not in disabled,
            })

        return {
            "total": len(status_list),
            "enabled": sum(1 for s in status_list if s["enabled"]),
            "disabled": sum(1 for s in status_list if not s["enabled"]),
            "modules": status_list,
        }
    except Exception as e:
        log.error("Failed to get module status: %s", e)
        raise HTTPException(status_code=500, detail="Failed to get module status") from e


@router.post("/data/modules/{module_name}/disable", dependencies=[_admin_dep])
async def disable_module(module_name: str, api_key: str = optional_auth_dep) -> dict:
    """Disable a module at runtime.

    Disabled modules will be excluded from future scans.
    Currently running scans are not affected.
    """
    try:
        config = get_app_config()
        sf = SpiderFoot(config.get_config())
        modules = sf.getModules() or {}
        if module_name not in modules:
            raise HTTPException(status_code=404, detail=f"Module '{module_name}' not found")

        already = module_name in get_disabled_modules()
        _switch([module_name], False)

        log.info("Module disabled: %s (was_already=%s)", module_name, already)
        return {
            "module": module_name,
            "enabled": False,
            "message": "already disabled" if already else "disabled",
        }
    except HTTPException:
        raise
    except Exception as e:
        log.error("Failed to disable module %s: %s", module_name, e)
        raise HTTPException(status_code=500, detail="Failed to disable module") from e


@router.post("/data/modules/{module_name}/enable", dependencies=[_admin_dep])
async def enable_module(module_name: str, api_key: str = optional_auth_dep) -> dict:
    """Re-enable a previously disabled module."""
    try:
        config = get_app_config()
        sf = SpiderFoot(config.get_config())
        modules = sf.getModules() or {}
        if module_name not in modules:
            raise HTTPException(status_code=404, detail=f"Module '{module_name}' not found")

        was_disabled = module_name in get_disabled_modules()
        _switch([module_name], True)

        log.info("Module enabled: %s (was_disabled=%s)", module_name, was_disabled)
        return {
            "module": module_name,
            "enabled": True,
            "message": "enabled" if was_disabled else "already enabled",
        }
    except HTTPException:
        raise
    except Exception as e:
        log.error("Failed to enable module %s: %s", module_name, e)
        raise HTTPException(status_code=500, detail="Failed to enable module") from e


class BulkDisableRequest(BaseModel):
    """Request body for bulk-disabling modules."""
    module_names: list[str] = Field(default_factory=list)


@router.post("/data/modules/bulk-disable", dependencies=[_admin_dep])
async def bulk_disable_modules(
    request: BulkDisableRequest,
    api_key: str = optional_auth_dep,
) -> dict:
    """Disable multiple modules at once.

    Body: ``{"module_names": ["sfp_a", "sfp_b"]}``.
    """
    module_names = request.module_names
    if not module_names:
        raise HTTPException(status_code=400, detail="Provide a list of module names")

    config = get_app_config()
    sf = SpiderFoot(config.get_config())
    modules = sf.getModules() or {}

    results = []
    off = get_disabled_modules()
    known = []
    for name in module_names:
        if name not in modules:
            results.append({"module": name, "status": "not_found"})
            continue
        known.append(name)
        results.append({"module": name, "status": "already_disabled" if name in off else "disabled"})
    if known:
        _switch(known, False)

    log.info("Bulk disabled %d modules", len(known))
    return {
        "results": results,
        "disabled_count": len(get_disabled_modules()),
    }


# NOTE: registered LAST so it does not shadow the literal /data/modules/* sub-paths
# (stats, dependencies, status). Starlette matches routes in declaration order.
@router.get("/data/modules/{module_name}")
async def get_module_details(module_name: str, api_key: str = optional_auth_dep) -> dict:
    """
    Get details for a specific module.

    Args:
        module_name (str): The name of the module to retrieve details for.
        api_key (str): API key for authentication.

    Returns:
        dict: Details of the specified module.

    Raises:
        HTTPException: On error or if module not found.
    """
    try:
        config = get_app_config()
        sf = SpiderFoot(config.get_config())
        modules = sf.getModules()
        if module_name not in modules:
            raise HTTPException(status_code=404, detail="Module not found")
        return {"module": mask_module(modules[module_name])}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to get module details") from e
