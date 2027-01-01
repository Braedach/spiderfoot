# -------------------------------------------------------------------------------
# Name:         Modular SpiderFoot Scanner
# Purpose:      Common functions for working with the scanning process.
#
# Author:      Agostino Panico @poppopjmp
#
# Created:     30/06/2025
# Copyright:   (c) Agostino Panico 2025
# Licence:     MIT
# -------------------------------------------------------------------------------
from __future__ import annotations

"""Core scan orchestration including module loading, event processing, and scan lifecycle management."""

import os
import random
import re
import socket
import time
import queue
from typing import Any
from time import sleep
from copy import deepcopy
from contextlib import suppress
from collections import OrderedDict



from spiderfoot import module_switch
from spiderfoot.sflib import SpiderFoot, dns_retry, provider_dns
from spiderfoot import SpiderFootEvent, SpiderFootPlugin, SpiderFootTarget, SpiderFootHelpers, SpiderFootThreadPool
from spiderfoot import auth_headers, cdn_ranges
from spiderfoot.scan import child_processes, egress_health, module_outcomes, scanner_address, scope_policy
from spiderfoot.log_redaction import remember_secrets, remember_values
from spiderfoot.observability.logger import logWorkerSetup
from spiderfoot import SpiderFootDb
from .scan_state_map import (
    DB_STATUS_ABORT_REQUESTED,
    DB_STATUS_ABORTED,
    DB_STATUS_ERROR_FAILED,
    DB_STATUS_FINISHED,
    DB_STATUS_RUNNING,
    DB_STATUS_STARTED,
    DB_STATUS_STARTING,
)

import logging
log = logging.getLogger("spiderfoot.scanner")

# In-process registry of live "modules currently running" counts, keyed by
# scan_id. threadsFinished() already recomputes this on every poll of its own
# wait loop (see below) - this just makes that number readable from the
# scan-task's separate progress-poller thread, which runs in the same worker
# process. Plain dict get/set is atomic under the GIL, so no lock is needed
# for this best-effort metric.
_running_module_counts: dict[str, int] = {}


def get_running_module_count(scan_id: str) -> int:
    """Return the number of modules currently executing for scan_id (0 if untracked)."""
    return _running_module_counts.get(scan_id, 0)


# What the scan is doing right now, for the progress panel: which modules are running (with a progress line when the module
# offers one) and how many events are waiting. Refreshed by threadsFinished() on the scanner's own loop; read by the poller.
_scan_activity: dict[str, dict] = {}


def get_scan_activity(scan_id: str) -> dict:
    """``{"running": [{"name", "progress"}], "queued_events": int}`` for a scan the worker is running; {} when unknown."""
    return _scan_activity.get(scan_id, {})


from spiderfoot.scan.scan_progress import update_running_since  # noqa: E402  (kept importable from here)

def work_left(module: Any) -> dict:
    """How many events a module still has to handle and roughly how long that takes, or {}. Never raises."""
    try:
        return module.work_left()
    except Exception:
        return {}


QUIET_AFTER = 300               # seconds without a new result before the scan log says what the scan is doing


def quiet_text(running: list[dict], quiet_for: float) -> str:
    """The scan log's line for a scan that has found nothing new for a while but is still working."""
    def one(m: dict) -> str:
        parts = [f"{m['waiting']:,} to go" if m.get("waiting") else "", m.get("progress") or "",
                 f"about {format_seconds(m['left_s'])} left" if m.get("left_s") else ""]
        said = ", ".join(p for p in parts if p)
        return m["name"] + (f" ({said})" if said else "")
    busy = sorted((m for m in running if not m["name"].startswith("sfp__stor_")),
                  key=lambda m: (-(m.get("left_s") or 0), -(m.get("waiting") or 0)))
    if not busy:
        return ""
    more = f", and {len(busy) - 8} more" if len(busy) > 8 else ""
    return (f"No new result for {format_seconds(quiet_for)}, but the scan is still working. Busy: "
            + ", ".join(one(m) for m in busy[:8]) + more + ".")


def format_seconds(seconds: float) -> str:
    """"40 seconds", "12 minutes", "1 h 10 min"."""
    minutes = round(seconds / 60)
    if seconds < 90:
        return f"{seconds:.0f} seconds"
    return f"{minutes} minutes" if minutes < 60 else f"{minutes // 60} h {minutes % 60} min"


_running_since: dict[str, dict[str, float]] = {}      # scan id -> module name -> when it was first seen running (this run of it)


def module_progress_text(module: Any) -> str:
    """The progress line a module offers ("55 of 118 servers tested"), or "". Never raises: a module's own bug must not
    reach the scan."""
    try:
        text = getattr(module, "progress_text", "")
        text = text() if callable(text) else text
        return str(text)[:120] if text else ""
    except Exception:
        return ""


def startSpiderFootScanner(loggingQueue: Any, *args, **kwargs) -> SpiderFootScanner | None:
    """Initialize and start the SpiderFootScanner.

    Args:
        loggingQueue (Queue): Queue for logging events
        *args: Additional arguments for SpiderFootScanner
        **kwargs: Additional keyword arguments for SpiderFootScanner

    Returns:
        SpiderFootScanner: Initialized SpiderFootScanner object, or None when the scan was deleted before it started
    """
    # Ensure modules directory is in Python path for dynamic imports
    import sys
    import os
    modules_dir = os.path.join(os.path.dirname(__file__), '..', '..', 'modules')
    modules_dir = os.path.abspath(modules_dir)
    if modules_dir not in sys.path:
        sys.path.insert(0, modules_dir)
    logWorkerSetup(loggingQueue)
    scan_id = kwargs.get("scanId") or (args[1] if len(args) > 1 else None)
    if not scan_id:
        return SpiderFootScanner(*args, **kwargs)
    from spiderfoot.scan.liveness import ScanHeartbeat
    with ScanHeartbeat(str(scan_id)):
        try:
            return SpiderFootScanner(*args, **kwargs)
        except ScanStopped as e:
            log.info("Scan %s was not run: %s", scan_id, e)
            return None


# Target types that are written in double quotes to tell them apart from other types ("John Smith" is a name,
# John Smith is nothing). The quotes are syntax, not part of the value.
QUOTED_TARGET_TYPES = ("HUMAN_NAME", "USERNAME", "BITCOIN_ADDRESS")


def clean_target_value(value: str, target_type: str) -> str:
    """The target value without the quote marks that mark its type.

    The API passes a name target on exactly as typed, quotes included. The root event then carried the quote marks,
    and so did every username derived from it: sfp_accounts searched 500 sites for ``"janeexample"`` and reported
    ``https://www.patreon.com/"janeexample"`` as an account, while the modules that follow usernames (GitHub, Keybase)
    looked up the quoted text and found nothing. (The older core/scan.py path already stripped them.)
    """
    if target_type in QUOTED_TARGET_TYPES and isinstance(value, str):
        cleaned = value.strip().strip('"').strip()
        return cleaned or value
    # An ASN typed as AS64496: the modules that follow BGP_AS_OWNER (RIPE, Cloudflare and so on) expect the number alone.
    if target_type == "BGP_AS_OWNER" and isinstance(value, str) and re.fullmatch(r"\s*[Aa][Ss]\d{1,10}\s*", value):
        return value.strip()[2:]
    return value


_STOPPED = (DB_STATUS_ABORT_REQUESTED, DB_STATUS_ABORTED)
_GOING_ON = ("INITIALIZING", DB_STATUS_STARTING, DB_STATUS_STARTED, DB_STATUS_RUNNING)


class ScanStopped(AssertionError):
    """A person stopped or deleted the scan."""


class SpiderFootScanner():
    """SpiderFootScanner object.

    Attributes:
        scanId (str): unique ID of the scan
        status (str): status of the scan
    """

    def __init__(
        self,
        scanName: str,
        scanId: str,
        targetValue: str,
        targetType: str,
        moduleList: list,
        globalOpts: dict,
        start: bool = True,
        stored: bool = False,
    ) -> None:
        """Initialize the scanner with target details, modules, and global options.

        ``stored`` says that the scan was already saved in the database: when it is not there it was deleted, so the
        scan is not created again and ScanStopped is raised.
        """
        # Instance attribute initialization (moved from class-level)
        self.__scanId = None
        self.__status = None
        self.__config = None
        self.__sf = None
        self.__dbh = None
        self.__targetValue = None
        self.__targetType = None
        self.__moduleList = []
        self.__target = None
        self.__moduleInstances = {}
        self.__modconfig = {}
        self.__scanName = None
        self.__scanStartTime = time.time()
        self.__children = frozenset()
        self.__expectedTimeNoted = False
        self.__outcomes = []
        self.__outcomesAt = 0.0

        if not isinstance(globalOpts, dict):
            raise TypeError(
                f"globalOpts is {type(globalOpts)}; expected dict()")
        if not globalOpts:
            raise ValueError("globalOpts is empty")
        remember_secrets(globalOpts)
        remember_values(*(header.split(":", 1)[-1] for header in globalOpts.get(auth_headers.OPT_KEY) or []))

        # Validate all arguments BEFORE creating expensive resources (DB connection)
        if not isinstance(scanName, str):
            raise TypeError(f"scanName is {type(scanName)}; expected str()")
        if not scanName:
            raise ValueError("scanName value is blank")

        if not isinstance(scanId, str):
            raise TypeError(f"scanId is {type(scanId)}; expected str()")
        if not scanId:
            raise ValueError("scanId value is blank")

        if not isinstance(targetValue, str):
            raise TypeError(
                f"targetValue is {type(targetValue)}; expected str()")
        if not targetValue:
            raise ValueError("targetValue value is blank")

        if not isinstance(targetType, str):
            raise TypeError(
                f"targetType is {type(targetType)}; expected str()")
        if not targetType:
            raise ValueError("targetType value is blank")

        if not isinstance(moduleList, list):
            raise TypeError(
                f"moduleList is {type(moduleList)}; expected list()")
        if not moduleList:
            raise ValueError("moduleList is empty")

        # All args validated — now create the DB connection and set instance vars
        self.__config = deepcopy(globalOpts)
        self.__dbh = SpiderFootDb(self.__config)
        # A scan outlives a restart of the database: it waits for it instead of losing the rest of its results.
        self.__dbh.wait_for_database(float(os.environ.get("SF_SCAN_DB_WAIT", "900")))

        self.__scanName = scanName
        self.__scanId = scanId
        self.__targetValue = clean_target_value(targetValue, targetType)
        self.__targetType = targetType

        # Filter out empty/whitespace-only entries
        moduleList = [m.strip() for m in moduleList if m and m.strip()]
        if not moduleList:
            raise ValueError("moduleList contains no valid module names")

        # Always ensure sfp__stor_db (the DB storage module) is included.
        # Without it, no scan results get saved to the database.
        if "sfp__stor_db" not in moduleList:
            moduleList.append("sfp__stor_db")

        self.__sf = SpiderFoot(self.__config)
        self.__sf.dbh = self.__dbh

        # A module switched off on the Modules page does not run, however the scan was started.
        moduleList, switched_off = module_switch.split(
            moduleList, self.__config.get('__modules__') or {}, module_switch.read(self.__dbh))
        if switched_off:
            self.__sf.status(f"Scan [{scanId}] leaves out {len(switched_off)} switched-off module(s): "
                             f"{', '.join(sorted(switched_off))}")
        self.__moduleList = moduleList

        # Improved exception handling for scanInstanceCreate
        try:
            self.__sf.scanId = self.__scanId
            # Check if scan instance was already created (e.g., by API layer)
            existing = self.__dbh.scanInstanceGet(self.__scanId)
            if not existing and not stored:
                self.__dbh.scanInstanceCreate(
                    self.__scanId, self.__scanName, self.__targetValue)
        except Exception as e:
            self.__sf.status(f"Scan [{self.__scanId}] failed to create scan instance: {e}")
            self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
            raise

        if not existing and stored:
            raise ScanStopped("deleted before it started")

        # Create our target
        # Improved exception handling: log exception details for debugging
        try:
            self.__target = SpiderFootTarget(
                self.__targetValue, self.__targetType)
        except (TypeError, ValueError) as e:
            self.__sf.status(f"Scan [{self.__scanId}] failed: {e}")
            self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
            raise ValueError(f"Invalid target: {e}") from None

        # Scope policy for active contact (docs/design/scope-guard.md). Reads the target live, so aliases added at
        # scan start are seen; modules reach it through target.scopePolicy.
        self.__scopePolicy = scope_policy.ScopePolicy(
            self.__target,
            mode=str(self.__config.get('_scope_guard_mode', 'enforce')).lower(),
            asn_authorised=bool(self.__config.get('_scope_asn_authorised', False)),
            asn_max_addresses=int(self.__config.get('_scope_asn_max_addresses', 256)),
            cdn_lookup=lambda ip: self.__target.isKnownCdnIP(ip, self.__cdnRanges, self._cdnAsnLookup()),
            resolver=self._resolveForScope,
            local_resolver=self._resolveLocally,
            internal=scope_policy.scan_is_internal(self.__config, self.__target.targetType,
                                                   self.__target.targetValue),
        )
        self.__target.scopePolicy = self.__scopePolicy

        self.__ownAddresses: frozenset = frozenset()    # the addresses the internet sees this scanner under
        self.__ownSeen: set = set()                     # those of them that are in this scan's results
        # Egress health: warns when web requests stop getting any answer (docs: spiderfoot/scan/egress_health.py)
        self.__egressHealth = egress_health.EgressHealth(notify=lambda msg: self.__sf.status(msg))
        self.__target.egressHealth = self.__egressHealth

        # Ensure all modules have an 'opts' key to prevent KeyError in configSerialize
        if '__modules__' in self.__config:
            for modname, modcfg in self.__config['__modules__'].items():
                if 'opts' not in modcfg:
                    modcfg['opts'] = {}

        # Save the config current set for this scan
        # Improved exception handling for scanConfigSet
        try:
            self.__config['_modulesenabled'] = self.__moduleList
            self.__dbh.scanConfigSet(
                self.__scanId, self.__sf.configSerialize(deepcopy(self.__config)))
        except Exception as e:
            self.__sf.status(f"Scan [{self.__scanId}] failed to save config: {e}")
            self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
            raise

        # Process global options that point to other places for data

        # If a proxy server was specified, set it up
        proxy_type = self.__config.get('_socks1type')
        if proxy_type:
            # Proxy type mapping for clarity and maintainability
            proxy_types = {'4': 'socks4://', '5': 'socks5://', 'HTTP': 'http://', 'TOR': 'socks5h://'}
            proxy_proto = proxy_types.get(proxy_type.upper() if isinstance(proxy_type, str) else proxy_type)
            if not proxy_proto:
                self.__sf.status(
                    f"Scan [{self.__scanId}] failed: Invalid proxy type: {proxy_type}")
                self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
                raise ValueError(f"Invalid proxy type: {proxy_type}")

            proxy_host = self.__config.get('_socks2addr', '')

            if not proxy_host:
                self.__sf.status(
                    f"Scan [{self.__scanId}] failed: Proxy type is set ({proxy_type}) but proxy address value is blank")
                self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
                raise ValueError(
                    f"Proxy type is set ({proxy_type}) but proxy address value is blank")

            proxy_port = int(self.__config.get('_socks3port') or 0)

            if not proxy_port:
                if proxy_type in ['4', '5']:
                    proxy_port = 1080
                elif proxy_type.upper() == 'HTTP':
                    proxy_port = 8080
                elif proxy_type.upper() == 'TOR':
                    proxy_port = 9050

            proxy_username = self.__config.get('_socks4user', '')
            proxy_password = self.__config.get('_socks5pwd', '')

            if proxy_username or proxy_password:
                proxy_auth = f"{proxy_username}:{proxy_password}"
                proxy = f"{proxy_proto}{proxy_auth}@{proxy_host}:{proxy_port}"
            else:
                proxy = f"{proxy_proto}{proxy_host}:{proxy_port}"

            self.__sf.debug(f"Using proxy: {proxy}")
            self.__sf.socksProxy = proxy
        else:
            self.__sf.socksProxy = None

        # DNS: a public target is resolved through the configured server over TLS, so a gateway that rewrites plain DNS
        # cannot hand it private answers; an internal target (a private address or range) uses the network's own
        # resolver, the only one that knows its devices. No silent fallback: if the encrypted server cannot be
        # reached the scan stops and says why.
        try:
            from spiderfoot.sflib.dns_override import (check_external_resolver, install_external_resolver,
                                                       register_service_hosts, uninstall_external_resolver)
            register_service_hosts(self.__config)  # the user's own services (SearXNG ...) stay on the local DNS
            dnsserver = str(self.__config.get('_dnsserver') or '').strip()
            if os.environ.get('SF_DNS_SERVICE'):
                self._useDnsService(dnsserver)
            elif self.__scopePolicy.internal:
                uninstall_external_resolver()
                self.__sf.status("Internal target: names are resolved by this network's own DNS server.")
            elif dnsserver:
                problem = dns_retry.start_check(lambda: check_external_resolver(dnsserver), self.__sf.status)
                if problem:
                    raise RuntimeError(
                        f"the DNS server {dnsserver} could not be reached over encrypted DNS (DNS over TLS on port 853,"
                        " or DNS over HTTPS for an https:// address):"
                        f" {problem}. Allow outbound TCP 853 to it, or clear the DNS server in Settings to use this"
                        " network's own resolver (whose answers a gateway may rewrite)")
                install_external_resolver(dnsserver)
                self.__scopePolicy.set_public_resolver(lambda name: self._resolvePublicly(dnsserver, name))
                self.__sf.status(f"Names are resolved by {dnsserver} over encrypted DNS.")
            else:
                uninstall_external_resolver()
                self.__sf.status("No DNS server is set: names are resolved by this network's own DNS server,"
                                 " whose answers a gateway may rewrite.")
        except Exception as e:
            self.__sf.status(f"Scan [{self.__scanId}] failed to set DNS resolver: {e}")
            self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
            raise

        # Set the user agent
        # Improved exception handling for user agent setup
        try:
            self.__config['_useragent'] = self._pickUserAgent(self.__sf.optValueToData(self.__config['_useragent']))
        except Exception as e:
            self.__sf.status(f"Scan [{self.__scanId}] failed to set user agent: {e}")
            self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
            raise

        # Improved exception handling for TLD setup
        try:
            self.__config['_internettlds'] = self._loadTlds()
        except Exception as e:
            self.__sf.status(f"Scan [{self.__scanId}] failed to set up TLDs: {e}")
            self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
            raise

        # Known CDN/anycast provider IP ranges, for the deterministic
        # shared-edge dispatch check in shouldDispatchToModule(). Same
        # cache-then-fetch pattern as the TLD list above, but non-fatal on
        # failure - cdn_ranges.refreshCdnRanges() already falls back to its
        # own static snapshot, so a scan should never abort over this.
        try:
            self.__cdnRanges = cdn_ranges.refreshCdnRanges(
                self.__sf, self.__config.get('_cdn_ranges_cache', 24))
        except Exception as e:
            self.__sf.status(
                f"Scan [{self.__scanId}] failed to refresh CDN ranges, using"
                f" static fallback: {e}")
            self.__cdnRanges = dict(cdn_ranges.FALLBACK_RANGES)

        with suppress(ScanStopped):         # __startScan() ends a scan that was stopped this early
            self.__setStatus("INITIALIZING", time.time() * 1000, None)

        # Fallback only - the real default lives in
        # spiderfoot/config/app_config.py's CoreConfig.max_threads.
        self.__sharedThreadPool = SpiderFootThreadPool(
            threads=self.__config.get("_maxthreads", 12), name='sharedThreadPool')

        self.eventQueue = None

        # --- BEGIN: Module config validation and instance creation for test coverage ---
        for modName in self.__moduleList:
            if not modName:
                continue
            if modName not in self.__config['__modules__']:
                continue
            try:
                module = __import__('modules.' + modName, globals(), locals(), [modName])
            except ImportError:
                continue
            try:
                mod = getattr(module, modName)()
                mod.__name__ = modName
            except Exception as e:
                continue
            # Defensive: handle missing or malformed module config
            modcfg = self.__config['__modules__'].get(modName)
            if not isinstance(modcfg, dict):
                modcfg = {}
                self.__config['__modules__'][modName] = modcfg
            if 'opts' not in modcfg or modcfg['opts'] is None:
                modcfg['opts'] = {}
            if 'opts' in modcfg and not isinstance(modcfg['opts'], dict):
                raise TypeError(f"Module {modName} 'opts' is not a dict")
            # Only add to __moduleInstances, do not run setup etc. here
            self.__moduleInstances[modName] = mod
        # --- END: Module config validation and instance creation ---

        if start:
            self.__startScan()

    @property
    def scanId(self) -> str:
        """Return the unique identifier for this scan."""
        return self.__scanId

    @property
    def status(self) -> str:
        """Return the current status of the scan."""
        return self.__status

    def __setStatus(self, status: str, started: float = None, ended: float = None) -> None:
        """Update the scan status and persist it to the database."""
        if not isinstance(status, str):
            raise TypeError(f"status is {type(status)}; expected str()")

        if status not in [
            "INITIALIZING",
            DB_STATUS_STARTING,
            DB_STATUS_STARTED,
            DB_STATUS_RUNNING,
            DB_STATUS_ABORT_REQUESTED,
            DB_STATUS_ABORTED,
            "ABORTING",
            DB_STATUS_FINISHED,
            DB_STATUS_ERROR_FAILED
        ]:
            raise ValueError(f"Invalid scan status {status}")

        if status in _GOING_ON:
            # A stop asked for while the scan starts is already in the database: starting must not write over it
            if self.__dbh.scanInstanceSet(self.__scanId, started, ended, status, unless=_STOPPED) is False:
                raise ScanStopped(status)
        else:
            self.__dbh.scanInstanceSet(self.__scanId, started, ended, status)
        self.__status = status

    def _stopIfAsked(self) -> None:
        """Raise ScanStopped when the scan's stored status says a person stopped it, or when the scan was deleted."""
        row = self.__dbh.scanInstanceGet(self.__scanId)
        if not row:
            raise ScanStopped("deleted")        # nothing it finds can be stored any more
        if row[6] in _STOPPED:
            raise ScanStopped(row[6])

    STOP_SECONDS = 60       # how long a stopped scan waits for its modules to notice before it counts as stopped

    def _stopModules(self) -> None:
        """End the work of a stopped scan: no further events or requests, and the external tools it started are ended.

        A module waiting for a tool notices nothing until the tool ends, which can take hours. Some modules then start
        the tool on the next target, so this goes on until every module is idle.
        """
        for mod in self.__moduleInstances.values():
            mod._stopScanning = True
        self.__sharedThreadPool.shutdown(wait=False)
        deadline = time.monotonic() + self.STOP_SECONDS
        ended = 0
        while True:
            ended += child_processes.end_all(besides=self.__children)
            busy = [m.__name__ for m in self.__moduleInstances.values() if m.running]
            if not busy or time.monotonic() > deadline:
                break
            sleep(.25)
        if ended:
            self.__sf.status(f"Ended {ended} external tool process(es) that were still running.")
        if busy:
            self.__sf.status(f"Still finishing a last step, with no further requests: {', '.join(sorted(busy))}")

    def _log_module_error(self, modName, msg, exc):
        """Log a formatted error message for a specific module."""
        self.__sf.error(f"Module {modName} {msg}: {exc}")

    def __startScan(self) -> None:
        """Load modules, fire initial events, and execute the scan lifecycle."""
        failed = True
        self.__scanStartTime = time.time()
        self.__children = child_processes.running()
        dns_retry.reset()
        provider_dns.reset_silent()

        try:
            self.__setStatus(DB_STATUS_STARTING, time.time() * 1000, None)
            self.__sf.status(
                f"Scan [{self.__scanId}] for '{self.__target.targetValue}' initiated.")

            # Wire new service layer into this scan
            try:
                from spiderfoot.service_integration import (
                    integrate_services, wire_scan_services,
                )
                integrate_services(self.__config)
                wire_scan_services(self, self.__scanId)
            except Exception as e:
                self.__sf.debug(f"Service integration skipped: {e}")

            self.eventQueue = queue.Queue()

            self.__sharedThreadPool.start()

            self.__sf.debug(f"Loading {len(self.__moduleList)} modules ...")

            # --- Registry-driven loading (Cycle 22) ---
            # Try the ModuleLoader first; fall back to legacy __import__ loop.
            _used_module_loader = False
            _module_loader = getattr(self, '_module_loader', None)
            if _module_loader is not None:
                try:
                    load_result = _module_loader.load_modules(
                        self.__moduleList,
                        self.__config,
                        sf=self.__sf,
                        scan_id=self.__scanId,
                        dbh=self.__dbh,
                        target=self.__target,
                        shared_pool=self.__sharedThreadPool,
                        event_queue=self.eventQueue,
                    )
                    self.__moduleInstances = load_result.modules
                    # Populate __modconfig from loaded modules' opts
                    for modName, mod in self.__moduleInstances.items():
                        modcfg = self.__config.get('__modules__', {}).get(modName, {})
                        if isinstance(modcfg, dict) and 'opts' in modcfg:
                            self.__modconfig[modName] = deepcopy(modcfg['opts'])
                            for opt in list(self.__config.keys()):
                                self.__modconfig[modName][opt] = deepcopy(self.__config[opt])
                    _used_module_loader = True
                    self.__sf.debug(
                        f"ModuleLoader: {load_result.loaded} loaded, "
                        f"{load_result.failed} failed, order={load_result.order_method}"
                    )
                except Exception as e:
                    self.__sf.debug(f"ModuleLoader failed, falling back to legacy: {e}")
                    self.__moduleInstances = {}

            # --- Legacy loading fallback ---
            if not _used_module_loader:
                for modName in self.__moduleList:
                    if not modName:
                        continue

                    if modName not in self.__config['__modules__']:
                        self.__sf.error(f"Failed to load module: {modName}")
                        continue

                    try:
                        module = __import__(
                            'modules.' + modName, globals(), locals(), [modName])
                    except ImportError:
                        self.__sf.error(f"Failed to load module: {modName}")
                        continue

                    try:
                        mod = getattr(module, modName)()
                        mod.__name__ = modName
                    except Exception as e:
                        self.__sf.error(
                            f"Module {modName} initialization failed: {e}")
                        continue

                    closed = getattr(mod, 'service_closed', '')
                    if closed and isinstance(closed, str):
                        self.__sf.status(f"Module {modName} was not started: {closed}")
                        continue

                    # Defensive: handle missing or malformed module config
                    modcfg = self.__config['__modules__'].get(modName)
                    if not isinstance(modcfg, dict):
                        modcfg = {}
                        self.__config['__modules__'][modName] = modcfg
                    # If 'opts' is missing or None, set to {}
                    if 'opts' not in modcfg or modcfg['opts'] is None:
                        modcfg['opts'] = {}
                    # If 'opts' is present and not a dict, raise TypeError
                    if 'opts' in modcfg and not isinstance(modcfg['opts'], dict):
                        raise TypeError(f"Module {modName} 'opts' is not a dict")
                    # Ignore extra keys, do not require 'meta', always proceed

                    try:
                        self.__modconfig[modName] = deepcopy(modcfg['opts'])
                        for opt in list(self.__config.keys()):
                            self.__modconfig[modName][opt] = deepcopy(self.__config[opt])

                        mod.clearListeners()
                        mod.setScanId(self.__scanId)
                        mod.setSharedThreadPool(self.__sharedThreadPool)
                        mod.setDbh(self.__dbh)
                        mod.setup(self.__sf, self.__modconfig[modName])

                        # Wire new services into module (no-op for legacy modules)
                        try:
                            from spiderfoot.service_integration import wire_module_services
                            wire_module_services(mod, self.__config)
                        except Exception as e:
                            log.debug("wire_module_services failed for %s: %s", modName, e)
                    except Exception as e:
                        self.__sf.error(
                            f"Module {modName} setup failed: {e}")
                        mod.errorState = True
                        continue

                    if self.__config['_socks1type'] != '':
                        try:
                            mod._updateSocket(socket)
                        except Exception as e:
                            self.__sf.error(
                                f"Module {modName} socket setup failed: {e}")
                            continue

                    if self.__config['__outputfilter']:
                        try:
                            mod.setOutputFilter(self.__config['__outputfilter'])
                        except Exception as e:
                            self.__sf.error(
                                f"Module {modName} output filter setup failed: {e}")
                            continue

                    try:
                        newTarget = mod.enrichTarget(self.__target)
                        if newTarget is not None:
                            self.__target = newTarget
                            self.__scopePolicy.target = self.__target
                            self.__target.scopePolicy = self.__scopePolicy
                    except Exception as e:
                        self._log_module_error(modName, "target enrichment failed", e)
                        continue

                    try:
                        mod.setTarget(self.__target)
                    except Exception as e:
                        self._log_module_error(modName, f"failed to set target '{self.__target}'", e)
                        continue

                    try:
                        mod.outgoingEventQueue = self.eventQueue
                        mod.incomingEventQueue = queue.Queue()
                        self.__sf.debug(
                            f"Module {modName} queues initialized: "
                            f"incoming={{mod.incomingEventQueue is not None}}, "
                            f"outgoing={{mod.outgoingEventQueue is not None}}"
                        )
                        # Explicitly check both queues
                        if mod.incomingEventQueue is None or mod.outgoingEventQueue is None:
                            self.__sf.error(f"Module {modName} queue validation failed after setup")
                            continue
                    except Exception as e:
                        self._log_module_error(modName, "event queue setup failed", e)
                        continue

                    self.__moduleInstances[modName] = mod
                    self.__sf.status(f"{modName} module loaded.")

                # Legacy: sort by _priority
                self.__moduleInstances = OrderedDict(
                    sorted(self.__moduleInstances.items(), key=lambda m: m[-1]._priority))

            self.__sf.debug(
                f"Scan [{self.__scanId}] loaded {len(self.__moduleInstances)} modules.")

            if not self.__moduleInstances:
                self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
                self.__dbh.close()
                return

            self.__setStatus(DB_STATUS_RUNNING)

            psMod = SpiderFootPlugin()
            psMod.__name__ = "SpiderFoot UI"
            psMod.setTarget(self.__target)
            psMod.setDbh(self.__dbh)
            psMod.clearListeners()
            psMod.outgoingEventQueue = self.eventQueue
            psMod.incomingEventQueue = queue.Queue()

            self._runEgressCanaries()
            self._findOwnAddress()

            rootEvent = SpiderFootEvent("ROOT", self.__targetValue, "", None)
            psMod.notifyListeners(rootEvent)
            firstEvent = SpiderFootEvent(self.__targetType, self.__targetValue,
                                         "SpiderFoot UI", rootEvent)
            psMod.notifyListeners(firstEvent)

            if (
                self.__targetType == 'INTERNET_NAME'
                and self.__sf.isDomain(
                    self.__targetValue,
                    self.__config['_internettlds'],
                )
            ):
                firstEvent = SpiderFootEvent(
                    'DOMAIN_NAME', self.__targetValue, "SpiderFoot UI", rootEvent)
                psMod.notifyListeners(firstEvent)

            self._stopIfAsked()
            self.waitForThreads()
            self._logScopeGuardSummary()
            self._logEgressSummary()
            self._logUnansweredNames()
            failed = False

        except (KeyboardInterrupt, AssertionError):
            self.__sf.status(f"Scan [{self.__scanId}] aborted.")
            self.__setStatus(DB_STATUS_ABORTED, None, time.time() * 1000)

        except Exception as e:
            self.__sf.error(f"Scan [{self.__scanId}] failed: {str(e)}")
            try:
                self.__setStatus(DB_STATUS_ERROR_FAILED, None, time.time() * 1000)
            except Exception as status_error:
                log.error("Could not mark scan %s as failed: %s", self.__scanId, status_error)

        finally:
            scan_end_time = time.time()
            if not failed:
                self.__setStatus(DB_STATUS_FINISHED, None, scan_end_time * 1000)
                self.runCorrelations()
                self.__sf.status(f"Scan [{self.__scanId}] completed.")

            # Record scan completion in metrics / event bus / vector
            try:
                from spiderfoot.service_integration import complete_scan_services
                status = DB_STATUS_FINISHED if not failed else "ERROR"
                duration = scan_end_time - (self.__scanStartTime or scan_end_time)
                complete_scan_services(self.__scanId, status, duration)
            except Exception as e:
                log.debug("complete_scan_services failed for scan %s: %s", self.__scanId, e)

            self.__sharedThreadPool.shutdown(wait=False)    # a scan that ended before its modules started still has it
            self.__dbh.close()

    def runCorrelations(self) -> None:
        """Execute correlation rules against the completed scan results."""
        rules = self.__config.get('__correlationrules__')
        if not rules:
            log.info("No correlation rules configured for scan %s, skipping.", self.__scanId)
            return

        from spiderfoot.correlation.rule_executor import RuleExecutor

        self.__sf.status(
            f"Running {len(rules)} correlation rules on scan {self.__scanId}.")
        executor = RuleExecutor(self.__dbh, rules, scan_ids=[self.__scanId])
        results = executor.run()
        created = sum(r.get('correlations_created', 0) for r in results.values() if isinstance(r, dict))
        self.__sf.status(f"Correlation rules made {created} result(s) for scan {self.__scanId}")

    def _storeOutcomes(self, final: bool = False) -> None:
        """Keep how each module is doing, for the scan page and the AI. Never raises.

        While the scan runs: every few seconds, when a module's state changed. ``final`` stores it in any case.
        """
        if not final and time.monotonic() - self.__outcomesAt < 5:
            return
        self.__outcomesAt = time.monotonic()
        try:
            now = module_outcomes.collect(self.__moduleInstances, self.__moduleList)
            brief = [(o["module"], o["state"], o.get("reason")) for o in now]
            if final or brief != self.__outcomes:
                self.__dbh.scanModuleOutcomesSet(self.__scanId, now)
                self.__outcomes = brief
        except Exception as e:
            log.warning("Could not store how the modules of scan %s ended: %s", self.__scanId, e)

    def _noteExpectedTime(self) -> None:
        """Say once in the scan log that the scan is past its profile's expected time. The scan goes on."""
        expected = int(self.__config.get("_expected_minutes") or 0)
        if not expected or self.__expectedTimeNoted or time.time() - self.__scanStartTime < expected * 60:
            return
        self.__expectedTimeNoted = True
        self.__sf.status(f"This scan is past the {expected} minutes its profile usually takes. It goes on until every "
                         "module is done, so no results are lost; stop it by hand if you do not want to wait.")

    def _noteQuiet(self) -> None:
        """Say in the scan log, every few minutes, what a scan without new results is still working on."""
        now = time.monotonic()
        if now - max(self.__lastResultAt, self.__quietNotedAt) < QUIET_AFTER:
            return
        self.__quietNotedAt = now
        text = quiet_text(get_scan_activity(self.__scanId).get("running", []), now - self.__lastResultAt)
        if text:
            self.__sf.status(text)

    def waitForThreads(self) -> None:
        """Dispatch events to modules and block until all processing is complete."""
        if not self.eventQueue:
            return

        counter = 0
        self.__lastResultAt = self.__quietNotedAt = time.monotonic()

        try:
            for mod in self.__moduleInstances.values():
                if not (mod.incomingEventQueue and mod.outgoingEventQueue):
                    self.__sf.error(f"Module {mod.__name__} has uninitialized queues, skipping")
                    continue
                mod.start()
            final_passes = 3

            while True:
                log_status = counter % 10 == 0
                counter += 1

                if log_status:
                    self._stopIfAsked()
                    self._noteExpectedTime()
                    self._noteQuiet()
                    self._storeOutcomes()

                try:
                    sfEvent = self.eventQueue.get_nowait()
                    self.__sf.debug(
                        f"waitForThreads() got event, {sfEvent.eventType}, from eventQueue.")
                except queue.Empty:
                    if self.threadsFinished(log_status):
                        sleep(.1)
                        if self.threadsFinished(log_status):
                            if not self.eventQueue.empty():
                                continue        # a module's last result arrived after the queue was read
                            if final_passes < 1:
                                break
                            for mod in self.__moduleInstances.values():
                                if not mod.errorState and mod.incomingEventQueue is not None:
                                    mod.incomingEventQueue.put(DB_STATUS_FINISHED)
                            sleep(.1)
                            while not self.threadsFinished(log_status):
                                log_status = counter % 100 == 0
                                counter += 1
                                if log_status:
                                    self._stopIfAsked()
                                    self._noteExpectedTime()
                                    self._noteQuiet()
                                sleep(.01)
                            final_passes -= 1
                    else:
                        sleep(.1)
                    continue

                self.__lastResultAt = time.monotonic()
                if not isinstance(sfEvent, SpiderFootEvent):
                    raise TypeError(
                        f"sfEvent is {type(sfEvent)}; expected SpiderFootEvent")

                if sfEvent.eventType in scope_policy.HOST_EVENT_TYPES:
                    self.__scopePolicy.observe(sfEvent.data)
                self._markOwnAddress(sfEvent)

                for mod in self.__moduleInstances.values():
                    if mod._stopScanning:
                        raise AssertionError(f"{mod.__name__} requested stop")

                    if not mod.errorState and mod.incomingEventQueue is not None:
                        watchedEvents = mod.watchedEvents()
                        if sfEvent.eventType in watchedEvents or "*" in watchedEvents:
                            if self.shouldDispatchToModule(mod, sfEvent):
                                mod.incomingEventQueue.put(deepcopy(sfEvent))

                # Forward to real-time event bridge (WebSocket relay)
                try:
                    bridge = getattr(self, '_event_bridge', None)
                    if bridge is not None:
                        bridge.forward(sfEvent)
                except Exception as e:
                    log.debug("Event bridge forwarding failed: %s", e)

        except AssertionError:                  # stopped by a person, or by a module that asked for it
            self._stopModules()
            raise
        finally:
            self._storeOutcomes(final=True)
            for mod in self.__moduleInstances.values():
                mod._stopScanning = True
            self.__sharedThreadPool.shutdown(wait=True)
            _running_module_counts.pop(self.__scanId, None)
            _scan_activity.pop(self.__scanId, None)
            _running_since.pop(self.__scanId, None)

    @staticmethod
    def _extractIPForSharedCheck(data: str) -> str | None:
        """Best-effort extraction of a bare IPv4 address from event data
        that may be an "ip:port" or "ip:port/proto (service)" string (the
        shape TCP_PORT_OPEN and similar events use), for the shared-IP
        dispatch check below.

        Deliberately IPv4-only and conservative: IPv6 addresses contain
        colons themselves, so "address:port" splitting is ambiguous for
        them without the (not universally used) [addr]:port bracket
        convention. Getting this wrong by returning None just means the
        shared-IP check below is skipped for that one event (falls back
        to the pre-existing matches() behaviour) - never a false IP.

        Args:
            data (str): the raw event data.

        Returns:
            str | None: the bare IPv4 address, or None if not confidently
                extractable.
        """
        import netaddr

        if netaddr.valid_ipv4(data):
            return data

        candidate = data.split(":", 1)[0].split("/", 1)[0]
        if netaddr.valid_ipv4(candidate):
            return candidate

        return None

    def shouldDispatchToModule(self, mod: SpiderFootPlugin, sfEvent: SpiderFootEvent) -> bool:
        """Scope gate for the event dispatch loop in waitForThreads().

        A discovery module (netblock/affiliate/co-hosted-site lookups) may
        produce events for hosts/addresses that are not actually related to
        the scan target. Active ("invasive") tool modules must not act on
        those - this is what caused the scope-escape incident documented in
        README.md. Modules not flagged "invasive", and non-IP/hostname
        target types where scope has no meaning, are unaffected.

        Beyond plain relatedness, an address can be shared with a host that
        is NOT the target, via two independent signals:

        1. *Statically known* (see SpiderFootTarget.isKnownCdnIP()) - the
           address falls within a known CDN/anycast provider's own
           published IP range (Cloudflare, Fastly). Deterministic and
           dispatch-order-independent: catches the case where the
           target's own, legitimately-owned subdomain resolves directly
           to a shared anycast edge - matches() is correctly True for
           that address (it really is the target's), but the address is
           not the target's exclusively. Found live 2026-11-13: owned
           example.net subdomains resolving straight to Cloudflare's
           anycast edge, with no affiliate hop at all for the reactive
           check below to ever catch.
        2. *Marked shared* (see SpiderFootTarget.markIPShared()) - known,
           from positive evidence a discovery module found during this
           same scan, to also serve a host that is NOT the target (e.g.
           a co-hosted-site lookup's own hostname list). This is reactive
           and depends on some module having processed that evidence
           before this dispatch check runs - under scan concurrency that
           race is not always won (confirmed live 2026-11-13: sfp_dnsresolve's
           own classification trailed sfp_nmap's dispatch by over a
           minute), which is exactly why signal 1 exists as a
           non-reactive backstop for the providers it covers.

        Either way, a shared address still matches() (it's legitimately
        related - discovery and hostname-scoped checks are unaffected),
        but invasive modules must not act on the bare address directly,
        since that means probing someone else's traffic on it too.

        Args:
            mod (SpiderFootPlugin): the module about to receive the event.
            sfEvent (SpiderFootEvent): the event under consideration.

        Returns:
            bool: True if the event should be queued for this module.
        """
        if self._withholdsPrivateData(mod, sfEvent):
            return False

        if not self.__config.get('_strict_scope', True):
            return True

        mt = getattr(mod, "module_type", None)
        invasive = bool(getattr(mt, "invasive", False))     # a module without a type is not treated as invasive
        policyActive = mod.__name__ in scope_policy.active_modules()
        if not invasive and not policyActive:
            return True

        legacy = self._legacyScopeAllows(mod, sfEvent) if invasive else True

        # The scope policy (docs/design/scope-guard.md) covers every active module, not only the "invasive" ones.
        mode = self.__scopePolicy.mode
        if policyActive and mode != "off":
            decision = self.__scopePolicy.decide_event(sfEvent.eventType, sfEvent.data)
            if not decision.allowed:
                self.__scopePolicy.record(mod.__name__, sfEvent.data, decision,
                                          "blocked" if mode == "enforce" else "would block")
                if mode == "enforce":
                    return False
        return legacy

    def _withholdsPrivateData(self, mod: SpiderFootPlugin, sfEvent: SpiderFootEvent) -> bool:
        """The private data rule (docs/modules/classification.md, rule 1), in every scan whatever the scope settings.

        A module that asks an outside service is not given a private or reserved address, a range that includes one,
        or an internal host name: that would hand the network's layout to a third party, use its quota, and answer
        nothing (Shodan answers "Invalid IP"). Counted for the scan log.
        """
        mt = getattr(mod, "module_type", None)
        if mt is None or not mt.contacts_third_party:
            return False
        etype = self.__targetType if sfEvent.eventType == "ROOT" else sfEvent.eventType
        reason = scope_policy.private_data(etype, sfEvent.data)
        if reason is None:
            return False
        self.__scopePolicy.record_withheld(mod.__name__, sfEvent.data, reason)
        return True

    def _cdnAsnLookup(self):
        """Address -> origin ASN for the shared-edge ASN check, or None when switched off (_cdn_asn_check = False)."""
        if not self.__config.get('_cdn_asn_check', True):
            return None
        from spiderfoot.cdn_ranges import cymruAsnLookup
        return cymruAsnLookup

    def _resolveForScope(self, name: str) -> list:
        """Addresses a hostname resolves to now (used to verify names against an IP target)."""
        try:
            return list(self.__sf.resolveHost(name) or []) + list(self.__sf.resolveHost6(name) or [])
        except Exception:
            return []

    @staticmethod
    def _pickUserAgent(value: str | None) -> str | None:
        """The user agent of this scan: the setting, or one line at random when the setting names a list."""
        lines = [line.strip() for line in str(value or '').splitlines() if line.strip()]
        return random.SystemRandom().choice(lines) if lines else value

    def _loadTlds(self) -> list:
        """The public suffix list, as lines: the cached copy, a new download, an older cached copy, or the one that
        comes with SpiderFoot. The list changes slowly, so a scan must not fail because its site is down."""
        def usable(data) -> bool:
            # an error page is not a list: the real one has thousands of lines, "com" among them
            return isinstance(data, str) and "\ncom\n" in f"\n{data}\n".replace("\r", "")

        data = self.__sf.cacheGet("internet_tlds", self.__config['_internettlds_cache'])
        if usable(data):
            return data.splitlines()
        data = self.__sf.optValueToData(self.__config['_internettlds'])
        if usable(data):
            self.__sf.cachePut("internet_tlds", data)
            return data.splitlines()
        data = self.__sf.cacheGet("internet_tlds", 0)
        if usable(data):
            self.__sf.status("The list of internet domain endings could not be downloaded: using the last copy.")
            return data.splitlines()
        from importlib.resources import files
        data = files("publicsuffixlist").joinpath("public_suffix_list.dat").read_text(encoding="utf-8")
        self.__sf.status("The list of internet domain endings could not be downloaded: using the copy that comes with"
                         " SpiderFoot.")
        return data.splitlines()

    def _useDnsService(self, dnsserver: str) -> None:
        """The stack's sf-dns resolves for this worker (and every tool it runs): check it, and the server it asks."""
        from spiderfoot.dns_service.resolver import check_upstream, make_upstream, public_addresses
        from spiderfoot.dns_service.server import check
        from spiderfoot.sflib.dns_override import uninstall_external_resolver
        uninstall_external_resolver()  # the system resolver is sf-dns: no in-process override
        service = os.environ['SF_DNS_SERVICE']
        silent = dns_retry.start_check(lambda: None if check(service) == 0 else "sf-dns did not answer",
                                       self.__sf.status)
        if silent:
            raise RuntimeError(f"the stack's DNS service ({service}) does not answer; check the sf-dns container")
        if not dnsserver:
            self.__sf.status("No DNS server is set: sf-dns resolves every name with this network's own DNS server,"
                             " whose answers a gateway may rewrite.")
            return
        problem = dns_retry.start_check(lambda: check_upstream(dnsserver), self.__sf.status)
        if problem:
            raise RuntimeError(
                f"the DNS server {dnsserver} could not be reached over encrypted DNS (DNS over TLS on port 853, or DNS"
                f" over HTTPS for an https:// address): {problem}. Allow outbound access to it, or clear the DNS server"
                " in Settings to use this network's own resolver (whose answers a gateway may rewrite)")
        upstream = make_upstream(dnsserver, timeout=8.0)
        self.__scopePolicy.set_public_resolver(lambda name: public_addresses(upstream, name))
        if self.__scopePolicy.internal:
            self.__sf.status(f"Internal target: sf-dns asks {dnsserver} over encrypted DNS first; names the internet"
                             " does not know (and private reverse lookups) are answered by this network's own DNS.")
        else:
            self.__sf.status(f"Names are resolved by {dnsserver} over encrypted DNS (via sf-dns, for the tools too);"
                             " names only this network knows are refused for this public target.")

    @staticmethod
    def _resolvePublicly(dnsserver: str, name: str) -> list | None:
        """Addresses the public DNS (the configured server, encrypted) gives for a name; [] when it has none."""
        from spiderfoot.dns_service.resolver import make_upstream, public_addresses
        return public_addresses(make_upstream(dnsserver, timeout=8.0), name)

    def _resolveLocally(self, name: str) -> list:
        """Addresses the host's own DNS gives for a name: what the external tools will connect to."""
        from spiderfoot.sflib.dns_override import system_addresses
        return system_addresses(name)

    def _runEgressCanaries(self) -> None:
        """Checks at scan start (DNS, and the configured proxy); a failure is logged and the scan carries on."""
        try:
            self.__egressHealth.canaries = egress_health.run_canaries(self.__config)
            for name, ok, detail in self.__egressHealth.canaries:
                if not ok:
                    self.__sf.status(f"Egress health: start-of-scan check failed: {name}: {detail}. Results may be incomplete.")
        except Exception as e:
            self.__sf.debug(f"Egress canaries could not run: {e}")

    def _findOwnAddress(self) -> None:
        """Before a scan that connects to its target: which public address is the scanner's own (scan/scanner_address.py)."""
        try:
            if (self.__scopePolicy.internal or self.__config.get("_socks1type")
                    or os.environ.get(scanner_address.ENV, "").strip().lower() == "off"
                    or not any(getattr(getattr(m, "module_type", None), "contacts_target", False)
                               for m in self.__moduleInstances.values())):
                return
            own = scanner_address.find(lambda url: self.__sf.fetchUrl(
                url, timeout=scanner_address.TIMEOUT, useragent=self.__config.get("_useragent") or "SpiderFoot"))
            self.__ownAddresses = own or frozenset()
            if own is None:
                self.__sf.status("The scanner's own public address could not be found out, so results are not marked if this scan"
                                 f" is of that address. {scanner_address.ENV} can name it.")
        except Exception as e:
            self.__sf.debug(f"The scanner's own address: {e}")

    def _markOwnAddress(self, sfEvent: SpiderFootEvent) -> None:
        """Add the result SCANNED_FROM_INSIDE, once, to an address of this scan that is the scanner's own."""
        if sfEvent.eventType not in ("IP_ADDRESS", "IPV6_ADDRESS") or sfEvent.data in self.__ownSeen:
            return
        if scanner_address.is_own(sfEvent.data, self.__ownAddresses):
            self.__ownSeen.add(sfEvent.data)
            self.__sf.status(f"The scanner sits behind {sfEvent.data}: what it sees there itself is not confirmed from outside.")
            self.eventQueue.put(SpiderFootEvent("SCANNED_FROM_INSIDE", sfEvent.data, "SpiderFoot UI", sfEvent))

    def _logEgressSummary(self) -> None:
        """Write egress problems to the scan log at the end of the scan (nothing when all was well)."""
        for line in self.__egressHealth.summary():
            self.__sf.status(f"Egress health: {line}")

    def _logUnansweredNames(self) -> None:
        """Name the hosts whose DNS lookup got no answer after every try: they were not checked, not found missing."""
        names = dns_retry.unanswered()
        if names:
            shown = ", ".join(names[:25]) + (f" and {len(names) - 25} more" if len(names) > 25 else "")
            self.__sf.status(f"DNS gave no answer for {len(names)} name(s), so modules could not check them: {shown}")

    def _logScopeGuardSummary(self) -> None:
        """Write what the scope policy blocked (or would have blocked), and what the private data rule kept back."""
        withheld = self.__scopePolicy.withheld_summary()
        if withheld:
            self.__sf.status(f"Private data rule: {sum(self.__scopePolicy.withheld.values())} event(s) with private"
                             " addresses or internal names were not sent to modules that ask outside services:")
            for line in withheld[:25]:
                self.__sf.status(f"  private data: {line}")
        lines = self.__scopePolicy.summary()
        if not lines:
            return
        verb = "blocked" if self.__scopePolicy.mode == "enforce" else "would have blocked (log-only mode)"
        self.__sf.status(f"Scope guard {verb} {sum(self.__scopePolicy.counts.values())} event(s) for active modules:")
        for line in lines[:25]:
            self.__sf.status(f"  scope guard: {line}")

    def _legacyScopeAllows(self, mod: SpiderFootPlugin, sfEvent: SpiderFootEvent) -> bool:
        """The original gate for "invasive" modules (unchanged)."""

        # matches() expects a bare hostname/IP, not a full URL. Events like
        # LINKED_URL_INTERNAL/URL_FORM carry full URLs ("https://host/path?query"),
        # which matches() always rejects outright (it has no URL parsing) -
        # found live 2026-11-13: every invasive URL-fuzzing module
        # (sfp_tool_dalfox/ffuf/arjun/katana/gobuster) had been silently
        # unable to dispatch on ANY domain scan since this gate shipped
        # (PR #37), with zero log output (self.__sf.debug() only surfaces
        # with _debug on) - looked like the modules weren't running at all.
        # Extracting the FQDN first is a no-op for already-bare values.
        matchValue = sfEvent.data
        if isinstance(matchValue, str) and "://" in matchValue:
            matchValue = self.__sf.urlFQDN(matchValue) or matchValue

        if not self.__target.matches(matchValue, includeParents=True, includeChildren=True):
            self.__sf.debug(
                f"strict_scope: dropping {sfEvent.eventType} ({sfEvent.data}) for"
                f" invasive module {mod.__name__} - out of target scope."
            )
            return False

        sharedIP = self._extractIPForSharedCheck(sfEvent.data)
        if sharedIP:
            cdnProvider = self.__target.isKnownCdnIP(sharedIP, self.__cdnRanges, self._cdnAsnLookup())
            if cdnProvider:
                self.__sf.debug(
                    f"strict_scope: dropping {sfEvent.eventType} ({sfEvent.data}) for"
                    f" invasive module {mod.__name__} - address is within"
                    f" {cdnProvider}'s published CDN range (shared anycast edge)."
                )
                return False

            if self.__target.isSharedIP(sharedIP):
                self.__sf.debug(
                    f"strict_scope: dropping {sfEvent.eventType} ({sfEvent.data}) for"
                    f" invasive module {mod.__name__} - address is known-shared"
                    f" with a non-target host."
                )
                return False

        return True

    def threadsFinished(self, log_status: bool = False) -> bool:
        """Check whether all module queues are empty and no modules are running."""
        if self.eventQueue is None:
            return True

        modules_waiting = dict()
        for m in self.__moduleInstances.values():
            try:
                if m.incomingEventQueue is not None:
                    modules_waiting[m.__name__] = m.incomingEventQueue.qsize()
            except Exception as e:
                with suppress(Exception):
                    m.errorState = True
        modules_waiting = sorted(
            modules_waiting.items(), key=lambda x: x[-1], reverse=True)

        modules_running = []
        for m in self.__moduleInstances.values():
            try:
                if m.running:
                    modules_running.append(m.__name__)
            except Exception as e:
                with suppress(Exception):
                    m.errorState = True

        with suppress(Exception):
            _running_module_counts[self.__scanId] = len(modules_running)
            _running_since[self.__scanId] = update_running_since(
                _running_since.get(self.__scanId, {}), list(modules_running), time.time())
            _scan_activity[self.__scanId] = {
                "running": [{"name": m.__name__, "progress": module_progress_text(m),
                             **work_left(m), "since": _running_since[self.__scanId].get(m.__name__)}
                            for m in self.__moduleInstances.values() if getattr(m, "running", False)],
                "queued_events": sum(q for _, q in modules_waiting),
            }

        modules_errored = []
        for m in self.__moduleInstances.values():
            try:
                if m.errorState:
                    modules_errored.append(m.__name__)
            except Exception as e:
                with suppress(Exception):
                    m.errorState = True

        queues_empty = [qsize == 0 for m, qsize in modules_waiting]

        for mod in self.__moduleInstances.values():
            if mod.errorState and mod.incomingEventQueue is not None:
                self.__sf.debug(
                    f"Clearing and unsetting incomingEventQueue for errored module {mod.__name__}.")
                with suppress(Exception):
                    while 1:
                        mod.incomingEventQueue.get_nowait()
                mod.incomingEventQueue = None

        if not modules_running and not queues_empty:
            self.__sf.debug("Clearing queues for stalled/aborted modules.")
            for mod in self.__moduleInstances.values():
                with suppress(Exception):
                    while True:
                        mod.incomingEventQueue.get_nowait()

        if log_status:
            events_queued = ", ".join(
                [f"{mod}: {qsize:,}" for mod, qsize in modules_waiting[:5] if qsize > 0])
            if not events_queued:
                events_queued = 'None'
            self.__sf.debug(
                f"Events queued: {sum([m[-1] for m in modules_waiting]):,} ({events_queued})")
            if modules_running:
                self.__sf.debug(
                    f"Modules running: {len(modules_running):,} ({', '.join(modules_running)})")
            if modules_errored:
                self.__sf.debug(
                    f"Modules errored: {len(modules_errored):,} ({', '.join(modules_errored)})")

        if all(queues_empty) and not modules_running:
            return True
        return False

    def shutdown(self) -> None:
        """Explicitly shutdown the scanner and clean up resources.

        This method ensures proper cleanup of threads and database connections,
        preventing resource leaks during testing.
        """
        try:
            # Stop all modules
            if hasattr(self, '_SpiderFootScanner__moduleInstances'):
                for mod in self.__moduleInstances.values():
                    with suppress(Exception):
                        mod._stopScanning = True

            # Shutdown the shared thread pool
            if hasattr(self, '_SpiderFootScanner__sharedThreadPool') and self.__sharedThreadPool:
                with suppress(Exception):
                    self.__sharedThreadPool.shutdown(wait=False)  # Don't wait to prevent hanging

            # Close database connection
            if hasattr(self, '_SpiderFootScanner__dbh') and self.__dbh:
                with suppress(Exception):
                    self.__dbh.close()

            # Set status to aborted if not already finished
            if (
                hasattr(self, '_SpiderFootScanner__status')
                and self.__status not in [
                    DB_STATUS_FINISHED,
                    DB_STATUS_ERROR_FAILED,
                    DB_STATUS_ABORTED,
                ]
            ):
                with suppress(Exception):
                    self.__setStatus(DB_STATUS_ABORTED, None, time.time() * 1000)

        except Exception as e:
            # Complete silent failure to prevent issues during cleanup
            pass

# End of scanner.py
