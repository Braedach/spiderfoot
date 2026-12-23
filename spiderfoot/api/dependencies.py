"""
Dependencies and helpers for SpiderFoot API.

The ``Config`` class wraps the typed ``AppConfig`` (Cycle 13)
internally while exposing a backward-compatible ``get_config()``
that returns a flat dict — so every legacy consumer
(``SpiderFootDb(config.get_config())``, templates, etc.) keeps
working without changes.
"""
from __future__ import annotations

from typing import Annotated
from fastapi import Depends, HTTPException, Path, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from spiderfoot.db import SpiderFootDb
from spiderfoot.sflib.core import SpiderFoot
from spiderfoot.helpers import SpiderFootHelpers
from spiderfoot.config.app_config import AppConfig
from spiderfoot.sflib.superseded_defaults import drop_superseded
import multiprocessing as mp
import copy
import logging
import threading
import time
from typing import Any, Generator

security = HTTPBearer(auto_error=False)

# ---------------------------------------------------------------------------
# Reusable path-parameter types (defense-in-depth input validation)
# ---------------------------------------------------------------------------
_ID_PATTERN = r"^[a-zA-Z0-9_\-]{1,64}$"
_NAME_PATTERN = r"^[a-zA-Z0-9_\-. ]{1,128}$"

SafeId = Annotated[str, Path(pattern=_ID_PATTERN, description="URL-safe identifier")]
SafeName = Annotated[str, Path(pattern=_NAME_PATTERN, description="URL-safe name")]


class Config:
    """API configuration facade backed by typed ``AppConfig``.

    ``get_config()`` returns a flat dict for backward compatibility.
    ``app_config`` property exposes the typed ``AppConfig`` instance.
    ``validate_config()`` delegates to ``AppConfig.validate()`` for
    real validation instead of the former no-op stub.
    """

    def __init__(self, *, _skip_db: bool = False, _app_config: AppConfig | None = None) -> None:
        """Initialise configuration.

        Args:
            _skip_db: If True, skip DB/SF initialisation (for testing).
            _app_config: Inject a pre-built AppConfig (for testing).
        """
        from spiderfoot import __version__

        self.log = logging.getLogger("spiderfoot.api")
        self.loggingQueue = mp.Queue()
        # The API runs several worker processes, each with its own copy of this config. Saves write only
        # the keys that changed since this copy last synced with the database, so one worker can never
        # overwrite another's change with its stale values.
        self._lock = threading.RLock()
        self._synced: dict[str, Any] = {}
        self._synced_at = 0.0
        # The settings as the code ships them, and the keys the database held at the last sync: a key that has gone
        # from the database since then (a reset) takes its factory value again.
        self._factory: dict[str, Any] = {}
        self._stored_keys: set[str] = set()

        if _app_config is not None:
            self._app_config = _app_config
            if not self._app_config.version:
                self._app_config.version = __version__
            self._mark_synced()
            return

        # Build legacy default dict
        # Detect PostgreSQL from environment (microservice mode)
        import os as _os
        pg_dsn = _os.environ.get('SF_POSTGRES_DSN', '')
        if pg_dsn:
            _db_path = pg_dsn
            _db_type = 'postgresql'
            self.log.info("Using PostgreSQL backend from SF_POSTGRES_DSN")
        else:
            _db_path = f"{SpiderFootHelpers.dataPath()}/spiderfoot.db"
            _db_type = 'postgresql'

        default_config: dict[str, Any] = {
            '__modules__': {},
            '__correlationrules__': [],
            '_debug': False,
            '__webaddr': '127.0.0.1',
            '__webport': '8001',
            '__webaddr_apikey': None,
            '__database': _db_path,
            '__dbtype': _db_type,
            '__loglevel': 'INFO',
            '__logfile': '',
            '__version__': __version__,
            'scan_defaults': {},
            'workspace_defaults': {},
            'api_keys': [],
            'credentials': []
        }

        if _skip_db:
            self._app_config = AppConfig.from_dict(default_config)
            self._app_config.apply_env_overrides()
            self._mark_synced()
            return

        # Normal flow: read from DB, merge, wrap in AppConfig
        self.defaultConfig = default_config.copy()
        dbh = SpiderFootDb(self.defaultConfig, init=True)
        try:
            stored = dbh.configGet()
        finally:
            dbh.close()
        sf = SpiderFoot(self.defaultConfig)
        merged = sf.configUnserialize(stored, self.defaultConfig)
        self._stored_keys = set(stored)

        # Load modules from filesystem (same as sf_orchestrator)
        if not merged.get('__modules__'):
            import os
            mod_dir = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..', '..', 'modules'
            )
            mod_dir = os.path.abspath(mod_dir)
            if os.path.isdir(mod_dir):
                try:
                    modules = SpiderFootHelpers.loadModulesAsDict(
                        mod_dir, ['sfp_template.py']
                    )
                    merged['__modules__'] = modules
                    self.log.info("Loaded %d modules into config", len(modules))
                except Exception as exc:
                    self.log.warning("Failed to load modules: %s", exc)

        # through AppConfig, which knows the default of every setting; defaultConfig names only some of them
        self._factory = AppConfig.from_dict(copy.deepcopy(self.defaultConfig)).to_dict()
        self._factory["__modules__"] = copy.deepcopy(merged.get("__modules__") or {})

        # Load correlation rules from filesystem. Unlike modules, these are
        # never persisted to tbl_config, so dbh.configGet() never returns a
        # '__correlationrules__' row and this key stays permanently empty
        # unless loaded here — leaving it empty means SpiderFootScanner's
        # runCorrelations() silently skips every scan ("no rules configured").
        if not merged.get('__correlationrules__'):
            import os
            rules_dir = os.environ.get("SF_CORRELATION_RULES_DIR")
            if not rules_dir:
                rules_dir = os.path.join(
                    os.path.dirname(os.path.abspath(__file__)), '..', '..', 'correlations'
                )
                rules_dir = os.path.abspath(rules_dir)
            if os.path.isdir(rules_dir):
                try:
                    rules = SpiderFootHelpers.loadCorrelationRulesRaw(rules_dir)
                    merged['__correlationrules__'] = rules
                    self.log.info("Loaded %d correlation rules into config", len(rules))
                except Exception as exc:
                    self.log.warning("Failed to load correlation rules: %s", exc)

        self._app_config = AppConfig.from_dict(merged)
        self._app_config.apply_env_overrides()
        self._mark_synced()

    # ------------------------------------------------------------------
    # Typed access
    # ------------------------------------------------------------------

    @property
    def app_config(self) -> AppConfig:
        """Typed configuration object (preferred for new code)."""
        return self._app_config

    # ------------------------------------------------------------------
    # Backward-compatible flat dict access
    # ------------------------------------------------------------------

    def get_config(self) -> dict[str, Any]:
        """Return the flat dict expected by legacy consumers."""
        return self._app_config.to_dict()

    @property
    def config(self) -> dict[str, Any]:
        """Property alias for ``get_config()`` — some callers access
        ``config.config`` directly."""
        return self.get_config()

    @config.setter
    def config(self, value: dict[str, Any]) -> None:
        """Reassign config from a flat dict (e.g. ``replace_config``)."""
        self._app_config = AppConfig.from_dict(value)

    # ------------------------------------------------------------------
    # Mutation helpers
    # ------------------------------------------------------------------

    def update_config(self, updates: dict) -> dict[str, Any]:
        """Merge updates into the current configuration and return the result."""
        self._app_config.merge(updates)
        return self.get_config()

    def set_config_option(self, key: str, value: Any) -> None:
        """Set a single configuration option."""
        self._app_config.merge({key: value})

    def _serialise(self) -> dict[str, Any]:
        """The config flattened into the key/value pairs stored in tbl_config."""
        from spiderfoot.sflib import configSerialize
        return configSerialize(self.get_config(), filterSystem=True)

    def _mark_synced(self) -> None:
        """Record the current state as 'what the database holds'."""
        try:
            self._synced = self._serialise()
        except Exception as exc:
            self.log.warning("Could not snapshot config: %s", exc)
        self._synced_at = time.monotonic()

    @staticmethod
    def _changed_keys(current: dict[str, Any], synced: dict[str, Any]) -> dict[str, Any]:
        """The keys in ``current`` whose value differs from what was last synced."""
        return {k: v for k, v in current.items() if k not in synced or synced[k] != v}

    def save_config(self) -> bool:
        """Persist this worker's changes to the database, then pick up everyone else's. False if that failed.

        Only keys that changed since the last sync are written. Writing the whole config
        from one worker's (possibly stale) memory used to overwrite changes saved through
        another worker, so of several API keys entered one after another only the last survived.
        """
        with self._lock:
            try:
                flat = self.get_config()
                changed = self._changed_keys(self._serialise(), self._synced)
                if changed:
                    _db = SpiderFootDb(flat)
                    try:
                        _db.configSet(changed)
                    finally:
                        _db.close()
                    self.log.info("Configuration saved to database (%d changed keys)", len(changed))
            except Exception as exc:
                self.log.error("Failed to save config to DB: %s", exc)
                return False
            self.reload()
            return True

    def factory_reset(self) -> None:
        """Delete every saved setting, API keys included, so that all of them take their factory value again."""
        with self._lock:
            _db = SpiderFootDb(self.get_config())
            try:
                _db.configClear()
            finally:
                _db.close()
            self._stored_keys |= set(self._synced)
            self.reload()
            self.log.warning("All settings were reset to their factory values")

    def _with_factory_values(self, flat: dict[str, Any], keys: set[str]) -> dict[str, Any]:
        """``flat`` with the settings named in ``keys`` (``name`` or ``module:option``) put back to what the code ships."""
        flat = copy.deepcopy(flat)
        for key in keys:
            module, _, option = key.partition(":")
            if option:
                shipped = ((self._factory.get("__modules__") or {}).get(module) or {}).get("opts") or {}
                target = ((flat.get("__modules__") or {}).get(module) or {}).get("opts")
                if option in shipped and isinstance(target, dict):
                    target[option] = copy.deepcopy(shipped[option])
            elif key in self._factory:
                flat[key] = copy.deepcopy(self._factory[key])
        return flat

    def reload(self) -> None:
        """Re-read config from DB and apply env overrides."""
        with self._lock:
            try:
                flat = self.get_config()
                dbh = SpiderFootDb(flat)
                try:
                    stored = dbh.configGet()
                finally:
                    dbh.close()
                gone = self._stored_keys - set(stored)
                if gone:
                    flat = self._with_factory_values(flat, gone)
                sf = SpiderFoot(flat)
                merged = sf.configUnserialize(stored, flat)
                self._stored_keys = set(stored)
                self._app_config = AppConfig.from_dict(merged)
                self._app_config.apply_env_overrides()
                self._mark_synced()
                self.log.info("Configuration reloaded from database")
            except Exception as exc:
                self.log.warning("Failed to reload config from DB: %s", exc)

    def refresh_if_stale(self, max_age: float = 2.0) -> None:
        """Re-read from the database when this worker's copy is older than ``max_age`` seconds."""
        if time.monotonic() - self._synced_at > max_age:
            self.reload()

    def set_module_options(self, module_name: str, options: dict[str, Any]) -> bool:
        """Set options on one module and save, as one step. False if the module is unknown."""
        with self._lock:
            modules = self.get_config().get("__modules__", {})
            if module_name not in modules:
                return False
            modules[module_name].setdefault("opts", {}).update(options)
            if not self.save_config():
                raise RuntimeError("The settings could not be written to the database")
            return True

    # ------------------------------------------------------------------
    # Validation (real implementation via AppConfig)
    # ------------------------------------------------------------------

    def validate_config(self, options: dict | None = None) -> tuple[bool, list[dict[str, Any]]]:
        """Validate config options.

        If *options* is provided, a temporary AppConfig is built from
        the merged state (current + options) and validated.  Otherwise
        the current config is validated.

        Returns:
            (is_valid, errors) where errors is a list of dicts with
            ``field``, ``message``, and ``value`` keys.
        """
        if options:
            merged = self.get_config()
            merged.update(options)
            tmp = AppConfig.from_dict(merged)
            validation_errors = tmp.validate()
        else:
            validation_errors = self._app_config.validate()

        error_dicts = [
            {"field": e.field, "message": e.message, "value": e.value}
            for e in validation_errors
        ]
        return len(error_dicts) == 0, error_dicts

    # ------------------------------------------------------------------
    # Scan / workspace defaults
    # ------------------------------------------------------------------

    def get_scan_defaults(self) -> dict:
        """Return the scan default options."""
        return self._app_config._extra.get('scan_defaults', {})

    def set_scan_defaults(self, options: dict) -> None:
        """Set the scan default options."""
        self._app_config._extra['scan_defaults'] = options

    def get_workspace_defaults(self) -> dict:
        """Return the workspace default options."""
        return self._app_config._extra.get('workspace_defaults', {})

    def set_workspace_defaults(self, options: dict) -> None:
        """Set the workspace default options."""
        self._app_config._extra['workspace_defaults'] = options

    # ------------------------------------------------------------------
    # API key management
    # ------------------------------------------------------------------

    def get_api_keys(self) -> list:
        """Return the list of configured API keys."""
        return self._app_config._extra.get('api_keys', [])

    def add_api_key(self, key_data: dict) -> None:
        """Add an API key to the configuration."""
        self._app_config._extra.setdefault('api_keys', []).append(key_data)

    def delete_api_key(self, key_id: str) -> None:
        """Delete an API key by its identifier."""
        keys = self._app_config._extra.get('api_keys', [])
        self._app_config._extra['api_keys'] = [
            k for k in keys if k.get('key') != key_id
        ]

    # ------------------------------------------------------------------
    # Credential management
    # ------------------------------------------------------------------

    def get_credentials(self) -> list:
        """Return the list of stored credentials."""
        return self._app_config._extra.get('credentials', [])

    def add_credential(self, cred_data: dict) -> None:
        """Add a credential to the configuration."""
        self._app_config._extra.setdefault('credentials', []).append(cred_data)

    def delete_credential(self, cred_id: str) -> None:
        """Delete a credential by its identifier."""
        creds = self._app_config._extra.get('credentials', [])
        self._app_config._extra['credentials'] = [
            c for c in creds if c.get('key') != cred_id
        ]

    # ------------------------------------------------------------------
    # Full replace / import
    # ------------------------------------------------------------------

    def import_config(self, imported: dict) -> int:
        """Take the settings of an exported configuration that exist here, and save them. Returns how many changed.

        Only values are taken: the version, the database address and what each module is belong to this installation.
        """
        with self._lock:
            current = self.get_config()
            before = self._serialise()
            self._app_config.merge({
                k: v for k, v in imported.items() if not k.startswith("__") and k in current
            })
            modules = self.get_config().get("__modules__") or {}
            for name, meta in (imported.get("__modules__") or {}).items():
                saved = (meta or {}).get("opts") if isinstance(meta, dict) else None
                here = (modules.get(name) or {}).get("opts")
                if isinstance(saved, dict) and isinstance(here, dict):
                    here.update({k: v for k, v in saved.items() if k in here})
            changed = len(self._changed_keys(self._serialise(), before))
            if not self.save_config():
                raise RuntimeError("The settings could not be written to the database")
            return changed

    # ------------------------------------------------------------------
    # Module config helpers
    # ------------------------------------------------------------------

    def get_module_config(self, module_name: str) -> dict | None:
        """Return the configuration for a specific module."""
        modules = self._app_config.modules or {}
        return modules.get(module_name)

    # ------------------------------------------------------------------
    # Misc stubs kept for interface compatibility
    # ------------------------------------------------------------------

    def scanResultDelete(self, scan_id: str) -> None:
        """Stub for test/compat."""
        pass

    # ------------------------------------------------------------------
    # Summary / introspection
    # ------------------------------------------------------------------

    def config_summary(self) -> dict[str, Any]:
        """Return a concise typed config summary."""
        return self._app_config.summary()


app_config = None


def get_app_config() -> Config:
    """Return the global Config singleton, creating it if needed."""
    global app_config
    if app_config is None:
        app_config = Config()
    else:
        app_config.refresh_if_stale()
    return app_config


def with_fresh_settings(cfg):
    """``cfg`` after re-reading the settings from the database right now (a config object without ``reload`` is returned as is).

    ``get_app_config()`` accepts a copy up to two seconds old, and the API runs several workers, so a setting saved through one
    worker could miss a scan created through another a moment later (the scan then ran with the old value). A scan reads its
    settings once, when it starts, so it takes the fresh read: one small query per scan.
    """
    reload = getattr(cfg, "reload", None)
    if callable(reload):
        reload()
    return cfg


def get_fresh_app_config() -> Config:
    """The config singleton, re-read from the database right now."""
    return with_fresh_settings(get_app_config())


def reset_app_config() -> None:
    """Reset the singleton — for testing."""
    global app_config
    app_config = None


# ---------------------------------------------------------------------------
# Cross-worker config freshness
# ---------------------------------------------------------------------------
#
# `app_config` above is a per-process singleton. With more than one API
# worker (SF_API_WORKERS > 1, the normal deployment), each worker is a
# separate OS process with its own independent copy, loaded from the
# database once at that worker's own startup and never refreshed after.
# A save on one worker writes through to the database correctly
# (Config.save_config), but a read served by a *different* worker still
# returns whatever was in memory at ITS startup — invisible until that
# worker restarts. Which worker serves which request is effectively
# random, so a just-saved value appears to flicker between "there" and
# "gone" across requests. Found 2026-10-25 via Data Source Credentials
# looking inconsistent after saving Shodan/Censys keys.
#
# Rather than reload the whole Config() (expensive — see its __init__)
# or restructure worker config sharing (a bigger change than this
# warrants), the callers that show live values (GET /api/v1/config,
# GET /api/v1/data/modules) overlay a fresh, cheap read straight from
# tbl_config on top of the possibly-stale in-memory snapshot, so a save
# is visible on the very next read regardless of which worker serves it.

def get_fresh_config_values() -> dict[str, str]:
    """Fresh read of every persisted config value straight from the
    database, bypassing the per-process cache above entirely.

    Keyed exactly as ``SpiderFootDb.configGet()`` returns them:
    ``"<module_name>:<opt_name>"`` for module-scoped rows, bare
    ``"<opt_name>"`` for GLOBAL ones. Values are always strings (the
    `val` column), so coerce with `coerce_like` before display.
    """
    try:
        dbh = SpiderFootDb(get_app_config().get_config())
        try:
            # an old default that is still saved must not show in Settings as if it were in force (see superseded_defaults)
            return drop_superseded(dbh.configGet())
        finally:
            dbh.close()
    except Exception:
        logging.getLogger("spiderfoot.api").warning(
            "Failed to read fresh config values from the database; "
            "falling back to the (possibly stale) in-memory config.",
            exc_info=True,
        )
        return {}


def coerce_like(raw: str, like: Any) -> Any:
    """Coerce a raw string value (as stored in tbl_config) to match the
    type already on `like` (the in-memory default/previous value for
    that same option) — so overlaying a fresh DB value never changes an
    option's type out from under code that expects e.g. a bool or int.
    Unknown/unmatched types, and values that don't parse, pass through
    as the original string.
    """
    if isinstance(like, bool):
        return raw.lower() in ("true", "1", "yes", "on")
    if isinstance(like, int) and not isinstance(like, bool):
        try:
            return int(raw)
        except (TypeError, ValueError):
            return raw
    if isinstance(like, float):
        try:
            return float(raw)
        except (TypeError, ValueError):
            return raw
    return raw


async def get_api_key(credentials: HTTPAuthorizationCredentials = Depends(security)) -> str | None:
    """Validate and return the API key from request credentials."""
    if not credentials:
        return None
    config = get_app_config()
    api_key = config.get_config().get('__webaddr_apikey')
    if api_key and credentials.credentials != api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key"
        )
    return credentials.credentials


async def optional_auth(credentials: HTTPAuthorizationCredentials = Depends(security)) -> str | None:
    """Optionally authenticate using API key credentials."""
    if not credentials:
        return None
    return await get_api_key(credentials)


# ------------------------------------------------------------------
# Repository Depends providers  (Cycle 23)
# ------------------------------------------------------------------

def get_scan_repository() -> Generator:
    """FastAPI ``Depends`` provider for ``ScanRepository``.

    Creates a fresh DB handle per request and yields a repository.
    The handle is closed when the request completes.
    """
    from spiderfoot.db.repositories import (
        get_repository_factory,
        RepositoryFactory,
    )
    factory = get_repository_factory()
    if factory is None:
        config = get_app_config().get_config()
        factory = RepositoryFactory(config)
    repo = factory.scan_repo()
    try:
        yield repo
    finally:
        repo.close()


def get_event_repository() -> Generator:
    """FastAPI ``Depends`` provider for ``EventRepository``."""
    from spiderfoot.db.repositories import (
        get_repository_factory,
        RepositoryFactory,
    )
    factory = get_repository_factory()
    if factory is None:
        config = get_app_config().get_config()
        factory = RepositoryFactory(config)
    repo = factory.event_repo()
    try:
        yield repo
    finally:
        repo.close()


def get_config_repository() -> Generator:
    """FastAPI ``Depends`` provider for ``ConfigRepository``."""
    from spiderfoot.db.repositories import (
        get_repository_factory,
        RepositoryFactory,
    )
    factory = get_repository_factory()
    if factory is None:
        config = get_app_config().get_config()
        factory = RepositoryFactory(config)
    repo = factory.config_repo()
    try:
        yield repo
    finally:
        repo.close()


# ------------------------------------------------------------------
# Correlation Service provider  (Cycle 26)
# ------------------------------------------------------------------

def get_correlation_svc() -> Any:
    """FastAPI ``Depends`` provider for ``CorrelationService``.

    Returns the module-level singleton.  The service is lazily
    created from the current app config if it doesn't exist yet.
    """
    from spiderfoot.services.correlation_service import (
        get_correlation_service as _get_svc,
    )
    config = get_app_config().get_config()
    return _get_svc(config)


# ------------------------------------------------------------------
# Scan Service provider  (Cycle 27)
# ------------------------------------------------------------------

def get_scan_service() -> Generator:
    """FastAPI ``Depends`` provider for ``ScanService``.

    Creates a fresh DB handle via the repository factory, wraps it in
    a ``ScanService``, and tears down on request completion.
    """
    from spiderfoot.db.repositories import (
        get_repository_factory,
        RepositoryFactory,
    )
    from spiderfoot.scan.scan_service_facade import ScanService

    factory = get_repository_factory()
    if factory is None:
        config = get_app_config().get_config()
        factory = RepositoryFactory(config)

    repo = factory.scan_repo()
    svc = ScanService(repo, dbh=repo._dbh)
    try:
        yield svc
    finally:
        svc.close()


# ------------------------------------------------------------------
# Visualization Service provider  (Cycle 28)
# ------------------------------------------------------------------

def get_visualization_service() -> Generator:
    """FastAPI ``Depends`` provider for ``VisualizationService``.

    Composes ``ScanRepository`` (for existence checks) and a raw
    ``dbh`` (for result queries not yet on the repository) into a
    single service with automatic cleanup.
    """
    from spiderfoot.db.repositories import (
        get_repository_factory,
        RepositoryFactory,
    )
    from spiderfoot.reporting.visualization_service import VisualizationService

    factory = get_repository_factory()
    if factory is None:
        config = get_app_config().get_config()
        factory = RepositoryFactory(config)

    scan_repo = factory.scan_repo()
    svc = VisualizationService(scan_repo=scan_repo, dbh=scan_repo._dbh)
    try:
        yield svc
    finally:
        svc.close()


import re as _re

def safe_filename(name: str) -> str:
    """Sanitize a string for safe use in Content-Disposition headers.

    Strips characters that could inject headers or break the filename:
    - Removes CR/LF (header injection)
    - Removes quotes and backslashes (RFC 6266 escaping issues)
    - Replaces path separators and non-ASCII with underscores
    - Limits length to 200 characters
    """
    # Strip dangerous characters
    name = _re.sub(r'[\r\n"\\/:*?<>|]', '_', name)
    # Replace non-ASCII
    name = name.encode('ascii', 'replace').decode('ascii').replace('?', '_')
    # Collapse multiple underscores
    name = _re.sub(r'_+', '_', name).strip('_')
    return name[:200] or 'download'

