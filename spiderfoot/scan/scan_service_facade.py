"""
Scan Service Facade — Unified scan lifecycle management.

Combines ``ScanRepository`` (Cycle 23) with ``ScanStateMachine``
for formal state transition enforcement.  Provides a clean API
for the scan router to consume via FastAPI ``Depends()``.

Cycle 27 — wires two previously-unwired components together.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from spiderfoot.db.repositories.scan_repository import ScanRecord, ScanRepository
from spiderfoot.db.repositories.event_repository import EventRepository
from .scan_state import (
    InvalidTransitionError,
    ScanState,
    ScanStateMachine,
)
from .liveness import is_alive
from .scan_state_map import (
    DB_STATUS_ABORT_REQUESTED,
    DB_STATUS_ABORTED,
    DB_STATUS_ERROR_FAILED,
    DB_STATUS_FINISHED,
    DB_STATUS_RUNNING,
    DB_STATUS_STARTED,
    DB_STATUS_STARTING,
    db_status_to_state,
    state_to_db_status,
)
from .scan_leftovers import purge_outside_database
from .scan_metadata_service import ScanMetadataService

log = logging.getLogger("spiderfoot.scan_service_facade")

_ENDED = (DB_STATUS_FINISHED, DB_STATUS_ABORTED, DB_STATUS_ERROR_FAILED)
_WORKING = ("INITIALIZING", DB_STATUS_STARTING, DB_STATUS_STARTED, DB_STATUS_RUNNING, DB_STATUS_ABORT_REQUESTED, "ABORTING")


class ScanServiceError(Exception):
    """Raised when a scan operation fails."""


class ScanNotEnded(ScanServiceError):
    """The scan was told to stop and has not ended yet, so it cannot be deleted now."""

    MESSAGE = ("The scan was stopped but is still finishing a last step, so it is not deleted yet. "
               "Delete it again in a few minutes.")


class ScanService:
    """High-level scan lifecycle management.

    Wraps ``ScanRepository`` for persistence and ``ScanStateMachine``
    for state-transition validation.  One ``ScanService`` is created
    per request via the ``get_scan_service()`` Depends provider.
    """

    def __init__(self, repo: ScanRepository, *, dbh=None,
                 event_repo: EventRepository | None = None) -> None:
        """Initialize the ScanService."""
        self._repo = repo
        self._event_repo = event_repo
        self._dbh = dbh  # fallback raw dbh for methods not yet on repo
        self._machines: dict[str, ScanStateMachine] = {}
        self._lock = threading.Lock()
        # Delegate metadata/notes/archive/FP to extracted service
        self._metadata_svc = ScanMetadataService(
            dbh=dbh, event_repo=event_repo
        )

    # ------------------------------------------------------------------
    # Scan CRUD (delegates to repository)
    # ------------------------------------------------------------------

    def list_scans(self) -> list[ScanRecord]:
        """Return all scan records."""
        return self._repo.list_scans()

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        """Get a single scan record or ``None``."""
        return self._repo.get_scan(scan_id)

    def create_scan(self, scan_id: str, name: str, target: str) -> None:
        """Create a new scan instance in the DB."""
        self._repo.create_scan(scan_id, name, target)
        # Bootstrap the state machine for this scan
        sm = ScanStateMachine(scan_id, initial_state=ScanState.CREATED)
        with self._lock:
            self._machines[scan_id] = sm

    DELETE_WAIT = 120       # seconds a scan gets to end before it can be deleted; a dead one's heartbeat lasts 90

    def end_scans(self, scan_ids: list[str]) -> set[str]:
        """Stop the scans that are still going and wait until they have ended. Returns the ones that have not.

        A scan deleted while it runs would go on contacting its target, with nowhere to store what it finds.
        """
        for scan_id in scan_ids:
            record = self._repo.get_scan(scan_id)
            if record is None or record.status in (*_ENDED, DB_STATUS_ABORT_REQUESTED):
                continue
            try:
                self.stop_scan(scan_id)
            except ScanServiceError as e:
                log.debug("Not stopped before its deletion: %s", e)         # it ended at this moment
        deadline = time.monotonic() + self.DELETE_WAIT
        going = set(scan_ids)
        while True:
            going = {s for s in going if self._still_going(s)}
            if not going or time.monotonic() > deadline:
                return going
            time.sleep(0.5)

    def _still_going(self, scan_id: str) -> bool:
        """Whether a process works on the scan. Its status alone does not say: a scan stopped while it starts is ABORTED
        at once, and a FINISHED one may still be working out its correlations."""
        alive = is_alive(scan_id)
        if alive is not None:
            return alive
        record = self._repo.get_scan(scan_id)
        return record is not None and record.status in _WORKING

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan; one that is still going is stopped first. Raises ScanNotEnded when it does not end in time."""
        if self.end_scans([scan_id]):
            raise ScanNotEnded()
        result = self._repo.delete_scan(scan_id)
        with self._lock:
            self._machines.pop(scan_id, None)
        purge_outside_database(scan_id)
        return result

    def delete_scan_full(self, scan_id: str) -> None:
        """Delete a scan and ALL related data (results, config, logs). Stops it first, as ``delete_scan`` does."""
        if self.end_scans([scan_id]):
            raise ScanNotEnded()
        dbh = self._ensure_dbh()
        dbh.scanResultDelete(scan_id)
        dbh.scanConfigDelete(scan_id)
        dbh.scanInstanceDelete(scan_id)
        purge_outside_database(scan_id)
        with self._lock:
            self._machines.pop(scan_id, None)

    # ------------------------------------------------------------------
    # State management  (ScanStateMachine)
    # ------------------------------------------------------------------

    def _get_machine(self, scan_id: str) -> ScanStateMachine:
        """Get or lazily create a state machine for *scan_id*."""
        with self._lock:
            if scan_id in self._machines:
                return self._machines[scan_id]

        # Bootstrap from the DB status
        record = self._repo.get_scan(scan_id)
        if record is None:
            raise ScanServiceError(f"Scan not found: {scan_id}")

        try:
            initial = ScanState(record.status)
        except ValueError:
            # Legacy status string — use centralized mapping
            initial = db_status_to_state(record.status)

        sm = ScanStateMachine(scan_id, initial_state=initial)
        with self._lock:
            self._machines.setdefault(scan_id, sm)
            return self._machines[scan_id]

    def stop_scan(self, scan_id: str) -> str:
        """Request a scan abort with state validation.

        Transitions the state machine to STOPPING/CANCELLED and
        persists the ``ABORTED`` status in the DB.

        Returns:
            The new status string written to the DB.
        """
        sm = self._get_machine(scan_id)

        # Try STOPPING first (from RUNNING), then CANCELLED (from others)
        new_state = None
        for target in (ScanState.STOPPING, ScanState.CANCELLED):
            if sm.can_transition(target):
                new_state = sm.transition(target, reason="User abort via API")
                break

        if new_state is None:
            raise ScanServiceError(
                f"Cannot stop scan {scan_id} in state {sm.state.value}"
            )

        # Persist — use centralized DB status mapping
        db_status = state_to_db_status(new_state)
        # The scan may end between the read above and this write: a finished scan must not turn into a stopped one
        if not self._repo.update_status(scan_id, db_status, unless=tuple(
                state_to_db_status(s) for s in (ScanState.COMPLETED, ScanState.FAILED, ScanState.CANCELLED))):
            raise ScanServiceError(f"Cannot stop scan {scan_id}: it has already ended")
        return db_status

    def get_scan_state(self, scan_id: str) -> dict[str, Any]:
        """Return state machine info for a scan."""
        sm = self._get_machine(scan_id)
        return sm.to_dict()

    # ------------------------------------------------------------------
    # Config / logs  (delegate to repo)
    # ------------------------------------------------------------------

    def get_config(self, scan_id: str) -> dict[str, Any] | None:
        """Return the configuration for a scan."""
        return self._repo.get_config(scan_id)

    def set_config(self, scan_id: str, config_data: str) -> None:
        """Save configuration data for a scan."""
        self._repo.set_config(scan_id, config_data)

    def get_scan_log(self, scan_id: str, **kw) -> list[Any]:
        """Return log entries for a scan."""
        return self._repo.get_scan_log(scan_id, **kw)

    def get_scan_errors(self, scan_id: str, limit: int = 0) -> list[Any]:
        """Return error entries for a scan."""
        return self._repo.get_scan_errors(scan_id, limit=limit)

    # ------------------------------------------------------------------
    # Event / result queries  (Cycle 29 — Phase 2 migration)
    # ------------------------------------------------------------------

    def get_events(self, scan_id: str, event_type: str | None = None,
                   *, filter_fp: bool = False) -> list:
        """Return raw scan result events."""
        if self._event_repo:
            return self._event_repo.get_results(
                scan_id,
                event_type=event_type or "ALL",
                filter_fp=filter_fp,
            ) or []
        dbh = self._ensure_dbh()
        if filter_fp:
            return dbh.scanResultEvent(scan_id, filterFp=True) or []
        return dbh.scanResultEvent(scan_id, event_type or "ALL") or []

    def get_graph_events(self, scan_id: str) -> list:
        """The results a graph is drawn from, without false positives, in the layout the graph builders read."""
        return [r for r in self._ensure_dbh().scanResultEventGraph(scan_id) or [] if not r[13] and not r[14]]

    def search_events(self, scan_id: str, *,
                      event_type: str = "", value: str = "") -> list:
        """Search scan results."""
        if self._event_repo:
            return self._event_repo.search({
                "scan_id": scan_id or "",
                "type": event_type or "",
                "value": value or "",
                "regex": "",
            }) or []
        dbh = self._ensure_dbh()
        return dbh.search({
            "scan_id": scan_id or "",
            "type": event_type or "",
            "value": value or "",
            "regex": "",
        }) or []

    def get_events_page(self, scan_id: str, **filters: Any) -> tuple[list, int]:
        """One page of a scan's results and the number that match (see ``scanResultEventPage``)."""
        return self._ensure_dbh().scanResultEventPage(scan_id, **filters)

    def get_correlations(self, scan_id: str) -> list:
        """Return scan correlation rows."""
        dbh = self._ensure_dbh()
        try:
            return dbh.scanCorrelationList(scan_id) or []
        except Exception:
            return []

    def get_scan_logs(self, scan_id: str, limit: int | None = None,
                      from_row_id: int = 0, reverse: bool = False) -> list:
        """Return raw scan log rows."""
        dbh = self._ensure_dbh()
        return dbh.scanLogs(scan_id, limit, from_row_id, reverse) or []

    def get_result_summary(self, scan_id: str, by: str = "type") -> list:
        """Return scan result summary grouped by type/module/entity."""
        dbh = self._ensure_dbh()
        return dbh.scanResultSummary(scan_id, by) or []

    def get_result_history(self, scan_id: str) -> list:
        """Return scan result history (counts over time)."""
        dbh = self._ensure_dbh()
        return dbh.scanResultHistory(scan_id) or []

    def get_unique_events(self, scan_id: str, event_type: str = "ALL",
                          filter_fp: bool = False) -> list:
        """Return unique events grouped by type and data."""
        dbh = self._ensure_dbh()
        return dbh.scanResultEventUnique(scan_id, event_type, filter_fp) or []

    def get_correlation_summary(self, scan_id: str, by: str = "rule") -> list:
        """Return correlation result summary."""
        dbh = self._ensure_dbh()
        return dbh.scanCorrelationSummary(scan_id, by) or []

    # ------------------------------------------------------------------
    # Metadata / notes / archive  (delegated to ScanMetadataService)
    # ------------------------------------------------------------------

    @property
    def metadata_service(self) -> ScanMetadataService:
        """Access the underlying metadata service directly."""
        return self._metadata_svc

    def get_metadata(self, scan_id: str) -> dict[str, Any]:
        """Return metadata for a scan."""
        return self._metadata_svc.get_metadata(scan_id)

    def set_metadata(self, scan_id: str, metadata: dict[str, Any]) -> None:
        """Save metadata for a scan."""
        self._metadata_svc.set_metadata(scan_id, metadata)

    def all_metadata(self) -> dict[str, dict[str, Any]]:
        """The metadata of every scan that has some, by scan ID."""
        return self._metadata_svc.all_metadata()

    def all_modules(self) -> dict[str, list[str]]:
        """The modules every scan was started with, by scan ID."""
        return self._metadata_svc.all_modules()

    def get_module_outcomes(self, scan_id: str) -> list[dict[str, Any]]:
        """How each module of a scan is doing, or ended."""
        return self._metadata_svc.get_module_outcomes(scan_id)

    def get_notes(self, scan_id: str) -> str:
        """Return analyst notes for a scan."""
        return self._metadata_svc.get_notes(scan_id)

    def set_notes(self, scan_id: str, notes: str) -> None:
        """Save analyst notes for a scan."""
        self._metadata_svc.set_notes(scan_id, notes)

    def archive(self, scan_id: str) -> None:
        """Archive a scan."""
        self._metadata_svc.archive(scan_id)

    def unarchive(self, scan_id: str) -> None:
        """Unarchive a scan."""
        self._metadata_svc.unarchive(scan_id)

    # ------------------------------------------------------------------
    # Results management  (delegated to ScanMetadataService)
    # ------------------------------------------------------------------

    def clear_results(self, scan_id: str) -> None:
        """Delete all results/events for scan, keeping the scan entry."""
        self._metadata_svc.clear_results(scan_id)
        purge_outside_database(scan_id)

    def set_false_positive(self, scan_id: str, result_ids: list[str],
                           fp: str) -> dict[str, str]:
        """Set/unset false-positive flag on results + children."""
        return self._metadata_svc.set_false_positive(scan_id, result_ids, fp)

    # ------------------------------------------------------------------
    # Scan config retrieval  (delegated to ScanMetadataService)
    # ------------------------------------------------------------------

    def get_scan_options(self, scan_id: str,
                        app_config: dict[str, Any]) -> dict[str, Any]:
        """Return scan options with config descriptions."""
        return self._metadata_svc.get_scan_options(scan_id, app_config)

    # ------------------------------------------------------------------
    # Raw DB access  (transitional — for endpoints not yet migrated)
    # ------------------------------------------------------------------

    def _ensure_dbh(self):
        """Return the raw DB handle for methods not yet in the repo."""
        if self._dbh is not None:
            return self._dbh
        if hasattr(self._repo, "_dbh") and self._repo._dbh is not None:
            return self._repo._dbh
        raise ScanServiceError("No database handle available")

    @property
    def dbh(self) -> SpiderFootDb:
        """Expose raw DB handle for un-migrated endpoints."""
        return self._ensure_dbh()

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    def close(self) -> None:
        """Close the underlying repository."""
        self._repo.close()
