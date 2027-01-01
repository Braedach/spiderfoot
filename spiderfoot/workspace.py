"""SpiderFoot Workspace Management.

This module provides workspace functionality for managing multiple scans,
targets, and cross-correlations within a unified context.
"""

from __future__ import annotations

import contextlib
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from spiderfoot import SpiderFootDb, SpiderFootHelpers
from spiderfoot.db.db_utils import get_placeholder


class SpiderFootWorkspace:
    """Manages SpiderFoot workspaces for multi-target, multi-scan operations."""

    _editing = False            # inside editing()
    auto_correlate = True       # re-run the cross-scan correlations when the set of scans changes

    def __init__(self, config: dict, workspace_id: str = None, name: str = None, scan_db=None) -> None:
        """Initialize workspace.

        Args:
            config: SpiderFoot configuration
            workspace_id: Existing workspace ID to load
            name: Name for new workspace
            scan_db: Optional DB handle for scan operations (e.g. ApiClient in proxy mode).
                     If not provided, falls back to self.db (direct PostgreSQL).
        """
        self.config = config
        self.db = SpiderFootDb(config, init=True)
        # scan_db is used for scan-related queries (scanInstanceGet, etc.)
        # In API proxy mode (webui), this should be the ApiClient so scan
        # data is fetched from the FastAPI backend rather than the local database.
        self._scan_db = scan_db
        self.log = logging.getLogger(f"spiderfoot.workspace")

        # Ensure workspace table exists before any operations
        self._ensure_workspace_table()

        if workspace_id:
            self.workspace_id = workspace_id
            self.load_workspace()
        else:
            self.workspace_id = self._generate_workspace_id()
            self.name = name or f"Workspace_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            self.created_time = time.time()
            self.modified_time = time.time()
            self.description = ""
            self.targets = []
            self.scans = []
            self.metadata = {}
            self.correlations = []
            self.workflows = []
            self._create_workspace()

    _COLUMNS = ("workspace_id, name, description, created_time, modified_time, targets, scans, metadata, "
                "correlations, workflows")

    def _ensure_workspace_table(self) -> None:
        """The table is part of the database schema (spiderfoot/db/__init__.py), created when the database is opened.

        Kept as a check so a missing table fails here with a clear message rather than later in a query.
        """
        with self.db.dbhLock:
            self.db.dbh.execute("SELECT to_regclass('tbl_workspaces')")
            row = self.db.dbh.fetchone()
            self.db.conn.commit()                               # end the read: an open transaction holds table locks
        if not row or row[0] is None:
            raise RuntimeError("tbl_workspaces is missing: the database schema was not created")

    @property
    def scan_db(self):
        """DB handle for scan-related queries.

        Returns the injected scan_db (ApiClient in proxy mode) if available,
        otherwise falls back to self.db (direct PostgreSQL).
        """
        return self._scan_db if self._scan_db is not None else self.db

    def _get_scan_row(self, scan_id: str):
        """Get a single scan info row, normalizing across DB and ApiClient.

        SpiderFootDb.scanInstanceGet returns a single row (DictRow or tuple):
            (guid, name, seed_target, created, started, ended, status, result_count)
        ApiClient.scanInstanceGet returns a single tuple:
            (name, target, created, started, ended, status)

        This method always returns a normalized 6-element tuple:
            (name, seed_target, created, started, ended, status)
        or None.
        """
        result = self.scan_db.scanInstanceGet(scan_id)
        if not result:
            return None

        row = result

        # DictRow (psycopg2) extends list, so don't unwrap via isinstance(list).
        # Instead, check if it's a nested list-of-rows (plain list of tuples).
        if isinstance(result, list) and not hasattr(result, 'keys'):
            # Plain list (e.g. raw fetchall result not yet unwrapped)
            if len(result) == 0:
                return None
            row = result[0]

        # Convert DictRow / namedtuple to plain tuple for safe indexing
        if hasattr(row, 'keys'):
            row = tuple(row)

        # Normalize: SpiderFootDb returns 8 cols starting with guid;
        # strip guid prefix and result_count suffix → 6-element tuple
        if len(row) >= 8 and str(row[0]) == scan_id:
            # (guid, name, seed_target, created, started, ended, status, result_count)
            row = tuple(row[1:7])  # → (name, seed_target, created, started, ended, status)

        return row

    def _generate_workspace_id(self) -> str:
        """Generate unique workspace ID."""
        return f"ws_{uuid.uuid4().hex[:12]}"

    def _create_workspace(self) -> None:
        """Create workspace in database."""
        try:
            ph = get_placeholder(getattr(self.db, 'db_type', 'postgresql'))
            workspace_data = {
                'workspace_id': self.workspace_id,
                'name': self.name,
                'description': self.description,
                'created_time': self.created_time,
                'modified_time': self.modified_time,
                'targets': json.dumps(self.targets),
                'scans': json.dumps(self.scans),
                'metadata': json.dumps(self.metadata),
                'correlations': json.dumps(self.correlations),
                'workflows': json.dumps(self.workflows)
            }

            with self.db.dbhLock:
                try:
                    placeholders = ', '.join([ph] * 10)
                    query = f"""
                        INSERT INTO tbl_workspaces
                        (workspace_id, name, description, created_time, modified_time, targets, scans, metadata, correlations, workflows)
                        VALUES ({placeholders})
                    """
                    self.db.dbh.execute(query, list(workspace_data.values()))
                    self.db.conn.commit()

                except Exception as e:
                    self.log.error("Failed to create workspace table/data: %s", e)
                    raise

            self.log.info("Created workspace %s: %s", self.workspace_id, self.name)

        except Exception as e:
            self.log.error("Failed to create workspace: %s", e)
            raise

    def load_workspace(self) -> None:
        """Load workspace from database."""
        try:
            ph = get_placeholder(getattr(self.db, 'db_type', 'postgresql'))
            query = f"SELECT {self._COLUMNS} FROM tbl_workspaces WHERE workspace_id = {ph}"

            with self.db.dbhLock:
                self.db.dbh.execute(query, [self.workspace_id])
                result = self.db.dbh.fetchone()
                self.db.conn.commit()                           # end the read transaction

            if not result:
                raise ValueError(f"Workspace {self.workspace_id} not found")

            workspace_data = result
            self.name = workspace_data[1]
            self.description = workspace_data[2] or ""
            self.created_time = workspace_data[3]
            self.modified_time = workspace_data[4]
            self.targets = json.loads(workspace_data[5] or "[]")
            self.scans = json.loads(workspace_data[6] or "[]")
            self.metadata = json.loads(workspace_data[7] or "{}")
            self.correlations = json.loads(workspace_data[8] or "[]")
            self.workflows = json.loads(workspace_data[9] or "[]")

            self.log.info("Loaded workspace %s: %s", self.workspace_id, self.name)

        except Exception as e:
            self.log.error("Failed to load workspace: %s", e)
            raise

    @contextlib.contextmanager
    def editing(self):
        """Read the workspace again, let the caller change it, and save it, while no one else can change it.

        The whole workspace is one row, so two changes at the same moment would otherwise undo each other: the second
        one saves what it read before the first. An error in the block leaves the saved workspace as it was.
        """
        if self._editing:                                       # already inside an outer change, which saves
            yield self
            return

        with self.db.dbhLock:
            self.db.dbh.execute("SELECT pg_advisory_lock(hashtext(%s))", [self.workspace_id])
            self.db.conn.commit()
        self._editing = True
        try:
            self.load_workspace()
            yield self
            self._editing = False
            self.save_workspace()
        finally:
            self._editing = False
            with self.db.dbhLock:
                try:
                    self.db.conn.rollback()                     # a failed query must not keep the unlock from running
                    self.db.dbh.execute("SELECT pg_advisory_unlock(hashtext(%s))", [self.workspace_id])
                    self.db.conn.commit()
                except Exception as e:                          # a lost connection has already given up its lock
                    self.log.warning("Could not unlock workspace %s: %s", self.workspace_id, e)

    def save_workspace(self) -> None:
        """Save workspace changes to database (inside ``editing()`` the save comes at the end)."""
        if self._editing:
            return
        try:
            self.modified_time = time.time()
            ph = get_placeholder(getattr(self.db, 'db_type', 'postgresql'))

            query = f"""
                UPDATE tbl_workspaces
                SET name = {ph}, description = {ph}, modified_time = {ph},
                    targets = {ph}, scans = {ph}, metadata = {ph},
                    correlations = {ph}, workflows = {ph}
                WHERE workspace_id = {ph}
            """

            values = [
                self.name, self.description, self.modified_time,
                json.dumps(self.targets), json.dumps(self.scans),
                json.dumps(self.metadata),
                json.dumps(getattr(self, 'correlations', [])),
                json.dumps(getattr(self, 'workflows', [])),
                self.workspace_id
            ]

            with self.db.dbhLock:
                self.db.dbh.execute(query, values)
                self.db.conn.commit()
            self.log.info("Saved workspace %s", self.workspace_id)

        except Exception as e:
            self.log.error("Failed to save workspace: %s", e)
            raise

    @staticmethod
    def _target_key(value) -> str:
        """The form two target values are compared in: no surrounding space or quote marks, case ignored.

        A name or username scan stores its target with the quote marks it was typed with ("Pat Example"), while the
        same target added to a workspace has none; both are one target.
        """
        v = str(value or '').strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1].strip()
        return v.casefold()

    def find_target(self, value) -> dict | None:
        """The workspace's target that is the same as ``value`` (see ``_target_key``), or None."""
        key = self._target_key(value)
        return next((t for t in self.targets if self._target_key(t.get('value')) == key), None)

    def add_target(self, target: str, target_type: str = None, metadata: dict = None) -> str:
        """Add target to workspace.

        A target the workspace already has (the same value, ignoring quote marks and case) is not added again: its
        existing ID is returned.

        Args:
            target: Target value (domain, IP, etc.)
            target_type: Target type (optional, will be auto-detected)
            metadata: Additional target metadata

        Returns:
            Target ID
        """
        if not target_type:
            target_type = SpiderFootHelpers.targetTypeFromString(target)

        if not target_type:
            raise ValueError(f"Could not determine target type for: {target}")

        target_id = f"tgt_{uuid.uuid4().hex[:8]}"
        target_data = {
            'target_id': target_id,
            'value': target,
            'type': target_type,
            'added_time': time.time(),
            'metadata': metadata or {}
        }

        with self.editing():
            existing = self.find_target(target)
            if existing:
                return existing['target_id']
            self.targets.append(target_data)

        self.log.info("Added target %s (%s) to workspace %s", target, target_type, self.workspace_id)
        return target_id

    def add_scan(self, scan_id: str, target_id: str = None, metadata: dict = None) -> None:
        """Add scan to workspace.

        Args:
            scan_id: SpiderFoot scan ID
            target_id: Associated target ID (optional)
            metadata: Additional scan metadata
        """
        if any(s.get('scan_id') == scan_id for s in self.scans):
            return                                              # already here: a scan is listed once

        # Verify scan exists — normalize across DB and ApiClient
        row = self._get_scan_row(scan_id)
        if not row:
            raise LookupError(f"Scan {scan_id} not found")

        # Row format: (name, seed_target, created, started, ended, status)
        scan_data = {
            'scan_id': scan_id,
            'target_id': target_id,
            'added_time': time.time(),
            'name': row[0] if len(row) > 0 else '',
            'target': row[1] if len(row) > 1 else '',
            'status': row[5] if len(row) > 5 else 'UNKNOWN',
            'created': row[2] if len(row) > 2 else 0,
            'metadata': metadata or {}
        }

        with self.editing():
            if any(s.get('scan_id') == scan_id for s in self.scans):
                return
            self.scans.append(scan_data)

        self.log.info("Added scan %s to workspace %s", scan_id, self.workspace_id)
        self._auto_refresh_correlations()

    def import_single_scan(self, scan_id: str, metadata: dict = None) -> bool:
        """Import an existing single scan into the workspace.

        Args:
            scan_id: SpiderFoot scan ID to import
            metadata: Additional metadata for the imported scan

        Returns:
            True if the scan was added, False if it was already in the workspace.

        Raises:
            LookupError: the scan does not exist.
        """
        row = self._get_scan_row(scan_id)
        if not row:
            raise LookupError(f"Scan {scan_id} not found")
        try:

            # Check if scan is already in workspace
            existing_scan = next((s for s in self.scans if s['scan_id'] == scan_id), None)
            if existing_scan:
                self.log.warning("Scan %s already exists in workspace", scan_id)
                return False

            # Row format: (name, seed_target, created, started, ended, status)
            if len(row) < 6:
                raise ValueError(f"Scan info for {scan_id} is incomplete: {row}")

            target_value = row[1]  # seed_target is at index 1
            target_type = None

            # Ensure target_value is a string and not None
            if target_value is None:
                raise ValueError(f"Scan {scan_id} has no target value")
            target_value = str(target_value).strip()

            if not target_value:
                raise ValueError(f"Scan {scan_id} has empty target value")

            # Try to determine target type. A name or username scan may store its target with or without the quote
            # marks that mark its type when it is typed, so a value with no type of its own is tried again in quotes.
            target_type = SpiderFootHelpers.targetTypeFromString(target_value)
            if not target_type:
                target_type = SpiderFootHelpers.targetTypeFromString(f'"{target_value.strip(chr(34))}"')

            # Add the target unless the workspace has it already. It is stored without quote marks, like a target
            # typed into the workspace, so the two match.
            target_id = self.add_target(target_value.strip('"').strip(), target_type,
                                        {'imported_with_scan': scan_id})

            # Import scan
            import_metadata = metadata or {}
            import_metadata.update({
                'imported_time': time.time(),
                'import_source': 'single_scan_import',
                'original_scan_target': target_value
            })

            self.add_scan(scan_id, target_id, import_metadata)

            self.log.info("Successfully imported scan %s into workspace %s", scan_id, self.workspace_id)
            return True

        except Exception as e:
            self.log.error("Failed to import scan %s: %s", scan_id, e)
            raise

    def bulk_import_scans(self, scan_ids: list[str], metadata: dict = None) -> dict[str, bool]:
        """Import multiple scans into the workspace.

        Args:
            scan_ids: List of scan IDs to import
            metadata: Additional metadata for imported scans

        Returns:
            Dictionary mapping scan_id to import success status
        """
        results = {}

        auto, self.auto_correlate = self.auto_correlate, False      # one correlation run at the end, not one per scan
        try:
            for scan_id in scan_ids:
                try:
                    success = self.import_single_scan(scan_id, metadata)
                    results[scan_id] = success
                except Exception as e:
                    self.log.error("Failed to import scan %s: %s", scan_id, e)
                    results[scan_id] = False
        finally:
            self.auto_correlate = auto
        if any(results.values()):
            self._auto_refresh_correlations()

        return results

    def get_targets(self) -> list[dict]:
        """Get all targets in workspace."""
        return self.targets.copy()

    def get_scans(self) -> list[dict]:
        """Get all scans in workspace."""
        return self.scans.copy()

    def get_scan_ids(self) -> list[str]:
        """Get list of scan IDs in workspace."""
        return [scan['scan_id'] for scan in self.scans]

    def remove_target(self, target_id: str) -> bool:
        """Remove target from workspace.

        Args:
            target_id: Target ID to remove

        Returns:
            True if target was removed
        """
        with self.editing():
            original_count = len(self.targets)
            self.targets = [t for t in self.targets if t['target_id'] != target_id]
            removed = len(self.targets) < original_count
            if removed:                                         # also remove associated scans
                self.scans = [s for s in self.scans if s.get('target_id') != target_id]

        if removed:
            self.log.info("Removed target %s from workspace %s", target_id, self.workspace_id)
            self._auto_refresh_correlations()
            return True

        return False

    def remove_scan(self, scan_id: str) -> bool:
        """Remove scan from workspace.

        Args:
            scan_id: Scan ID to remove

        Returns:
            True if scan was removed
        """
        with self.editing():
            original_count = len(self.scans)
            self.scans = [s for s in self.scans if s['scan_id'] != scan_id]
            removed = len(self.scans) < original_count

        if removed:
            self.log.info("Removed scan %s from workspace %s", scan_id, self.workspace_id)
            self._auto_refresh_correlations()
            return True

        return False

    def refresh_correlations(self) -> list[dict]:
        """Run the cross-scan (workspace-scope) correlation rules across this workspace's scans and store the findings.

        The findings are kept on the workspace; no scan is changed. Each run replaces the previous findings, so a scan
        that was added, removed or deleted is reflected at once. Scans that no longer exist are left out.
        """
        from spiderfoot.correlation.workspace_correlations import load_rules, run_workspace_correlations
        scan_ids = [sid for sid in self.get_scan_ids() if self._get_scan_row(sid)]
        found = run_workspace_correlations(self.db, load_rules(), scan_ids)     # slow, so before taking the lock
        with self.editing():
            self.correlations = found
        self.log.info("Workspace %s: %d cross-scan correlation(s) across %d scan(s)",
                      self.workspace_id, len(self.correlations), len(scan_ids))
        return self.correlations

    def _auto_refresh_correlations(self) -> None:
        """Re-run the cross-scan correlations after the set of scans changed (never raises)."""
        if not self.auto_correlate:
            return
        try:
            self.refresh_correlations()
        except Exception as e:
            self.log.warning("Could not refresh cross-scan correlations for workspace %s: %s", self.workspace_id, e)

    def delete_workspace(self) -> None:
        """Delete workspace from database."""
        try:
            ph = get_placeholder(getattr(self.db, 'db_type', 'postgresql'))
            query = f"DELETE FROM tbl_workspaces WHERE workspace_id = {ph}"
            with self.db.dbhLock:
                self.db.dbh.execute(query, [self.workspace_id])
                self.db.conn.commit()
            self.log.info("Deleted workspace %s", self.workspace_id)

        except Exception as e:
            self.log.error("Failed to delete workspace: %s", e)
            raise

    @classmethod
    def list_workspaces(cls, config: dict) -> list[dict]:
        """List all workspaces.

        Args:
            config: SpiderFoot configuration

        Returns:
            List of workspace summaries
        """
        db = SpiderFootDb(config)

        try:
            query = """
                SELECT workspace_id, name, description, created_time,
                       modified_time, targets, scans
                FROM tbl_workspaces
                ORDER BY modified_time DESC
            """

            with db.dbhLock:
                db.dbh.execute(query)
                results = db.dbh.fetchall()

            workspaces = []
            for row in results:
                targets = json.loads(row[5] or "[]")
                scans = json.loads(row[6] or "[]")

                workspaces.append({
                    'workspace_id': row[0],
                    'name': row[1],
                    'description': row[2] or "",
                    'created_time': row[3],
                    'modified_time': row[4],
                    'target_count': len(targets),
                    'scan_count': len(scans)
                })

            return workspaces

        except Exception as e:
            logging.getLogger("spiderfoot.workspace").error(f"Failed to list workspaces: {e}")
            return []
        finally:
            db.close()

    def export_data(self, format: str = 'json') -> dict:
        """Export workspace data.

        Args:
            format: Export format ('json', 'csv')

        Returns:
            Exported data
        """
        export_data = {
            'workspace_info': {
                'workspace_id': self.workspace_id,
                'name': self.name,
                'description': self.description,
                'created_time': self.created_time,
                'modified_time': self.modified_time,
                'metadata': self.metadata
            },
            'targets': self.targets,
            'scans': [],
            'scan_results': {}
        }

        # Export scan data
        for scan in self.scans:
            scan_id = scan['scan_id']
            scan_info = self._get_scan_row(scan_id)

            if scan_info:
                # Row: (name, seed_target, created, started, ended, status)
                scan_data = {
                    'scan_id': scan_id,
                    'name': scan_info[0],
                    'target': scan_info[1],
                    'status': scan_info[5],
                    'created': scan_info[2],
                    'started': scan_info[3],
                    'ended': scan_info[4],
                    'workspace_metadata': scan.get('metadata', {})
                }
                export_data['scans'].append(scan_data)

                # Get scan results
                results = self.scan_db.scanResultEvent(scan_id, 'ALL')
                export_data['scan_results'][scan_id] = [
                    {
                        'created': result[0],
                        'data': result[1],
                        'module': result[3],
                        'type': result[4],
                        'confidence': result[6],
                        'visibility': result[7],
                        'risk': result[8]
                    } for result in results
                ]

        return export_data

    def get_workspace_summary(self) -> dict[str, Any]:
        """Get comprehensive workspace summary.

        Returns:
            Workspace summary with statistics
        """
        summary = {
            'workspace_info': {
                'workspace_id': self.workspace_id,
                'name': self.name,
                'description': self.description,
                'created_time': self.created_time,
                'modified_time': self.modified_time
            },
            'statistics': {
                'target_count': len(self.targets),
                'scan_count': len(self.scans),
                'total_events': 0,
                'completed_scans': 0,
                'running_scans': 0,
                'failed_scans': 0,
                'correlation_count': 0,
                'critical_count': 0,
                'high_count': 0,
                'medium_count': 0,
                'low_count': 0,
                'info_count': 0,
                'cti_report_count': len(self.metadata.get('cti_reports', []))
            },
            'targets_by_type': {},
            'scans_by_status': {},
            'recent_activity': [],
            'correlations': [],
        }
        try:
            from spiderfoot.correlation.workspace_correlations import workspace_rule_ids
            ws_rule_ids = workspace_rule_ids()
        except Exception as e:
            self.log.debug("Could not load correlation rules: %s", e)
            ws_rule_ids = set()

        # Analyze targets
        for target in self.targets:
            target_type = target['type']
            if target_type not in summary['targets_by_type']:
                summary['targets_by_type'][target_type] = 0
            summary['targets_by_type'][target_type] += 1

        # Analyze scans
        for scan in self.scans:
            scan_id = scan['scan_id']
            scan_info = self._get_scan_row(scan_id)

            if scan_info:
                # Row: (name, seed_target, created, started, ended, status)
                status = scan_info[5]
                if status not in summary['scans_by_status']:
                    summary['scans_by_status'][status] = 0
                summary['scans_by_status'][status] += 1

                # Count statistics
                if status == 'FINISHED':
                    summary['statistics']['completed_scans'] += 1
                elif status == 'RUNNING':
                    summary['statistics']['running_scans'] += 1
                elif status in ['ERROR-FAILED', 'ABORTED']:
                    summary['statistics']['failed_scans'] += 1

                # Count events
                events = self.scan_db.scanResultEvent(scan_id, 'ALL')
                summary['statistics']['total_events'] += len(events)

                # Aggregate correlations from this scan (the rules that compare scans are workspace findings, below)
                try:
                    for row in (self.scan_db.scanCorrelationList(scan_id) or []):
                        if str(row[2]) in ws_rule_ids:
                            continue
                        summary['correlations'].append({
                            'id': row[0],
                            'title': row[1],
                            'rule_id': row[2],
                            'rule_risk': row[3],
                            'rule_name': row[4],
                            'scan_id': scan_id,
                            'event_count': row[7] if len(row) > 7 else 0,
                        })
                except Exception as e:
                    self.log.debug("Could not aggregate correlations for scan %s: %s", scan_id, e)

                # Recent activity
                summary['recent_activity'].append({
                    'type': 'scan',
                    'scan_id': scan_id,
                    'target': scan_info[1],
                    'status': status,
                    'time': scan.get('added_time', 0)
                })

        # Sort recent activity by time
        summary['recent_activity'].sort(key=lambda x: x['time'], reverse=True)
        summary['recent_activity'] = summary['recent_activity'][:10]  # Keep last 10

        # Cross-scan findings (stored by refresh_correlations) come first, then each scan's own; the counts cover both
        live_ids = set(self.get_scan_ids())
        shared = [dict(c, scan_id=(c.get('scan_ids') or [None])[0]) for c in (getattr(self, 'correlations', None) or [])
                  if isinstance(c, dict) and set(c.get('scan_ids') or []) <= live_ids]
        summary['correlations'] = shared + summary['correlations']
        stats = summary['statistics']
        for c in summary['correlations']:
            risk = str(c.get('rule_risk') or 'INFO').upper()
            stats['correlation_count'] += 1
            key = {'CRITICAL': 'critical_count', 'HIGH': 'high_count', 'MEDIUM': 'medium_count',
                   'LOW': 'low_count'}.get(risk, 'info_count')
            stats[key] += 1
        summary['cross_scan_count'] = len(shared)

        return summary

    def search_events(self, query: str, event_types: list[str] = None,
                     scan_ids: list[str] = None) -> list[dict]:
        """Search events across workspace scans.

        Args:
            query: Search query string
            event_types: Filter by specific event types
            scan_ids: Filter by specific scan IDs

        Returns:
            List of matching events
        """
        matching_events = []

        target_scan_ids = scan_ids or self.get_scan_ids()

        for scan_id in target_scan_ids:
            events = self.scan_db.scanResultEvent(scan_id, event_types or 'ALL')

            for event in events:
                event_data = event[1]  # event data
                event_type = event[4]  # event type

                # Simple text search in event data
                if query.lower() in event_data.lower():
                    matching_events.append({
                        'scan_id': scan_id,
                        'created': event[0],
                        'data': event_data,
                        'module': event[3],
                        'type': event_type,
                        'confidence': event[6],
                        'visibility': event[7],
                        'risk': event[8]
                    })

        return matching_events

    async def generate_cti_report(self, report_type: str = 'threat_assessment',
                                 custom_prompt: str = None) -> dict[str, Any]:
        """Generate CTI report using MCP integration.

        Args:
            report_type: Type of report to generate
            custom_prompt: Custom prompt for report generation

        Returns:
            Generated CTI report
        """
        from spiderfoot.ai.mcp_client import SpiderFootMCPClient

        mcp_client = SpiderFootMCPClient(self.config)
        return await mcp_client.generate_cti_report(self, report_type, custom_prompt)

    def clone_workspace(self, new_name: str = None) -> 'SpiderFootWorkspace':
        """Clone workspace with all targets but no scans.

        Args:
            new_name: Name for cloned workspace

        Returns:
            New workspace instance
        """
        clone_name = new_name or f"{self.name}_clone_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

        # Create new workspace
        cloned_workspace = SpiderFootWorkspace(self.config, name=clone_name)
        # Copy targets
        for target in self.targets:
            cloned_workspace.add_target(
                target['value'],
                target['type'],
                target.get('metadata', {})
            )

        # Copy metadata (except scans and reports)
        cloned_metadata = self.metadata.copy()
        cloned_metadata.pop('correlations', None)
        cloned_metadata.pop('cti_reports', None)

        # Remove any scan-specific metadata
        for key in list(cloned_metadata.keys()):
            if key.startswith('cti_report_'):
                cloned_metadata.pop(key)

        with cloned_workspace.editing():
            cloned_workspace.description = f"Clone of {self.name}"
            cloned_workspace.metadata = cloned_metadata

        self.log.info("Cloned workspace %s to %s", self.workspace_id, cloned_workspace.workspace_id)
        return cloned_workspace

    def merge_workspace(self, other_workspace: 'SpiderFootWorkspace') -> bool:
        """Merge another workspace into this one.

        Args:
            other_workspace: Workspace to merge

        Returns:
            True if merge was successful
        """
        try:
            # Merge targets (avoid duplicates)
            for target in other_workspace.targets:
                self.add_target(target['value'], target['type'], target.get('metadata', {}))   # skips duplicates

            # Merge scans
            for scan in other_workspace.scans:
                scan_id = scan['scan_id']
                # Check if scan already exists
                existing = next((s for s in self.scans if s['scan_id'] == scan_id), None)
                if not existing:
                    self.add_scan(scan_id, scan.get('target_id'), scan.get('metadata', {}))

            # Merge metadata
            with self.editing():
                for key, value in other_workspace.metadata.items():
                    if key not in self.metadata:
                        self.metadata[key] = value
                    elif isinstance(value, list) and isinstance(self.metadata[key], list):
                        self.metadata[key].extend(value)

            self.log.info("Successfully merged workspace %s into %s", other_workspace.workspace_id, self.workspace_id)
            return True

        except Exception as e:
            self.log.error("Failed to merge workspace: %s", e)
            return False

    def update_workspace_metadata(self, workspace_id: str, metadata_updates: dict) -> bool:
        """Update workspace metadata.

        Args:
            workspace_id: Workspace ID
            metadata_updates: Dictionary of metadata updates to apply

        Returns:
            bool: True if successful, False otherwise
        """
        try:
            workspace = self.get_workspace(workspace_id)
            if not workspace:
                return False

            # Load the workspace object
            ws = SpiderFootWorkspace(self.config, workspace_id=workspace_id)

            with ws.editing():
                ws.metadata.update(metadata_updates)

            return True

        except Exception as e:
            self.log.error("Failed to update workspace metadata: %s", e)
            return False

    def start_multiscan(
        self,
        target_list: list[str],
        module_list: list[str],
        scan_name_prefix: str,
        enable_correlation: str | bool = False,
    ) -> list[dict]:
        """Launch scans against multiple targets in the workspace.

        Args:
            target_list: List of targets to scan.
            module_list: List of module names to use.
            scan_name_prefix: Prefix for generated scan names.
            enable_correlation: Whether to run correlations after all scans.

        Returns:
            List of dicts with scan_id and target for each launched scan.
        """
        results: list[dict] = []

        if not target_list:
            raise ValueError("No targets provided for multi-scan")
        if not module_list:
            raise ValueError("No modules provided for multi-scan")

        # Ensure sfp__stor_db is included
        if "sfp__stor_db" not in module_list:
            module_list.append("sfp__stor_db")

        for target in target_list:
            target = target.strip()
            if not target:
                continue

            target_type = SpiderFootHelpers.targetTypeFromString(target)
            if target_type is None:
                self.log.warning("Skipping invalid target: %s", target)
                results.append({"target": target, "error": "Invalid target type"})
                continue

            scan_name = f"{scan_name_prefix}_{target}"
            scan_id = SpiderFootHelpers.genScanInstanceId()

            try:
                # If using API proxy, delegate to API
                if hasattr(self.scan_db, 'startScan'):
                    resp = self.scan_db.startScan(
                        scan_name=scan_name,
                        target=target,
                        modules=module_list,
                    )
                    scan_id = resp.get("id", scan_id)
                else:
                    # Direct mode — create scan instance and start scanner
                    self.scan_db.scanInstanceCreate(scan_id, scan_name, target)
                    from spiderfoot import SpiderFoot
                    cfg = self.config.copy()
                    import multiprocessing as mp
                    from spiderfoot.scan.scanner import startSpiderFootScanner
                    lq = mp.Queue()
                    startSpiderFootScanner(
                        lq, scan_name, scan_id, target, target_type,
                        sorted(module_list), cfg,
                    )

                # Add target + scan to workspace
                target_id = self.add_target(target, target_type)   # the existing ID when it is already here

                self.add_scan(scan_id, target_id, {
                    'launched_via': 'multiscan',
                    'scan_name_prefix': scan_name_prefix,
                })

                results.append({
                    "target": target,
                    "scan_id": scan_id,
                    "scan_name": scan_name,
                    "status": "started",
                })
                self.log.info(
                    "Multi-scan started scan %s for target %s",
                    scan_id, target,
                )

            except Exception as e:
                self.log.error("Failed to start scan for target %s: %s", target, e)
                results.append({"target": target, "error": str(e)})

        self.save_workspace()
        return results

    def get_scan_results(
        self,
        scan_id: str | None = None,
        event_type: str | None = None,
        limit: str | int = 100,
    ) -> list[dict]:
        """Retrieve scan results for the workspace.

        Args:
            scan_id: Optional scan ID filter. If None, returns results from all workspace scans.
            event_type: Optional event type filter.
            limit: Maximum number of results.

        Returns:
            List of result dicts.
        """
        try:
            limit = int(limit)
        except (ValueError, TypeError):
            limit = 100

        target_scans = [scan_id] if scan_id else self.get_scan_ids()
        all_results: list[dict] = []

        for sid in target_scans:
            try:
                ev_type = event_type or 'ALL'
                events = self.scan_db.scanResultEvent(sid, ev_type)
                for event in (events or []):
                    # scanResultEvent SELECT order:
                    #   0:generated, 1:data, 2:module, 3:hash, 4:type,
                    #   5:source_event_hash, 6:confidence, 7:visibility, 8:risk
                    all_results.append({
                        'scan_id': sid,
                        'created': event[0],
                        'data': event[1],
                        'module': event[2] if len(event) > 2 else '',
                        'hash': event[3] if len(event) > 3 else '',
                        'type': event[4] if len(event) > 4 else '',
                        'source_event_hash': event[5] if len(event) > 5 else '',
                        'confidence': event[6] if len(event) > 6 else 0,
                        'visibility': event[7] if len(event) > 7 else 0,
                        'risk': event[8] if len(event) > 8 else 0,
                    })
                    if len(all_results) >= limit:
                        break
            except Exception as e:
                self.log.warning("Failed to get results for scan %s: %s", sid, e)

            if len(all_results) >= limit:
                break

        return all_results[:limit]

    def get_cross_scan_correlations(self) -> list[dict]:
        """The cross-scan correlation findings stored for this workspace (see ``refresh_correlations``)."""
        live_ids = set(self.get_scan_ids())
        return [c for c in (getattr(self, 'correlations', None) or [])
                if isinstance(c, dict) and set(c.get('scan_ids') or []) <= live_ids]

    def generate_mcp_report(
        self,
        report_type: str,
        format: str = 'json',
        include_correlations: str | bool = True,
        include_threat_intel: str | bool = True,
        include_recommendations: str | bool = True,
        tlp_level: str = 'amber',
    ) -> dict:
        """Generate an MCP-format intelligence report for the workspace.

        Args:
            report_type: Type of report (e.g. 'threat_assessment', 'executive', 'technical').
            format: Output format ('json', 'pdf', 'html').
            include_correlations: Whether to include correlation findings.
            include_threat_intel: Whether to include threat intelligence data.
            include_recommendations: Whether to include remediation recommendations.
            tlp_level: TLP marking level.

        Returns:
            Dict with report data and download_url.
        """
        inc_corr = str(include_correlations).lower() in ('true', '1', 'yes')
        inc_ti = str(include_threat_intel).lower() in ('true', '1', 'yes')
        inc_rec = str(include_recommendations).lower() in ('true', '1', 'yes')

        report_id = f"rpt_{uuid.uuid4().hex[:12]}"
        summary = self.get_workspace_summary()
        scan_results = self.get_scan_results(limit=500)

        report: dict[str, Any] = {
            'report_id': report_id,
            'report_type': report_type,
            'format': format,
            'tlp_level': tlp_level,
            'workspace_id': self.workspace_id,
            'workspace_name': self.name,
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'summary': summary.get('statistics', {}),
            'targets': summary.get('targets_by_type', {}),
            'scans': summary.get('scans_by_status', {}),
        }

        if inc_corr:
            report['correlations'] = self.get_cross_scan_correlations()

        if inc_ti:
            # Gather threat-relevant event types from scan results
            threat_types = [
                'MALICIOUS_IPADDR', 'MALICIOUS_AFFILIATE_IPADDR',
                'MALICIOUS_COHOST', 'BLACKLISTED_IPADDR',
                'BLACKLISTED_AFFILIATE_IPADDR', 'BLACKLISTED_SUBNET',
                'BLACKLISTED_NETBLOCK', 'VULNERABILITY_CVE_CRITICAL',
                'VULNERABILITY_CVE_HIGH',
                'VULNERABILITY_HIGH',
            ]
            threat_events = [
                r for r in scan_results if r.get('type') in threat_types
            ]
            report['threat_intelligence'] = {
                'event_count': len(threat_events),
                'events': threat_events[:50],
            }

        if inc_rec:
            report['recommendations'] = self._generate_recommendations(scan_results)

        # Store report reference in workspace metadata
        reports = self.metadata.setdefault('mcp_reports', [])
        reports.append({
            'report_id': report_id,
            'report_type': report_type,
            'generated_at': report['generated_at'],
        })
        self.save_workspace()

        return report

    def _generate_recommendations(self, scan_results: list[dict]) -> list[dict]:
        """Generate basic recommendations from scan results."""
        recs: list[dict] = []
        high_risk = [r for r in scan_results if r.get('risk', 0) >= 3]
        if high_risk:
            recs.append({
                'priority': 'HIGH',
                'finding': f"{len(high_risk)} high-risk events detected",
                'recommendation': 'Review and remediate high-risk findings immediately.',
            })
        malicious = [r for r in scan_results if 'MALICIOUS' in str(r.get('type', ''))]
        if malicious:
            recs.append({
                'priority': 'CRITICAL',
                'finding': f"{len(malicious)} malicious indicators found",
                'recommendation': 'Block identified malicious IPs/domains and investigate exposure.',
            })
        return recs

    def update_timing_config(
        self,
        timezone: str | None = None,
        default_start_time: str | None = None,
        retention_period: str | None = None,
        auto_scheduling: str | None = None,
        business_hours_only: str | None = None,
        enable_throttling: str | None = None,
        business_start: str | None = None,
        business_end: str | None = None,
    ) -> dict:
        """Update scan timing and scheduling config for the workspace.

        Returns:
            Updated timing configuration dict.
        """
        timing = self.metadata.setdefault('timing_config', {})

        if timezone is not None:
            timing['timezone'] = timezone
        if default_start_time is not None:
            timing['default_start_time'] = default_start_time
        if retention_period is not None:
            timing['retention_period'] = retention_period
        if auto_scheduling is not None:
            timing['auto_scheduling'] = str(auto_scheduling).lower() in ('true', '1', 'yes')
        if business_hours_only is not None:
            timing['business_hours_only'] = str(business_hours_only).lower() in ('true', '1', 'yes')
        if enable_throttling is not None:
            timing['enable_throttling'] = str(enable_throttling).lower() in ('true', '1', 'yes')
        if business_start is not None:
            timing['business_start'] = business_start
        if business_end is not None:
            timing['business_end'] = business_end

        timing['last_updated'] = time.time()
        self.save_workspace()

        self.log.info("Updated timing config for workspace %s", self.workspace_id)
        return timing


def workspaces_of_scan(config: dict, scan_id: str) -> list[str]:
    """The workspaces that list a scan. Never raises."""
    log = logging.getLogger("spiderfoot.workspace")
    try:
        db = SpiderFootDb(config)
        try:
            ph = get_placeholder(getattr(db, 'db_type', 'postgresql'))
            with db.dbhLock:
                db.dbh.execute(f"SELECT workspace_id FROM tbl_workspaces WHERE CAST(scans AS TEXT) LIKE {ph}",
                               [f'%{scan_id}%'])
                workspace_ids = [r[0] for r in (db.dbh.fetchall() or [])]
        finally:
            db.close()
    except Exception as e:
        log.warning("Could not look up the workspaces of scan %s: %s", scan_id, e)
        return []
    return workspace_ids


def refresh_workspaces_of_scan(config: dict, scan_id: str) -> None:
    """A scan ended: recalculate the cross-scan correlations of the workspaces that list it. Never raises."""
    for workspace_id in workspaces_of_scan(config, scan_id):
        try:
            SpiderFootWorkspace(config, workspace_id)._auto_refresh_correlations()
        except Exception as e:
            logging.getLogger("spiderfoot.workspace").warning(
                "Could not refresh workspace %s after scan %s: %s", workspace_id, scan_id, e)


def unlink_scan_from_workspaces(config: dict, scan_id: str) -> int:
    """Take a deleted scan out of every workspace that lists it and refresh their cross-scan correlations.

    Returns the number of workspaces changed. Never raises: a scan's deletion must not fail because of this.
    """
    log = logging.getLogger("spiderfoot.workspace")
    workspace_ids = workspaces_of_scan(config, scan_id)
    changed = 0
    for workspace_id in workspace_ids:
        try:
            if SpiderFootWorkspace(config, workspace_id).remove_scan(scan_id):
                changed += 1
        except Exception as e:
            log.warning("Could not remove scan %s from workspace %s: %s", scan_id, workspace_id, e)
    return changed
