"""What a scan leaves outside its own tables, and removing it once the scan is deleted.

The tables with a foreign key to the scan go with its row. These have none:

* ``reports``: the AI reports. A workspace's report draws on several scans: ``scan_ids`` in its metadata lists the ones it
  is about, ``source_scan_ids`` also those they were compared with. A report goes when none of them exists any more.
* ``tbl_notify_event``: the notification about the scan's end, which quotes its findings (its deliveries go with it).
* Qdrant: the scan's findings in the search index, and the "indexed" marker.
* Redis: agent results and progress, which also expire on their own.

``delete_rows`` runs inside the transaction that deletes the scan. ``purge_outside_database`` runs after it, best effort.
``clean_up`` finds what either missed, and what versions before this one always left behind; the agents service runs it.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, Iterable

log = logging.getLogger("spiderfoot.scan.leftovers")

_LOCK = "spiderfoot-scan-leftovers"


def covered_scans(scan_id: str | None, workspace_id: str | None, metadata: Any) -> set[str] | None:
    """The scans a stored report draws on, as far as it says; None when it does not say."""
    if isinstance(metadata, str):
        try:
            metadata = json.loads(metadata or "{}")
        except ValueError:
            return None
    if not isinstance(metadata, dict):
        return None
    listed, sources = metadata.get("scan_ids") or [], metadata.get("source_scan_ids") or []
    if not isinstance(listed, list) or not isinstance(sources, list) or (workspace_id and not listed):
        return None
    return {str(s) for s in [scan_id, *listed, *sources] if s} or None


def _tables(cur: Any) -> set[str]:
    """Which of the tables exist: the services create them on first use. ``reports`` from before workspace reports is left out."""
    cur.execute("SELECT table_name FROM information_schema.columns WHERE table_schema = ANY (current_schemas(false)) AND "
                "(table_name, column_name) IN (('reports', 'workspace_id'), ('tbl_notify_event', 'dedup_key'))")
    return {row[0] for row in cur.fetchall()}


def _existing(cur: Any, scan_ids: Iterable[str]) -> set[str]:
    cur.execute("SELECT guid FROM tbl_scan_instance WHERE guid = ANY (%s)", (list(scan_ids),))
    return {row[0] for row in cur.fetchall()}


def _delete_uncovered(cur: Any, rows: list[Any]) -> tuple[int, int]:
    """Delete the reports of which no scan exists. ``rows`` were read before this looks at the scans, and a scan's row is
    always older than its report, so a new scan's report is safe. Returns (deleted, kept because it cannot be told).

    Workspace reports from before ``source_scan_ids`` do not name the scans they were compared with. Such a scan is older than
    the report, so one of these goes only when no scan that old is left."""
    covers = {row[0]: covered_scans(row[1], row[2], row[3]) for row in rows}
    existing = _existing(cur, set().union(*(c for c in covers.values() if c)))
    cur.execute("SELECT MIN(created) FROM tbl_scan_instance")
    oldest_scan = (cur.fetchone()[0] or float("inf")) / 1000            # stored in milliseconds
    gone, unclear = [], 0
    for report_id, _, workspace_id, metadata, created in rows:
        scans = covers[report_id]
        if scans and scans & existing:
            continue
        if scans is None or (workspace_id and "source_scan_ids" not in json.loads(metadata) and oldest_scan <= created):
            unclear += 1
        else:
            gone.append(report_id)
    if gone:
        cur.execute("DELETE FROM reports WHERE report_id = ANY (%s)", (gone,))
    return len(gone), unclear


def delete_rows(cur: Any, scan_id: str) -> None:
    """Delete a scan's reports and notifications, in the caller's transaction, after the scan's own row is deleted."""
    tables = _tables(cur)
    if "reports" in tables:
        cur.execute("SELECT report_id, scan_id, workspace_id, metadata_json, created_at FROM reports "
                    "WHERE scan_id = %s OR position(%s IN metadata_json) > 0", (scan_id, scan_id))
        rows = [r for r in cur.fetchall() if scan_id in (covered_scans(r[1], r[2], r[3]) or ())]
        _delete_uncovered(cur, rows)
    if "tbl_notify_event" in tables:
        cur.execute("DELETE FROM tbl_notify_event WHERE starts_with(dedup_key, %s)", (f"scan:{scan_id}:",))


def purge_outside_database(scan_id: str) -> None:
    """Remove a deleted scan from the search index and Redis. Never raises: the scan is already gone, and ``clean_up``
    comes back for what could not be reached."""
    try:
        from spiderfoot.correlation.vector_collection_manager import VectorCollectionManager
        VectorCollectionManager().delete_scan_vectors(scan_id)
    except Exception as e:
        log.warning("Could not remove a deleted scan from the search index: %s", e)
    try:
        from spiderfoot.scan.liveness import _redis
        client = _redis()
        if client:
            keys = [f"sf:scan:progress:{scan_id}", f"sf:scan_stats:{scan_id}",
                    *client.scan_iter(match=f"sf:agent_result:{scan_id}:*", count=1000)]
            client.delete(*keys)
    except Exception as e:
        log.warning("Could not remove a deleted scan's agent results: %s", e)


def clean_up() -> dict[str, int] | None:
    """Remove what deleted scans left behind; returns how many of each kind. None when it was skipped.

    Nothing is removed when there are no scans at all while something refers to one: that is as likely a wrong or
    half-restored database. An advisory lock keeps two processes from doing this at once.
    """
    dsn = os.environ.get("SF_POSTGRES_DSN", "")
    if not dsn:
        return None
    import psycopg2
    conn = psycopg2.connect(dsn, connect_timeout=5)
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s))", (_LOCK,))
            if not cur.fetchone()[0]:
                return None
            tables = _tables(cur)
            reports, events, unclear = [], [], 0
            if "reports" in tables:
                cur.execute("SELECT report_id, scan_id, workspace_id, metadata_json, created_at FROM reports")
                reports = cur.fetchall()
            if "tbl_notify_event" in tables:
                cur.execute("SELECT id, split_part(dedup_key, ':', 2) FROM tbl_notify_event WHERE starts_with(dedup_key, 'scan:')")
                events = cur.fetchall()
            cur.execute("SELECT guid FROM tbl_scan_instance")
            scans = {row[0] for row in cur.fetchall()}
            if not scans:
                if reports or events:
                    log.warning("The database has %d reports and %d scan notifications but no scans. Nothing was cleaned up, "
                                "in case this is the wrong database or a restore that is not complete", len(reports), len(events))
                return None
            removed = {"reports": 0, "notifications": 0, "indexed scans": 0}
            if reports:
                removed["reports"], unclear = _delete_uncovered(cur, reports)
            gone = [event_id for event_id, scan_id in events if scan_id not in scans]
            if gone:
                cur.execute("DELETE FROM tbl_notify_event WHERE id = ANY (%s)", (gone,))
                removed["notifications"] = len(gone)
        removed["indexed scans"] = _clean_index(conn, scans)
    finally:
        conn.close()
    if unclear:
        log.warning("Kept %d reports because it is not clear that all their scans are gone", unclear)
    if any(removed.values()):
        log.warning("Removed what deleted scans had left behind: %s", ", ".join(f"{n} {kind}" for kind, n in removed.items()))
    return removed


def _clean_index(conn: Any, scans: set[str]) -> int:
    """Remove the search index entries of scans that no longer exist. Returns the number of scans."""
    try:
        from spiderfoot.correlation.vector_collection_manager import VectorCollectionManager
        index = VectorCollectionManager()
        found = index.indexed_scans(except_for=scans)
    except Exception as e:
        log.warning("The search index could not be checked for deleted scans: %s", e)
        return 0
    if not found:
        return 0
    with conn, conn.cursor() as cur:            # a scan may have been created and indexed since the list was read
        found -= _existing(cur, found)
    for scan_id in found:
        purge_outside_database(scan_id)
    return len(found)
