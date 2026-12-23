"""The documents kept for scans, in ``tbl_documents``: text, metadata and what was found. Never the file itself.

A scan names its documents in its own configuration (``_documents``, a comma-separated list of ids), so a rerun or a clone
reads the same ones.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from typing import Any

from spiderfoot.documents.extraction import Extracted
from spiderfoot.documents.extract_worker import KINDS

SCAN_KEY = "_documents"
MAX_PER_SCAN = 10
MAX_DOCUMENTS = 500
PREVIEW_CHARS = 20_000

_ID = re.compile(r"[0-9a-f]{32}")
_FIELDS = "id, name, kind, size, sha256, pages, created, created_by, characters, metadata, indicators, warnings"


def valid_id(value: str) -> bool:
    return bool(_ID.fullmatch(value or ""))


def ids_of_scan(value: Any) -> list[str]:
    """The document ids in a scan's ``_documents`` option."""
    return [i for i in dict.fromkeys(str(value or "").split(",")) if valid_id(i)][:MAX_PER_SCAN]


def _document(row: Any) -> dict[str, Any]:
    doc = dict(zip(_FIELDS.split(", "), row))
    for key in ("metadata", "indicators", "warnings"):
        doc[key] = json.loads(doc[key])
    doc["kind_label"] = KINDS.get(doc["kind"], doc["kind"])
    doc["total_indicators"] = sum(len(v) for v in doc["indicators"].values())
    return doc


class DocumentStore:
    """Reads and writes documents through a ``SpiderFootDb`` handle."""

    def __init__(self, dbh: Any) -> None:
        self._db = dbh

    def _query(self, sql: str, params: tuple = (), fetch: bool = True) -> list:
        with self._db.dbhLock:
            try:
                self._db.dbh.execute(sql, params)
                rows = self._db.dbh.fetchall() if fetch else []
                self._db.conn.commit()
                return rows
            except Exception:
                self._db.conn.rollback()
                raise

    def count(self) -> int:
        return int(self._query("SELECT COUNT(*) FROM tbl_documents")[0][0])

    def list(self) -> list[dict[str, Any]]:
        """Every document without its text, newest first."""
        return [_document(r) for r in self._query(f"SELECT {_FIELDS} FROM tbl_documents ORDER BY created DESC, id")]

    def get(self, doc_id: str) -> dict[str, Any] | None:
        rows = self._query(f"SELECT {_FIELDS} FROM tbl_documents WHERE id = %s", (doc_id,)) if valid_id(doc_id) else []
        return _document(rows[0]) if rows else None

    def text(self, doc_id: str, limit: int) -> str:
        rows = self._query("SELECT left(content, %s) FROM tbl_documents WHERE id = %s", (limit, doc_id))
        return rows[0][0] if rows else ""

    def with_hash(self, sha256: str) -> dict[str, Any] | None:
        rows = self._query(f"SELECT {_FIELDS} FROM tbl_documents WHERE sha256 = %s", (sha256,))
        return _document(rows[0]) if rows else None

    def missing(self, ids: list[str]) -> list[str]:
        """The ids that are not (or no longer) stored."""
        rows = self._query("SELECT id FROM tbl_documents WHERE id = ANY(%s)", (ids,))
        return [i for i in ids if i not in {r[0] for r in rows}]

    def add(self, name: str, data: bytes, read: Extracted, indicators: dict[str, list[str]],
            created_by: str = "") -> dict[str, Any]:
        """Keep what was read from a file. The same file uploaded twice at once is kept once."""
        sha256 = hashlib.sha256(data).hexdigest()
        self._query(
            f"INSERT INTO tbl_documents ({_FIELDS}, content) VALUES ({', '.join(['%s'] * 13)}) "
            "ON CONFLICT (sha256) DO NOTHING",
            (uuid.uuid4().hex, name, read.kind, len(data), sha256, read.pages, int(time.time()), created_by[:255],
             len(read.text), json.dumps(read.metadata), json.dumps(indicators), json.dumps(read.warnings), read.text),
            fetch=False)
        return self.with_hash(sha256)

    def delete(self, doc_id: str) -> bool:
        return valid_id(doc_id) and bool(
            self._query("DELETE FROM tbl_documents WHERE id = %s RETURNING id", (doc_id,)))
