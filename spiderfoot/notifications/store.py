"""What notifications keep in PostgreSQL. Secrets (addresses, tokens, passwords) are encrypted, as the AI provider keys are."""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Iterator

import psycopg2
import psycopg2.extras

SCOPE = "NOTIFY"            # scope of the two settings kept in tbl_config
KEEP_DAYS = 30              # events and their deliveries are deleted after this

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS tbl_notify_destination (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT TRUE,
        settings TEXT NOT NULL, secrets TEXT NOT NULL DEFAULT '', created BIGINT NOT NULL,
        last_ok BIGINT, last_error_at BIGINT, last_error TEXT)""",
    """CREATE TABLE IF NOT EXISTS tbl_notify_rule (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT TRUE, events TEXT NOT NULL,
        min_risk TEXT NOT NULL DEFAULT '', only_new BOOLEAN NOT NULL DEFAULT FALSE, targets TEXT NOT NULL DEFAULT '[]',
        destinations TEXT NOT NULL, created BIGINT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS tbl_notify_event (
        id TEXT PRIMARY KEY, dedup_key TEXT NOT NULL UNIQUE, type TEXT NOT NULL, target TEXT NOT NULL, title TEXT NOT NULL,
        message TEXT NOT NULL, link TEXT NOT NULL DEFAULT '', data TEXT NOT NULL DEFAULT '{}', created BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_notify_event_created ON tbl_notify_event (created DESC)",
    """CREATE TABLE IF NOT EXISTS tbl_notify_delivery (
        id TEXT PRIMARY KEY, event_id TEXT NOT NULL REFERENCES tbl_notify_event(id) ON DELETE CASCADE,
        destination_id TEXT NOT NULL REFERENCES tbl_notify_destination(id) ON DELETE CASCADE,
        status TEXT NOT NULL DEFAULT 'waiting', attempts INT NOT NULL DEFAULT 0, next_attempt BIGINT NOT NULL,
        error TEXT NOT NULL DEFAULT '', created BIGINT NOT NULL, finished BIGINT, UNIQUE (event_id, destination_id))""",
    "CREATE TABLE IF NOT EXISTS tbl_notify_mail (id INT PRIMARY KEY CHECK (id = 1), settings TEXT NOT NULL, secrets TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_notify_delivery_waiting ON tbl_notify_delivery (next_attempt) WHERE status = 'waiting'",
)

_ready: set[str] = set()
_ready_lock = threading.Lock()


class StoreUnavailable(RuntimeError):
    """There is no database to keep notifications in."""


def dsn() -> str:
    value = os.environ.get("SF_POSTGRES_DSN", "")
    if not value:
        raise StoreUnavailable("SF_POSTGRES_DSN is not set")
    return value


def ensure_schema(name: str, statements: tuple[str, ...], then: Callable[[Any], None] | None = None) -> None:
    """Create a group of tables once per process, and call ``then`` with the cursor. The lock keeps the API's workers from creating them at the same moment."""
    with _ready_lock:
        if name in _ready:
            return
        conn = psycopg2.connect(dsn(), connect_timeout=5)
        try:
            with conn, conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(hashtext('spiderfoot-notify-schema'))")
                for statement in statements:
                    cur.execute(statement)
                if then:
                    then(cur)
        finally:
            conn.close()
        _ready.add(name)


def _move_mail_server(cur: Any) -> None:
    """In v6.2.1-bd.3-rc.3 each email destination had its own mail server. Keep one, and switch off what used another.

    The one kept is the newest that has delivered a message. A destination that sent through a different server is not
    moved to the kept one behind anyone's back: it is switched off, and says why.
    """
    cur.execute("SELECT id, name, settings, secrets FROM tbl_notify_destination WHERE kind = 'email' "
                "ORDER BY enabled DESC, last_ok IS NULL, created DESC, last_ok DESC, id FOR UPDATE")
    rows = [(i, name, json.loads(raw), secrets) for i, name, raw, secrets in cur.fetchall()]
    rows = [r for r in rows if "host" in r[2]]
    if not rows:
        return
    servers = [{k: old[k] for k in ("host", "port", "security", "from", "username")} for _, _, old, _ in rows]
    cur.execute("INSERT INTO tbl_notify_mail (id, settings, secrets) VALUES (1, %s, %s) ON CONFLICT (id) DO NOTHING",
                (json.dumps(servers[0]), rows[0][3]))
    cur.execute("SELECT settings FROM tbl_notify_mail")
    kept, stopped = json.loads(cur.fetchone()[0]), []
    for (destination_id, name, old, _), server in zip(rows, servers):
        cur.execute("UPDATE tbl_notify_destination SET settings = %s, secrets = '' WHERE id = %s",
                    (json.dumps({"to": old["to"]}), destination_id))
        if server != kept:
            stopped.append(name)
            cur.execute("UPDATE tbl_notify_destination SET enabled = FALSE, last_error = %s, last_error_at = %s WHERE id = %s",
                        (f"Switched off by the update. It sent through {_server_text(server)}, but all email now goes through "
                         f"{_server_text(kept)}. Send a test, then switch it on", now(), destination_id))
    if stopped:
        cur.execute("INSERT INTO tbl_notify_event (id, dedup_key, type, target, title, message, link, created) "
                    "VALUES (%s, 'mail-server-moved', 'mail.moved', '', %s, %s, '/notifications', %s) ON CONFLICT DO NOTHING",
                    (new_id(), "Email destinations switched off by the update",
                     f"There is now one mail server for all email. These used another one: {', '.join(stopped)}. "
                     "Look at them under Destinations.", now()))


def _server_text(server: dict[str, Any]) -> str:
    return f"{server['host']} port {server['port']} as {server['from']}"


@contextmanager
def cursor() -> Iterator[Any]:
    """A cursor on a connection of its own: committed at the end, rolled back on an error."""
    ensure_schema("notify", _SCHEMA, _move_mail_server)
    conn = psycopg2.connect(dsn(), connect_timeout=5)
    try:
        with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            yield cur
    finally:
        conn.close()


def new_id() -> str:
    return uuid.uuid4().hex[:16]


def now() -> int:
    return int(time.time())


# ------------------------------------------------------------------------------------------------------ settings

def get_setting(opt: str) -> str:
    with cursor() as cur:
        cur.execute("SELECT val FROM tbl_config WHERE scope = %s AND opt = %s", (SCOPE, opt))
        row = cur.fetchone()
    return row["val"] if row else ""


def set_setting(opt: str, val: str, only_if_unset: bool = False) -> None:
    conflict = "DO NOTHING" if only_if_unset else "DO UPDATE SET val = EXCLUDED.val"
    with cursor() as cur:
        cur.execute(f"INSERT INTO tbl_config (scope, opt, val) VALUES (%s, %s, %s) ON CONFLICT (scope, opt) {conflict}",
                    (SCOPE, opt, val))


def get_mail_server() -> dict[str, Any] | None:
    """The mail server's ``settings`` and ``secrets`` (None when they cannot be read), or None when none is set."""
    with cursor() as cur:
        cur.execute("SELECT settings, secrets FROM tbl_notify_mail")
        row = cur.fetchone()
    return {"settings": json.loads(row["settings"]), "secrets": read_secrets(row)} if row else None


def set_mail_server(settings: dict[str, Any], secrets: dict[str, str]) -> None:
    with cursor() as cur:
        cur.execute("INSERT INTO tbl_notify_mail (id, settings, secrets) VALUES (1, %s, %s) ON CONFLICT (id) "
                    "DO UPDATE SET settings = EXCLUDED.settings, secrets = EXCLUDED.secrets",
                    (json.dumps(settings), _encrypt(secrets)))


def delete_mail_server() -> None:
    with cursor() as cur:
        cur.execute("DELETE FROM tbl_notify_mail")


# -------------------------------------------------------------------------------------------------- destinations

def _destination(row: dict[str, Any]) -> dict[str, Any]:
    return {**row, "settings": json.loads(row["settings"])}


def read_secrets(destination: dict[str, Any]) -> dict[str, str] | None:
    """The destination's secrets, or None when they cannot be read any more (the stack's JWT secret was changed)."""
    from spiderfoot.ai.llm_settings import decrypt_secret
    if not destination["secrets"]:
        return {}
    plain = decrypt_secret(destination["secrets"])
    return None if plain is None else json.loads(plain)


def _encrypt(secrets: dict[str, str]) -> str:
    from spiderfoot.ai.llm_settings import encrypt_secret
    return encrypt_secret(json.dumps(secrets)) if secrets else ""


def list_destinations() -> list[dict[str, Any]]:
    with cursor() as cur:
        cur.execute("SELECT * FROM tbl_notify_destination ORDER BY lower(name), created")
        return [_destination(r) for r in cur.fetchall()]


def get_destination(destination_id: str) -> dict[str, Any] | None:
    with cursor() as cur:
        cur.execute("SELECT * FROM tbl_notify_destination WHERE id = %s", (destination_id,))
        row = cur.fetchone()
    return _destination(row) if row else None


def add_destination(name: str, kind: str, enabled: bool, settings: dict[str, Any], secrets: dict[str, str]) -> str:
    destination_id = new_id()
    with cursor() as cur:
        cur.execute("INSERT INTO tbl_notify_destination (id, name, kind, enabled, settings, secrets, created) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (destination_id, name, kind, enabled, json.dumps(settings), _encrypt(secrets), now()))
    return destination_id


def update_destination(destination_id: str, name: str, enabled: bool, settings: dict[str, Any],
                       secrets: dict[str, str]) -> None:
    with cursor() as cur:
        cur.execute("UPDATE tbl_notify_destination SET name = %s, enabled = %s, settings = %s, secrets = %s, "
                    "last_error = NULL, last_error_at = NULL WHERE id = %s",
                    (name, enabled, json.dumps(settings), _encrypt(secrets), destination_id))


def set_destination_enabled(destination_id: str, enabled: bool) -> None:
    with cursor() as cur:
        cur.execute("UPDATE tbl_notify_destination SET enabled = %s WHERE id = %s", (enabled, destination_id))


def delete_destination(destination_id: str) -> None:
    """Delete a destination, its deliveries, and its place in every rule."""
    with cursor() as cur:
        cur.execute("DELETE FROM tbl_notify_destination WHERE id = %s", (destination_id,))
        cur.execute("SELECT id, destinations FROM tbl_notify_rule FOR UPDATE")
        for rule in cur.fetchall():
            ids = json.loads(rule["destinations"])
            if destination_id in ids:
                cur.execute("UPDATE tbl_notify_rule SET destinations = %s WHERE id = %s",
                            (json.dumps([i for i in ids if i != destination_id]), rule["id"]))


def note_result(destination_id: str, error: str = "") -> None:
    """Remember how the last message to a destination went."""
    with cursor() as cur:
        if error:
            cur.execute("UPDATE tbl_notify_destination SET last_error = %s, last_error_at = %s WHERE id = %s",
                        (error, now(), destination_id))
        else:
            cur.execute("UPDATE tbl_notify_destination SET last_ok = %s, last_error = NULL, last_error_at = NULL "
                        "WHERE id = %s", (now(), destination_id))


# --------------------------------------------------------------------------------------------------------- rules

_RULE_LISTS = ("events", "targets", "destinations")
_RULE_FIELDS = ("name", "enabled", "events", "min_risk", "only_new", "targets", "destinations")


def _rule(row: dict[str, Any]) -> dict[str, Any]:
    return {**row, **{f: json.loads(row[f]) for f in _RULE_LISTS}}


def list_rules() -> list[dict[str, Any]]:
    with cursor() as cur:
        cur.execute("SELECT * FROM tbl_notify_rule ORDER BY lower(name), created")
        return [_rule(r) for r in cur.fetchall()]


def get_rule(rule_id: str) -> dict[str, Any] | None:
    with cursor() as cur:
        cur.execute("SELECT * FROM tbl_notify_rule WHERE id = %s", (rule_id,))
        row = cur.fetchone()
    return _rule(row) if row else None


def save_rule(rule: dict[str, Any], rule_id: str = "") -> str:
    """Add a rule, or replace the one with ``rule_id``."""
    values = [json.dumps(rule[f]) if f in _RULE_LISTS else rule[f] for f in _RULE_FIELDS]
    with cursor() as cur:
        if rule_id:
            cur.execute(f"UPDATE tbl_notify_rule SET {', '.join(f'{f} = %s' for f in _RULE_FIELDS)} WHERE id = %s",
                        (*values, rule_id))
        else:
            rule_id = new_id()
            cur.execute(f"INSERT INTO tbl_notify_rule ({', '.join(_RULE_FIELDS)}, id, created) "
                        f"VALUES ({', '.join(['%s'] * (len(_RULE_FIELDS) + 2))})", (*values, rule_id, now()))
    return rule_id


def delete_rule(rule_id: str) -> None:
    with cursor() as cur:
        cur.execute("DELETE FROM tbl_notify_rule WHERE id = %s", (rule_id,))


# ----------------------------------------------------------------------------------------- events and deliveries

def add_event(event: dict[str, Any], destination_ids: list[str]) -> str | None:
    """Keep an event and queue it for its destinations, in one transaction. None when the event was already there."""
    event_id, created = new_id(), now()
    with cursor() as cur:
        cur.execute("INSERT INTO tbl_notify_event (id, dedup_key, type, target, title, message, link, data, created) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (dedup_key) DO NOTHING",
                    (event_id, event["dedup_key"], event["type"], event["target"], event["title"], event["message"],
                     event.get("link", ""), json.dumps(event.get("data", {})), created))
        if not cur.rowcount:
            return None
        for destination_id in destination_ids:
            # a destination deleted since the rules were read is left out
            cur.execute("INSERT INTO tbl_notify_delivery (id, event_id, destination_id, next_attempt, created) "
                        "SELECT %s, %s, id, %s, %s FROM tbl_notify_destination WHERE id = %s",
                        (new_id(), event_id, created, created, destination_id))
    return event_id


def list_events(limit: int) -> list[dict[str, Any]]:
    with cursor() as cur:
        cur.execute("SELECT id, type, target, title, message, link, created FROM tbl_notify_event "
                    "ORDER BY created DESC, id LIMIT %s", (limit,))
        return [dict(r) for r in cur.fetchall()]


_DELIVERY = """SELECT d.id, d.event_id, d.destination_id, d.status, d.attempts, d.next_attempt, d.error, d.created, d.finished,
        e.type, e.target, e.title, e.link, n.name AS destination_name, n.kind AS destination_kind
    FROM tbl_notify_delivery d JOIN tbl_notify_event e ON e.id = d.event_id
    JOIN tbl_notify_destination n ON n.id = d.destination_id"""


def list_deliveries(limit: int, offset: int = 0, status: str = "", destination_id: str = "") -> tuple[list[dict[str, Any]], int]:
    where, params = "WHERE (%s = '' OR d.status = %s) AND (%s = '' OR d.destination_id = %s)", \
        (status, status, destination_id, destination_id)
    with cursor() as cur:
        cur.execute(f"SELECT COUNT(*) AS n FROM tbl_notify_delivery d {where}", params)
        total = cur.fetchone()["n"]
        cur.execute(f"{_DELIVERY} {where} ORDER BY d.created DESC, d.id LIMIT %s OFFSET %s", (*params, limit, offset))
        return [dict(r) for r in cur.fetchall()], total


def due_deliveries(limit: int) -> list[dict[str, Any]]:
    """Waiting deliveries whose time has come, oldest first, with what is needed to send them."""
    with cursor() as cur:
        cur.execute("SELECT d.id, d.attempts, d.destination_id, e.id AS event_id, e.type, e.target, e.title, e.message, "
                    "e.link, e.data, e.created FROM tbl_notify_delivery d "
                    "JOIN tbl_notify_event e ON e.id = d.event_id WHERE d.status = 'waiting' AND d.next_attempt <= %s "
                    "ORDER BY d.next_attempt, d.id LIMIT %s", (now(), limit))
        return [{**r, "data": json.loads(r["data"])} for r in cur.fetchall()]


def finish_delivery(delivery_id: str, status: str, error: str = "") -> None:
    with cursor() as cur:
        cur.execute("UPDATE tbl_notify_delivery SET status = %s, error = %s, attempts = attempts + 1, finished = %s "
                    "WHERE id = %s", (status, error, now(), delivery_id))


def postpone_delivery(delivery_id: str, error: str, wait: int) -> None:
    with cursor() as cur:
        cur.execute("UPDATE tbl_notify_delivery SET error = %s, attempts = attempts + 1, next_attempt = %s WHERE id = %s",
                    (error, now() + wait, delivery_id))


def retry_delivery(delivery_id: str) -> bool:
    """Queue a failed delivery again, with a full set of attempts. False when there is no such failed delivery."""
    with cursor() as cur:
        cur.execute("UPDATE tbl_notify_delivery SET status = 'waiting', attempts = 0, next_attempt = %s, finished = NULL "
                    "WHERE id = %s AND status = 'failed'", (now(), delivery_id))
        return bool(cur.rowcount)


def delete_old() -> None:
    with cursor() as cur:
        cur.execute("DELETE FROM tbl_notify_event WHERE created < %s", (now() - KEEP_DAYS * 86400,))
