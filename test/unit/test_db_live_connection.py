"""A broken database connection is replaced; the database is set up once per process."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import psycopg2
import pytest

from spiderfoot.db import SpiderFootDb, live_connection
from spiderfoot.db.db_core import DbCore
from spiderfoot.db.live_connection import LiveConnection
from spiderfoot.scan import liveness


class Conn:
    """Like a psycopg2 connection: ``closed`` only turns to 2 when a statement finds out."""

    def __init__(self, dead=False):
        self.closed, self.dead, self.sent, self.commits = 0, dead, [], 0

    def cursor(self, cursor_factory=None):
        cur = MagicMock()

        def execute(sql, params=None):
            if self.dead:
                self.closed = 2
                raise psycopg2.OperationalError("server closed the connection unexpectedly")
            self.sent.append(sql)
        cur.execute.side_effect = execute
        return cur

    def commit(self):
        if self.dead:
            self.closed = 2
            raise psycopg2.OperationalError("gone")
        self.commits += 1

    def rollback(self):
        if self.closed:
            raise psycopg2.InterfaceError("connection already closed")


def live(*conns, wait=0.0):
    supply, thrown = iter(conns), []

    def checkout():
        c = next(supply)
        if isinstance(c, Exception):
            raise c
        return c
    return LiveConnection(checkout, thrown.append, wait=wait), thrown


def test_a_statement_moves_to_a_new_connection():
    first, second = Conn(), Conn()
    db, thrown = live(first, second)
    first.dead = True
    db.cursor_proxy.execute("SELECT 1")
    assert second.sent == ["SELECT 1"] and thrown == [first] and db.closed == 0


def test_an_unfinished_transaction_is_reported_not_half_repeated():
    first, second = Conn(), Conn()
    db, _ = live(first, second)
    db.cursor_proxy.execute("INSERT 1")
    first.dead = True
    with pytest.raises(psycopg2.OperationalError):
        db.cursor_proxy.execute("INSERT 2")
    db.rollback()                                   # what the managers do; it must not raise on the dead connection
    db.cursor_proxy.execute("INSERT 1")
    assert second.sent == ["INSERT 1"]


def test_a_lost_commit_is_reported_and_the_next_statement_works():
    first, second = Conn(), Conn()
    db, _ = live(first, second)
    db.cursor_proxy.execute("INSERT 1")
    first.dead = True
    with pytest.raises(psycopg2.OperationalError):
        db.commit()
    db.cursor_proxy.execute("INSERT 1")
    db.commit()
    assert second.commits == 1


def test_waits_for_the_database_only_when_allowed():
    down = psycopg2.OperationalError("the database system is starting up")
    with patch.object(live_connection.time, "sleep") as sleep:
        first = Conn()
        db, _ = live(first, down, down, Conn(), wait=60)
        first.dead = True
        db.cursor_proxy.execute("SELECT 1")
        assert sleep.call_count == 2
        first = Conn()
        db, _ = live(first, down)
        first.dead = True
        with pytest.raises(psycopg2.OperationalError):
            db.cursor_proxy.execute("SELECT 1")
        assert sleep.call_count == 2


def test_an_sql_error_is_not_a_broken_connection():
    first = Conn()
    db, thrown = live(first)
    db._cursor.execute.side_effect = psycopg2.OperationalError("canceling statement due to lock timeout")
    with pytest.raises(psycopg2.OperationalError):
        db.cursor_proxy.execute("SELECT 1")
    assert thrown == []


def test_event_types_are_written_only_when_they_differ():
    db = SpiderFootDb.__new__(SpiderFootDb)
    db.db_type, db.dbh, db.conn = "postgresql", MagicMock(), MagicMock()
    rows = [tuple(r) for r in SpiderFootDb.eventDetails]
    db.dbh.fetchall.return_value = rows
    assert db._populate_event_types() and not db.dbh.executemany.called
    db.dbh.fetchall.return_value = rows[1:]
    assert db._populate_event_types()
    assert db.dbh.executemany.call_args.args[1] == [rows[0]] and db.conn.commit.call_count == 2


def test_the_database_is_set_up_once_per_process():
    pool = MagicMock(maxconn=2, closed=0)
    pool.getconn.side_effect = lambda: Conn()
    with patch.object(DbCore, "_pool", pool, create=True), patch.object(DbCore, "_schema_ready", set()), \
            patch.object(DbCore, "create") as create, patch.object(SpiderFootDb, "_populate_event_types", return_value=True), \
            patch.object(Conn, "cursor", lambda self, cursor_factory=None: MagicMock()):
        for _ in range(3):
            SpiderFootDb({"__database": "postgresql://u@h/one"}).close()
        assert create.call_count == 1


def test_the_reaper_opens_the_database_only_in_its_turn():
    class Stop(BaseException):
        pass
    client = MagicMock()
    client.set.return_value = False
    with patch.object(liveness, "_redis", return_value=client), patch("spiderfoot.db.SpiderFootDb") as opened, \
            patch.object(liveness.time, "sleep", side_effect=[None, None, Stop]), \
            patch.object(liveness.threading, "Thread") as thread:
        liveness.start_reaper_thread()
        with pytest.raises(Stop):
            thread.call_args.kwargs["target"]()
    assert client.set.call_count == 2 and not opened.called
