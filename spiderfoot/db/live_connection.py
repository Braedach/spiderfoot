"""A pooled PostgreSQL connection that is replaced when it breaks.

One database handle serves a whole scan. When PostgreSQL restarts, the connection behind it is dead for good, and every
later statement used to fail: the rest of the scan's results were lost. Here the next statement gets a new connection
instead, and may wait for the database to come back.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Callable

import psycopg2

log = logging.getLogger(__name__)

RETRY_EVERY = 2.0


def _broken(conn: Any) -> bool:
    closed = getattr(conn, "closed", 0)
    return isinstance(closed, int) and bool(closed)


class LiveConnection:
    """Stands in for a psycopg2 connection and its cursor (``live.cursor_proxy``).

    ``wait`` is how long a statement may wait for the database to come back, in seconds. A statement is sent again only
    when nothing else was sent since the last commit or rollback: an unfinished transaction is gone, and its caller must
    know.
    """

    def __init__(self, checkout: Callable[[], Any], discard: Callable[[Any], None], cursor_factory: Any = None,
                 wait: float = 0.0) -> None:
        self._checkout = checkout
        self._discard = discard
        self._cursor_factory = cursor_factory
        self.wait = wait
        self._open_transaction = False
        self.real = checkout()
        self._cursor = self.real.cursor(cursor_factory=cursor_factory)
        self.cursor_proxy = LiveCursor(self)

    def _replace(self) -> None:
        """Get a new connection, waiting for the database if that is allowed."""
        self._discard(self.real)
        self._open_transaction = False
        give_up = time.monotonic() + self.wait
        warned = False
        while True:
            try:
                self.real = self._checkout()
                self._cursor = self.real.cursor(cursor_factory=self._cursor_factory)
                log.warning("Database connection was lost and has been replaced")
                return
            except (psycopg2.OperationalError, psycopg2.InterfaceError, OSError):
                if time.monotonic() >= give_up:
                    raise
                if not warned:
                    log.warning("Database is not reachable; waiting up to %d s for it to come back", self.wait)
                    warned = True
                time.sleep(RETRY_EVERY)

    def run(self, method: str, *args: Any) -> Any:
        """Call a cursor method that sends a statement."""
        if _broken(self.real):
            self._replace()
        fresh = not self._open_transaction
        self._open_transaction = True
        try:
            return getattr(self._cursor, method)(*args)
        except (psycopg2.OperationalError, psycopg2.InterfaceError):
            if not _broken(self.real) or not fresh:
                raise
            self._replace()
            self._open_transaction = True
            return getattr(self._cursor, method)(*args)

    def cursor(self, *args: Any, **kwargs: Any) -> Any:
        """A cursor of the real connection."""
        if _broken(self.real) and not self._open_transaction:
            self._replace()
        return self.real.cursor(*args, **kwargs)

    def commit(self) -> None:
        self._open_transaction = False
        self.real.commit()

    def rollback(self) -> None:
        self._open_transaction = False
        if not _broken(self.real):
            self.real.rollback()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.__dict__["real"], name)


class LiveCursor:
    """The cursor side of :class:`LiveConnection`."""

    def __init__(self, live: LiveConnection) -> None:
        self._live = live

    def execute(self, *args: Any) -> Any:
        return self._live.run("execute", *args)

    def executemany(self, *args: Any) -> Any:
        return self._live.run("executemany", *args)

    def __iter__(self) -> Any:
        return iter(self._live._cursor)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.__dict__["_live"]._cursor, name)
