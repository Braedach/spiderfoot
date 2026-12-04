"""sf-dns's DNS over TLS connection pool (rc.67).

rc.66 in production: after a quiet minute the resolver in Settings (1.1.1.1) had closed every kept-open connection. The
retry after the first dead one took a second dead one from the pool, so the lookup failed (EOFError) and System
Health showed sf-dns degraded until the next check.
"""
from __future__ import annotations

import dns.message
import pytest

from spiderfoot.dns_service import resolver as r


class FakeConn:
    """A TLS connection: answers, or (once the server has closed it) fails like a closed socket."""
    made = 0

    def __init__(self, alive=True):
        FakeConn.made += 1
        self.alive, self.closed, self.used = alive, False, 0

    def settimeout(self, t):
        pass

    def close(self):
        self.closed = True


@pytest.fixture
def pool(monkeypatch):
    FakeConn.made = 0
    up = r.DoTUpstream("192.0.2.53", "dns.example.com", pool=4, max_idle=8.0)
    monkeypatch.setattr(up, "_connect", lambda: FakeConn())

    def send(sock, q, expiration=None):
        if not sock.alive:
            raise EOFError("EOF")
        sock.used += 1

    def receive(sock, expiration=None):
        return dns.message.make_response(dns.message.make_query("example.com", "A")), 0
    monkeypatch.setattr(r.dns.query, "send_tcp", send)
    monkeypatch.setattr(r.dns.query, "receive_tcp", receive)
    clock = {"now": 1000.0}
    monkeypatch.setattr(r.time, "monotonic", lambda: clock["now"])
    return up, clock


def _q():
    return dns.message.make_query("example.com", "A")


def test_a_quiet_spell_that_killed_every_pooled_connection_does_not_fail_the_lookup(pool):
    up, clock = pool
    dead = [FakeConn(alive=False) for _ in range(4)]
    up._idle = [(c, clock["now"]) for c in dead]  # young enough to reuse, but the server has closed them all
    made_before = FakeConn.made
    assert up.query(_q()).rcode() == 0
    assert FakeConn.made == made_before + 1      # one new connection, not a second dead one
    assert all(c.closed for c in dead)          # the other dead ones are dropped, not left for the next lookup
    assert len(up._idle) == 1 and up._idle[0][0].alive


def test_a_connection_idle_longer_than_the_limit_is_not_reused(pool):
    up, clock = pool
    old = FakeConn()
    up._idle = [(old, clock["now"])]
    clock["now"] += 9  # past max_idle (8 s)
    up.query(_q())
    assert old.closed and old.used == 0


def test_a_young_connection_is_reused(pool):
    up, clock = pool
    up.query(_q())
    first = up._idle[0][0]
    clock["now"] += 3
    made = FakeConn.made
    up.query(_q())
    assert FakeConn.made == made and first.used == 2


def test_a_failing_new_connection_still_raises(pool, monkeypatch):
    up, _ = pool
    monkeypatch.setattr(up, "_connect", lambda: FakeConn(alive=False))
    with pytest.raises(EOFError):
        up.query(_q())
    assert up._idle == []


def test_the_pool_keeps_at_most_its_size(pool):
    up, clock = pool
    socks = [FakeConn() for _ in range(6)]
    for s in socks:
        up._give_back(s)
    assert len(up._idle) == 4 and all(s.closed for s in socks[4:])
