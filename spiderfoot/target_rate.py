"""One request ceiling for each target address, shared by the web tools of all running scans
(docs/design/target-rate.md).

Each tool had its own limit, several ran at once, and ffuf and gobuster had none, so together they could ask a single
proxy for far more than any of them meant to. A tool now takes a share of the ceiling before it starts, gives it back
when it ends, and waits when no useful share is left. The shares are in Redis, because every scan has its own process;
without Redis they cover this process only.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

log = logging.getLogger("spiderfoot.target_rate")

SHARE = 0.5         # the most one run takes, so that a second tool can work on the same address
LEAST = 0.25        # a run waits rather than start with less than this
HELD_SECONDS = 60   # a share not renewed for this long belongs to a process that died
RENEW_SECONDS = 15.0
WAIT_SECONDS = 1.0
SLOWED_SECONDS = 600    # how long a lowered ceiling lasts after the last refusal
SLOWED_STEP = 30        # refusals within this time of a halving are the same burst, and halve nothing more
SLOWEST = 0.1           # of the ceiling: the lowest it is taken

# KEYS: one hash per address, {lease id: "rate expiry"}. All addresses are taken in one step, or none.
_TAKE = """
local now, ceiling, want, least, ttl = tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4]), tonumber(ARGV[5]), tonumber(ARGV[6])
local free = ceiling
for _, key in ipairs(KEYS) do
  local used = 0
  local all = redis.call('HGETALL', key)
  for i = 1, #all, 2 do
    local rate, expiry = string.match(all[i + 1], '(%S+) (%S+)')
    if tonumber(expiry) < now then redis.call('HDEL', key, all[i]) else used = used + tonumber(rate) end
  end
  free = math.min(free, ceiling - used)
end
local grant = math.floor(math.min(want, free))
if grant < least then return 0 end
for _, key in ipairs(KEYS) do
  redis.call('HSET', key, ARGV[1], grant .. ' ' .. (now + ttl))
  redis.call('EXPIRE', key, ttl)
end
return grant
"""

_lock = threading.Lock()
_local: dict[str, dict[str, int]] = {}
_redis: Any = None
_slowed: dict[str, tuple[int, float, float]] = {}       # place: (ceiling, halved at, lasts until)


def _client() -> Any:
    global _redis
    url = os.environ.get("SF_REDIS_URL", "")
    if not url:
        return None
    if _redis is None:
        import redis
        _redis = redis.Redis.from_url(url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
    return _redis


def _host_of(target: str) -> str:
    text = str(target or "").strip()
    try:
        return (urllib.parse.urlsplit(text if "//" in text else "//" + text).hostname or "").lower()
    except ValueError:
        return text.lower()


def _address_of(host: str) -> str:
    """The address the host's requests go to; its name when that can not be found out."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        found = {info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        return host
    # one of them stands for the host: the lowest IPv4 address, so that every name of one proxy gives the same
    return min(found, key=lambda a: (":" in a, a)) if found else host


def addresses(targets: Iterable[str]) -> list[str]:
    hosts = sorted({h for h in map(_host_of, targets) if h})
    if not hosts:
        return []
    with ThreadPoolExecutor(max_workers=8) as pool:
        return sorted(set(pool.map(_address_of, hosts)))


def _take(lease: str, keys: list[str], ceiling: int, want: int, least: int) -> int:
    try:
        client = _client()
        if client is not None:
            return int(client.eval(_TAKE, len(keys), *keys, lease, time.time(), ceiling, want, least, HELD_SECONDS))
    except Exception as e:
        log.debug("Redis is not available for shared limits: %s", e)
    with _lock:
        free = min(ceiling - sum(_local.get(key, {}).values()) for key in keys)
        grant = min(want, free)
        if grant < least:
            return 0
        for key in keys:
            _local.setdefault(key, {})[lease] = grant
        return grant


def _renew(lease: str, keys: list[str], grant: int) -> None:
    try:
        client = _client()
        if client is None:
            return
        for key in keys:
            client.hset(key, lease, f"{grant} {time.time() + HELD_SECONDS}")
            client.expire(key, HELD_SECONDS)
    except Exception as e:
        log.debug("A shared limit was not renewed: %s", e)


def _give_back(lease: str, keys: list[str]) -> None:
    with _lock:
        for key in keys:
            _local.get(key, {}).pop(lease, None)
    try:
        client = _client()
        if client is not None:
            for key in keys:
                client.hdel(key, lease)
    except Exception as e:
        log.debug("A shared limit was not given back: %s", e)


def held(key: str) -> bool:
    """True when anything holds a part of ``key`` now."""
    try:
        client = _client()
        if client is not None:
            now = time.time()
            return any(float(value.split()[1]) >= now for value in client.hvals(key))
    except Exception as e:
        log.debug("Redis is not available for shared limits: %s", e)
    with _lock:
        return bool(_local.get(key))


@contextmanager
def lease(keys: list[str], ceiling: int, want: int, least: int, stopped: Callable[[], bool] = lambda: False,
          waiting: Callable[[], None] = lambda: None,
          may_take: Callable[[], bool] = lambda: True) -> Iterator[int]:
    """Hold up to ``want`` of the ``ceiling`` of every key while the block runs, at least ``least``; waits for that.

    Gives 0 when the scan stopped before there was room. ``waiting`` is called once when it has to wait, and
    ``may_take`` can put the taking off for a reason of its own.
    """
    name, told, grant = uuid.uuid4().hex, False, 0
    while True:
        if may_take():
            grant = _take(name, keys, ceiling, want, least)
        if grant or stopped():
            break
        if not told:
            told = True
            waiting()
        time.sleep(WAIT_SECONDS)
    if not grant:
        yield 0
        return
    done = threading.Event()

    def keep() -> None:
        while not done.wait(RENEW_SECONDS):
            _renew(name, keys, grant)

    threading.Thread(target=keep, daemon=True).start()
    try:
        yield grant
    finally:
        done.set()
        _give_back(name, keys)


def _lowered(place: str) -> tuple[int, float] | None:
    """(ceiling, when it was halved) of an address that refused lately, else None."""
    try:
        client = _client()
        if client is not None:
            value = client.get(f"sf:slow:{place}")
            return (int(value.split()[0]), float(value.split()[1])) if value else None
    except Exception as e:
        log.debug("Redis is not available for shared limits: %s", e)
    with _lock:
        ceiling, at, until = _slowed.get(place, (0, 0.0, 0.0))
        return (ceiling, at) if time.time() < until else None


def slow_down(url: str, ceiling: Any) -> int | None:
    """The target refused requests: halve the ceiling of its address for ten minutes.

    Returns the new ceiling when it was lowered now, else None (no ceiling, at the lowest, or just lowered).
    """
    ceiling = int(float(ceiling or 0))
    places = addresses([url]) if ceiling > 0 else []
    if not places:
        return None
    place, now = places[0], time.time()
    before = _lowered(place)
    lowest = max(1, int(ceiling * SLOWEST))
    if before and now - before[1] < SLOWED_STEP:
        lowered, at, news = before[0], before[1], False
    else:
        current = before[0] if before else ceiling
        lowered, at = max(lowest, current // 2), now
        news = lowered < current
    with _lock:
        _slowed[place] = (lowered, at, now + SLOWED_SECONDS)
    try:
        client = _client()
        if client is not None:
            client.set(f"sf:slow:{place}", f"{lowered} {at}", ex=SLOWED_SECONDS)
    except Exception as e:
        log.debug("A lowered ceiling was not shared: %s", e)
    if news:
        from spiderfoot import tuning
        tuning.note(f"{place} refused requests: its ceiling went to {lowered} a second.")
    return lowered if news else None


@contextmanager
def share(targets: Iterable[str], ceiling: Any, want: Any = 0, stopped: Callable[[], bool] = lambda: False,
          waiting: Callable[[], None] = lambda: None) -> Iterator[int]:
    """Requests a second the tool may send to ``targets`` while the block runs; 0 means no ceiling applies.

    ``ceiling`` is the setting (0 or nothing turns it off) and ``want`` the tool's own limit (0 = none). Waits for a
    share of at least a quarter of the ceiling; ``waiting`` is called once when it has to.
    """
    ceiling = int(float(ceiling or 0))
    places = addresses(targets) if ceiling > 0 else []
    if not places:
        yield 0
        return
    ceiling = min([ceiling] + [found[0] for found in map(_lowered, places) if found])
    most = max(1, int(ceiling * SHARE))
    most = min(most, int(float(want))) if float(want or 0) >= 1 else most
    least = max(1, min(most, int(ceiling * LEAST)))
    with lease([f"sf:target:{place}" for place in places], ceiling, most, least, stopped, waiting) as grant:
        yield grant or least        # 0: the scan is stopping, and nothing more is meant to be sent


def stretched(seconds: float, usual: Any, granted: int) -> int:
    """A tool's time limit at the pace it was given: longer by as much as it is slower than ``usual``."""
    usual = float(usual or 0)
    return int(seconds * max(1.0, usual / granted)) if granted and usual else int(seconds)


def reset() -> None:
    """Forget what this process remembers (tests)."""
    global _redis
    with _lock:
        _local.clear()
        _slowed.clear()
    _redis = None
