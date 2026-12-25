"""One pace per provider for every scan that is running (docs/design/simultaneous-scans.md).

Two scans share the same API keys and the same public address, so a provider counts their requests together. When it
answers "too many requests", both scans hold back, and for ten minutes their requests to that host take turns with a gap
between them that doubles each time the provider complains again. The state is in Redis, because every scan has its own
process; without Redis it covers this process only.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any

log = logging.getLogger("spiderfoot.shared_rate")

KEEP_SECONDS = 600          # how long the slower pace lasts after a provider's last complaint, however many requests follow
FIRST_GAP = 0.5             # seconds between two requests after the first complaint
MAX_GAP = 15.0

_KEY = "sf:rate:{host}"

# The time a request may start: after the pause, and after the request before it plus the gap. Reserving it and moving
# the next start on is one step, so two scans never take the same turn. 'slow' is when the gap of a complaint ends: the
# key itself is kept alive by every request, so its expiry can not tell.
_TURN = """
local s = redis.call('HMGET', KEYS[1], 'pause', 'next', 'gap', 'slow')
local now, gap = tonumber(ARGV[1]), tonumber(s[3] or 0)
if now > tonumber(s[4] or 0) then gap = 0 end
gap = math.max(gap, tonumber(ARGV[2]))
if not s[1] and not s[2] and gap == 0 then return '0' end
local start = math.max(now, tonumber(s[1] or 0), tonumber(s[2] or 0))
if gap > 0 then
  redis.call('HSET', KEYS[1], 'next', tostring(start + gap))
  redis.call('EXPIRE', KEYS[1], math.max(redis.call('TTL', KEYS[1]), math.ceil(start + gap - now) + 5))
end
return tostring(start - now)
"""

_LIMITED = """
local s = redis.call('HMGET', KEYS[1], 'pause', 'gap', 'slow')
local now, gap = tonumber(ARGV[5]), tonumber(s[2] or 0)
if now > tonumber(s[3] or 0) then gap = 0 end
gap = math.min(tonumber(ARGV[3]), math.max(tonumber(ARGV[2]), gap * 2))
redis.call('HSET', KEYS[1], 'pause', tostring(math.max(tonumber(s[1] or 0), tonumber(ARGV[1]))), 'gap', tostring(gap),
  'slow', tostring(now + tonumber(ARGV[4])))
redis.call('EXPIRE', KEYS[1], ARGV[4])
return tostring(gap)
"""

_lock = threading.Lock()
_local: dict[str, dict[str, float]] = {}
_redis: Any = None
_retry_redis_at = 0.0


def _client() -> Any:
    """The Redis client, or None. After a failure it is tried again a minute later."""
    global _redis, _retry_redis_at
    url = os.environ.get("SF_REDIS_URL", "")
    if not url or time.monotonic() < _retry_redis_at:
        return None
    if _redis is None:
        import redis
        _redis = redis.Redis.from_url(url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
    return _redis


def _ask_redis(script: str, host: str, *args: float) -> float | None:
    global _redis, _retry_redis_at
    try:
        client = _client()
        return None if client is None else float(client.eval(script, 1, _KEY.format(host=host), *args))
    except Exception as e:
        log.debug("Redis is not available for shared rate limits: %s", e)
        _redis, _retry_redis_at = None, time.monotonic() + 60
        return None


def turn(host: str, gap: float = 0.0) -> float:
    """Reserve the next request to ``host``: the seconds to wait before sending it.

    ``gap`` is the least time between two requests that the module itself asks for, for a provider with a known limit.
    """
    now = time.time()
    wait = _ask_redis(_TURN, host, now, gap)
    if wait is not None:
        return max(0.0, wait)
    with _lock:
        state = _local.get(host)
        if state is not None and now > state["until"]:
            state = _local.pop(host) and None
        if state is None:
            if not gap:
                return 0.0
            state = _local[host] = {"pause": 0.0, "next": 0.0, "gap": 0.0, "slow": 0.0, "until": 0.0}
        if now <= state["slow"]:
            gap = max(gap, state["gap"])
        start = max(now, state["pause"], state["next"])
        state["next"] = start + gap
        state["until"] = max(state["until"], state["next"] + 5)
        return start - now


def limited(host: str, seconds: float, first_gap: float = FIRST_GAP, max_gap: float = MAX_GAP) -> None:
    """The provider said "too many requests": every scan pauses for ``seconds``, then goes on more slowly.

    ``first_gap`` is for a caller that keeps a gap of its own already: slower must be more than that.
    ``max_gap`` is the most a gap grows to.
    """
    now = time.time()
    if _ask_redis(_LIMITED, host, now + seconds, first_gap, max_gap, KEEP_SECONDS, now) is not None:
        return
    with _lock:
        state = _local.setdefault(host, {"pause": 0.0, "next": 0.0, "gap": 0.0, "slow": 0.0, "until": 0.0})
        before = state["gap"] if now <= state["slow"] else 0.0
        state["pause"] = max(state["pause"], now + seconds)
        state["gap"] = min(max_gap, max(first_gap, before * 2))
        state["slow"] = now + KEEP_SECONDS
        state["until"] = max(state["until"], state["slow"])


def reset() -> None:
    """Forget what this process remembers (tests)."""
    global _redis, _retry_redis_at
    with _lock:
        _local.clear()
    _redis, _retry_redis_at = None, 0.0
