"""Resolvers for the modules that ask a filtering DNS provider (Quad9, OpenDNS, AdGuard ...) whether it blocks a name.

Their whole answer is "what did *that provider* say", so the question must reach that provider. Plain DNS (port 53) may
not: a gateway that redirects every DNS query to itself (UniFi does) answers in the provider's place, and the module
then reports the gateway's view as the provider's. DNS over TLS (port 853) cannot be redirected that way, so a provider
that offers it is asked over it. For the few that do not, ``plain_dns_intercepted()`` tells the module whether a plain
answer can be trusted on this network, so it can say "not checked" instead of reporting the wrong thing.
"""
from __future__ import annotations

import threading
import time

import dns.message
import dns.nameserver
import dns.query
import dns.resolver

# Nothing listens at this address (TEST-NET-1, RFC 5737): an answer from it can only come from something in the path.
_PROBE_ADDRESS = "192.0.2.53"
_PROBE_TTL = 600.0
# Quad9's service without a block list.
UNFILTERED: list[tuple[str, str | None]] = [("9.9.9.10", "dns10.quad9.net"), ("149.112.112.10", "dns10.quad9.net")]
_probe_lock = threading.Lock()
_probe: tuple[float, bool] | None = None


def provider_resolver(servers: list[tuple[str, str | None]], timeout: float = 5.0) -> dns.resolver.Resolver:
    """A resolver that asks only ``servers``: (address, TLS name) pairs; a TLS name means DNS over TLS on port 853.

    Nothing is read from resolv.conf, so no search domain is ever appended to the name asked about.
    """
    res = dns.resolver.Resolver(configure=False)
    res.nameservers = [dns.nameserver.DoTNameserver(addr, 853, hostname=tls) if tls else addr for addr, tls in servers]
    res.timeout = timeout
    res.lifetime = timeout * max(1, len(servers))
    return res


BLOCKED = "blocked"
ALLOWED = "allowed"
UNKNOWN = "unknown"


def provider_verdict(resolver: dns.resolver.Resolver, name: str) -> str:
    """What a provider that blocks by answering "no such name" says about a name: BLOCKED, ALLOWED or UNKNOWN.

    A timeout or a server failure says nothing about the name. "No such name" is also the true answer for a name that
    only the local network knows, so it counts as blocked only when an unfiltered public resolver does find the name.
    """
    try:
        resolver.resolve(name)
        return ALLOWED
    except dns.resolver.NoAnswer:
        return ALLOWED                                      # the name exists, it only has no IPv4 address
    except dns.resolver.NXDOMAIN:
        pass
    except Exception:
        return UNKNOWN
    try:
        provider_resolver(UNFILTERED).resolve(name)
    except dns.resolver.NoAnswer:
        return BLOCKED
    except dns.resolver.NXDOMAIN:
        return ALLOWED
    except Exception:
        return UNKNOWN
    return BLOCKED


def plain_dns_intercepted(timeout: float = 3.0) -> bool:
    """True when plain DNS sent to an address where nothing listens is answered anyway (the query was redirected).

    The result is kept for ten minutes, so a scan asks once, not once per name.
    """
    global _probe
    with _probe_lock:
        if _probe and time.monotonic() - _probe[0] < _PROBE_TTL:
            return _probe[1]
        try:
            dns.query.udp(dns.message.make_query("example.com", "A"), _PROBE_ADDRESS, timeout=timeout)
            intercepted = True
        except Exception:
            intercepted = False
        _probe = (time.monotonic(), intercepted)
        return intercepted


def reset_probe() -> None:
    """Forget the cached interception result (tests)."""
    global _probe
    with _probe_lock:
        _probe = None
