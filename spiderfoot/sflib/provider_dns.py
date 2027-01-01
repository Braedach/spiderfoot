"""Resolvers for the modules that ask a filtering DNS provider (OpenDNS, AdGuard, CleanBrowsing ...) whether it blocks a name.

Their whole answer is "what did *that provider* say", so the question must reach that provider. Plain DNS (port 53) may
not: a gateway that redirects every DNS query to itself (UniFi does) answers in the provider's place, and the module
then reports the gateway's view as the provider's. DNS over TLS (port 853) cannot be redirected that way, so a provider
that offers it is asked over it. For the few that do not, ``plain_dns_intercepted()`` tells the module whether a plain
answer can be trusted on this network, so it can say "not checked" instead of reporting the wrong thing.
"""
from __future__ import annotations

import threading
import time

import dns.exception
import dns.message
import dns.nameserver
import dns.query
import dns.resolver

# Nothing listens at this address (TEST-NET-1, RFC 5737): an answer from it can only come from something in the path.
_PROBE_ADDRESS = "192.0.2.53"
_PROBE_TTL = 600.0
# AdGuard's resolver without a block list.
UNFILTERED: list[tuple[str, str | None]] = [
    ("94.140.14.140", "unfiltered.adguard-dns.com"), ("94.140.14.141", "unfiltered.adguard-dns.com")]
# Cloudflare's resolver without a block list (not 1.1.1.2 or 1.1.1.3, which filter). Asked only when AdGuard's gives no
# answer. Kept apart from UNFILTERED because one resolver asks its servers quickest first, not in the order listed.
UNFILTERED_BACKUP: list[tuple[str, str | None]] = [("1.1.1.1", "one.one.one.one"), ("1.0.0.1", "one.one.one.one")]
_probe_lock = threading.Lock()
_probe: tuple[float, bool] | None = None


# A server that gave no answer this many times in a row is left alone for a while, so that a provider that is down does
# not hold up every name for several seconds. After that, one lookup finds out whether it is back.
_SILENT_AFTER = 2
_SILENT_SECONDS = 60.0
_silent_lock = threading.Lock()
_silent: dict[str, tuple[int, float]] = {}      # address -> (failures in a row, not asked again before)
_seconds: dict[str, float] = {}                 # address -> how long its last answer, or its silence, took


def _left_alone(address: str) -> bool:
    with _silent_lock:
        failures, until = _silent.get(address, (0, 0.0))
        if failures < _SILENT_AFTER:
            return False
        if time.monotonic() < until:
            return True
        _silent[address] = (failures, time.monotonic() + _SILENT_SECONDS)   # one lookup finds out whether it is back
        return False


def _heard(address: str, answered: bool, seconds: float) -> None:
    with _silent_lock:
        _seconds[address] = seconds
        if answered:
            _silent.pop(address, None)
        else:
            _silent[address] = (_silent.get(address, (0, 0.0))[0] + 1, time.monotonic() + _SILENT_SECONDS)


def reset_silent() -> None:
    """Forget which servers did not answer (a new scan, tests)."""
    with _silent_lock:
        _silent.clear()
        _seconds.clear()


class _ProviderResolver(dns.resolver.Resolver):
    """Asks a provider's servers one after the other, the quickest first, and skips one that has stopped answering."""

    def resolve(self, qname, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN201
        """As ``Resolver.resolve``. Raises ``dns.exception.Timeout`` when none of the servers answers."""
        last: Exception = dns.exception.Timeout()
        # A server that answers now and then is never skipped, and would cost its full time limit whenever it does not
        for server in sorted(self.nameservers, key=lambda s: _seconds.get(getattr(s, "address", s), 0.0)):
            address = getattr(server, "address", server)
            if _left_alone(address):
                continue
            one = dns.resolver.Resolver(configure=False)
            one.nameservers = [server]
            one.port, one.timeout, one.lifetime = self.port, self.timeout, self.timeout
            start = time.monotonic()
            try:
                answer = one.resolve(qname, *args, **kwargs)
            except dns.exception.Timeout as e:
                _heard(address, False, time.monotonic() - start)
                last = e
            except dns.resolver.NoNameservers as e:     # it answered with an error, or refused the connection
                _heard(address, any(error[4] is not None for error in e.kwargs.get("errors", [])),
                       self.timeout)
                last = e
            except Exception:
                _heard(address, True, time.monotonic() - start)
                raise                                   # an answer: no such name, or no such record
            else:
                _heard(address, True, time.monotonic() - start)
                return answer
        raise last


def provider_resolver(servers: list[tuple[str, str | None]], timeout: float = 5.0) -> dns.resolver.Resolver:
    """A resolver that asks only ``servers``: (address, TLS name) pairs; a TLS name means DNS over TLS on port 853.

    Nothing is read from resolv.conf, so no search domain is ever appended to the name asked about.
    """
    res = _ProviderResolver(configure=False)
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
    for servers in (UNFILTERED, UNFILTERED_BACKUP):
        try:
            provider_resolver(servers).resolve(name)
        except dns.resolver.NoAnswer:
            return BLOCKED
        except dns.resolver.NXDOMAIN:
            return ALLOWED
        except Exception:
            continue                                        # no answer: ask the backup
        return BLOCKED
    return UNKNOWN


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
