# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         spiderfoot.scan.scope_policy
# Purpose:      One definition of "what may an active module contact" for every search case,
#               used by the dispatch gate and by the egress check. See docs/design/scope-guard.md.
# Created:      2026-11-16
# Licence:      MIT
# -------------------------------------------------------------------------------
"""Scope policy for active contact.

Only *contact with a host* is restricted. Passive lookups (vendor APIs, parsers) and the identity tools are never
blocked by this module: the guard exists to stop active modules (port scanners, web and TLS probes, crawlers) from
touching hosts the owner did not authorise.

Modes (setting ``_scope_guard_mode``):

* ``off``     - the policy is not consulted.
* ``log``     - decisions are made and recorded ("would block"), nothing extra is blocked.
* ``enforce`` - blocked contact is refused (the default since rc.63; until then it was ``log``, and the rc.62 domain
  scan's active modules reached the owner's LAN and a third-party site that the guard had only logged).
"""

from __future__ import annotations

import functools

import ipaddress
import threading
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Iterable

from urllib3.util import parse_url

from spiderfoot.sflib.dns_override import INTERNAL_SUFFIXES, is_private_address, is_private_network


@functools.lru_cache(maxsize=1)   # the types do not change while the process runs
def active_modules() -> frozenset[str]:
    """Modules that connect to the hosts named in their events: those whose declared type contacts the target.

    Every invasive module is one (the type refuses an invasive module that does not contact the target). The list was
    kept by hand until plan step 4 (docs/modules/classification.md).
    """
    from spiderfoot.module_type import modules_where
    return modules_where(lambda t: t.contacts_target)


PERSON_TARGETS = frozenset({"HUMAN_NAME", "PHONE_NUMBER", "USERNAME", "EMAILADDR", "BITCOIN_ADDRESS"})

# Event types whose data names a host, address or URL. Only these are judged at dispatch: other types carry text
# (a banner, a technology name) that must never be misread as a hostname.
HOST_EVENT_TYPES = frozenset({
    "IP_ADDRESS", "INTERNAL_IP_ADDRESS", "IPV6_ADDRESS", "INTERNET_NAME", "INTERNET_NAME_UNRESOLVED", "DOMAIN_NAME", "DOMAIN_NAME_PARENT",
    "LINKED_URL_INTERNAL", "LINKED_URL_EXTERNAL", "URL_FORM", "URL_STATIC", "URL_JAVASCRIPT", "URL_UPLOAD",
    "URL_PASSWORD", "TCP_PORT_OPEN", "UDP_PORT_OPEN", "AFFILIATE_INTERNET_NAME", "AFFILIATE_IPADDR",
    "AFFILIATE_IPV6_ADDRESS", "AFFILIATE_DOMAIN_NAME", "CO_HOSTED_SITE", "CO_HOSTED_SITE_DOMAIN", "SIMILARDOMAIN",
    "NETBLOCK_OWNER", "NETBLOCK_MEMBER", "NETBLOCKV6_OWNER", "NETBLOCKV6_MEMBER",
})

MODES = ("off", "log", "enforce")

# ------------------------------------------------------------------------------------------------ private data rule
# Rule 1 of docs/modules/classification.md: a module that asks an outside service is never given a private or reserved
# address, a range that includes one, or an internal host name, in any scan. Checked when an event is delivered, so it
# also covers a public scan that finds a private address (a DNS record pointing at 10.20.30.40).

# Addresses that name no host on the Internet, beyond the local-network ranges of is_private_address: "this network",
# multicast, the old class E, broadcast, unspecified IPv6, IPv6 multicast. The documentation ranges are not included.
_RESERVED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "::/128", "ff00::/8"))
_NETWORK_TYPES = frozenset({"NETBLOCK_OWNER", "NETBLOCK_MEMBER", "NETBLOCKV6_OWNER", "NETBLOCKV6_MEMBER",
                            "NETBLOCK_WHOIS"})
_EMAIL_TYPES = frozenset({"EMAILADDR", "EMAILADDR_GENERIC", "EMAILADDR_DELIVERABLE", "EMAILADDR_UNDELIVERABLE",
                          "EMAILADDR_DISPOSABLE", "EMAILADDR_COMPROMISED"})
PRIVATE_DATA_TYPES = HOST_EVENT_TYPES | _NETWORK_TYPES | _EMAIL_TYPES


def _reserved(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(addr.version == n.version and addr in n for n in _RESERVED_NETWORKS)


def private_data(event_type: str, data: object) -> str | None:
    """Why this event's data must not go to an outside service, or None when it may.

    ``event_type`` is the type of the data (for the scan's ROOT event, the target's type). Only types that name a host,
    an address, a range or an email address are judged; other text is never misread as a host name.
    """
    if event_type not in PRIVATE_DATA_TYPES or not isinstance(data, str) or not data.strip():
        return None
    text = data.strip()
    if event_type in _NETWORK_TYPES:
        try:
            net = ipaddress.ip_network(text.split(" ", 1)[0], strict=False)
        except ValueError:
            return None
        from spiderfoot.sflib.dns_override import PRIVATE_NETWORKS
        if any(net.version == n.version and net.overlaps(n) for n in PRIVATE_NETWORKS):
            return "a private range"
        if any(net.version == n.version and net.overlaps(n) for n in _RESERVED_NETWORKS):
            return "a reserved range"
        return None
    if event_type in _EMAIL_TYPES:
        text = text.rsplit("@", 1)[-1] if "@" in text else ""
    host = host_of(text)
    if not host:
        return None
    try:
        addr = ipaddress.ip_address(host.strip("[]").split("%")[0])
    except ValueError:
        addr = None
    if addr is not None:
        if is_private_address(host):
            return "a private address"
        mapped = getattr(addr, "ipv4_mapped", None) or addr
        return "a reserved address" if _reserved(mapped) else None
    name = host.rstrip(".")
    if "." not in name or name.endswith(INTERNAL_SUFFIXES):
        return "an internal host name"
    from spiderfoot.sflib.dns_override import _SERVICE_HOSTS   # the owner's own services (SearXNG, Ollama, ...)
    if name in _SERVICE_HOSTS:
        return "one of this network's own service hosts"
    return None

# IP and range targets; the rest (names, ASNs, people) are public by nature
_ADDRESS_TARGETS = ("IP_ADDRESS", "IPV6_ADDRESS", "NETBLOCK_OWNER", "NETBLOCKV6_OWNER")


def _private(value: str) -> bool:
    """On a local network: RFC 1918, CGNAT 100.64/10, loopback, link-local, IPv6 ULA (see dns_override)."""
    return is_private_address(value)


def is_internal_target(target_type: str, value: str) -> bool:
    """How a scan started before New Scan's External/Internal choice was judged: a private address or range.

    Used only for those scans (and for a scan started without the choice, such as from the command line).
    """
    return target_type in _ADDRESS_TARGETS and is_private_network(value)


def scan_is_internal(config: dict | None, target_type: str = "", value: str = "") -> bool:
    """Whether a scan is of the owner's internal network: the External/Internal choice made on New Scan
    (``_scan_scope``). External is the default. A scan stored without the choice falls back to
    :func:`is_internal_target`.

    An internal scan uses the network's own resolver (only it knows the printer, the streaming box and the laptops),
    and its scope is the target itself.
    """
    scope = str((config or {}).get("_scan_scope") or "").strip().lower()
    if scope in ("internal", "external"):
        return scope == "internal"
    return is_internal_target(target_type, value)

# Second-level public suffixes, enough to compare a vendor's domain (not a full public-suffix list)
_SLD = {"com.au", "net.au", "org.au", "edu.au", "gov.au", "co.uk", "org.uk", "ac.uk", "gov.uk", "co.nz", "co.jp",
        "com.br", "com.cn", "co.in", "co.za", "com.sg", "com.hk"}


@dataclass(frozen=True)
class Decision:
    """Result of one scope check."""

    allowed: bool
    reason: str


def host_of(value: object) -> str | None:
    """The bare host or IP in event data or a URL, lowercased; None when the data does not name a host.

    Handles ``host``, ``ip``, ``ip:port``, ``ip:port/proto (service)``, ``[v6]:port`` and URLs.
    """
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if not text:
        return None
    if "://" in text:
        try:
            return urllib.parse.urlparse(text).hostname or None
        except ValueError:
            return None
    text = text.split(" ", 1)[0].split("/", 1)[0]
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")] or None
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    if not text or " " in text:
        return None
    return text


def reads_two_ways(value: object) -> bool:
    """True for a URL whose host the guard could read differently from the client that connects.

    ``http://out\@in/`` is the host ``in`` to Python's parser and ``out`` to requests. An address that can not be parsed
    counts too: nothing says where it would lead.
    """
    if not isinstance(value, str) or "://" not in value:
        return False
    text = value.strip().split(" ", 1)[0]          # event data may go on after the address
    try:
        parts = urllib.parse.urlsplit(text)
        if "\\" in parts.netloc:
            return True
        judged = (parts.hostname or "").lower()
        connects = (parse_url(text).host or "").strip("[]").lower()
        parts.port                                  # noqa: B018 - raises for a port that is not a number
        if judged != connects and not judged.isascii():
            judged = judged.encode("idna").decode()
        return judged != connects
    except ValueError:                              # urllib3's LocationParseError and UnicodeError are ValueErrors
        return True


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable(host: str) -> str:
    """The registrable domain of a host (a close-enough comparison key; IPs are returned unchanged)."""
    if _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class ScopePolicy:
    """What an active module may contact, for one scan's target."""

    def __init__(self, target, mode: str = "enforce", *, asn_authorised: bool = False, asn_max_addresses: int = 256,
                 cdn_lookup: Callable[[str], str | None] | None = None,
                 resolver: Callable[[str], Iterable[str]] | None = None,
                 local_resolver: Callable[[str], Iterable[str]] | None = None,
                 internal: bool | None = None) -> None:
        """Create the policy.

        Args:
            target: the scan's SpiderFootTarget (read live, so aliases added at scan start are seen).
            mode (str): off, log or enforce.
            asn_authorised (bool): the owner explicitly authorised active contact for an ASN target.
            asn_max_addresses (int): hard cap on distinct addresses contacted for an ASN target.
            cdn_lookup: ip -> provider name when the address is a known shared edge, else None.
            resolver: name -> list of addresses; used to verify that a hostname resolves to an IP target now.
            local_resolver: name -> list of addresses from the host's own DNS, which is what the external tools
                (nmap, httpx, katana...) use. A public target's name that resolves to a private address there is
                split-horizon DNS: contacting it by name would reach the internal host.
        """
        self.target = target
        self.mode = mode if mode in MODES else "enforce"
        self.asn_authorised = asn_authorised
        self.asn_max_addresses = asn_max_addresses
        self._cdn_lookup = cdn_lookup
        self._resolver = resolver
        self._local_resolver = local_resolver
        self._public_resolver: Callable[[str], Iterable[str] | None] | None = None
        self._public: dict[str, frozenset[str] | None] = {}
        # the External/Internal choice of New Scan; None (an older caller) judges from the target
        self.internal = (is_internal_target(target.targetType, target.targetValue) if internal is None
                         else bool(internal))
        self._lock = threading.Lock()
        self.withheld: dict[tuple[str, str], int] = {}       # (module, reason) -> events not sent (private data rule)
        self.withheld_examples: dict[tuple[str, str], str] = {}
        self._resolved: dict[str, frozenset[str]] = {}
        self._local: dict[str, frozenset[str]] = {}
        self._discovered: set[str] = set()
        self._asn_contacted: set[str] = set()
        self.counts: dict[tuple[str, str], int] = {}
        self.examples: dict[tuple[str, str], str] = {}

    # ----------------------------------------------------------------------------------------- discovery

    def observe(self, value: object) -> None:
        """Remember a host or address this scan has seen in event data (for the egress check)."""
        host = host_of(value)
        if host:
            with self._lock:
                self._discovered.add(host)
                self._discovered.add(registrable(host))

    def was_discovered(self, host: str) -> bool:
        """True when the scan has seen this host (or its registrable domain) in event data."""
        with self._lock:
            return host in self._discovered or registrable(host) in self._discovered

    # ----------------------------------------------------------------------------------------- decisions

    def _lookup(self, cache: dict[str, frozenset[str]], fn, name: str) -> frozenset[str]:
        if fn is None:
            return frozenset()
        with self._lock:
            cached = cache.get(name)
        if cached is None:
            try:
                cached = frozenset(str(a).lower() for a in (fn(name) or []))
            except Exception:
                cached = frozenset()
            with self._lock:
                cache[name] = cached
        return cached

    def _resolves_to_target(self, name: str) -> bool:
        """A hostname is the IP target's own only if it resolves to the target's address now."""
        return any(self._ip_in_authorised_scope(a) for a in self._lookup(self._resolved, self._resolver, name))

    def _private_answer(self, name: str) -> str | None:
        """For a public target: the private address this name leads to, from the scan's DNS or the tools' DNS."""
        for a in sorted(self._lookup(self._resolved, self._resolver, name) | self._lookup(self._local, self._local_resolver, name)):
            if _private(a):
                return a
        return None

    def set_public_resolver(self, fn: Callable[[str], Iterable[str] | None] | None) -> None:
        """name -> addresses from the public DNS (the encrypted server), [] when it has none, None when it could not
        be asked. Turns on the "known only on this network" rule for public targets."""
        with self._lock:
            self._public_resolver = fn
            self._public.clear()

    def _only_on_this_network(self, name: str) -> bool:
        """For a public target: the public DNS has no address for this name, yet this network's DNS has one.

        Whatever the address (private IPv4, ULA or a global IPv6 on the LAN), such a name leads into the owner's
        network, not to the target.
        """
        public = self.public_answer(name)
        if public is None or public:
            return False
        return bool(self._lookup(self._local, self._local_resolver, name))

    def public_answer(self, name: str) -> frozenset[str] | None:
        """The addresses the public DNS gives for a name: empty when it has none, None when it could not be asked."""
        fn = self._public_resolver
        if fn is None or _is_ip(name):
            return None
        with self._lock:
            known = name in self._public
            public = self._public.get(name)
        if not known:
            try:
                answer = fn(name)
                public = None if answer is None else frozenset(str(a).lower() for a in answer)
            except Exception:
                public = None
            with self._lock:
                self._public[name] = public
        return public

    def _ip_in_authorised_scope(self, ip: str) -> bool:
        """The literal authorised address or block for IP and netblock targets."""
        ttype = self.target.targetType
        if ttype in ("IP_ADDRESS", "IPV6_ADDRESS"):
            return ip == self.target.targetValue.lower()
        if ttype in ("NETBLOCK_OWNER", "NETBLOCKV6_OWNER"):
            try:
                return ipaddress.ip_address(ip) in ipaddress.ip_network(self.target.targetValue, strict=False)
            except ValueError:
                return False
        return False

    def decide(self, value: object) -> Decision:
        """May an active module contact this host, address or URL?"""
        if reads_two_ways(value):
            return Decision(False, "address that reads as two different hosts, or not at all")
        host = host_of(value)
        if host is None:
            return Decision(True, "no host in the data (not judged)")
        ttype = self.target.targetType

        if ttype in PERSON_TARGETS:
            return Decision(False, "person scan: no active contact with any host")

        if ttype == "BGP_AS_OWNER":
            if not self.asn_authorised:
                return Decision(False, "ASN scan: active contact needs explicit authorisation")
            if not _is_ip(host) or host not in self.target.getAddresses():
                return Decision(False, "ASN scan: not a registered address of the ASN")
            with self._lock:
                if host not in self._asn_contacted and len(self._asn_contacted) >= self.asn_max_addresses:
                    return Decision(False, f"ASN scan: the {self.asn_max_addresses}-address cap is reached")
                self._asn_contacted.add(host)
            return Decision(True, "ASN scan: authorised registered address")

        if _is_ip(host):
            if self._ip_in_authorised_scope(host):
                return Decision(True, "the authorised address or block")
            if not self.internal and _private(host):
                return Decision(False, "private address: a public target's scan does not contact the internal network")
            if host in self.target.getAddresses():
                provider = self._cdn_lookup(host) if self._cdn_lookup else None
                if provider:
                    return Decision(False, f"{provider} shared edge address")
                if self.target.isSharedIP(host):
                    return Decision(False, "address proven shared with a non-target host")
                return Decision(True, "a resolved address of the target")
            return Decision(False, "address is not the target's")

        # a hostname
        if ttype in ("IP_ADDRESS", "IPV6_ADDRESS", "NETBLOCK_OWNER", "NETBLOCKV6_OWNER"):
            # an IP or block target authorises the address, plus names that verifiably point at it NOW. The
            # reverse-DNS name set at scan start counts; its parent domain does not (that is the ISP's).
            if self.target.matches(host, includeParents=False, includeChildren=True):
                return Decision(True, "the target's own reverse-DNS name")
            if not self._resolves_to_target(host):
                return Decision(False, "name does not resolve to the authorised address")
            if not self.internal and self._private_answer(host):
                return Decision(False, "name resolves to a private address on this network (split-horizon DNS)")
            if not self.internal and self._only_on_this_network(host):
                return Decision(False, "name is known only on this network (the public DNS has no address for it)")
            return Decision(True, "resolves to the authorised address now")
        if self.target.matches(host, includeParents=True, includeChildren=True):
            # an Internal scan of a domain is meant to reach the names that resolve to the internal network
            if not self.internal and self._private_answer(host):
                return Decision(False, "name resolves to a private address on this network (split-horizon DNS)")
            if not self.internal and self._only_on_this_network(host):
                return Decision(False, "name is known only on this network (the public DNS has no address for it)")
            return Decision(True, "the target's own name or subdomain")
        return Decision(False, "name is not the target's")

    def decide_event(self, event_type: str, data: object) -> Decision:
        """Judge dispatching an event to an active module. Only host-carrying event types are judged."""
        if event_type not in HOST_EVENT_TYPES:
            return Decision(True, "event type does not name a host (not judged)")
        return self.decide(data)

    def egress(self, module_name: str, value: object, vendor_domains: Iterable[str] = ()) -> Decision:
        """Check one outbound request by a module.

        Active modules must stay in scope. Any other module is only noted when it contacts a host this scan
        discovered that is out of scope (log-only: a vendor whose own address was merely discovered is allowed).
        """
        host = host_of(value)
        unclear = reads_two_ways(value)     # before "no host": an address that can not be parsed can still be connected to
        if host is None and not unclear:
            return Decision(True, "no host")
        verdict = self.decide(value if unclear else host)
        if module_name in active_modules():
            return verdict
        if verdict.allowed or not host or not self.was_discovered(host):
            return Decision(True, "not an active module, or not a discovered host")
        if registrable(host) in {registrable(host_of(d) or str(d)) for d in vendor_domains if d}:
            return Decision(True, "the module's own declared data source")
        return Decision(False, "non-active module contacting a discovered out-of-scope host (log only)")

    # ----------------------------------------------------------------------------------------- reporting

    def record(self, module_name: str, value: object, decision: Decision, layer: str) -> None:
        """Count a blocked decision for the scan log."""
        key = (module_name, f"{layer}: {decision.reason}")
        with self._lock:
            self.counts[key] = self.counts.get(key, 0) + 1
            self.examples.setdefault(key, str(host_of(value) or value)[:80])

    def record_withheld(self, module_name: str, value: object, reason: str) -> None:
        """Count an event the private data rule kept from a module that asks an outside service."""
        key = (module_name, reason)
        with self._lock:
            self.withheld[key] = self.withheld.get(key, 0) + 1
            self.withheld_examples.setdefault(key, str(host_of(value) or value)[:80])

    def withheld_summary(self) -> list[str]:
        """One line per module and reason, most frequent first, for the scan log."""
        with self._lock:
            items = sorted(self.withheld.items(), key=lambda kv: -kv[1])
            return [f"{n} x {mod}: {why} (first: {self.withheld_examples.get((mod, why), '')})"
                    for (mod, why), n in items]

    def summary(self) -> list[str]:
        """One line per module and reason, most frequent first, for the scan log."""
        with self._lock:
            items = sorted(self.counts.items(), key=lambda kv: -kv[1])
            return [f"{n} x {mod}: {why} (first: {self.examples.get((mod, why), '')})"
                    for (mod, why), n in items]
