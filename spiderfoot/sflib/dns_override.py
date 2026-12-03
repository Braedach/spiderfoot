# -*- coding: utf-8 -*-
"""Route scan lookups through the configured DNS server without breaking internal names.

dnspython's ``override_system_resolver()`` replaces ``socket.getaddrinfo`` and
friends for the whole process. Applied naively, every internal name (``sf-redis``,
``sf-qdrant``, anything on the container network) stops resolving, because the
external server has never heard of it. The API builds a ``SpiderFoot`` object on
every scan request, so the API worker lost its Redis connection to Celery and
every scan silently fell back to running in-process.

This wraps the override: internal names go to the system resolver, everything
else to the configured server.

The configured server is reached over DNS over TLS (port 853). Plain DNS (port 53) can be rewritten on the way: a home
gateway that redirects every DNS query to itself (UniFi does) answered "1.1.1.1" queries with its own split-horizon
records, so a public domain scan was handed private LAN addresses and its active modules scanned the owner's network.
TLS cannot be redirected without failing, so the answers are the server's own.
"""

from __future__ import annotations

import ipaddress
import socket

import dns.nameserver
import dns.resolver

# The real socket functions, kept so the override can be taken off again (tests, and a scan without _dnsserver)
_SYSTEM = {n: getattr(socket, n) for n in ("getaddrinfo", "gethostbyname", "gethostbyname_ex")}

INTERNAL_SUFFIXES = (".podman", ".local", ".internal", ".lan", ".localdomain", ".svc", ".cluster.local")
_WRAPPED = ("getaddrinfo", "gethostbyname", "gethostbyname_ex")

# The resolver install_external_resolver() put in place, or None (the system resolver)
_ACTIVE: dns.resolver.Resolver | None = None

# Settings that hold the address of one of the user's own services (their SearXNG, Ollama, Tika, phoneinfoga ...).
# Those hosts are infrastructure, not scan targets: they are resolved by this network's own DNS, which is often the only
# one that knows them. rc.63 sent them to the public DNS server too, and Web Search could not reach a SearXNG at a
# local-only name. Public services (keyservers, blocklists, IntelX) are not listed and stay on the scan's resolver.
SERVICE_URL_KEYS = frozenset({"_searxng_url", "api_base", "agents_url", "tika_url", "api_endpoint", "wappalyzer_api_url"})
_SERVICE_HOSTS: set[str] = set()


def service_hosts(config: object) -> set[str]:
    """The host names in ``config`` (nested dicts, as the settings and a scan's config are) under SERVICE_URL_KEYS."""
    from urllib.parse import urlsplit
    found: set[str] = set()
    stack = [config]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, val in item.items():
                if key in SERVICE_URL_KEYS and isinstance(val, str) and "://" in val:
                    host = (urlsplit(val.strip()).hostname or "").rstrip(".").lower()
                    if host:
                        found.add(host)
                elif isinstance(val, dict):
                    stack.append(val)
    return found


def register_service_hosts(config: object) -> None:
    """Resolve the user's own service hosts found in ``config`` with the system resolver from now on."""
    _SERVICE_HOSTS.update(service_hosts(config))


def is_internal_name(host: object) -> bool:
    """True for names that must use the system resolver."""
    if isinstance(host, bytes):
        host = host.decode("ascii", "ignore")
    if not isinstance(host, str):
        return True
    h = host.rstrip(".").lower()
    if not h or "." not in h or h.endswith(INTERNAL_SUFFIXES) or h in _SERVICE_HOSTS:
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


# Addresses that belong to a local network, not the internet: RFC 1918, CGNAT (RFC 6598), loopback, link-local, IPv6
# ULA (RFC 4193). Deliberately explicit: ipaddress's is_global also excludes the documentation ranges, which are neither.
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10", "::1/128"))


def is_private_address(value: object) -> bool:
    """True for an address on a local network (RFC 1918, CGNAT, loopback, link-local, IPv6 ULA)."""
    try:
        addr = ipaddress.ip_address(str(value).strip("[]").split("%")[0])
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return any(addr.version == n.version and addr in n for n in PRIVATE_NETWORKS)


def is_private_network(value: object) -> bool:
    """True when the whole address or range lies on a local network."""
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return False
    return any(net.version == n.version and net.subnet_of(n) for n in PRIVATE_NETWORKS)


def make_resolver(nameserver: str | None, *, encrypted: bool = True, timeout: float | None = None) -> dns.resolver.Resolver:
    """A resolver for ``nameserver`` (over TLS unless ``encrypted`` is False), or the system resolver when None.

    ``nameserver`` takes the DNS server setting's forms: ``1.1.1.1``, ``tls://1.1.1.1#cloudflare-dns.com`` or an
    ``https://`` DNS over HTTPS address.
    """
    if not nameserver:
        resolver = dns.resolver.Resolver()
    else:
        from spiderfoot.dns_service.resolver import parse_upstream
        resolver = dns.resolver.Resolver(configure=False)
        kind, address, tls_name, port = parse_upstream(nameserver)
        if kind == "doh":
            # dnspython 2.9 needs the httpx2 package for DNS over HTTPS, which is not installed; sf-dns does its own
            raise ValueError("DNS over HTTPS (an https:// DNS server) works only through the stack's sf-dns service;"
                             " outside it use an address for DNS over TLS")
        elif encrypted:
            server = dns.nameserver.DoTNameserver(address, port, hostname=tls_name)
        else:
            server = address
        resolver.nameservers = [server]
    if timeout:
        resolver.timeout = resolver.lifetime = float(timeout)
    return resolver


def scan_resolver(timeout: float | None = None) -> dns.resolver.Resolver:
    """A fresh resolver that asks what the scan's lookups ask (the encrypted server when one is installed).

    Modules that need their own resolver (their own timeout, raw record types) must start from this one: a bare
    ``dns.resolver.Resolver()`` reads the container's resolv.conf, and a ``nameservers = [_dnsserver]`` sends plain DNS
    that a gateway can rewrite.
    """
    current = _ACTIVE or dns.resolver.Resolver()
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(current.nameservers)
    resolver.search = []
    resolver.timeout, resolver.lifetime = current.timeout, current.lifetime
    if timeout:
        resolver.timeout = resolver.lifetime = float(timeout)
    return resolver


def system_addresses(host: str) -> list[str]:
    """The addresses the host's own resolver gives for ``host``: what nmap, httpx and the other tools will connect to.

    Tools run as separate programs and resolve through the container's DNS, never through this process's override, so
    a name the encrypted server calls public can still lead a tool to a private address (split-horizon DNS).
    """
    try:
        return sorted({info[4][0] for info in _SYSTEM["getaddrinfo"](host, None)})
    except (OSError, UnicodeError):
        return []


def check_external_resolver(nameserver: str, timeout: float = 8.0) -> str | None:
    """None when ``nameserver`` answers over TLS; otherwise why it does not (asked once, at scan start)."""
    try:
        make_resolver(nameserver, timeout=timeout).resolve(".", "NS")
        return None
    except Exception as e:  # any failure means the scan cannot trust its lookups
        return f"{type(e).__name__}: {e}"


def install_external_resolver(nameserver: str, *, encrypted: bool = True) -> None:
    """Resolve public names via ``nameserver`` (over TLS); keep internal names on the system resolver."""
    dns.resolver.restore_system_resolver()
    system = {n: getattr(socket, n) for n in _WRAPPED}

    global _ACTIVE
    resolver = make_resolver(nameserver, encrypted=encrypted)
    dns.resolver.override_system_resolver(resolver)
    # override_system_resolver() patches the socket functions only; dns.resolver.resolve() and new modules' resolvers
    # must ask the same server
    dns.resolver.default_resolver = resolver
    _ACTIVE = resolver
    external = {n: getattr(socket, n) for n in _WRAPPED}

    def _route(name: str):
        sys_fn, ext_fn = system[name], external[name]

        def routed(host, *args, **kwargs):
            if is_internal_name(host):
                return sys_fn(host, *args, **kwargs)
            return ext_fn(host, *args, **kwargs)

        routed.__name__ = name
        return routed

    for n in _WRAPPED:
        setattr(socket, n, _route(n))


def uninstall_external_resolver() -> None:
    """Put the system resolver back: undo install_external_resolver() for the whole process."""
    global _ACTIVE
    dns.resolver.restore_system_resolver()
    for n, fn in _SYSTEM.items():
        setattr(socket, n, fn)
    dns.resolver.reset_default_resolver()
    _ACTIVE = None
