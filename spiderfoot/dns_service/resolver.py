"""sf-dns resolution policy: public DNS first (encrypted), this network's DNS for what the internet does not know."""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import ssl
import threading
import time
from collections import OrderedDict
from urllib.parse import urlsplit

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.reversename
import dns.rrset

log = logging.getLogger("spiderfoot.dns_service")

HEALTH_NAME = dns.name.from_text("health.sf-dns.")
LOCAL_SUFFIXES = ("dns.podman.", "local.", "internal.", "lan.", "localdomain.", "home.arpa.")
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10", "::1/128"))
ADDRESS_TYPES = (dns.rdatatype.A, dns.rdatatype.AAAA)


# Spamhaus DQS and Project Honey Pot put the customer's key in the name. spiderfoot.log_redaction hides it everywhere else,
# but this container does not load the spiderfoot package.
_KEY_IN_NAME = re.compile(r"[a-z0-9]{16,}(?=\.[a-z-]+\.dq\.spamhaus\.net)|\b[a-z]{12}(?=(?:\.\d{1,3}){4}\.dnsbl\.httpbl\.org)", re.I)


def _loggable(value: object) -> str:
    """A name or an error for the log, without an API key."""
    return _KEY_IN_NAME.sub("***", str(value))


def reverse_is_private(qname: dns.name.Name) -> bool:
    """True for a PTR name of a private or local address (10.in-addr.arpa, 168.192.in-addr.arpa, fd..ip6.arpa ...)."""
    try:
        addr = ipaddress.ip_address(dns.reversename.to_address(qname))
    except Exception:
        text = qname.to_text().lower()
        # a partial reverse zone (e.g. "168.192.in-addr.arpa.") is private when its prefix is
        return text.endswith(("10.in-addr.arpa.", "168.192.in-addr.arpa.", "127.in-addr.arpa.", "254.169.in-addr.arpa.",
                              "d.f.ip6.arpa.", "c.f.ip6.arpa.", "8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.",
                              "b.e.f.ip6.arpa.")) or any(text.endswith(f"{n}.172.in-addr.arpa.") for n in range(16, 32))
    return any(addr in net for net in _PRIVATE_NETS)



def is_local_name(qname: dns.name.Name) -> bool:
    """Names that only this network can answer: single labels, stack and local suffixes, private reverse lookups."""
    text = qname.to_text().lower()
    if len(qname.labels) <= 2:  # "sf-redis." is ('sf-redis', '')
        return True
    if text.endswith(LOCAL_SUFFIXES):
        return True
    if text.endswith((".in-addr.arpa.", ".ip6.arpa.")):
        return reverse_is_private(qname)
    return False


# ------------------------------------------------------------------------------------------------- upstreams

def parse_upstream(spec: str | None) -> tuple[str, str, str | None, int] | None:
    """The DNS server setting as (kind, address, tls-name, port), or None when empty.

    Accepted: ``1.1.1.1`` (DNS over TLS, certificate checked against the address), ``tls://1.1.1.1#cloudflare-dns.com``
    (DNS over TLS with a name to check), ``https://cloudflare-dns.com/dns-query`` (DNS over HTTPS).
    """
    spec = str(spec or "").strip()
    if not spec:
        return None
    if spec.startswith("https://"):
        return ("doh", spec, None, 443)
    if spec.startswith("tls://"):
        spec = spec[len("tls://"):]
    tls_name = None
    if "#" in spec:
        spec, tls_name = spec.split("#", 1)
    port = 853
    if spec.count(":") == 1 and not spec.startswith("["):
        spec, p = spec.rsplit(":", 1)
        port = int(p)
    spec = spec.strip("[]")
    ipaddress.ip_address(spec)  # raises for a name: the server must be given by address
    return ("dot", spec, tls_name or None, port)


class DoTUpstream:
    """DNS over TLS with a small pool of kept-open connections (a TLS handshake per lookup would be slow).

    Public resolvers close an idle connection after some seconds (Cloudflare after about 10), so a connection that
    has been idle longer than ``max_idle`` is closed instead of reused, and when a reused connection turns out to be
    closed the lookup is asked again on a new connection, never on another kept-open one (rc.66: after a quiet minute
    every pooled connection was dead, the retry took a second dead one, and the lookup failed).
    """

    def __init__(self, address: str, tls_name: str | None, port: int = 853, timeout: float = 5.0, pool: int = 32,
                 max_idle: float = 8.0):
        self.address, self.tls_name, self.port, self.timeout = address, tls_name, port, timeout
        self._ctx = ssl.create_default_context()
        if not tls_name:
            self._ctx.check_hostname = False  # the certificate chain is still verified; the address is what we dial
        self._idle: list[tuple[ssl.SSLSocket, float]] = []  # (connection, when it was last used)
        self._lock = threading.Lock()
        self._pool = pool
        self.max_idle = max_idle

    def describe(self) -> str:
        return f"{self.address} over DNS over TLS"

    def _connect(self) -> ssl.SSLSocket:
        raw = socket.create_connection((self.address, self.port), self.timeout)
        return self._ctx.wrap_socket(raw, server_hostname=self.tls_name or self.address)

    @staticmethod
    def _close(sock) -> None:
        try:
            sock.close()
        except Exception:
            pass

    def _take_idle(self):
        """A kept-open connection that is still young enough to reuse, or None. Older ones are closed."""
        stale = []
        sock = None
        now = time.monotonic()
        with self._lock:
            while self._idle:
                candidate, used = self._idle.pop()
                if now - used <= self.max_idle:
                    sock = candidate
                    break
                stale.append(candidate)
        for old in stale:
            self._close(old)
        return sock

    def _drop_idle(self) -> None:
        with self._lock:
            idle, self._idle = self._idle, []
        for old, _ in idle:
            self._close(old)

    def _exchange(self, sock, q: dns.message.Message) -> dns.message.Message:
        sock.settimeout(self.timeout)
        dns.query.send_tcp(sock, q, expiration=time.time() + self.timeout)
        resp, _ = dns.query.receive_tcp(sock, expiration=time.time() + self.timeout)
        return resp

    def query(self, q: dns.message.Message) -> dns.message.Message:
        sock = self._take_idle()
        if sock is not None:
            try:
                resp = self._exchange(sock, q)
            except Exception:
                # the server closed it; the others were opened at about the same time, so drop them too
                self._close(sock)
                self._drop_idle()
                sock = None
            else:
                self._give_back(sock)
                return resp
        sock = self._connect()
        try:
            resp = self._exchange(sock, q)
        except Exception:
            self._close(sock)
            raise
        self._give_back(sock)
        return resp

    def _give_back(self, sock) -> None:
        with self._lock:
            if len(self._idle) < self._pool:
                self._idle.append((sock, time.monotonic()))
                return
        self._close(sock)


class DoHUpstream:
    """DNS over HTTPS with one kept-alive HTTP client."""

    def __init__(self, url: str, timeout: float = 5.0, client=None):
        import httpx
        self.url, self.timeout = url, timeout
        self._client = client or httpx.Client(timeout=timeout, http2=False)

    def describe(self) -> str:
        return f"{urlsplit(self.url).hostname} over DNS over HTTPS"

    def query(self, q: dns.message.Message) -> dns.message.Message:
        # RFC 8484 POST, done here: dnspython 2.9 needs the separate httpx2 package for DNS over HTTPS (not in the lock),
        # and without it fell through to HTTP/3 and failed every lookup on the first test deployment
        q.id = 0  # RFC 8484: 0 for cache friendliness
        resp = self._client.post(self.url, content=q.to_wire(), timeout=self.timeout,
                                 headers={"content-type": "application/dns-message", "accept": "application/dns-message"})
        if resp.status_code != 200:
            raise dns.exception.DNSException(f"DNS over HTTPS server answered HTTP {resp.status_code}")
        answer = dns.message.from_wire(resp.content)
        if not q.is_response(answer):
            raise dns.exception.DNSException("DNS over HTTPS answer does not match the question")
        return answer


def make_upstream(spec: str | None, timeout: float = 5.0):
    parsed = parse_upstream(spec)
    if parsed is None:
        return None
    kind, address, tls_name, port = parsed
    return DoHUpstream(address, timeout) if kind == "doh" else DoTUpstream(address, tls_name, port, timeout)


def check_upstream(spec: str, timeout: float = 8.0) -> str | None:
    """None when the DNS server setting answers (encrypted); otherwise why not."""
    try:
        make_upstream(spec, timeout).query(dns.message.make_query(".", dns.rdatatype.NS))
        return None
    except Exception as e:
        return f"{type(e).__name__}: {e}"


def public_addresses(upstream, name: str) -> list[str] | None:
    """The IPv4 and IPv6 addresses the public DNS gives for ``name``: [] when it has none, None when it could not be
    asked (no proof either way)."""
    out: list[str] = []
    for rdtype in ADDRESS_TYPES:
        try:
            resp = upstream.query(dns.message.make_query(name, rdtype))
        except Exception:
            return None
        if resp.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            return None
        out.extend(rd.to_text() for rrset in resp.answer if rrset.rdtype == rdtype for rd in rrset)
    return out


class LocalUpstream:
    """This network's own DNS: the servers in sf-dns's own /etc/resolv.conf (podman's or Docker's, then the gateway)."""

    def __init__(self, servers: list[str] | None = None, timeout: float = 2.0):
        self.servers = servers if servers is not None else self._from_resolv_conf()
        self.timeout = timeout

    @staticmethod
    def _from_resolv_conf(path: str = "/etc/resolv.conf") -> list[str]:
        out = []
        try:
            for line in open(path):
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    out.append(parts[1])
        except OSError:
            pass
        return out or ["127.0.0.11"]

    def query(self, q: dns.message.Message) -> dns.message.Message:
        """The first answer that has records; else the first answer at all. A container on two networks gets one
        server per network, and each may know only its own network's names."""
        last: Exception | None = None
        first = None
        for server in self.servers:
            try:
                resp, _ = dns.query.udp_with_fallback(q, server, timeout=self.timeout)
            except Exception as e:  # try the next server
                last = e
                continue
            if resp.rcode() == dns.rcode.NOERROR and resp.answer:
                return resp
            first = first or resp
        if first is not None:
            return first
        raise last or dns.exception.Timeout()


# ------------------------------------------------------------------------------------------------- policy

def _has_answer(resp: dns.message.Message | None, qtype: int) -> bool:
    if resp is None or resp.rcode() != dns.rcode.NOERROR:
        return False
    return any(rr.rdtype == qtype or rr.rdtype == dns.rdatatype.CNAME for rr in resp.answer)


def _is_block_answer(resp: dns.message.Message) -> bool:
    """True when every address in the answer is 0.0.0.0 or ::, which is how a filtering DNS server says "blocked"."""
    found = [rd.address for rrset in resp.answer if rrset.rdtype in ADDRESS_TYPES for rd in rrset]
    return bool(found) and all(ipaddress.ip_address(address).is_unspecified for address in found)


class Resolver:
    """Answers one query by the sf-dns policy, with a small cache."""

    MAX_TTL = 300
    NEG_TTL = 60
    CACHE_SIZE = 20000

    def __init__(self, upstream=None, local: LocalUpstream | None = None):
        self.upstream = upstream
        self.local = local or LocalUpstream()
        self._cache: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self.stats = {"local": 0, "public": 0, "fallback": 0, "servfail": 0, "refused": 0, "cached": 0,
                      "blocked": 0}
        # what the health name reports: "none" (no DNS server set), "ok", "untested" or "failing: <why>"
        self.upstream_status = "none" if upstream is None else "untested"

    def set_upstream(self, upstream) -> None:
        with self._lock:
            self.upstream = upstream
            self._cache.clear()
            self.upstream_status = "none" if upstream is None else "untested"

    def probe_upstream(self) -> str:
        """Ask the DNS server in Settings for the root name servers; record and return the result for the health name."""
        upstream = self.upstream
        if upstream is None:
            status = "none"
        else:
            try:
                upstream.query(dns.message.make_query(".", dns.rdatatype.NS))
                status = "ok"
            except Exception as e:
                status = f"failing: {type(e).__name__}: {e}"[:200]
        self.upstream_status = status
        return status

    # cache ------------------------------------------------------------------------------------------------
    def _cache_get(self, key):
        with self._lock:
            item = self._cache.get(key)
            if item and item[0] <= time.monotonic():
                del self._cache[key]
                item = None
            if item:
                self._cache.move_to_end(key)
        return dns.message.from_wire(item[1]) if item else None

    def _cache_put(self, key, resp: dns.message.Message) -> None:
        if resp.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            return
        ttls = [rr.ttl for rr in resp.answer] if resp.answer else []
        ttl = min(min(ttls), self.MAX_TTL) if ttls else self.NEG_TTL
        wire = resp.to_wire()  # packed: a parsed answer takes about four times the memory
        with self._lock:
            self._cache[key] = (time.monotonic() + max(ttl, 1), wire)
            while len(self._cache) > self.CACHE_SIZE:
                self._cache.popitem(last=False)

    def _ask(self, where, qname, qtype, label: str):
        key = (label, qname, qtype)
        cached = self._cache_get(key)
        if cached is not None:
            self.stats["cached"] += 1
            return cached
        q = dns.message.make_query(qname, qtype)
        resp = where.query(q)
        self._cache_put(key, resp)
        return resp

    # policy -----------------------------------------------------------------------------------------------
    def _public_has_no_address(self, qname) -> bool:
        """True when the public DNS has no A and no AAAA for this name (an empty name, or one with other records)."""
        for t in ADDRESS_TYPES:
            resp = self._ask(self.upstream, qname, t, "public")
            if _has_answer(resp, t):
                return False
        return True

    def answer(self, request: dns.message.Message) -> dns.message.Message:
        """The response to ``request`` (one question)."""
        if not request.question:
            return self._reply(request, None, dns.rcode.FORMERR)
        question = request.question[0]
        qname, qtype = question.name, question.rdtype

        if qname == HEALTH_NAME:
            reply = self._reply(request, None, dns.rcode.NOERROR)
            if qtype == dns.rdatatype.TXT:  # the dashboard's health check: can sf-dns reach the DNS server in Settings?
                text = self.upstream_status.replace("\\", "/").replace('"', "'")
                reply.answer.append(dns.rrset.from_text_list(HEALTH_NAME, 0, "IN", "TXT", [f'"upstream={text}"']))
            return reply

        upstream = self.upstream
        try:
            if upstream is None or is_local_name(qname):
                self.stats["local"] += 1
                return self._reply(request, self._ask(self.local, qname, qtype, "local"))

            public = self._ask(upstream, qname, qtype, "public")
            nxdomain = public.rcode() == dns.rcode.NXDOMAIN
            nodata = public.rcode() == dns.rcode.NOERROR and not _has_answer(public, qtype)
            fall_back = nxdomain or (nodata and qtype in ADDRESS_TYPES and self._public_has_no_address(qname))
            if fall_back:
                try:
                    local = self._ask(self.local, qname, qtype, "local")
                except Exception:
                    local = None
                if _has_answer(local, qtype) and _is_block_answer(local):
                    # not an address: this network's DNS filters names, and the internet says that this one has none
                    self.stats["blocked"] += 1
                    log.info("sf-dns: %s is on the block list of this network's DNS; the internet does not know an address"
                             " for it", _loggable(qname))
                elif _has_answer(local, qtype):
                    self.stats["fallback"] += 1
                    return self._reply(request, local)
            self.stats["public"] += 1
            if public.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                self.stats["refused"] += 1      # the DNS server in Settings answered, with an error (SERVFAIL, REFUSED)
            return self._reply(request, public)
        except Exception as e:
            # no silent fallback to this network's DNS: its answer for a public name may be a rewritten one
            log.warning("sf-dns: %s %s failed: %s", _loggable(qname), dns.rdatatype.to_text(qtype), _loggable(e))
            self.stats["servfail"] += 1
            return self._reply(request, None, dns.rcode.SERVFAIL)

    @staticmethod
    def _reply(request: dns.message.Message, source: dns.message.Message | None, rcode: int | None = None):
        reply = dns.message.make_response(request)
        reply.flags |= dns.flags.RA
        if source is not None:
            reply.set_rcode(source.rcode())
            reply.answer = list(source.answer)
            reply.authority = list(source.authority)
        else:
            reply.set_rcode(rcode if rcode is not None else dns.rcode.SERVFAIL)
        return reply
