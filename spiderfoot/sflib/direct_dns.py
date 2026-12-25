"""Ask a DNS zone's own name servers, for a service that does not answer the public resolvers.

SURBL gives no answer to large public DNS services such as Cloudflare's, so a lookup through the scan's DNS server never
arrives. This sends the lookups for one zone, and only those, to the servers of that zone. Finding those servers starts
with the scan's own resolver, like every other lookup.

The question travels as plain DNS (port 53), because name servers offer nothing else. A gateway may answer it in their place
(``provider_dns.plain_dns_intercepted``), so only an answer marked as the zone's own (the AA flag) counts.
"""
from __future__ import annotations


import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype

from spiderfoot.sflib.dns_override import is_private_address, scan_resolver

TRIES = 3                   # servers asked about one name
MAX_SERVERS = 8


class NotAnswered(Exception):
    """The zone's servers gave no answer of their own, which says nothing about the name."""


class DirectZone:
    """The lookups for one zone. ``parent`` is the zone above it, whose servers name those of ``zone``."""

    def __init__(self, zone: str, parent: str, timeout: float = 4.0) -> None:
        self.zone, self.parent = dns.name.from_text(zone), dns.name.from_text(parent)
        self.timeout = timeout
        self._servers: list[str] = []

    @staticmethod
    def _send(query: dns.message.Message, server: str, timeout: float) -> dns.message.Message:
        return dns.query.udp_with_fallback(query, server, timeout=timeout)[0]

    def _ask(self, name: dns.name.Name, rdtype: str, server: str) -> dns.message.Message:
        query = dns.message.make_query(name, rdtype)
        query.flags &= ~dns.flags.RD            # its own knowledge only: do not look elsewhere
        return self._send(query, server, self.timeout)

    @staticmethod
    def _addresses(names: list[str]) -> list[str]:
        """The public addresses of name servers. A private one is this network's, not the zone's: it is never asked."""
        found: list[str] = []
        for name in names:
            try:
                found += [str(a) for a in scan_resolver(timeout=5.0).resolve(name, "A")]
            except dns.exception.DNSException:
                continue
            if len(found) >= MAX_SERVERS:
                break
        return [a for a in dict.fromkeys(found) if not is_private_address(a)][:MAX_SERVERS]

    def servers(self) -> list[str]:
        """The addresses of the zone's name servers, looked up once."""
        if self._servers:
            return self._servers
        try:
            above = self._addresses([str(ns.target) for ns in scan_resolver(timeout=5.0).resolve(self.parent, "NS")])
        except dns.exception.DNSException as e:
            raise NotAnswered(f"the name servers of {self.parent} were not found ({type(e).__name__})") from e
        for server in above[:TRIES]:
            try:
                reply = self._ask(self.zone, "NS", server)
            except (dns.exception.DNSException, OSError):
                continue
            names = [str(ns.target) for part in (reply.answer, reply.authority) for rrset in part
                     if rrset.name == self.zone and rrset.rdtype == dns.rdatatype.NS for ns in rrset]
            self._servers = self._addresses(names)
            if self._servers:
                return self._servers
        raise NotAnswered(f"the name servers of {self.zone} were not found")

    def lookup(self, name: str) -> list[str]:
        """The addresses the zone holds for ``name``, [] when it does not list it. Raises NotAnswered otherwise."""
        qname = dns.name.from_text(name)
        if not qname.is_subdomain(self.zone):
            raise ValueError(f"{name} is not in {self.zone}")
        why = "no answer"
        for server in list(self.servers())[:TRIES]:
            try:
                reply = self._ask(qname, "A", server)
            except (dns.exception.DNSException, OSError) as e:
                why = "no answer" if isinstance(e, dns.exception.Timeout) else type(e).__name__
                self._last(server)
                continue
            if reply.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                why = dns.rcode.to_text(reply.rcode())
            elif not reply.flags & dns.flags.AA:
                why = "the answer did not come from its own servers"
            else:
                return [rd.to_text() for rrset in reply.answer if rrset.rdtype == dns.rdatatype.A for rd in rrset]
            self._last(server)
        raise NotAnswered(why)

    def _last(self, server: str) -> None:
        """Ask the others first from now on."""
        self._servers = [s for s in self._servers if s != server] + [server]
