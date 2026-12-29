"""sf-dns network server: plain DNS on the stack network (UDP and TCP), answered by the Resolver policy.

The stack runs this file directly (``python3 /home/spiderfoot/spiderfoot/dns_service/server.py``, ``--check`` for the
healthcheck), not ``python3 -m spiderfoot.dns_service``: importing the spiderfoot package loads every service and does
not fit the container's 128 MB (found on the first test deployment).
"""
from __future__ import annotations

import asyncio
import logging
import ipaddress
import os
import signal
import socket
import sys
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import dns.flags
import dns.message
import dns.rcode

if __package__:
    from .resolver import Resolver, make_upstream
else:  # run as a script (the stack does this): only this folder is loaded, not the whole spiderfoot package
    from resolver import Resolver, make_upstream  # type: ignore[no-redef]

log = logging.getLogger("spiderfoot.dns_service")

# Two scans run at a time, each with up to 32 guessed names in the air (sflib/name_lookup.py) besides its modules' own
# lookups. With fewer workers than that, queries wait here until the scan has given up on them.
WORKERS = 96
REFRESH_SECONDS = 60
STATS_SECONDS = 600
# The default of the DNS server setting (NetworkConfig.dns_server); this container does not load the spiderfoot package
DEFAULT_UPSTREAM = "94.140.14.140#unfiltered.adguard-dns.com"


def configured_upstream() -> str:
    """The DNS server setting: SF_DNS_UPSTREAM if set, else Settings (_dnsserver) from the database.

    Only a changed setting is stored, so no row means the default; a row that is empty means no DNS server."""
    env = os.environ.get("SF_DNS_UPSTREAM", "").strip()
    if env:
        return env
    dsn = os.environ.get("SF_POSTGRES_DSN", "")
    if not dsn:
        return ""
    import psycopg2
    with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cur:
        cur.execute("SELECT val FROM tbl_config WHERE scope = 'GLOBAL' AND opt = '_dnsserver'")
        row = cur.fetchone()
    return str(row[0] or "").strip() if row else DEFAULT_UPSTREAM


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _encode(reply: dns.message.Message, request: dns.message.Message, limit: int | None) -> bytes:
    """Wire form; over UDP an answer larger than the client accepts is sent truncated (TC), and it retries on TCP."""
    wire = reply.to_wire()
    if limit is not None and len(wire) > limit:
        small = dns.message.make_response(request)
        small.flags |= dns.flags.TC | dns.flags.RA
        small.set_rcode(reply.rcode())
        wire = small.to_wire()
    return wire


class DnsServer:
    def __init__(self, resolver: Resolver, workers: int = WORKERS):
        self.resolver = resolver
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="sf-dns")

    def handle(self, data: bytes, udp: bool) -> bytes | None:
        try:
            request = dns.message.from_wire(data)
        except Exception:
            return None
        reply = self.resolver.answer(request)
        limit = None
        if udp:
            limit = max(512, request.payload) if request.edns >= 0 else 512
        return _encode(reply, request, limit)

    # UDP -------------------------------------------------------------------------------------------------
    class _Udp(asyncio.DatagramProtocol):
        def __init__(self, server: "DnsServer"):
            self.server = server

        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            loop = asyncio.get_running_loop()
            fut = loop.run_in_executor(self.server.pool, self.server.handle, data, True)
            fut.add_done_callback(lambda f: (f.result() and self.transport.sendto(f.result(), addr)) if not f.exception() else None)

    # TCP -------------------------------------------------------------------------------------------------
    async def _tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        loop = asyncio.get_running_loop()
        try:
            while True:
                head = await asyncio.wait_for(reader.readexactly(2), timeout=30)
                data = await reader.readexactly(struct.unpack("!H", head)[0])
                out = await loop.run_in_executor(self.pool, self.handle, data, False)
                if out:
                    writer.write(struct.pack("!H", len(out)) + out)
                    await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    async def serve(self, host: str, port: int) -> None:
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(lambda: DnsServer._Udp(self), local_addr=(host, port))
        tcp = await asyncio.start_server(self._tcp, host, port)
        log.info("sf-dns listening on %s:%s (UDP and TCP)", host, port)
        async with tcp:
            await tcp.serve_forever()


def _refresher(resolver: Resolver, stop: threading.Event) -> None:
    current = None
    last_stats = time.monotonic()
    while not stop.is_set():
        try:
            spec = configured_upstream()
            if spec != current:
                resolver.set_upstream(make_upstream(spec) if spec else None)
                current = spec
                log.info("sf-dns: %s", f"public DNS first: {resolver.upstream.describe()}; names the internet does not "
                         "know by this network's DNS" if resolver.upstream else "no DNS server set: everything is "
                         "resolved by this network's DNS")
        except Exception as e:  # keep the last good setting
            log.warning("sf-dns: could not read the DNS server setting (%s); keeping the current one", e)
        before = resolver.upstream_status
        after = resolver.probe_upstream()
        if after != before and after.startswith("failing"):
            log.warning("sf-dns: the DNS server in Settings does not answer (%s): public lookups fail until it does", after)
        elif after != before and after == "ok" and before.startswith("failing"):
            log.info("sf-dns: the DNS server in Settings answers again")
        if time.monotonic() - last_stats > STATS_SECONDS:
            log.info("sf-dns answers so far: %s", resolver.stats)
            last_stats = time.monotonic()
        stop.wait(REFRESH_SECONDS)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # as PID 1 a process gets no default SIGTERM handling: without this every stop waits for the kill timeout
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    listen = os.environ.get("SF_DNS_LISTEN", "0.0.0.0:53")
    host, port = listen.rsplit(":", 1)
    resolver = Resolver()
    stop = threading.Event()
    threading.Thread(target=_refresher, args=(resolver, stop), daemon=True, name="sf-dns-config").start()
    asyncio.run(DnsServer(resolver).serve(host, int(port)))


def check(address: str = "127.0.0.1", port: int = 53) -> int:
    """Healthcheck: 0 when sf-dns answers its own health name (it does not depend on the upstream being up)."""
    import dns.query
    try:
        if not _is_ip(address):
            address = socket.getaddrinfo(address, port, proto=socket.IPPROTO_UDP)[0][4][0]
        resp = dns.query.udp(dns.message.make_query("health.sf-dns.", "A"), address, port=port, timeout=3)
        return 0 if resp.rcode() == dns.rcode.NOERROR else 1
    except Exception:
        return 1


def run(argv: list[str]) -> int:
    """Serve, or with ``--check`` answer the healthcheck (exit status 0 when sf-dns answers)."""
    if "--check" in argv:
        return check(port=int(os.environ.get("SF_DNS_LISTEN", "0.0.0.0:53").rsplit(":", 1)[1]))
    main()
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))


def status(address: str, port: int = 53, timeout: float = 3.0) -> dict:
    """sf-dns's own view for the dashboard: {"answering": bool, "upstream": "none" | "ok" | "untested" | "failing: ..."}."""
    import dns.query
    import dns.rdatatype
    try:
        q = dns.message.make_query("health.sf-dns.", dns.rdatatype.TXT)
        resp = dns.query.udp(q, address, port=port, timeout=timeout)
    except Exception as e:
        return {"answering": False, "error": f"{type(e).__name__}: {e}"}
    upstream = "unknown"
    for rrset in resp.answer:
        for rd in rrset:
            text = b"".join(rd.strings).decode(errors="replace")
            if text.startswith("upstream="):
                upstream = text[len("upstream="):]
    return {"answering": resp.rcode() == dns.rcode.NOERROR, "upstream": upstream}
