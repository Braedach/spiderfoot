"""rc.64: fixes found on the rc.63 verification scans."""
import socket
import threading

import pytest


@pytest.fixture
def listener(monkeypatch):
    """A local TCP listener reachable only through a patched socket.getaddrinfo, the way a scan's DNS server is."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    accepted = []

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            accepted.append(c)

    threading.Thread(target=serve, daemon=True).start()
    real = socket.getaddrinfo

    def patched(host, *a, **k):
        if host == "only-the-scan-resolver-knows.example":
            return real("127.0.0.1", *a, **k)
        return real(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", patched)
    yield port, accepted
    srv.close()
    for c in accepted:
        c.close()


def test_ssl_socket_resolves_through_the_scan_resolver(listener):
    from spiderfoot.sflib.network import safeSSLSocket
    port, accepted = listener
    with pytest.raises(Exception):  # the listener speaks no TLS; reaching it is what counts
        safeSSLSocket("only-the-scan-resolver-knows.example", port, 2)
    assert accepted  # rc.63: socket.connect((name, port)) skipped the patched resolver and failed to resolve


def test_http_service_sockets_resolve_through_the_scan_resolver(listener):
    from spiderfoot.services.http_service import HttpService
    port, accepted = listener
    svc = HttpService.__new__(HttpService)
    svc.safe_socket("only-the-scan-resolver-knows.example", port, 2).close()
    with pytest.raises(Exception):
        svc.safe_ssl_socket("only-the-scan-resolver-knows.example", port, 2)
    assert len(accepted) == 2


# ---------------------------------------------------------------- the user's own services stay on the local DNS

def test_service_hosts_are_found_in_settings_and_module_options():
    from spiderfoot.sflib.dns_override import service_hosts
    cfg = {"_searxng_url": "https://searxng.home.example/", "_dnsserver": "1.1.1.1",
           "__modules__": {"sfp_document_analyzer": {"opts": {"tika_url": "http://tika.lan.example:9998"}},
                           "sfp_pgp": {"opts": {"keyserver_fetch1": "https://keys.openpgp.org/"}}},
           "llm": {"api_base": "http://ollama.home.example:11434"}}
    assert service_hosts(cfg) == {"searxng.home.example", "tika.lan.example", "ollama.home.example"}


def test_a_registered_service_host_uses_the_system_resolver(monkeypatch):
    from spiderfoot.sflib import dns_override
    monkeypatch.setattr(dns_override, "_SERVICE_HOSTS", set())
    assert not dns_override.is_internal_name("searxng.home.example")
    dns_override.register_service_hosts({"_searxng_url": "https://SearXNG.home.example/"})
    assert dns_override.is_internal_name("searxng.home.example")
    assert not dns_override.is_internal_name("www.home.example")  # only the configured host, not its domain
