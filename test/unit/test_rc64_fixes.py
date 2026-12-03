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
