"""A module's request headers reach the server on the legacy fetch path (the one the Test key button uses)."""
from __future__ import annotations

import http.server
import threading

import pytest

from spiderfoot import SpiderFoot
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin


class _Echo(http.server.BaseHTTPRequestHandler):
    seen: dict = {}

    def do_GET(self):  # noqa: N802
        type(self).seen = {"auth": self.headers.get("Authorization"), "key": self.headers.get("X-Api-Key")}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


@pytest.fixture
def echo_server():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def _plugin():
    cfg = {"_useragent": "SpiderFoot", "_fetchtimeout": 5, "__logging": False}
    plugin = SpiderFootModernPlugin()
    plugin.__name__ = "sfp_test_headers"
    plugin.setup(SpiderFoot(cfg), dict(cfg))
    assert plugin.http is None  # no HTTP service: this is the legacy path
    return plugin


def test_headers_are_sent_without_an_http_service(echo_server):
    res = _plugin().fetch_url(
        f"http://127.0.0.1:{echo_server.server_port}/x",
        headers={"Authorization": "Bearer KEY123", "X-Api-Key": "abc"},
        timeout=5, use_cache=False,
    )
    assert (res or {}).get("code") == "200"
    assert _Echo.seen == {"auth": "Bearer KEY123", "key": "abc"}


def test_no_headers_still_works(echo_server):
    res = _plugin().fetch_url(f"http://127.0.0.1:{echo_server.server_port}/x", timeout=5, use_cache=False)
    assert (res or {}).get("code") == "200"
    assert _Echo.seen == {"auth": None, "key": None}
