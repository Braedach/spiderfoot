"""A redirect must not take a scan out of its scope (docs/design/scope-guard.md)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock

import pytest

from modules.sfp_edge_gateway_probe import sfp_edge_gateway_probe
from modules.sfp_httpx import sfp_httpx
from modules.sfp_nuclei import SAME_HOST_MARK, sfp_nuclei
from modules.sfp_tool_gobuster import sfp_tool_gobuster
from modules.sfp_tool_katana import sfp_tool_katana
from modules.sfp_tool_sqlmap import sfp_tool_sqlmap
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
from spiderfoot.services.http_service import HttpService
from spiderfoot.sflib import network


class Site(BaseHTTPRequestHandler):
    """Reached as 127.0.0.1 (in scope) and as localhost (out of scope)."""

    asked: list = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "").split(":")[0]
        self.asked.append((host, self.path))
        port = self.server.server_address[1]
        moves = {"/away": f"http://localhost:{port}/landing", "/here": "/page",
                 "/twice": "/away", "/form?id=1": "/login"}
        where = moves.get(self.path) if host == "127.0.0.1" else None
        self.send_response(302 if where else 200)
        if where:
            self.send_header("Location", where)
        body = b"moved" if where else b"page"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = do_POST = do_GET


@pytest.fixture
def site():
    Site.asked = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def in_scope(url):
    return "//localhost" not in url


def guard(module, mode="enforce"):
    """Give a module a scan whose scope is everything but localhost."""
    policy = MagicMock()
    policy.mode = mode
    policy.egress.side_effect = lambda name, url, vendors: MagicMock(allowed=in_scope(url))
    target = MagicMock()
    target.scopePolicy = policy
    module.getTarget = lambda: target
    return module


def hosts():
    return {host for host, _ in Site.asked}


@pytest.mark.parametrize("how", ["get", "post"])
def test_a_redirect_that_leaves_is_returned_not_followed(site, how):
    extra = {"postData": "a=1"} if how == "post" else {}
    with network.redirects_checked(in_scope) as redirects:
        res = network.fetchUrl(f"{site}/twice", **extra)
    assert res["code"] == "302" and res["content"] == "moved"
    assert redirects.refused.endswith("/landing")
    assert hosts() == {"127.0.0.1"}


def test_redirects_in_scope_and_unguarded_fetches_are_unchanged(site):
    with network.redirects_checked(in_scope) as redirects:
        assert network.fetchUrl(f"{site}/here")["realurl"] == f"{site}/page"
    assert redirects.refused is None
    assert network.fetchUrl(f"{site}/away")["code"] == "200"
    assert "localhost" in hosts()


def test_a_head_request_that_does_not_follow_refuses_nothing(site):
    with network.redirects_checked(in_scope) as redirects:
        assert network.fetchUrl(f"{site}/away", headOnly=True)["code"] == "302"
    assert redirects.refused is None


def test_downloads_and_the_http_service_obey_too(site):
    with network.redirects_checked(in_scope):
        assert network.fetchBytes(f"{site}/away") is None
        assert HttpService().fetch_url(f"{site}/away")["code"] == "302"
        assert HttpService().fetch_url(f"{site}/away", head_only=True)["code"] == "302"
    assert hosts() == {"127.0.0.1"}


class Plain(SpiderFootModernPlugin):
    def handleEvent(self, event):
        pass


def module(name="sfp_spider"):
    m = Plain()
    m.__name__ = name
    m.opts = {}
    m.sf = MagicMock()
    m.sf.fetchUrl.side_effect = lambda url, **kw: network.fetchUrl(url)
    m.sf.opts = {}
    return guard(m)


def test_fetch_url_names_where_it_did_not_go(site):
    res = module().fetch_url(f"{site}/away", visit=True)
    assert res["code"] == "302"
    assert res["realurl"] == res["redirect_refused"] and res["realurl"].endswith("/landing")
    assert hosts() == {"127.0.0.1"}


def test_followed_url(site):
    m = module()
    assert m.followed_url(f"{site}/here") == (f"{site}/page", None)
    url, refused = m.followed_url(f"{site}/away")
    assert url == f"{site}/away" and refused.endswith("/landing")
    # a redirect that drops the parameters: the address with them is the one to test
    assert m.followed_url(f"{site}/form?id=1") == (f"{site}/form?id=1", None)
    assert hosts() == {"127.0.0.1"}


@pytest.mark.parametrize("name,mode", [("sfp_spider", "log"), ("sfp_some_search", "enforce")])
def test_others_are_not_held_back(site, name, mode):
    m = guard(module(name), mode)
    assert m.fetch_url(f"{site}/away", visit=True)["code"] == "200"
    assert not m.scope_enforced()


def tool(cls, mode="enforce"):
    m = cls()
    m.__name__ = cls.__name__
    m.opts = dict(cls.opts)
    return guard(m, mode)


@pytest.mark.parametrize("mode,flag", [("enforce", True), ("off", False)])
def test_tools_are_told_not_to_follow(mode, flag):
    assert ("--ignore-redirects" in tool(sfp_tool_sqlmap, mode)._command("sqlmap", "http://a/?b=1", "/o")) is flag
    assert tool(sfp_tool_gobuster, mode)._follows() is not flag
    web = tool(sfp_httpx, mode)
    cmd = web._build_cmd("httpx", "in", "out")
    assert ("-follow-host-redirects" in cmd) is flag and ("-follow-redirects" in cmd) is not flag


def test_nuclei_gets_no_redirects_for_templates_not_rewritten(tmp_path):
    m = tool(sfp_nuclei)
    m.opts["templates_dir"] = str(tmp_path)
    assert "-dr" in m._build_cmd("targets")
    (tmp_path / SAME_HOST_MARK).touch()
    assert "-dr" not in m._build_cmd("targets")
    m.opts["custom_templates_dir"] = str(tmp_path)
    assert "-dr" in m._build_cmd("targets")


def test_katana_crawls_an_in_scope_redirect_once():
    m = tool(sfp_tool_katana)
    m._moved = set()
    moved: list = []
    for location in ("/b", "/b", "http://localhost/x"):
        m._note_moved({"response": {"status_code": 301, "headers": {"Location": location}}}, "http://a.example/a", moved)
    assert moved == ["http://a.example/b"]


def test_httpx_probes_an_in_scope_redirect_to_another_host():
    m = tool(sfp_httpx)
    m.results = {}
    moved: dict = {}
    for location in ("/same-host", "http://localhost/x", "https://www.a.example/"):
        line = json.dumps({"url": "http://a.example", "input": "a.example", "status_code": 301, "location": location})
        m._note_moved(line, {"a.example": "event"}, moved)
    assert moved == {"https://www.a.example/": "event"}


def test_gobuster_leaves_only_a_token_out_of_what_one_answer_looks_like():
    token = [{"path": f"/p{i}", "status": 307, "size": 5, "redirect": f"/login?token=abc{i}def456"} for i in range(5)]
    assert sfp_tool_gobuster._drop_uniform_responses(token, 5, True) == ([], 5)
    assert sfp_tool_gobuster._drop_uniform_responses(token, 5)[1] == 0     # guard off: as before
    for query in ("page={i}", "next=%2Fp{i}", "id=12345{i}"):
        own = [{"path": f"/p{i}", "status": 302, "size": 5, "redirect": "/index.php?" + query.format(i=i)} for i in range(5)]
        assert sfp_tool_gobuster._drop_uniform_responses(own, 5, True)[1] == 0


@pytest.mark.parametrize("location,moved", [
    ("https://a.example/{probe}", "https://a.example/"),
    ("https://a.example/login?next=/{probe}", "http://a.example/"),
    ("https://a.example/login#/{probe}", "http://a.example/"),
])
def test_gobuster_moves_only_with_a_folder_that_moved(location, moved):
    m = tool(sfp_tool_gobuster)
    m.fetch_url = lambda url, **kw: ({"redirect_refused": location.format(probe=url.rsplit("/", 1)[1])}
                                     if url.startswith("http://") else {})
    assert m._moved_to("http://a.example/") == moved


SIGNED = {"_request_headers": ["Cookie: s=1"]}


def answers(module, moves):
    """Make fetch_url answer from a table, and note which addresses got the sign-in."""
    asked = []

    def fetch(url, **kw):
        asked.append((url, bool(kw.get("headers"))))
        return {"redirect_refused": moves[url]} if url in moves else {}
    module.fetch_url = fetch
    module.opts = dict(SIGNED)
    return asked


def test_followed_url_signs_in_on_its_own_server_only():
    m = module()
    asked = answers(m, {"http://a.example/x": "https://a.example/x"})
    assert m.followed_url("http://a.example/x") == ("https://a.example/x", None)
    assert asked == [("http://a.example/x", True), ("https://a.example/x", True)]
    asked = answers(m, {"https://a.example/x": "https://www.a.example/x"})
    assert m.followed_url("https://a.example/x") == ("https://a.example/x", None)
    assert asked == [("https://a.example/x", True), ("https://www.a.example/x", False)]
    asked = answers(m, {"https://a.example/x": "http://a.example/x"})
    m.followed_url("https://a.example/x")
    assert asked[-1] == ("http://a.example/x", False)


def test_followed_url_reads_an_encoded_query_as_the_same():
    m = module()
    answers(m, {"http://a.example/s?q=a b": "https://a.example/s?q=a%20b"})
    assert m.followed_url("http://a.example/s?q=a b") == ("https://a.example/s?q=a%20b", None)


def test_edge_probe_nuclei_gets_no_redirects_for_templates_not_rewritten(tmp_path):
    m = tool(sfp_edge_gateway_probe)
    m.opts["templates_dir"] = str(tmp_path)
    assert "-dr" in m.nuclei_cmd("http://a.example", "x")
    (tmp_path / SAME_HOST_MARK).touch()
    assert "-dr" not in m.nuclei_cmd("http://a.example", "x")
