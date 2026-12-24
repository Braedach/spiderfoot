"""Notifications without a database: what a form accepts, where messages may go, what is sent, and which rules match."""
from __future__ import annotations

import hashlib
import hmac
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from spiderfoot.notifications import destinations as d
from spiderfoot.notifications import engine

MESSAGE = d.Message(id="e1", type="scan.finished", target="example.com", title="Scan finished: <b> & co", created=1,
                    text="Target: example.com\n- High: @everyone", link="https://sf.example.com/scans/1",
                    data={"risks": {"HIGH": 1}})


@pytest.fixture()
def receiver(monkeypatch):
    """A web server on this machine that keeps what it is sent; ``receiver.reply`` is the status it answers."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            server.got.append((self.path, dict(self.headers), body))
            self.send_response(server.reply)
            for k, v in server.reply_headers.items():
                self.send_header(k, v)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.got, server.reply, server.reply_headers = [], 200, {}
    server.url = f"http://hook.example.com:{server.server_port}/in?k=secret"
    monkeypatch.setattr(d, "pick_address", lambda host, port, private: "127.0.0.1")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _send(kind, values):
    d.send(kind, *d.clean(kind, values), MESSAGE)


# ---- forms

def test_secrets_are_split_from_settings():
    settings, secrets = d.clean("webhook", {"url": "https://example.com/x", "signing_secret": "s", "private_network": True})
    assert secrets == {"url": "https://example.com/x", "signing_secret": "s"}
    assert "url" not in settings and settings["private_network"] is True


def test_a_secret_left_out_is_kept_and_an_empty_one_is_removed():
    saved = {"url": "https://example.com/x", "signing_secret": "s"}
    assert d.clean("webhook", {}, saved)[1] == saved
    assert d.clean("webhook", {"signing_secret": ""}, saved)[1] == {"url": "https://example.com/x"}


@pytest.mark.parametrize("kind,values,says", [
    ("nope", {}, "does not exist"),
    ("slack", {}, "is needed"),
    ("slack", {"url": "ftp://example.com"}, "web address"),
    ("slack", {"url": "https://user:pw@example.com/"}, "web address"),
    ("slack", {"url": "https://example.com/a\r\nX: y"}, "not valid"),
    ("slack", {"url": "https://example.com:99999/"}, "web address"),
    ("ntfy", {"topic": "a/b"}, "Topic"),
    ("webhook", {"url": "https://example.com", "header_name": "Host", "header_value": "x"}, "Extra header"),
    ("webhook", {"url": "https://example.com", "header_name": "X-Key"}, "both"),
    ("email", {"to": "a@example.com, nobody"}, "Send to"),
])
def test_a_form_that_cannot_work_is_refused(kind, values, says):
    with pytest.raises(d.Invalid, match=says):
        d.clean(kind, values)


def test_the_summary_of_a_destination_shows_no_secret():
    settings, secrets = d.clean("slack", {"url": "https://hooks.slack.com/services/T0/B0/verysecret"})
    assert d.describe("slack", settings, secrets) == "hooks.slack.com"


# ---- which addresses are allowed

def _resolves_to(monkeypatch, *addresses, attached=()):
    import ipaddress
    monkeypatch.setattr(d.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (ip, 0)) for ip in addresses])
    monkeypatch.setattr(d, "_attached_networks", lambda: [ipaddress.ip_network(n) for n in attached])


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "::1", "fe80::1", "0.0.0.0", "::ffff:127.0.0.1", "10.89.0.7"])
def test_spiderfoots_own_system_is_never_reached(monkeypatch, address):
    _resolves_to(monkeypatch, address, attached=["10.89.0.0/24"])
    with pytest.raises(d.SendError, match="own system") as e:
        d.pick_address("x.example.com", 443, private_allowed=True)
    assert e.value.permanent


def test_private_addresses_need_the_tick(monkeypatch):
    _resolves_to(monkeypatch, "192.168.1.20", attached=["10.89.0.0/24"])
    with pytest.raises(d.SendError, match="private network"):
        d.pick_address("nas.lan", 443, private_allowed=False)
    assert d.pick_address("nas.lan", 443, private_allowed=True) == "192.168.1.20"


def test_one_bad_address_among_good_ones_is_enough_to_refuse(monkeypatch):
    _resolves_to(monkeypatch, "93.184.216.34", "127.0.0.1")
    with pytest.raises(d.SendError):
        d.pick_address("x.example.com", 443, private_allowed=False)


def test_ipv4_is_preferred(monkeypatch):
    _resolves_to(monkeypatch, "2606:4700::1", "93.184.216.34")
    assert d.pick_address("x.example.com", 443, False) == "93.184.216.34"


# ---- what is sent

def test_webhook_is_signed_and_keeps_its_host_and_query(receiver):
    _send("webhook", {"url": receiver.url, "signing_secret": "key", "header_name": "X-Key", "header_value": "v"})
    path, headers, body = receiver.got[0]
    assert path == "/in?k=secret" and headers["Host"].startswith("hook.example.com:") and headers["X-Key"] == "v"
    stamp, digest = (p.split("=", 1)[1] for p in headers["X-SpiderFoot-Signature"].split(","))
    assert digest == hmac.new(b"key", stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    sent = json.loads(body)
    assert sent["event"] == "scan.finished" and sent["data"]["risks"] == {"HIGH": 1} and sent["id"] == "e1"


def test_chat_messages_cannot_carry_markup_or_mentions(receiver):
    _send("slack", {"url": receiver.url})
    _send("discord", {"url": receiver.url})
    slack, discord = (json.loads(b) for _, _, b in receiver.got)
    assert "&lt;b&gt; &amp; co" in slack["text"] and "<https://sf.example.com/scans/1|" in slack["text"]
    assert discord["allowed_mentions"] == {"parse": []}


def test_teams_and_ntfy_shapes(receiver):
    _send("teams", {"url": receiver.url})
    _send("ntfy", {"server": receiver.url.split("/in")[0], "topic": "t0pic", "token": "tk"})
    teams, ntfy = (json.loads(b) for _, _, b in receiver.got)
    assert teams["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert ntfy["topic"] == "t0pic" and ntfy["priority"] == 4 and ntfy["click"] == MESSAGE.link
    assert receiver.got[1][0] == "/" and receiver.got[1][1]["Authorization"] == "Bearer tk"


@pytest.mark.parametrize("status,permanent,wait", [(404, True, 0), (401, True, 0), (302, True, 0), (400, True, 0),
                                                   (429, False, 120), (500, False, 0), (503, False, 0)])
def test_refusals_say_whether_to_try_again_and_hold_no_secret(receiver, status, permanent, wait):
    receiver.reply, receiver.reply_headers = status, {"Retry-After": "120", "Location": "http://127.0.0.1/"}
    with pytest.raises(d.SendError) as e:
        _send("slack", {"url": receiver.url})
    assert (e.value.permanent, e.value.wait) == (permanent, wait)
    assert "secret" not in str(e.value) and "example.com" not in str(e.value)
    assert len(receiver.got) == 1           # a redirect is not followed


def test_nobody_listening_is_worth_another_try(monkeypatch):
    monkeypatch.setattr(d, "pick_address", lambda *a: "127.0.0.1")
    with pytest.raises(d.SendError, match="Could not connect") as e:
        _send("slack", {"url": "http://hook.example.com:1/"})
    assert not e.value.permanent


MAIL = {"host": "mail.example.com", "from": "sf@example.com"}


@pytest.mark.parametrize("values,says", [
    ({**MAIL, "from": "a@example.com, b@example.com"}, "From"), ({**MAIL, "port": "x"}, "Port"), ({**MAIL, "host": "a b"}, "server name"),
    ({**MAIL, "security": "none", "username": "u"}, "encrypted"), ({"host": "h"}, "From is needed")])
def test_a_mail_server_that_cannot_work_is_refused(values, says):
    with pytest.raises(d.Invalid, match=says):
        d.clean_mail_server(values)


@pytest.fixture()
def smtp():
    """A mail server on this machine without encryption or sign-in, as many on a home network are."""
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 test\r\n")
            while line := self.rfile.readline():
                verb = line[:4].upper()
                server.got.append(line.decode().strip())
                if verb == b"DATA":
                    self.wfile.write(b"354 go\r\n")
                    while (line := self.rfile.readline()) != b".\r\n":
                        server.got.append(line.decode().strip())
                    self.wfile.write(b"250 ok\r\n")
                elif verb == b"QUIT":
                    self.wfile.write(b"221 bye\r\n")
                elif verb == b"RCPT" and b"outside" in line:
                    self.wfile.write(b"554 relay access denied\r\n")
                else:
                    self.wfile.write(b"250 ok\r\n")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.got = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _mail(server, to="a@example.com, b@example.com", **values):
    settings, secrets = d.clean_mail_server({**MAIL, "host": "127.0.0.1", "port": server.server_address[1], **values})
    d.send_mail({"settings": settings, "secrets": secrets}, to, MESSAGE)


def test_mail_through_a_server_without_encryption(smtp):
    _mail(smtp, security="none")
    got = [line.lower() for line in smtp.got]           # the case of the command depends on the Python version
    assert "rcpt to:<a@example.com>" in got and "rcpt to:<b@example.com>" in got
    assert "From: sf@example.com" in smtp.got and any(line.startswith("Subject: SpiderFoot: ") for line in smtp.got)


@pytest.mark.parametrize("values,to,says", [
    ({}, "a@example.com", "does not offer STARTTLS on port .* None if"),
    ({"security": "tls"}, "a@example.com", "does not use TLS"),
    ({"security": "none"}, "a@outside.example", r"refused the recipients \(554\)")])
def test_mail_errors_say_what_to_choose(smtp, values, to, says):
    with pytest.raises(d.SendError, match=says):
        _mail(smtp, to, **values)


def test_a_server_without_sign_in_never_gets_the_password(smtp):
    settings = {"host": "127.0.0.1", "port": smtp.server_address[1], "security": "none", "from": "a@example.com", "username": "u"}
    with pytest.raises(d.SendError, match="does not offer sign-in"):
        d.send_mail({"settings": settings, "secrets": {"password": "pw"}}, "a@example.com", MESSAGE)


def test_without_a_mail_server_the_message_waits():
    with pytest.raises(d.SendError, match="No mail server is set") as e:
        d.send_mail(None, "a@example.com", MESSAGE)
    assert not e.value.permanent


def test_an_unreadable_secret_says_what_to_do():
    with pytest.raises(d.SendError, match="enter it again"):
        d.send("slack", {}, None, MESSAGE)


# ---- rules

def _rule(**kw):
    return {"enabled": True, "events": ["scan.finished"], "min_risk": "", "only_new": False, "targets": [], **kw}


def _finished(target="example.com", risks=None, new=None):
    return {"type": "scan.finished", "target": target, "data": {"risks": risks or {}, "new_risks": new or {}}}


def test_rules_by_event_and_switch():
    assert engine.matches(_rule(), _finished())
    assert not engine.matches(_rule(enabled=False), _finished())
    assert not engine.matches(_rule(events=["scan.failed"]), _finished())


@pytest.mark.parametrize("wanted,target,match", [
    ("example.com", "example.com", True), ("Example.com", "www.example.com", True), ("example.com", "notexample.com", False),
    ("Pat Example", '"Pat Example"', True), ("example.com", "example.com.evil.net", False)])
def test_rules_by_target(wanted, target, match):
    assert engine.matches(_rule(targets=[wanted]), _finished(target)) is match


def test_rules_by_risk():
    assert not engine.matches(_rule(min_risk="HIGH"), _finished(risks={"MEDIUM": 3}))
    assert engine.matches(_rule(min_risk="MEDIUM"), _finished(risks={"HIGH": 1}))
    assert not engine.matches(_rule(min_risk="LOW", only_new=True), _finished(risks={"HIGH": 1}))
    assert engine.matches(_rule(only_new=True), _finished(risks={"HIGH": 1}, new={"INFO": 1}))
    # the risk level is about scans that finish; it does not silence the other events of the same rule
    assert engine.matches(_rule(events=["scan.failed"], min_risk="HIGH"), {"type": "scan.failed", "target": "x", "data": {}})
