"""The kinds of destination a message can go to, and sending one message to one of them.

``KINDS`` describes the form for each kind; the interface draws its forms from it, so a field is added in one place.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import smtplib
import socket
import ssl
import struct
import time
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any
from urllib.parse import urlsplit

import urllib3

TIMEOUT = 15

_PRIVATE = {"key": "private_network", "label": "This address is on my own network", "type": "bool",
            "help": "Tick for a server at home or at work, such as 192.168.1.20. Without it, private addresses are refused."}


def _url(label: str, placeholder: str, help_text: str) -> dict[str, Any]:
    return {"key": "url", "label": label, "type": "url", "secret": True, "required": True, "placeholder": placeholder,
            "help": help_text}


KINDS: dict[str, dict[str, Any]] = {
    "slack": {"label": "Slack", "summary": "A message in a Slack channel", "fields": [
        _url("Webhook URL", "https://hooks.slack.com/services/...",
             "In Slack: create an app, turn on Incoming Webhooks, add one to the channel, and copy its URL. "
             "Mattermost and Rocket.Chat accept the same messages."), _PRIVATE]},
    "discord": {"label": "Discord", "summary": "A message in a Discord channel", "fields": [
        _url("Webhook URL", "https://discord.com/api/webhooks/...",
             "In Discord: channel settings, Integrations, Webhooks, New Webhook, Copy Webhook URL.")]},
    "teams": {"label": "Microsoft Teams", "summary": "A card in a Teams channel or chat", "fields": [
        _url("Workflow URL", "https://...",
             "In Teams: open Workflows, pick a template that posts to a channel when a webhook request is received, "
             "and copy the URL it gives you.")]},
    "ntfy": {"label": "ntfy", "summary": "A push notification on your phone", "fields": [
        {"key": "server", "label": "Server", "type": "url", "required": True, "default": "https://ntfy.sh",
         "help": "The public server, or the address of your own."},
        {"key": "topic", "label": "Topic", "type": "text", "secret": True, "required": True, "placeholder": "my-spiderfoot-x7f3",
         "help": "Subscribe to the same topic in the ntfy app. On the public server anyone who knows the topic can read "
                 "it, so choose one that is hard to guess."},
        {"key": "token", "label": "Access token", "type": "password", "secret": True,
         "help": "Only if the topic is protected."}, _PRIVATE]},
    "email": {"label": "Email", "summary": "A message to one or more mailboxes", "fields": [
        {"key": "to", "label": "Send to", "type": "text", "required": True, "placeholder": "you@example.com",
         "help": "Separate several addresses with commas."}]},
    "webhook": {"label": "Webhook", "summary": "JSON to any address, such as Home Assistant or n8n", "fields": [
        _url("URL", "https://example.com/hook", "SpiderFoot sends each message here as a JSON POST."),
        {"key": "signing_secret", "label": "Signing secret", "type": "password", "secret": True,
         "help": "Each request then carries X-SpiderFoot-Signature, so the receiver can check that it came from here."},
        {"key": "header_name", "label": "Extra header", "type": "text", "placeholder": "Authorization",
         "help": "For a receiver that asks for a key."},
        {"key": "header_value", "label": "Header value", "type": "password", "secret": True}, _PRIVATE]},
}

#: The mail server every email goes through. An administrator sets it, under Settings.
MAIL_FIELDS: list[dict[str, Any]] = [
    {"key": "host", "label": "Mail server", "type": "text", "required": True, "placeholder": "smtp.example.com"},
    {"key": "security", "label": "Security", "type": "select", "default": "starttls", "options": [
        {"value": "starttls", "label": "STARTTLS (usually port 587)"}, {"value": "tls", "label": "TLS (usually port 465)"},
        {"value": "none", "label": "None (usually port 25)"}],
     "help": "Choose None only for a server on your own network without encryption."},
    {"key": "port", "label": "Port", "type": "number", "default": 587, "required": True},
    {"key": "from", "label": "From", "type": "text", "required": True, "placeholder": "spiderfoot@example.com",
     "help": "The sender of every message. Many servers accept only an address of their own domain."},
    {"key": "username", "label": "User name", "type": "text", "help": "Leave empty if the server needs no sign-in."},
    {"key": "password", "label": "Password", "type": "password", "secret": True},
]

_ADDRESS = re.compile(r"[^@\s,<>\"]+@[^@\s,<>\"]+\.[^@\s,<>\"]+")
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_OWN_HEADERS = frozenset({"host", "content-length", "content-type", "transfer-encoding", "connection"})


class Invalid(ValueError):
    """A setting that cannot work, in words for the person who typed it."""


class SendError(Exception):
    """A message that did not arrive. The text is shown to people, so it never holds an address or a secret."""

    def __init__(self, text: str, permanent: bool = False, wait: int = 0) -> None:
        super().__init__(text)
        self.permanent = permanent      # trying again cannot help
        self.wait = wait                # seconds the other side asked us to wait


@dataclass
class Message:
    id: str
    type: str
    target: str
    title: str
    text: str
    created: int
    link: str = ""
    data: dict[str, Any] | None = None

    @property
    def urgent(self) -> bool:
        return self.type.endswith("failed") or bool((self.data or {}).get("risks", {}).get("HIGH"))


# ------------------------------------------------------------------------------------------------------- settings

def clean(kind: str, values: dict[str, Any], saved_secrets: dict[str, str] | None = None) -> tuple[dict, dict]:
    """Check a form and split it into settings and secrets.

    A secret that is absent (or null) keeps its saved value; an empty string removes it.
    """
    if kind not in KINDS:
        raise Invalid("That kind of destination does not exist")
    settings, secrets = _read_form(KINDS[kind]["fields"], values, saved_secrets)
    if kind == "email":
        check_recipients(settings["to"])
    if kind == "webhook":
        name = settings["header_name"]
        if name and (not _HEADER_NAME.fullmatch(name) or name.lower() in _OWN_HEADERS):
            raise Invalid("Extra header is not a header that can be set")
        if bool(name) != bool(secrets.get("header_value")):
            raise Invalid("Extra header needs both a name and a value")
        if not secrets.get("header_value", "").isascii():
            raise Invalid("Header value can only hold plain characters")
    if kind == "ntfy" and not re.fullmatch(r"[-_A-Za-z0-9]{1,64}", secrets["topic"]):
        raise Invalid("Topic can hold letters, digits, - and _ (up to 64)")
    return settings, secrets


def clean_mail_server(values: dict[str, Any], saved_secrets: dict[str, str] | None = None) -> tuple[dict, dict]:
    """The same check for the mail server's form."""
    settings, secrets = _read_form(MAIL_FIELDS, values, saved_secrets)
    if not _ADDRESS.fullmatch(settings["from"]):
        raise Invalid("From is not an email address")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", settings["host"]):
        raise Invalid("Mail server is not a server name, such as smtp.example.com")
    if settings["username"] and settings["security"] == "none":
        raise Invalid("A password is only sent over an encrypted connection: choose STARTTLS or TLS, or leave the user name empty")
    return settings, secrets


def check_recipients(text: str) -> list[str]:
    addresses = [a.strip() for a in text.split(",") if a.strip()]
    if not addresses or not all(_ADDRESS.fullmatch(a) for a in addresses):
        raise Invalid("Send to is not an email address")
    return addresses


def _read_form(fields: list[dict[str, Any]], values: dict[str, Any], saved_secrets: dict[str, str] | None) -> tuple[dict, dict]:
    settings: dict[str, Any] = {}
    secrets: dict[str, str] = {}
    for f in fields:
        key, label, value = f["key"], f["label"], values.get(f["key"])
        if f.get("secret") and value is None:
            value = (saved_secrets or {}).get(key, "")
        if f["type"] == "bool":
            settings[key] = bool(value)
            continue
        value = str(f.get("default", "") if value in (None, "") else value).strip()
        if not value:
            if f.get("required"):
                raise Invalid(f"{label} is needed")
        elif len(value) > 2000 or any(ord(c) < 32 for c in value):
            raise Invalid(f"{label} is not valid")
        elif f["type"] == "url":
            _split_url(value, label)
        elif f["type"] == "number" and not (value.isdigit() and 0 < int(value) < 65536):
            raise Invalid(f"{label} must be a number from 1 to 65535")
        elif f["type"] == "select" and value not in {o["value"] for o in f["options"]}:
            raise Invalid(f"{label} is not one of the choices")
        if f.get("secret"):
            if value:
                secrets[key] = value
        else:
            settings[key] = int(value) if f["type"] == "number" else value
    return settings, secrets


def describe(kind: str, settings: dict[str, Any], secrets: dict[str, str]) -> str:
    """Where a destination points, without anything secret."""
    if kind == "email":
        return settings["to"]
    return urlsplit(settings.get("server") or secrets.get("url", "")).hostname or ""


def _split_url(url: str, label: str = "The URL"):
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise Invalid(f"{label} is not a web address") from None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or not url.isascii() or port == 0:
        raise Invalid(f"{label} must be a web address that starts with https:// or http://")
    return parts


# ----------------------------------------------------------------------------------------- which addresses are allowed

def _attached_networks() -> list[ipaddress.IPv4Network]:
    """The networks this container is attached to: SpiderFoot's own database, Redis and services are there."""
    networks = []
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                cols = line.split()
                destination, gateway, mask = (struct.unpack("<L", bytes.fromhex(cols[i]))[0] for i in (1, 2, 7))
                if gateway == 0 and mask:
                    networks.append(ipaddress.ip_network((destination, bin(mask).count("1")), strict=False))
    except (OSError, ValueError, IndexError, struct.error):
        pass
    return networks


def pick_address(host: str, port: int, private_allowed: bool) -> str:
    """The IP address to connect to, after checking every address the name has.

    The caller connects to this address and not to the name, so the answer cannot change between the check and the request.
    """
    try:
        found = {ipaddress.ip_address(info[4][0].split("%")[0])
                 for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        raise SendError("The server's name could not be found") from None
    attached = _attached_networks()
    for ip in found:
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or \
                any(ip.version == 4 and ip in net for net in attached):
            raise SendError("That address belongs to SpiderFoot's own system, so nothing is sent there", permanent=True)
        if not ip.is_global and not private_allowed:
            raise SendError("That address is on a private network. If it is yours, tick \"This address is on my own network\"",
                            permanent=True)
    return str(sorted(found, key=lambda a: a.version)[0])       # IPv4 first: many containers have no IPv6 route


# -------------------------------------------------------------------------------------------------------- sending

def _post(url: str, body: dict[str, Any], private_allowed: bool, headers: dict[str, str] | None = None,
          sign_with: str = "") -> None:
    parts = _split_url(url)
    tls = parts.scheme == "https"
    port = parts.port or (443 if tls else 80)
    address = pick_address(parts.hostname, port, private_allowed)
    raw = json.dumps(body, ensure_ascii=False).encode()
    default_port = port == (443 if tls else 80)
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    headers = {"Content-Type": "application/json", "User-Agent": "SpiderFoot", **(headers or {}),
               "Host": host if default_port else f"{host}:{port}"}
    if sign_with:
        stamp = str(int(time.time()))
        digest = hmac.new(sign_with.encode(), stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
        headers["X-SpiderFoot-Signature"] = f"t={stamp},v1={digest}"
    options: dict[str, Any] = {"timeout": TIMEOUT, "retries": False, "maxsize": 1}
    if tls:
        pool: Any = urllib3.HTTPSConnectionPool(address, port, server_hostname=parts.hostname,
                                                assert_hostname=parts.hostname, cert_reqs="CERT_REQUIRED",
                                                ssl_context=ssl.create_default_context(), **options)
    else:
        pool = urllib3.HTTPConnectionPool(address, port, **options)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        with pool:
            reply = pool.urlopen("POST", path, body=raw, headers=headers, redirect=False, preload_content=False)
            status, retry_after = reply.status, reply.headers.get("Retry-After", "")
            reply.close()
    except urllib3.exceptions.SSLError:
        raise SendError("The server's certificate is not trusted") from None
    except urllib3.exceptions.NewConnectionError:           # refused; in urllib3 1.x this counts as a time-out
        raise SendError("Could not connect to the server") from None
    except urllib3.exceptions.TimeoutError:
        raise SendError(f"The server did not answer within {TIMEOUT} seconds") from None
    except urllib3.exceptions.HTTPError:
        raise SendError("Could not connect to the server") from None
    if 200 <= status < 300:
        return
    if status == 429:
        raise SendError("The service is limiting how often it accepts messages (429)",
                        wait=min(int(retry_after), 3600) if retry_after.isdigit() else 0)
    if status in (401, 403):
        raise SendError(f"The server refused the sign-in or key ({status})", permanent=True)
    if status in (404, 410):
        raise SendError(f"Nothing is at that address ({status}). The webhook may have been deleted", permanent=True)
    if 300 <= status < 400:
        raise SendError(f"The address redirects elsewhere ({status}). Use the final address", permanent=True)
    if status < 500 and status not in (408, 425):
        raise SendError(f"The server did not accept the message ({status})", permanent=True)
    raise SendError(f"The server had a problem ({status})")


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _slack(m: Message, settings: dict, secrets: dict) -> None:
    def esc(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    lines = [f"*{esc(m.title)}*", esc(_cut(m.text, 2500))]
    if m.link:
        lines.append(f"<{m.link}|Open in SpiderFoot>")
    _post(secrets["url"], {"text": "\n".join(lines)}, settings["private_network"])


def _discord(m: Message, settings: dict, secrets: dict) -> None:
    embed = {"title": _cut(m.title, 256), "description": _cut(m.text, 4000), "color": 0xE5484D if m.urgent else 0x3B82F6}
    if m.link:
        embed["url"] = m.link
    _post(secrets["url"], {"username": "SpiderFoot", "embeds": [embed], "allowed_mentions": {"parse": []}}, False)


def _teams(m: Message, settings: dict, secrets: dict) -> None:
    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "body": [{"type": "TextBlock", "text": m.title, "weight": "Bolder", "size": "Medium", "wrap": True},
                 # a single line break is ignored in a TextBlock, so every line is a block
                 *({"type": "TextBlock", "text": line, "wrap": True, "spacing": "Small"}
                   for line in m.text.split("\n") if line.strip())]}
    if m.link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in SpiderFoot", "url": m.link}]
    _post(secrets["url"], {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}, False)


def _ntfy(m: Message, settings: dict, secrets: dict) -> None:
    body: dict[str, Any] = {"topic": secrets["topic"], "title": m.title, "message": _cut(m.text, 3500),
                            "priority": 4 if m.urgent else 3}
    if m.link:
        body["click"] = m.link
    headers = {"Authorization": f"Bearer {secrets['token']}"} if secrets.get("token") else None
    _post(settings["server"].rstrip("/") + "/", body, settings["private_network"], headers)


def _webhook(m: Message, settings: dict, secrets: dict) -> None:
    body = {"id": m.id, "event": m.type, "target": m.target, "title": m.title, "message": m.text, "link": m.link,
            "created": m.created, "data": m.data or {}}
    headers = {settings["header_name"]: secrets["header_value"]} if settings["header_name"] else None
    _post(secrets["url"], body, settings["private_network"], headers, secrets.get("signing_secret", ""))


def send_mail(server: dict[str, Any] | None, to: str, m: Message) -> None:
    """Send one message through the mail server. Raises ``SendError`` when it did not arrive.

    An administrator chose the server, so unlike a webhook's address it may be anywhere, a private network included.
    """
    if server is None:
        raise SendError("No mail server is set. An administrator can add one in Settings, under Mail Server")
    if server["secrets"] is None:
        raise SendError("The mail server's password can no longer be read. An administrator can enter it again in Settings",
                        permanent=True)
    settings = server["settings"]
    recipients = check_recipients(to)
    mail = EmailMessage()
    mail["Subject"] = f"SpiderFoot: {' '.join(m.title.split())}"
    mail["From"], mail["To"] = settings["from"], ", ".join(recipients)
    mail["Date"], mail["Message-ID"] = formatdate(), make_msgid(domain=settings["from"].rsplit("@", 1)[1])
    mail["Auto-Submitted"] = "auto-generated"
    mail.set_content(m.text + (f"\n\nOpen in SpiderFoot: {m.link}" if m.link else "") + "\n")
    host, port, security = settings["host"], settings["port"], settings["security"]
    context = ssl.create_default_context()
    try:
        with (smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=context) if security == "tls"
              else smtplib.SMTP(host, port, timeout=TIMEOUT)) as smtp:
            smtp.ehlo_or_helo_if_needed()
            if security == "starttls":
                if not smtp.has_extn("starttls"):
                    raise SendError(f"The mail server does not offer STARTTLS on port {port}. Try TLS on port 465, or "
                                    "None if the server is on your own network", permanent=True)
                smtp.starttls(context=context)
                smtp.ehlo()
            if settings["username"]:
                if not smtp.has_extn("auth"):
                    raise SendError(f"The mail server does not offer sign-in on port {port}. Leave the user name empty, or "
                                    "use the port meant for sending mail (usually 587)", permanent=True)
                smtp.login(settings["username"], server["secrets"].get("password", ""))
            refused = smtp.send_message(mail)
        if refused:
            raise SendError(f"The mail server refused {len(refused)} of the addresses", permanent=True)
    except smtplib.SMTPAuthenticationError:
        raise SendError("The mail server refused the user name or password", permanent=True) from None
    except smtplib.SMTPRecipientsRefused as e:
        codes = [c for c, _ in e.recipients.values()]
        raise SendError(f"The mail server refused the recipients ({min(codes)}). It may only accept mail for its own domain "
                        "without a sign-in", permanent=min(codes) >= 500) from None
    except smtplib.SMTPSenderRefused as e:
        raise SendError(f"The mail server refused the sender ({e.smtp_code})", permanent=e.smtp_code >= 500) from None
    except smtplib.SMTPNotSupportedError:
        raise SendError("The mail server does not offer a kind of sign-in that SpiderFoot knows", permanent=True) from None
    except ssl.SSLCertVerificationError:
        raise SendError("The mail server's certificate is not trusted, or is for another name") from None
    except ssl.SSLError:
        raise SendError(f"The mail server does not use TLS on port {port}. Try STARTTLS") from None
    except TimeoutError:
        raise SendError(f"The mail server did not answer within {TIMEOUT} seconds") from None
    except socket.gaierror:
        raise SendError("The mail server's name could not be found") from None
    except ConnectionRefusedError:
        raise SendError(f"The mail server refused the connection on port {port}") from None
    except (OSError, smtplib.SMTPException):
        raise SendError("Could not talk to the mail server") from None


_SENDERS = {"slack": _slack, "discord": _discord, "teams": _teams, "ntfy": _ntfy, "webhook": _webhook}


def send(kind: str, settings: dict[str, Any], secrets: dict[str, str] | None, message: Message) -> None:
    """Send one message now, to any kind but email (``send_mail``). Raises ``SendError`` when it did not arrive."""
    if secrets is None:
        raise SendError("The saved address or password can no longer be read. Edit the destination and enter it again",
                        permanent=True)
    try:
        _SENDERS[kind](message, settings, secrets)
    except (KeyError, Invalid):
        raise SendError("This destination is incomplete. Edit it and save it again", permanent=True) from None
