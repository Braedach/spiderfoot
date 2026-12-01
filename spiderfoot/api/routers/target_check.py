"""New Scan page hint: is the typed domain or IP address answering on the web ports?

GET /api/target/online?target=example.com&contact=true answers
``{"status": "online" | "offline" | "resolves" | "unresolved" | "not_checked"}``.

``contact`` is false unless the page says the scan about to be started tests the target actively. Without it only the name
lookup is done and no connection is made to the target (passive searches make no contact, so the hint makes none either):
the answer is then "resolves" or "unresolved".

It is advice for the person about to start a scan, never a gate: a host can be up and still filter this check. The probe is
narrow on purpose, because the SpiderFoot server makes the connection to a name an authenticated user typed:

* a single host name or IP address only (no network ranges, no URLs, no ports of the caller's choosing);
* two fixed ports (443 then 80), a plain TCP connect, no data sent, and a short timeout;
* addresses that are never a scan target (loopback, link-local such as the cloud metadata service, multicast,
  unspecified, reserved) are refused, so the check cannot be used to look at the server's own services;
* the answer is one word: the address it resolved to and anything the host said are never returned.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, Query

from ..dependencies import get_api_key

log = logging.getLogger("spiderfoot.api.target_check")
router = APIRouter()

PORTS = (443, 80)
CONNECT_TIMEOUT = 3.0

_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.IGNORECASE)


def clean_host(raw: str) -> str | None:
    """The single host name or IP address in ``raw``, or None when it is anything else (a range, a name, an email...)."""
    text = (raw or "").strip()
    if re.fullmatch(r"[0-9a-fA-F:.]+/\d{1,3}", text):        # a network range, not one host
        return None
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text, flags=re.IGNORECASE)
    text = re.sub(r"[/?#].*$", "", text)
    if text.startswith("[") and "]" in text:               # [::1]:8080
        text = text[1:text.index("]")]
    elif text.count(":") == 1:                              # host:port
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    if not text:
        return None
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    return text.lower() if _HOST.match(text) else None


def _never_probed(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved)


def _connects(addr: str, family: int, port: int) -> bool:
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(CONNECT_TIMEOUT)
            s.connect((addr, port))
        return True
    except OSError:
        return False


def check_online(raw: str, contact: bool = False) -> dict:
    """Check the host once. ``status`` is online or offline (``contact`` only), resolves, unresolved, or not_checked."""
    host = clean_host(raw)
    if host is None:
        return {"status": "not_checked"}
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return {"status": "unresolved"}

    targets: list[tuple[str, int]] = []
    for family, _t, _p, _c, sockaddr in infos:
        addr = sockaddr[0]
        if _never_probed(addr):
            return {"status": "not_checked"}
        if (addr, family) not in targets:
            targets.append((addr, family))
    if not targets:
        return {"status": "unresolved"}

    if not contact:
        return {"status": "resolves"}

    # try the first address on both ports at once; the total wait is one timeout, not two
    addr, family = targets[0]
    with ThreadPoolExecutor(max_workers=len(PORTS)) as pool:
        results = list(pool.map(lambda port: _connects(addr, family, port), PORTS))
    return {"status": "online" if any(results) else "offline"}


@router.get("/target/online", summary="Quick online / offline hint for a typed domain or IP address")
def target_online(target: str = Query(..., max_length=300), contact: bool = Query(False),
                  api_key: str | None = Depends(get_api_key)):
    """One word about whether the target resolves or, for an active scan, answers on a web port. Advice only."""
    return check_online(target, contact=contact)
