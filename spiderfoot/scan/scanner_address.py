"""The scanner's own public address (docs/design/scanned-from-inside.md).

A scan of the address the scanner itself sits behind is not a look from outside: the router answers it the way it answers
the devices at home, with pages and ports the internet never gets to see. Such results are kept and marked, and the mark
needs the address the internet sees this scanner under. One request to Cloudflare, whose DNS service the scanner uses
already, tells it: https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/
"""
from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable, Iterable

ENV = "SF_PUBLIC_ADDRESS"       # the address or addresses, separated by commas, instead of asking; "off" for no check at all
URLS = ("https://1.1.1.1/cdn-cgi/trace", "https://[2606:4700:4700::1111]/cdn-cgi/trace")
TIMEOUT = 5
_IP = re.compile(r"^ip=(\S+)$", re.M)


def _public(value: str) -> str | None:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return str(address) if address.is_global else None


def find(fetch: Callable[[str], dict | None], setting: str | None = None) -> frozenset[str] | None:
    """The scanner's public addresses, or None when they are not known. ``fetch`` gets a URL and returns a fetch result."""
    setting = (os.environ.get(ENV, "") if setting is None else setting).strip()
    if setting.lower() == "off":
        return None
    if setting:
        return frozenset(a for a in map(_public, setting.split(",")) if a) or None
    found = set()
    for url in URLS:
        try:
            result = fetch(url) or {}
        except Exception:               # no IPv6 here, or no way out: the other one may do
            continue
        said = _IP.search(str(result.get("content") or "")) if str(result.get("code")) == "200" else None
        address = _public(said.group(1)) if said else None
        if address:
            found.add(address)
    return frozenset(found) or None


def is_own(address: str, own: Iterable[str] | None) -> bool:
    """True when the scanner sits behind ``address``. For IPv6 that is any address of its /64, which is one network."""
    try:
        asked = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return False
    for known in map(ipaddress.ip_address, own or ()):
        if asked == known or (asked.version == known.version == 6 and int(asked) >> 64 == int(known) >> 64):
            return True
    return False
