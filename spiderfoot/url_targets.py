"""Turn discovered URLs into the unit a scan tool should run against.

A crawl can find thousands of URLs that are really a handful of hosts, directories and endpoints
(``page.jsp?id=1`` and ``page.jsp?id=2`` are one endpoint). Tools that fan out per URL use these
keys to run once per real target instead of once per string.
"""
from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

# Ports where a web server nearly always speaks TLS: try https first there.
TLS_PORTS = frozenset({443, 4443, 8443, 9443})


def web_url(url: str) -> str:
    """The same address, as a web tool should be given it. Anything that is not an http(s) URL comes back unchanged.

    ``http://h:443/a`` becomes ``https://h/a``: a crawler or a banner often gives the port without the right scheme, and a
    tool that speaks plain HTTP to a TLS port gets one error for every request, or none and waits until its time is up.
    Only for port 443. A plain-HTTP address on 8443 and the like was seen to work, as a link or an open port that answered.
    A default port is dropped, so that ``https://h:443/a`` and ``https://h/a`` are one address.
    """
    text = str(url).strip()
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return url
    if parts.scheme not in ("http", "https") or not parts.hostname or port is None:
        return url
    scheme = "https" if port == 443 else parts.scheme
    if port != (443 if scheme == "https" else 80):
        return url
    return parts._replace(scheme=scheme, netloc=parts.netloc[:parts.netloc.rindex(":")]).geturl()


def _split(url: str):
    try:
        parts = urlsplit(web_url(url).strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return parts


def host_key(url: str) -> str | None:
    """``scheme://host[:port]``: one key per web server."""
    parts = _split(url)
    return None if parts is None else f"{parts.scheme}://{parts.netloc.lower()}"


def directory_base(url: str) -> str | None:
    """The directory a URL lives in, always ending in ``/``; query, fragment and file name are dropped.

    ``http://h/a/b.html?x=1`` -> ``http://h/a/``; ``http://h/index.jsp?c=1`` -> ``http://h/``.
    """
    parts = _split(url)
    if parts is None:
        return None
    path = parts.path or "/"
    if not path.endswith("/"):
        path = path.rsplit("/", 1)[0] + "/"
    return f"{parts.scheme}://{parts.netloc.lower()}{path}"


def endpoint_key(url: str, with_param_names: bool = False) -> str | None:
    """``scheme://host/path`` with the query dropped, so only the parameter *values* are ignored.

    With ``with_param_names`` the sorted parameter names are kept, so ``?id=1`` and ``?id=2`` match but
    ``?id=1`` and ``?name=x`` do not.
    """
    parts = _split(url)
    if parts is None:
        return None
    key = f"{parts.scheme}://{parts.netloc.lower()}{parts.path or '/'}"
    if with_param_names:
        names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)})
        if names:
            key += "?" + "&".join(names)
    return key
