#!/usr/bin/env python3
"""Find modules whose external service has moved or died.

For every module, the external addresses in its code (not its documentation links) are collected and each distinct one is
asked once, with no key and no target data: a plain GET with a short timeout. The answer is classified:

  ok        2xx with data, or 401/403/405/429: the endpoint exists (it wants a key, a POST or a slower pace)
  suspect   404, 410, 5xx, a redirect to another site, an HTML page where an API was expected, or no answer
  dead      the name does not resolve or the connection is refused

A suspect is a lead, not a verdict: an endpoint may need a key in its path, a specific method or parameters. Each one
needs a look at the module and the vendor's current documentation. Run from any machine with Internet access:

  python3 scripts/endpoint_audit.py [--json out.json] [--workers 16]
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
URL = re.compile(r"""https?://[A-Za-z0-9.\-]+(?::\d+)?[^\s"'<>\\)]*""")
# Lines that are documentation, not calls: links shown to the user, logos, references, examples
DOC_LINE = re.compile(r"(favIcon|logo|'website'|\"website\"|references|apiKeyInstructions|Visit |<SFURL>|example\.(com|org|net)|"
                      r"description|optdescs|summary|#)", re.I)
SKIP_HOSTS = re.compile(r"(localhost|127\.0\.0\.1|0\.0\.0\.0|\{|example\.|github\.com/smicallef|w3\.org|schema\.org)")
UA = "spiderfoot-endpoint-audit/1.0"


def endpoints() -> dict[str, set[str]]:
    """{url prefix: {modules}} for addresses used in module code."""
    found: dict[str, set[str]] = {}
    for f in sorted((ROOT / "modules").glob("sfp_*.py")):
        in_meta = False
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith("meta = {"):
                in_meta = True
            elif in_meta and s.startswith("}") and line.startswith("    }"):
                in_meta = False
                continue
            if in_meta or DOC_LINE.search(line):
                continue
            for u in URL.findall(line):
                u = u.split("{", 1)[0].rstrip(".,;:'\"")      # f-string placeholder: keep the fixed part
                host = urllib.parse.urlsplit(u).hostname or ""
                if not host or "." not in host or SKIP_HOSTS.search(u):
                    continue
                found.setdefault(u, set()).add(f.stem)
    return found


def probe(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json, */*"})
    out = {"url": url}
    host = urllib.parse.urlsplit(url).hostname
    if host.endswith(".onion"):
        return {**out, "class": "skipped", "why": "onion service: only reachable through Tor"}
    try:
        socket.getaddrinfo(host, None)
    except OSError:
        return {**out, "class": "dead", "why": "name does not resolve"}
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read(4096)
            out.update(code=r.status, final=r.geturl(), ctype=r.headers.get("Content-Type", ""), size=len(body))
    except urllib.error.HTTPError as e:
        out.update(code=e.code, final=e.geturl() or url, ctype=e.headers.get("Content-Type", "") if e.headers else "",
                   size=len(e.read(4096) or b""))
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        reason = str(getattr(e, "reason", e))
        return {**out, "class": "dead" if "refused" in reason.lower() else "suspect", "why": reason[:120]}
    code = out["code"]
    final_host = urllib.parse.urlsplit(out["final"]).hostname or ""
    moved = final_host and final_host.split(".")[-2:] != (host or "").split(".")[-2:]
    looks_api = any(p in url for p in ("/api", "api.", "/v1", "/v2", "/v3", ".json", "/query", "/search"))
    if moved:
        out.update({"class": "suspect", "why": f"redirects to another site ({final_host})"})
    elif code in (404, 410) and url.endswith(("/", "=", "?", "&", "_", ".", "/v", "json")):
        # the fixed part of an address whose ending (an IP, a key, a query) the module adds: a 404 here proves nothing
        out.update({"class": "inconclusive", "why": f"HTTP {code} on an address prefix"})
    elif code in (404, 410) or code >= 500:
        out.update({"class": "suspect", "why": f"HTTP {code}"})
    elif code in (400, 422):
        out.update({"class": "ok", "why": f"HTTP {code} (exists; rejects the empty request)"})
    elif code in (401, 403, 405, 429):
        out.update({"class": "ok", "why": f"HTTP {code} (exists; wants a key, a POST or a slower pace)"})
    elif 200 <= code < 300 and looks_api and "html" in out["ctype"].lower():
        out.update({"class": "suspect", "why": "HTML where an API answer was expected"})
    elif 200 <= code < 400:
        out.update({"class": "ok", "why": f"HTTP {code}"})
    else:
        out.update({"class": "suspect", "why": f"HTTP {code}"})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", help="write the full result here")
    ap.add_argument("--workers", type=int, default=16)
    a = ap.parse_args()
    eps = endpoints()
    with cf.ThreadPoolExecutor(a.workers) as pool:
        results = list(pool.map(probe, sorted(eps)))
    for r in results:
        r["modules"] = sorted(eps[r["url"]])
    if a.json:
        Path(a.json).write_text(json.dumps(results, indent=1))
    counts = {}
    for r in results:
        counts[r["class"]] = counts.get(r["class"], 0) + 1
    print(f"{len(results)} endpoints in {len({m for v in eps.values() for m in v})} modules: {counts}")
    for cls in ("dead", "suspect", "inconclusive"):
        for r in sorted((r for r in results if r["class"] == cls), key=lambda r: r["modules"]):
            print(f"{cls:8} {', '.join(r['modules'])[:60]:60} {r['why'][:60]:60} {r['url'][:100]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
