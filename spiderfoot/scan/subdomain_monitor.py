"""Watched domains: which hosts exist under a domain, and what changed since the last check.

A check looks for host names in public certificate logs and in the results of finished scans, then asks DNS for each
one's addresses. Nothing is sent to the hosts themselves. The API decides when a check is due
(``spiderfoot.notifications.engine``); the general Celery worker runs it, because lookups there go through sf-dns.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any, Iterator

from spiderfoot.notifications import engine, store

log = logging.getLogger("spiderfoot.subdomain_monitor")

MAX_HOSTS = 3000
MAX_CHANGES = 1000              # kept for each domain
FAILURES_BEFORE_ALERT = 3
STUCK_AFTER = 1800              # a check that has not come back after this long is counted as failed

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS tbl_monitor_domain (
        domain TEXT PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT TRUE, interval_hours REAL NOT NULL, created BIGINT NOT NULL,
        last_check BIGINT, next_check BIGINT NOT NULL, checking_since BIGINT, baseline BIGINT,
        failures INT NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', warning TEXT NOT NULL DEFAULT '')""",
    """CREATE TABLE IF NOT EXISTS tbl_monitor_host (
        domain TEXT NOT NULL REFERENCES tbl_monitor_domain(domain) ON DELETE CASCADE, hostname TEXT NOT NULL,
        addresses TEXT NOT NULL, networks TEXT NOT NULL, up BOOLEAN NOT NULL, first_seen BIGINT NOT NULL,
        last_seen BIGINT NOT NULL, PRIMARY KEY (domain, hostname))""",
    """CREATE TABLE IF NOT EXISTS tbl_monitor_change (
        id BIGSERIAL PRIMARY KEY, domain TEXT NOT NULL REFERENCES tbl_monitor_domain(domain) ON DELETE CASCADE,
        kind TEXT NOT NULL, hostname TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL, detected BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_monitor_change ON tbl_monitor_change (domain, id DESC)",
)
_NAME = re.compile(r"(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")


class CheckFailed(Exception):
    """A check that could not tell anything. The text is shown to people."""


@contextmanager
def _cursor() -> Iterator[Any]:
    store.ensure_schema("monitor", _SCHEMA)
    with store.cursor() as cur:
        yield cur


# -------------------------------------------------------------------------------------------------- what is watched

def normalise(domain: str) -> str | None:
    """A domain as it is stored (lower case, no final dot, punycode), or None if it is not one.

    A pasted web address counts as its host name.
    """
    name = re.sub(r"^https?://([^/:?#]*).*$", r"\1", domain.strip().lower()).rstrip(".")
    try:
        name = name.encode("idna").decode() if not name.isascii() else name
        ipaddress.ip_address(name)
        return None
    except UnicodeError:
        return None
    except ValueError:
        return name if _NAME.fullmatch(name) and not name.rsplit(".", 1)[1].isdigit() else None


_DOMAIN = """SELECT d.*, (SELECT COUNT(*) FROM tbl_monitor_host h WHERE h.domain = d.domain AND h.up) AS hosts,
        (SELECT COUNT(*) FROM tbl_monitor_change c WHERE c.domain = d.domain AND c.detected > %s) AS recent_changes
    FROM tbl_monitor_domain d"""


def list_domains() -> list[dict[str, Any]]:
    with _cursor() as cur:
        cur.execute(f"{_DOMAIN} ORDER BY d.domain", (store.now() - 7 * 86400,))
        return [dict(r) for r in cur.fetchall()]


def get_domain(domain: str) -> dict[str, Any] | None:
    with _cursor() as cur:
        cur.execute(f"{_DOMAIN} WHERE d.domain = %s", (store.now() - 7 * 86400, domain))
        row = cur.fetchone()
    return dict(row) if row else None


def add_domain(domain: str, interval_hours: float) -> bool:
    """Watch a domain; the first check is due at once. False when it is watched already."""
    now = store.now()
    with _cursor() as cur:
        cur.execute("INSERT INTO tbl_monitor_domain (domain, interval_hours, created, next_check) VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT DO NOTHING", (domain, interval_hours, now, now))
        return bool(cur.rowcount)


def update_domain(domain: str, enabled: bool | None, interval_hours: float | None) -> None:
    with _cursor() as cur:
        cur.execute("UPDATE tbl_monitor_domain SET enabled = COALESCE(%s, enabled), "
                    "interval_hours = COALESCE(%s, interval_hours) WHERE domain = %s RETURNING interval_hours, last_check",
                    (enabled, interval_hours, domain))
        row = cur.fetchone()
        if row and row["last_check"]:
            cur.execute("UPDATE tbl_monitor_domain SET next_check = %s WHERE domain = %s",
                        (row["last_check"] + int(row["interval_hours"] * 3600), domain))


def remove_domain(domain: str) -> bool:
    with _cursor() as cur:
        cur.execute("DELETE FROM tbl_monitor_domain WHERE domain = %s", (domain,))
        return bool(cur.rowcount)


def list_hosts(domain: str) -> list[dict[str, Any]]:
    with _cursor() as cur:
        cur.execute("SELECT hostname, addresses, up, first_seen, last_seen FROM tbl_monitor_host WHERE domain = %s "
                    "ORDER BY up DESC, hostname", (domain,))
        return [{**r, "addresses": json.loads(r["addresses"])} for r in cur.fetchall()]


def list_changes(domain: str = "", limit: int = 100) -> list[dict[str, Any]]:
    """The latest changes, newest first: of one domain, or of all of them."""
    with _cursor() as cur:
        cur.execute("SELECT id, domain, kind, hostname, old, new, detected FROM tbl_monitor_change "
                    "WHERE %s = '' OR domain = %s ORDER BY id DESC LIMIT %s", (domain, domain, limit))
        return [{**r, "old": json.loads(r["old"]), "new": json.loads(r["new"])} for r in cur.fetchall()]


# --------------------------------------------------------------------------------------------------- starting a check

def start_check(domain: str) -> bool:
    """Hand a check to the worker. False when one is under way."""
    from spiderfoot.tasks.monitor import check_subdomain_changes
    now = store.now()
    with _cursor() as cur:
        cur.execute("UPDATE tbl_monitor_domain SET checking_since = %s, next_check = %s + (interval_hours * 3600)::bigint "
                    "WHERE domain = %s AND (checking_since IS NULL OR checking_since < %s)",
                    (now, now, domain, now - STUCK_AFTER))
        if not cur.rowcount:
            return False
    try:
        check_subdomain_changes.apply_async(kwargs={"target": domain}, expires=STUCK_AFTER, retry=False)
    except Exception as e:
        log.warning("Could not hand the check of %s to the worker: %s", domain, type(e).__name__)
        _failed(domain, "The check could not be handed to the worker", now)
    return True


def start_due_checks() -> None:
    now = store.now()
    with _cursor() as cur:
        cur.execute("SELECT domain FROM tbl_monitor_domain WHERE checking_since < %s", (now - STUCK_AFTER,))
        stuck = [r["domain"] for r in cur.fetchall()]
        cur.execute("SELECT domain FROM tbl_monitor_domain WHERE enabled AND checking_since IS NULL AND next_check <= %s "
                    "ORDER BY next_check LIMIT 10", (now,))
        due = [r["domain"] for r in cur.fetchall()]
    for domain in stuck:
        _failed(domain, "The worker did not finish the check", now)
    for domain in due:
        start_check(domain)


def _failed(domain: str, reason: str, now: int) -> None:
    with _cursor() as cur:
        cur.execute("UPDATE tbl_monitor_domain SET checking_since = NULL, last_check = %s, last_error = %s, "
                    "failures = failures + 1 WHERE domain = %s RETURNING failures", (now, reason, domain))
        row = cur.fetchone()
    log.warning("Check of %s failed: %s", domain, reason)
    if row and row["failures"] == FAILURES_BEFORE_ALERT:
        engine.domain_check_failed(domain, reason, now)


# --------------------------------------------------------------------------------------------------------- one check

def _belongs(name: str, domain: str) -> bool:
    return (name == domain or name.endswith("." + domain)) and bool(_NAME.fullmatch(name))


def names_in_certificates(domain: str, options: dict[str, Any]) -> set[str] | None:
    """Names in unexpired public certificates (crt.sh), or None when it did not answer."""
    from spiderfoot.sflib.network import fetchUrl
    for attempt in range(3):
        if attempt:
            time.sleep(10 * attempt)
        reply = fetchUrl(f"https://crt.sh/?q=%25.{domain}&output=json&exclude=expired", timeout=60, opts=options) or {}
        if reply.get("code") != "200":
            continue
        try:
            rows = json.loads(reply["content"])
            names = {n.strip().lower().removeprefix("*.") for row in rows for n in str(row.get("name_value", "")).split("\n")}
        except (ValueError, TypeError, AttributeError):
            continue
        return {n for n in names if _belongs(n, domain)}
    return None


def lookup(name: str) -> list[str] | None:
    """A name's addresses: [] when DNS says it has none, None when DNS gave no usable answer."""
    import dns.exception
    import dns.resolver
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 8
    found: list[str] = []
    for kind in ("A", "AAAA"):
        try:
            found += [r.address for r in resolver.resolve(name + ".", kind)]
        except dns.resolver.NXDOMAIN:
            return []
        except dns.resolver.NoAnswer:
            continue
        except (dns.exception.DNSException, OSError):
            return None
    return sorted(found)


def lookup_all(names: list[str]) -> dict[str, list[str] | None]:
    with ThreadPoolExecutor(max_workers=10) as pool:
        return dict(zip(names, pool.map(lookup, names)))


def _networks(addresses: list[str]) -> set[str]:
    """The /24 (IPv4) or /48 (IPv6) of each address: a content network answers with different neighbours each time."""
    return {str(ipaddress.ip_network(f"{a}/{48 if ':' in a else 24}", strict=False)) for a in addresses}


def compare(known: dict[str, dict[str, Any]], answers: dict[str, list[str] | None]) -> list[dict[str, Any]]:
    """What changed. A name DNS gave no answer for is left as it was."""
    changes = []
    for name, now_at in sorted(answers.items()):
        host = known.get(name)
        if now_at is None or (host is None and not now_at):
            continue
        old = host["addresses"] if host else []
        if host is None:
            kind = "new"
        elif not now_at:
            if not host["up"]:
                continue
            kind = "gone"
        elif not host["up"]:
            kind = "back"
        elif _networks(now_at) & set(host["networks"]):
            continue
        else:
            kind = "moved"
        changes.append({"kind": kind, "hostname": name, "old": old, "new": now_at})
    return changes


def _proxy_settings() -> dict[str, Any]:
    """The saved proxy settings: web requests of a check leave the way a scan's do."""
    with store.cursor() as cur:
        cur.execute("SELECT opt, val FROM tbl_config WHERE scope = 'GLOBAL' AND opt LIKE %s", (r"\_socks%",))
        return {r["opt"]: r["val"] for r in cur.fetchall()}


def run_check(domain: str, scan_names: set[str]) -> dict[str, Any]:
    """Check one domain now: find names, look them up, keep and tell what changed."""
    now = store.now()
    if get_domain(domain) is None:
        return {"domain": domain, "status": "not watched"}
    try:
        with _cursor() as cur:
            cur.execute("SELECT hostname, addresses, networks, up, first_seen FROM tbl_monitor_host WHERE domain = %s", (domain,))
            known = {r["hostname"]: {**r, "addresses": json.loads(r["addresses"]), "networks": json.loads(r["networks"])}
                     for r in cur.fetchall()}
        certificates = names_in_certificates(domain, _proxy_settings())
        others = sorted(({n for n in scan_names if _belongs(n, domain)} | (certificates or set())) - set(known) - {domain})
        warning = "" if certificates is not None else \
            "The certificate log (crt.sh) did not answer, so a new host may be missing from this check"
        room = max(0, MAX_HOSTS - len(known))
        if len(others) > room:
            warning = f"This domain has more than {MAX_HOSTS} names: {len(others) - room} were left out"
        answers = lookup_all([domain, *(n for n in known if n != domain), *others[:room]])
        if not any(a is not None for a in answers.values()):
            raise CheckFailed("DNS did not answer")
        # a host is only gone when DNS says so twice
        vanished = [n for n, h in known.items() if h["up"] and answers[n] == []]
        if vanished:
            time.sleep(5)
            answers.update(lookup_all(vanished))
        changes = compare(known, answers)
        first = _save(domain, now, known, answers, changes, warning)
    except CheckFailed as e:
        _failed(domain, str(e), now)
        return {"domain": domain, "status": "failed", "reason": str(e)}
    except Exception as e:
        log.exception("Check of %s broke", domain)
        _failed(domain, f"The check stopped on an error ({type(e).__name__})", now)
        return {"domain": domain, "status": "failed", "reason": type(e).__name__}
    if changes and not first:
        engine.domain_changed(domain, changes, now)
    return {"domain": domain, "status": "checked", "first": first, "changes": 0 if first else len(changes)}


def _save(domain: str, now: int, known: dict[str, dict[str, Any]], answers: dict[str, list[str] | None],
          changes: list[dict[str, Any]], warning: str) -> bool:
    """Store a check's outcome in one transaction. True when it was the domain's first, which only sets the baseline."""
    with _cursor() as cur:
        cur.execute("SELECT baseline FROM tbl_monitor_domain WHERE domain = %s FOR UPDATE", (domain,))
        row = cur.fetchone()
        if row is None:                 # removed while it was being checked
            return True
        first = row["baseline"] is None
        for name, now_at in answers.items():
            host = known.get(name)
            if now_at is None or (host is None and not now_at):
                continue
            networks = sorted(_networks(now_at)) + [n for n in (host["networks"] if host else [])
                                                    if n not in _networks(now_at)]
            cur.execute("INSERT INTO tbl_monitor_host (domain, hostname, addresses, networks, up, first_seen, last_seen) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (domain, hostname) DO UPDATE SET "
                        "addresses = CASE WHEN EXCLUDED.up THEN EXCLUDED.addresses ELSE tbl_monitor_host.addresses END, "
                        "networks = EXCLUDED.networks, up = EXCLUDED.up, "
                        "last_seen = CASE WHEN EXCLUDED.up THEN EXCLUDED.last_seen ELSE tbl_monitor_host.last_seen END",
                        (domain, name, json.dumps(now_at), json.dumps(networks[:50]), bool(now_at), now, now))
        if not first:
            for c in changes:
                cur.execute("INSERT INTO tbl_monitor_change (domain, kind, hostname, old, new, detected) "
                            "VALUES (%s, %s, %s, %s, %s, %s)",
                            (domain, c["kind"], c["hostname"], json.dumps(c["old"]), json.dumps(c["new"]), now))
            cur.execute("DELETE FROM tbl_monitor_change WHERE domain = %s AND id <= (SELECT id FROM tbl_monitor_change "
                        "WHERE domain = %s ORDER BY id DESC OFFSET %s LIMIT 1)", (domain, domain, MAX_CHANGES))
        cur.execute("UPDATE tbl_monitor_domain SET last_check = %s, checking_since = NULL, failures = 0, last_error = '', "
                    "warning = %s, baseline = COALESCE(baseline, %s) WHERE domain = %s", (now, warning, now, domain))
    return first
