"""What happened, who wants to know, and the loop in the API that sends the messages.

The loop reads finished scans from the database instead of being told by the worker, so a scan whose worker died is
reported too. Every API worker runs it; an advisory lock in PostgreSQL lets one of them work at a time. A message is
stored before it is sent, so a restart or a service that is down only delays it.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any

import psycopg2

from . import destinations, store

log = logging.getLogger("spiderfoot.notifications")

EVENTS: dict[str, dict[str, str]] = {
    "scan.finished": {"label": "A scan finishes", "help": "With the number of correlations at each risk level"},
    "scan.failed": {"label": "A scan fails", "help": "Including one whose worker stopped"},
    "scan.stopped": {"label": "A scan is stopped", "help": "Someone stopped it before the end"},
    "domain.changed": {"label": "A watched domain changes", "help": "Hosts that appear, disappear or move"},
    "domain.check_failed": {"label": "A watched domain cannot be checked", "help": "Sent once, after three failed checks in a row"},
}
RISKS = ("HIGH", "MEDIUM", "LOW", "INFO")           # highest first

LOOP_SECONDS = 15
RETRY_WAITS = (60, 300, 1800, 7200, 21600)          # after the 1st, 2nd ... failed attempt; then it is given up
LOOK_BACK = 86400                                   # a scan that ended longer ago than this is not news
_BATCH = 20
_ENDED = {"FINISHED": "scan.finished", "ERROR-FAILED": "scan.failed", "ABORTED": "scan.stopped"}


# ------------------------------------------------------------------------------------------------- events and rules

def matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    """Whether a rule asks for this event."""
    if not rule["enabled"] or event["type"] not in rule["events"]:
        return False
    target = event["target"].strip().strip('"').lower()
    wanted = [t.strip().strip('"').lower() for t in rule["targets"]]
    if wanted and not any(target == t or target.endswith("." + t) for t in wanted):
        return False
    if event["type"] == "scan.finished" and (rule["min_risk"] or rule["only_new"]):
        counts = event["data"]["new_risks" if rule["only_new"] else "risks"]
        levels = RISKS[:RISKS.index(rule["min_risk"]) + 1] if rule["min_risk"] else RISKS
        return any(counts.get(level) for level in levels)
    return True


def emit(event: dict[str, Any]) -> bool:
    """Keep an event and queue its messages. A destination named by several rules gets one message. False if already kept."""
    wanted: list[str] = []
    for rule in store.list_rules():
        if matches(rule, event):
            wanted += [d for d in rule["destinations"] if d not in wanted]
    enabled = {d["id"] for d in store.list_destinations() if d["enabled"]} if wanted else set()
    return store.add_event(event, [d for d in wanted if d in enabled]) is not None


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _risk_text(counts: dict[str, int]) -> str:
    return ", ".join(f"{counts[r]} {r.lower()}" for r in RISKS if counts.get(r))


# ----------------------------------------------------------------------------------------------------------- scans

def _alive(scan_id: str) -> bool:
    """Whether a scan's process is still at work: a finished scan's correlations are worked out after its status changes."""
    from spiderfoot.scan.liveness import ALIVE_KEY, _redis
    client = _redis()
    try:
        return bool(client and client.exists(ALIVE_KEY.format(scan_id=scan_id)))
    except Exception:
        return False


def _duration(seconds: float) -> str:
    minutes = round(seconds / 60)
    if minutes < 1:
        return "less than a minute"
    hours, minutes = divmod(minutes, 60)
    return " ".join(p for p in (_plural(hours, "hour") if hours else "", _plural(minutes, "minute") if minutes else "") if p)


def _scan_event(cur: Any, scan: dict[str, Any]) -> dict[str, Any]:
    kind, scan_id, target = _ENDED[scan["status"]], scan["guid"], scan["seed_target"]
    name = scan["name"] or target
    took = _duration((scan["ended"] - scan["started"]) / 1000) if scan["started"] and scan["ended"] else ""
    data: dict[str, Any] = {"scan_id": scan_id, "scan_name": name, "status": scan["status"]}
    lines = [f"Target: {target}"]
    if kind == "scan.finished":
        cur.execute("SELECT rule_risk, rule_id, title FROM tbl_scan_correlation_results WHERE scan_instance_id = %s", (scan_id,))
        found = cur.fetchall()
        # the scan before this one of the same target, to tell what is new
        cur.execute("SELECT guid FROM tbl_scan_instance WHERE seed_target = %s AND status = 'FINISHED' AND guid <> %s "
                    "AND started < %s ORDER BY started DESC LIMIT 1", (target, scan_id, scan["started"]))
        previous = cur.fetchone()
        known: set[tuple[str, str]] = set()
        if previous:
            cur.execute("SELECT rule_id, title FROM tbl_scan_correlation_results WHERE scan_instance_id = %s",
                        (previous["guid"],))
            known = {(r["rule_id"], r["title"]) for r in cur.fetchall()}
        fresh = [r for r in found if (r["rule_id"], r["title"]) not in known]

        def count(rows: list[dict[str, Any]]) -> dict[str, int]:
            return {level: n for level in RISKS if (n := sum(1 for r in rows if r["rule_risk"].upper() == level))}

        data.update(risks=count(found), new_risks=count(fresh), first_scan=not previous)
        title = f"Scan finished: {name}"
        lines.append(f"Correlations: {_risk_text(data['risks']) or 'none'}")
        if previous and found:
            lines.append(f"New since the previous scan: {_risk_text(data['new_risks']) or 'none'}")
        top = sorted(fresh if previous else found, key=lambda r: RISKS.index(r["rule_risk"].upper())
                     if r["rule_risk"].upper() in RISKS else len(RISKS))[:5]
        lines += [f"- {r['rule_risk'].capitalize()}: {' '.join(r['title'].split())[:200]}" for r in top]
    else:
        title = f"Scan {'failed' if kind == 'scan.failed' else 'stopped'}: {name}"
        if kind == "scan.failed":
            lines.append("The scan's log says why.")
    if took:
        lines.insert(1, f"Ran for {took}")
    return {"dedup_key": f"scan:{scan_id}:{scan['started']}", "type": kind, "target": target, "title": title,
            "message": "\n".join(lines), "link": f"/scans/{scan_id}", "data": data}


def announce_scans() -> int:
    """Make an event of every scan that ended since the last look. Returns how many."""
    since = store.get_setting("since")
    if not since:                                   # the first run: scans that ended before this feature are not news
        store.set_setting("since", str(store.now()), only_if_unset=True)
        return 0
    oldest = max(int(since), store.now() - LOOK_BACK) * 1000
    with store.cursor() as cur:
        # a scan that could not be started has no end time, only a creation time
        cur.execute("SELECT guid, name, seed_target, COALESCE(started, 0) AS started, COALESCE(ended, 0) AS ended, status "
                    "FROM tbl_scan_instance s WHERE status = ANY(%s) AND GREATEST(ended, created) >= %s AND NOT EXISTS ("
                    "SELECT 1 FROM tbl_notify_event e WHERE e.dedup_key = 'scan:' || s.guid || ':' || COALESCE(s.started, 0)) "
                    "ORDER BY ended LIMIT 100", (list(_ENDED), oldest))
        scans = cur.fetchall()
        events = [_scan_event(cur, scan) for scan in scans if not _alive(scan["guid"])]
    return sum(emit(event) for event in events)


# -------------------------------------------------------------------------------------------------------- domains

def domain_changed(domain: str, changes: list[dict[str, Any]], checked: int) -> None:
    """Tell about the changes one check of a watched domain found."""
    words = {"new": "New", "gone": "Gone", "back": "Back", "moved": "Moved"}
    counts = {k: n for k in words if (n := sum(1 for c in changes if c["kind"] == k))}
    lines = []
    for c in changes[:15]:
        detail = {"new": ", ".join(c["new"]), "back": ", ".join(c["new"]), "gone": "no longer has an address",
                  "moved": f"{', '.join(c['old'])} to {', '.join(c['new'])}"}[c["kind"]]
        lines.append(f"{words[c['kind']]}: {c['hostname']} ({detail})")
    if len(changes) > 15:
        lines.append(f"and {len(changes) - 15} more")
    emit({"dedup_key": f"domain:{domain}:{checked}", "type": "domain.changed", "target": domain,
          "title": f"{domain}: " + ", ".join(f"{n} {words[k].lower()}" for k, n in counts.items()),
          "message": "\n".join(lines), "link": f"/monitoring?domain={domain}", "data": {"changes": changes[:200]}})


def domain_check_failed(domain: str, reason: str, checked: int) -> None:
    emit({"dedup_key": f"domain-failed:{domain}:{checked}", "type": "domain.check_failed", "target": domain,
          "title": f"{domain} could not be checked", "message": f"Three checks in a row failed. The last one: {reason}",
          "link": f"/monitoring?domain={domain}", "data": {"reason": reason}})


# --------------------------------------------------------------------------------------------------------- sending

def _message(row: dict[str, Any], base_url: str) -> destinations.Message:
    link = f"{base_url}{row['link']}" if base_url and row["link"] else ""
    return destinations.Message(id=row["event_id"], type=row["type"], target=row["target"], title=row["title"],
                                text=row["message"], created=row["created"], link=link, data=row["data"])


def _send(destination: dict[str, Any], message: destinations.Message) -> None:
    if destination["kind"] == "email":
        destinations.send_mail(store.get_mail_server(), destination["settings"]["to"], message)
    else:
        destinations.send(destination["kind"], destination["settings"], store.read_secrets(destination), message)


def deliver() -> int:
    """Send what is waiting. Returns how many messages arrived."""
    due = store.due_deliveries(_BATCH)
    if not due:
        return 0
    base_url, sent = store.get_setting("public_url"), 0
    for row in due:
        target = store.get_destination(row["destination_id"])
        if target is None:
            continue
        if not target["enabled"]:
            store.finish_delivery(row["id"], "failed", "The destination was switched off")
            continue
        try:
            _send(target, _message(row, base_url))
        except Exception as e:
            known = isinstance(e, destinations.SendError)
            why = str(e) if known else f"The message could not be sent ({type(e).__name__})"
            log.warning("Notification to '%s' failed (attempt %d): %s", target["name"], row["attempts"] + 1, why)
            store.note_result(target["id"], why)
            if (known and e.permanent) or row["attempts"] >= len(RETRY_WAITS):
                store.finish_delivery(row["id"], "failed", why)
            else:
                store.postpone_delivery(row["id"], why, max(RETRY_WAITS[row["attempts"]], e.wait if known else 0))
        else:
            store.finish_delivery(row["id"], "sent")
            store.note_result(target["id"])
            sent += 1
    return sent


def send_test(destination: dict[str, Any]) -> str:
    """Send a test message now. Returns "" when it arrived, or what went wrong.

    A destination without an ``id`` is not a saved one: an address to try the mail server with.
    """
    base_url = store.get_setting("public_url")
    message = destinations.Message(
        id=store.new_id(), type="test", target="", title="Test message", created=store.now(),
        text=f"Messages from SpiderFoot reach \"{destination['name']}\".", link=f"{base_url}/notifications" if base_url else "")
    error = ""
    try:
        _send(destination, message)
    except destinations.SendError as e:
        error = str(e)
    except Exception as e:
        log.warning("Test message to '%s' failed: %s", destination["name"], type(e).__name__)
        error = f"The message could not be sent ({type(e).__name__})"
    if destination.get("id"):
        store.note_result(destination["id"], error)
    return error


# ------------------------------------------------------------------------------------------------------- the loop

def run_once() -> bool:
    """One turn of the loop. False when another API worker is at it."""
    from spiderfoot.scan import subdomain_monitor
    conn = psycopg2.connect(store.dsn(), connect_timeout=5)
    try:
        conn.autocommit = True                      # the lock belongs to the connection: no transaction stays open
        with conn.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_lock(hashtext('spiderfoot-notify-loop'))")
            if not cur.fetchone()[0]:
                return False
        for step in (announce_scans, subdomain_monitor.start_due_checks, deliver, store.delete_old):
            try:
                step()
            except Exception as e:                  # one step failing must not hold up the others
                log.warning("Notifications: %s failed: %s: %s", step.__name__, type(e).__name__, e)
        return True
    finally:
        conn.close()


def start_thread() -> threading.Thread | None:
    """Run the loop in a daemon thread. None without a database."""
    if not os.environ.get("SF_POSTGRES_DSN"):
        return None

    def _loop() -> None:
        while True:
            time.sleep(LOOP_SECONDS)
            try:
                run_once()
            except Exception as e:
                log.warning("Notifications are waiting for the database: %s", type(e).__name__)

    thread = threading.Thread(target=_loop, daemon=True, name="notifications")
    thread.start()
    return thread
