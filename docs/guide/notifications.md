# Notifications and monitoring

SpiderFoot can send a message when a scan ends or when a domain you watch changes. Two pages set this up:

- **Notifications** (under Configure): where messages go, which events send one, and what was sent.
- **Monitoring** (under Investigate): the domains SpiderFoot watches, and what changed on them.

The bell in the sidebar (**Recent alerts**) shows the same events to everyone who can sign in, with no set-up.

## Getting messages

1. Open **Notifications** and choose **Add destination**. **Save and test** saves it and sends a test message straight away.
2. Under **Rules**, pick one of the three starting points or make your own. No message is sent until there is a rule.

| Destination | What it needs |
|---|---|
| Slack | an incoming webhook URL |
| Discord | a channel's webhook URL |
| Microsoft Teams | the URL of a Teams workflow that posts to a channel or chat |
| ntfy | a topic on ntfy.sh or your own server; the ntfy app on your phone shows it |
| Email | the recipients. An administrator sets the [mail server](#the-mail-server) once for everyone |
| Webhook | any address that takes a JSON POST, such as Home Assistant or n8n |

**An address on your own network** is refused unless "This address is on my own network" is ticked, which only
an administrator can do. Addresses inside SpiderFoot's own containers are always refused.

Webhook addresses, passwords and secrets are stored encrypted with a key made from `SF_JWT_SECRET`, and the API never
returns them. If that setting changes, the destination says so and you enter them again.

Messages go straight from the API container to the destination. They do not use the proxy or Tor settings for scans.

**Links in messages** use the address your browser had when the first destination was added. Change it under the list of
destinations if others reach SpiderFoot at another address.

### The mail server

An administrator sets it under **Settings**, **Mail Server**, and sends a test message from there. Every email destination
uses it, and it is also what sets the sender. It can be on your own network. Export and Import leave it out, and Reset
removes it.

| Security | Usual port | For |
|---|---|---|
| STARTTLS | 587 | most providers, with a user name and password |
| TLS | 465 | providers that ask for it |
| None | 25 | a server on your own network that offers neither encryption nor sign-in. Leave the user name empty |

A server without sign-in often accepts mail only for its own domain. If messages land in the spam folder, use a sender
address whose domain lists the mail server in its SPF record, or signs mail with DKIM.

### Rules

A rule says which events send a message, for which targets, and where to. The events:

| Event | When |
|---|---|
| A scan finishes | after its correlations are worked out. It can be limited to a lowest risk, and to correlations that the previous scan of the same target did not have |
| A scan fails | also when the scan's worker stopped without saying so |
| A scan is stopped | someone stopped it |
| A watched domain changes | a check found a new, gone, returned or moved host |
| A watched domain cannot be checked | once, after three failed checks in a row |

If two rules match one event and share a destination, it gets one message.

### When a message does not arrive

**History** lists the messages of the last 30 days. A message that fails is tried again after 1 minute, 5 minutes,
30 minutes, 2 hours and 6 hours. A refusal that will not change, such as a deleted webhook, is not repeated. History gives
the reason, and **Send again** tries a failed one once more.

### Checking a webhook's signature

A webhook receives:

```json
{
  "id": "79d8af65159c4103", "event": "scan.finished", "target": "example.com",
  "title": "Scan finished: Weekly example.com", "message": "Target: example.com\n...",
  "link": "https://spiderfoot.example.com/scans/1A2B3C4D", "created": 1798060983,
  "data": {"scan_id": "1A2B3C4D", "status": "FINISHED", "risks": {"HIGH": 1}, "new_risks": {"HIGH": 1}}
}
```

The events are `scan.finished`, `scan.failed`, `scan.stopped`, `domain.changed`, `domain.check_failed` and `test`. The
same `id` can arrive twice if your server took a message but its answer got lost.

With a signing secret, each request has a header `X-SpiderFoot-Signature: t=<time>,v1=<signature>`. The signature is the
HMAC-SHA256 of the time, a dot and the body exactly as received:

```python
import hashlib, hmac, time

def is_genuine(secret: str, header: str, body: bytes) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    expected = hmac.new(secret.encode(), parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts["v1"]) and abs(time.time() - int(parts["t"])) < 300
```

## Watching a domain

**Monitoring** checks a domain every 6 hours to every week. A check collects host names from public certificate logs
([crt.sh](https://crt.sh)) and from your finished scans of the domain, then asks DNS for their addresses. It is passive: it
never contacts the hosts. It does send the domain's name to crt.sh, through the proxy in Settings if one is set.

The first check only notes what is there. After that, a check reports a host that is:

- **New**: it has an address and was not known before.
- **Gone**: it has no address any more. DNS is asked a second time before this is reported.
- **Back**: it was gone and has an address again.
- **Moved**: it has an address in a network it was never seen in (a /24, or a /48 for IPv6). Sites that rotate addresses
  inside the same networks do not count as moved.

If DNS does not answer, the check counts as failed and nothing is reported as gone. If only crt.sh does not answer, the
check goes on with the known hosts, and the page says that a new host may be missing.

A host shows up only if it had a public certificate, appeared in a scan or is already known, so run a scan now and then for the
rest.

## Who can do what

| Role | Notifications | Monitoring |
|---|---|---|
| viewer | see destinations, rules and history | see domains and changes |
| analyst | the same | also add, pause, check and change domains |
| operator | also change destinations, rules and the address in links | also stop watching a domain |
| admin | also set the mail server, and allow addresses on your own network | the same |

## In the API

The routes are `/api/v1/notifications/...` and `/api/v1/monitor/...`; see the reference at `/api/docs`. They replace the
`webhooks`, `webhook-delivery` and `notification-rules` routes, which forgot everything at a restart and never sent a
scan's result.

Upstream's `SF_NOTIFY_*` variables are no longer read. If you set them yourself, add a destination and a rule here instead.
A schedule's `notify_on_change` field has no effect: a rule covers scheduled scans like any other.
