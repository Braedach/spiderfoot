# Quota guard

When an API key's quota is used up, every further request to that provider fails the same way for the rest of the
scan. Before the guard, a module that found this out could still send hundreds of requests: a VirusTotal sweep of a
/24 asked about every address after the daily allowance was gone, each one answered "429 Quota Exceeded". The guard
stops that at the first such answer.

It lives in the module base class (`SpiderFootModernPlugin.fetch_url`, helpers in `spiderfoot/plugins/quota_guard.py`),
so every module that makes its requests with `fetch_url` is covered without changes of its own.

## What it does

1. After each request, it reads the answer. A 429 that names a short wait, or none, may only be a per-minute limit that
   another scan with the same key is also using, so the request is first made again after a pause (20 and then 65 seconds,
   or the time the provider names). See [simultaneous scans](simultaneous-scans.md). If it is still refused, a **429** that does not ask for a short wait (no `Retry-After`, or one over
   15 minutes) means the quota is used up. Modules can list other codes (`quota_codes`, for example 402 "credits used
   up").
2. It logs **one** error in the scan log, naming the provider and when the quota comes back, for example:
   `VirusTotal API quota exceeded (HTTP 429 Quota Exceeded). sfp_virustotal makes no more requests in this scan; the
   quota resets at 2026-12-21 00:00 UTC (in 12h 38m).`
3. It puts the module in error state, so it takes no more events, and refuses every later request to that host
   without sending it (the module gets an answer with no code and status `quota-exceeded`). Loops already running
   inside the module (a netblock sweep, paging) stop sending at once.

A new scan starts with the guard cleared.

The scan also records that the quota was the reason, with the reset time, for the scan page and the AI report
([module outcomes](module-outcomes.md)).

## When the quota comes back

In this order: the provider's `Retry-After` header (seconds or a date), an `X-RateLimit-Reset` / `RateLimit-Reset`
header (seconds or a Unix time), then the module's `quota_reset` setting (`hourly-utc`, `daily-utc`, `monthly-utc`).
When none says, the message says the provider did not say when. A module can work it out itself by overriding
`quotaResetTime(result)`.

VirusTotal answers 429 for its per-minute limit and for its hourly, daily and monthly allowances alike. On a 429 the
module asks VirusTotal's quota summary (`/users/{key}/overall_quotas`) which allowance is used up: daily resets at
00:00 UTC the next day, monthly at 00:00 UTC on the 1st, hourly at the top of the hour. If none is used up, it was the
per-minute limit: the module waits a minute and carries on. If the summary does not answer, it stops and reports the
daily reset.

## Which modules it covers

Every module with an API key (any option named `api_key`, `*_api_key`, `*_token`, `*_secret`, `key` and so on) that
holds a value. Keyless modules keep their own 429 handling, because a 429 from a free service is usually a short rate
limit. Class settings a module can change:

| Setting | Default | Use |
|---|---|---|
| `quota_guard` | `None` (on when a key is set) | `True` for a keyless service with a hard quota, `False` to turn it off |
| `quota_codes` | `("429",)` | add `"402"` where the provider answers 402 when paid credits are used up |
| `quota_429_strikes` | `1` | 429s in a row before it trips: 2 for a module that waits and retries once, 3 for providers whose 429 is usually a per-second ceiling. Other quota codes trip at once |
| `quota_stop_module` | `True` | `False` for a module that asks several providers with their own keys: only the host with the used-up quota is cut off |
| `quota_reset` | `None` | `"daily-utc"`, `"monthly-utc"` or `"hourly-utc"` when the provider resets on the clock |

Providers that report a used-up quota inside a 200 answer can override `quotaExhausted(result)` (return True, False,
or None for the default rule), or call `self.quotaExceeded(url=..., reset=..., detail=...)` themselves.

## Refusals that look like answers

Some services answer HTTP 200 and put the refusal in the text: "API count exceeded", `{"error": "Daily limit exceeded"}`,
`{"message": "Invalid API key"}`. `fetch_url` reads such an answer with `spiderfoot/plugins/refusal.py`, for every module
whose type says that it asks one service (`ReachOut.ONE`).

- **Where it looks:** a text of at most 300 characters and three lines; the message fields of a JSON object of at most
  4,000 characters (`error`, `message`, `detail`, `reason`, `status` and so on); the whole title of a small HTML page.
- **What it leaves alone:** an object with results in it, or with a title, author or name beside its message (a paste or a
  commit can be about a rate limit); a text with a host name, address or link on a line of its own; "mailbox over quota".
- **When it is wrong all the same**, for a short document that reads just like a refusal, no result is lost: the module
  always gets the answer unchanged. The document is asked for again and listed as not fully checked.
- **What it does:** it logs the service's words once, and counts the request as refused, so the module's outcome names the
  reason ([module-outcomes.md](module-outcomes.md)). A passing limit is asked about again later in the scan
  ([second-chances.md](second-chances.md)). A used-up quota is also asked about again, and stops the module when two
  different requests in a row get the same words. Different words never stop it or make its other requests wait. A refused key is not asked about again, and does not stop the module.
- **The cache** (`cache_put`) takes no refusal. A module that keeps a downloaded list in memory must check
  `self.answerMissing()` first.
- `read_refusals = False` switches it off for a module that reads the messages of its service itself.

`test/unit/test_refusals.py` gives every such module a refusal with HTTP 200 and fails when the outcome is "ran". It can not
know how each real service words a refusal: a sentence the patterns do not know still looks like an answer.

HackerTarget reads its own answers: `X-API-Count` and `X-API-Quota` come with every one, and any line that is not a host name
is a message, whatever it says. `spiderfoot/plugins/shared_answers.py` keeps its answers for 24 hours (in Redis, or the cache
folder without it), so that the next scan does not spend the allowance on the same question. A refusal is never kept. With
`reuse_hours` at 0 (Modules page) every scan asks afresh, and the new answer replaces the kept one.

## Tuned modules

VirusTotal (daily UTC, quota summary); DeHashed and RocketReach (2 strikes); Datalastic, SubDomainRadar,
LeakCheck and AbstractAPI (3 strikes); Intelligence X, X-Force, SubDomainRadar, ipregistry, NeutrinoAPI, WhoisFreaks
and Blockchain Analytics (402 counts); AbstractAPI, Blockchain Analytics, Bug Bounty and CVEs by Software Version (only
the provider's host is cut off).

RocketReach used to call the API with `requests` directly; it now goes through `fetch_url` and is covered (2 strikes:
a short 429 is waited out first).

Optional key, with the guard on either way: Maltiverse (about 20 lookups a day without a key, 25 on the free plan, daily UTC).

Not covered: modules that make requests outside `fetch_url` (CVEs by Software Version's NVD and GitHub calls).
