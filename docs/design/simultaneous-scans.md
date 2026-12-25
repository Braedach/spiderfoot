# Simultaneous scans

Two scans run at a time (`--concurrency=2` in `deploy/docker/Dockerfile.active-scanner`); others wait as *Queued*. Each
runs in a process of its own, so modules, their state and their threads are never shared. What is shared can run short,
and the rule is: **wait and try again rather than fail, and say so when something still could not be checked.**

| Shared | What happens when it runs short |
|---|---|
| API keys and the public address, which providers count requests by | Requests take turns, and a short rate limit is waited out (below) |
| SearXNG | As above. The "seconds between searches" setting counts over all scans, and doubles for a while when a search engine refuses. Engines that refused are asked again later ([second chances](second-chances.md#web-searches)) |
| sf-dns | Answers 96 queries at a time, room for two scans. A lookup without an answer is tried again ([DNS](dns.md)) |
| Cached lists in `/home/spiderfoot/cache` | A file is replaced in one step, so a scan never reads one that another scan is half-way through writing |
| PostgreSQL | A few connections for each scan, of 100 |
| Memory of `sf-celery-worker-active` (6 GB) | Not managed: two scans that both run many external tools share it |

## Rate limits

`SpiderFootModernPlugin.fetch_url` does this for modules whose requests all count towards one provider's limit: those with
an API key, and keyless ones whose module type says they ask one service (`ReachOut.ONE`). A module that visits many
different sites is left alone, and so is one that sets `rate_limit_wait = False`.

1. An HTTP 429 that names no wait, or one of up to 15 minutes, pauses requests to that host **in every running scan**, for
   the time named or 20 seconds. The request is then made again, and once more after 65 seconds, which outlasts a
   per-minute limit.
2. For the next ten minutes, requests to that host take turns with a gap between them: half a second, doubled each time
   the provider complains again, up to 15 seconds. The ten minutes count from its last complaint, not from the last request.
3. Still refused, or refused with a longer wait: the quota is used up and the [quota guard](quota-guard.md) stops the
   module for that scan. **Waiting cannot help here.** Two scans on one key use its daily allowance twice as fast.

Step 3 is for modules with a key. A keyless service that still refuses is asked again later in the scan
([second chances](second-chances.md)).

A module with a known limit sets `shared_gap`, the least number of seconds between two requests over all scans.
VirusTotal's public API uses 15 (4 requests a minute). The state is in Redis (`sf:rate:<host>`,
`spiderfoot/plugins/shared_rate.py`); without Redis each scan keeps its own.

## Stopping one of them

- The stop is stored in the scan's status. A scan that is still starting no longer writes over it, and a scan that has
  just finished stays finished.
- Once stopped, a scan's modules send no more HTTP requests through `fetch_url`, take no more events, and the external
  tools the scan started are ended (`spiderfoot/scan/child_processes.py`). The other scan's are not touched.
- The scan shows *Aborted* when its modules have stopped, after 60 seconds at most.

## A scan that seems to stand still

Slow lookups can go on for a long time without a new result. After five minutes without one, and every five minutes from then
on, the scan log says which modules are busy, how many events each still has to handle and, when its pace is known, roughly how
long that takes. The scan page shows the same beside each module, and so does `GET /api/v1/scans/{id}/progress`
(`waiting`, `left_s`). It is an estimate: new results give modules more to do.

## Expected time

A profile's `timeout_minutes` is how long it usually takes. It was shown as a limit but never applied, and cutting a scan
off there would lose results, so it stays a guide: a scan that passes it says so in its log and on the scan page, and goes
on.
