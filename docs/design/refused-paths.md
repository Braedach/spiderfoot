# Paths a server refused (ffuf and gobuster)

A proxy or WAF that limits requests answers **HTTP 429**. ffuf and gobuster report only the status codes they are given,
so a refused path looked like a path that does not exist, and nothing said so. With a limit of 100 requests a second on a
test server, both missed pages that were there.

The limit is someone's decision about their own service. SpiderFoot obeys it: it slows down and asks again. It does not
change addresses, headers or anything else to get past it.

## What happens

1. A folder is asked in runs of about a minute at the pace of the moment. Without a request ceiling, and while nothing
   was refused, one run asks for the whole list.
2. **ffuf**: its audit log gives the status of every request, also of those its own filters drop (auto-calibration drops the
   429 page when the site is already refusing). The log goes through a named pipe, never to disk. A 503 with Retry-After
   counts as a refusal too.
3. **gobuster**: 429 is added to the status codes it reports, and its error lines name the words that got no answer. When it
   refuses to start because its first request got a 429, none of the paths count as checked.
4. What has no answer is asked again after the rest of the list.
5. **The pace follows the answers, not the clock.** While the bulk of a run is answered (at most 5% refused or
   unanswered; at most 3 paths of a small run) it doubles, until the share of the request ceiling is what limits it: then
   the site is no longer held back.
6. Otherwise it slows down: after refusals to 70% of the rate that got through and at most half of the pace that was
   refused, after unanswered paths to half; never under 2 a second. After refusals the next run waits 10 seconds or the
   server's Retry-After (at most 60). Two runs in a row without any answer end the folder.
7. Later folders on the same site start at that pace. It is forgotten ten minutes after it was last set.

SpiderFoot sets no speed for particular hardware or network links: only what the site answers moves the pace.

## Limits

| Setting | Default | Meaning |
|---|---|---|
| `retry_seconds` | 900 | Most extra time for one folder |
| `retry_total_seconds` | 7200 | Most extra time for one module in one scan |

A folder on a site with a remembered pace gets its usual run time (`max_runtime` or `run_timeout`) and the retry time,
no more. Only the time beyond the usual run counts against the total. Waiting for a share of the
[request ceiling](target-rate.md) is not counted.

What is left when the time is used up, or after two rounds without an answer, is counted in the scan log (with the first 20
paths) and under "Sources not fully checked".

## Not covered

- A WAF that answers a block with 403 or a normal page. 403 is a status both tools report, so such answers look like finds;
  the catch-all and uniform-answer limits drop them when there are many.
- gobuster's remote execution over SSH.
- A gobuster run stopped at its time limit does not say how far it got. Every path of that run without a find then
  counts as unchecked.
- The other tools (nikto, nuclei, httpx, katana) are not changed here.
