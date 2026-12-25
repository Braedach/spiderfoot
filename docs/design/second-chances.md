# Second chances: a source that does not answer

A timeout, a refused connection or an HTTP 502 says nothing about the name or address that was asked about. It must not
cost a result, and it must not switch a module off. This is how a scan deals with it
(`spiderfoot/plugins/second_chance.py`, a part of every module through `SpiderFootModernPlugin`).

## Time to answer

The general "seconds before giving up" setting is 5. That suits web pages, but most modules used it for the services they
depend on too, and some had an even shorter one of their own. Now:

| Request | Time it gets |
|---|---|
| A source the module depends on | at least 30 seconds, and 60 when it is asked again later in the scan |
| A web page | the general setting. A page that does not come is asked for once more, with at least 20 seconds |
| A `.onion` address | at least 60 seconds |

A site that failed twice for one page is not asked twice for its other pages.

## A source that fails

This is for modules that ask one source (those with an API key, and those whose module type says `ReachOut.ONE`). Failing
means no answer, or HTTP 408, 429, 502, 503, 504 or 520 to 524.

1. The request is made once more after 3 seconds. (A 429 is waited out first:
   [simultaneous scans](simultaneous-scans.md).)
2. When that fails too, the event is kept. Once the module has nothing else to do, it gets that event again, up to three
   times. What it had already reported is not reported twice.
3. After two failures in a row the service is **left alone** for 30 seconds, then 60, 90, 120 and 240. New events wait in the
   meantime, so a dead service costs a few requests, not one timeout for each event. One answer puts it back to normal.
4. The scan waits with ending until the service has failed for at least 3 minutes and 4 times. A dead service can
   therefore add about 3 to 5 minutes to the end of a scan that was otherwise done. When it was already dead for longer, it
   adds nothing.
5. What was never answered is counted, logged once as an error, and listed on the scan page and for the AI with its reason
   ([module outcomes](module-outcomes.md)).

A service that does answer, but never with anything of use (a sign-in page instead of a profile), does not count as down.
After 20 such late tries in a row each remaining event is asked only once more. Dark web search engines get one more try at
the end of the scan, because a dead one costs a minute for each search.

HTTP 500 and an empty answer may be about that one request, so it is asked again only once.

**A module no longer switches itself off for this.** Many set `errorState` after any answer they did not expect. While an
event is handled and the last request failed as above, that is not carried out, and the event is kept for later. It still
is after a refused key (401, 403), any other answer, and a used-up quota ([quota guard](quota-guard.md)).

## Tools that run out of time

`toolStopped()` handles a command-line tool that did not finish within its limit:

- **A tool that writes as it goes keeps what it found:** naabu, masscan, nikto, katana, httpx, tlsx, dnsx, massdns, gau,
  subfinder, testssl.sh, dalfox, sqlmap, TruffleHog, nbtscan and onesixtyone. ffuf is told its limit, so it ends by itself and
  writes its results.
- **A tool that writes at the very end is run once more** on that target, later in the scan, with twice the time: sslyze,
  arjun, gitleaks, gowitness, snallygaster, WAFW00F, WhatWeb, Maigret, user-scanner, phonsint and nmap (which keeps the
  hosts of a range that were done). At most five targets for each tool.

testssl.sh gets 10 minutes instead of 5.

`toolAgain()` does the same for a tool that ends by itself without having tested the target (arjun, when a page turns it away).

Some targets are better asked again when the whole scan is quiet, in `finish()`: see [gentle scans](gentle-scans.md).

## Account Finder

It asks hundreds of sites, so it has a way of its own. A site that did not answer about two names in a row is not asked
about the next ones until the end of the scan. Then every site that missed a name is asked again about it, with 20 seconds to answer.
It now runs 40 checks at a time instead of 20: each site still gets one request for each name.

## Web searches

SearXNG answers with what its search engines gave it, also when most of them refused: a thin answer looks like a good one.
Its reply names the engines that did not take part, and `spiderfoot/web_search.py` acts on that:

1. The results that came are used at once.
2. The search is made again after 1, 2.5 and 4 minutes, **only for the engines that refused**, and new results are added.
   SearXNG itself leaves an engine alone for 3 minutes after "too many requests". A CAPTCHA lasts an hour or more, so that is
   tried once.
3. Every running scan searches at half the pace for ten minutes, and slower still after each new refusal.
4. What is still missing is named, engine and search, on the scan page and for the AI. An engine that is broken on the
   server ("parsing error") is named too, but not asked again.

Modules of one scan share the answers, so the same search is never sent twice. The limit in Settings > Web Search counts
for each module, and searches it stopped are listed as well.

## For module authors

- Ask your source with `self.fetch_url()` and everything above is done for you.
- `visit=True` marks a page of somebody else (a search result, a site of the target).
- Without `fetch_url`: `noteReply(host, code)` after an HTTP request of your own, `noteSource(name, answered)` for anything
  else, or `handleLater(reason)` to be given the event again.
- `handleLater(reason, after=60)` when the source is known to need that long.
- `answeredOtherwise()` when a second source gave the answer.
- What a module notes in `self.results` while it handles an event is undone when the event is kept for later, so its own
  "already checked" test does not skip it. Name other such dicts in `dedupe_attrs`.
- `ask_again_later = False` switches all of this off for a module.

## Limits

- Lookups over DNS have their own retries ([DNS](dns.md)).
- A tool that is switched off by its own time limit for one host inside its run (nuclei, nikto) says so only in its log.
