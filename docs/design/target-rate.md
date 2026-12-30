# One request ceiling per target

Each web tool had its own limit, several ran at once, and ffuf and gobuster had none. On a test install one reverse proxy
received about 92,000 requests a minute from one scan.

**Settings > Network > Requests a Second per Target** (`_targetrate`, `SF_TARGET_RATE`, default 100, 0 = no ceiling)
is shared by ffuf, gobuster, nuclei, httpx and katana, across all running scans.

## Shares

- A tool takes a share before a run and gives it back when the run ends: at most **half** the ceiling, or its own limit
  when that is lower. So two tools can work on one address at the same time.
- ffuf and gobuster ask for a folder in **runs of about a minute**, each with a share of its own. So they pick up what
  has become free within one run. When nothing else holds or waits for the address, such a run gets the **whole**
  ceiling; the next tool waits for it to end. nuclei takes a share for each pass, httpx and katana for each run.
- With less than a **quarter** left (or less than it wants, when that is lower) a tool waits, and says so in the scan log.
- Room for the least of everyone who **has waited longer** is left free, so a tool can not be kept out by another that
  starts run after run. A waiting tool that stops asking for 5 seconds gives up its turn.
- A run against a server that answers slowly sends less than it reserved. This is not measured.
- A lowered ceiling (after refusals) **doubles** each time a run of ffuf or gobuster on that address is mostly answered,
  up to the full one. Without such a run it ends ten minutes after the last refusal.
- Targets are counted by **address**: many names behind one proxy are one target. A tool with a list of targets takes the
  share on all of them, because its limit holds for the whole list.
- The shares are in Redis, because each scan has its own process. A share that is not renewed for 60 seconds is dropped.

## Time limits

A slower tool gets a longer run, never a shorter list. ffuf and gobuster get time from the length of their list; nuclei,
httpx and katana get as much more as they are slower than their own limit. Waiting and the extra time do not count
against nuclei's `total_budget`. When refusals have lowered the ceiling of an address, the longer run of ffuf and
gobuster counts as [retry time](refused-paths.md) and ends when that is used up.

## Scans take longer

Against one address: ffuf and gobuster are bounded where they had no limit, and httpx and katana go from 150 to at most
50 requests a second. nuclei's own limit is 50, so it changes only when others hold the ceiling.

## Not counted

nikto, sqlmap, arjun, dalfox and other tools, SpiderFoot's own page requests (the spider and the modules that fetch from
the target) and port scans. A limit of the target below the ceiling is still handled: see
[refused paths](refused-paths.md).
