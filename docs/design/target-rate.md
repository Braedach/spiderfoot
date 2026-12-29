# One request ceiling per target

Each web tool had its own limit, several ran at once, and ffuf and gobuster had none. On a test install one reverse proxy
received about 92,000 requests a minute from one scan.

**Settings > Network > Requests a Second per Target** (`_targetrate`, `SF_TARGET_RATE`, default 100, 0 = no ceiling)
is shared by ffuf, gobuster, nuclei, httpx and katana, across all running scans.

## Shares

- A tool takes a share before it starts and gives it back when it ends: at most **half** the ceiling, or its own limit
  when that is lower. So two tools can work on one address at the same time.
- With less than a **quarter** left it waits, and says so in the scan log.
- Targets are counted by **address**: many names behind one proxy are one target. A tool with a list of targets takes the
  share on all of them, because its limit holds for the whole list.
- The shares are in Redis, because each scan has its own process. A share that is not renewed for 60 seconds is dropped.

## Time limits

A slower tool gets a longer run, never a shorter list. ffuf and gobuster get time from the length of their list; nuclei,
httpx and katana get as much more as they are slower than their own limit. Waiting and the extra time do not count
against nuclei's `total_budget`.

## Scans take longer

Against one address: ffuf and gobuster are bounded where they had no limit, and httpx and katana go from 150 to at most
50 requests a second. nuclei's own limit is 50, so it changes only when others hold the ceiling.

## Not counted

nikto, sqlmap, arjun, dalfox and other tools, SpiderFoot's own page requests (the spider and the modules that fetch from
the target) and port scans. A limit of the target below the ceiling is still handled: see
[refused paths](refused-paths.md).
