# Quad9 and scanning under load

**Quad9 was found unreliable on this network under scan load, and has been replaced** by AdGuard's unfiltered resolver
(`94.140.14.140#unfiltered.adguard-dns.com`), on this installation and as SpiderFoot's default
([why](dns.md#why-the-default-is-adguard-unfiltered)).

These are the findings from one installation on 29 December 2026. The cause of the failed lookups is **not proven**, and
other networks may see something else. Times are local (UTC+8).

## What happened

While several scans ran at once, sf-dns could not complete a large share of its lookups through its DNS server, Quad9
`9.9.9.10` over DNS over TLS (port 853). Connections were closed at first, and later they mostly timed out. The sf-dns
container stayed healthy: no restart and no out-of-memory kill.

| Time | What sf-dns showed |
|---|---|
| from about 07:30 | first failures, as the scans got going |
| 07:45 | more than 21,000 failures at once |
| by 07:50 | about 26,000 of roughly 74,000 lookups unanswered; a second drop at 07:49 |
| 07:52 to 07:59 | 400 to 1,400 failures a minute |
| after 08:02 | about 10 a minute |

Its totals at 08:00: 38,230 answered by the public server, 12,890 by the local network, 72,486 from the cache,
34,828 `servfail`, 105 `refused`.

A scan that loses lookups may be missing results. At 09:13 one scan failed outright: its single start check of
`9.9.9.10` timed out, so it collected nothing. The start check is now tried four times before a scan fails
([DNS in scans](dns.md)). That does not fix the failing connections.

## The installation and the load

| Part | Size |
|---|---|
| Virtualisation host | Intel i5-10600K (6 cores, 12 threads), 32 GB, an older machine |
| Container running the stack | 6 cores, 16 GB |
| Reverse proxy container | 1 core, 1 GB; a second core was added at 08:11 |

The scans included a Full Footprint of internal hosts, reached through that reverse proxy, and a Passive Only scan of an
external domain.

## Testing port 853 without sf-dns

New connections to port 853 were opened from the host that runs the stack, bypassing sf-dns. Cloudflare `1.1.1.1` is in
the table only as a control: it answers "can this network make these connections at all?".

| When | `9.9.9.10` | `149.112.112.10` (Quad9's second address) | `1.1.1.1` (control) |
|---|---|---|---|
| about 08:00 | 2 of 20, then 8 of 20 | 11 of 20 | 20 of 20 |
| about 08:05, three samples | 4 or 5 of 10 | not tested | 10 of 10 |
| about 08:12, after the second proxy core | 12 of 20 | not tested | 20 of 20 |

### Retest later that morning

| When | To | Succeeded | Conditions |
|---|---|---|---|
| 09:24 | Quad9 `9.9.9.10` | 11 of 20 | |
| about 09:30 | AdGuard's unfiltered service | 20 of 20 | it also answered SURBL's test names |
| 10:13 | Quad9 `9.9.9.10` | 20 of 20 | one external scan still running |
| about 13:05 | Quad9 `9.9.9.10` | 20 of 20 | idle: all scans finished |

Quad9 passed when idle. That fits failures that follow load, but does not prove it: it is one run, hours after the
failures, and Quad9 was not tried again during a large scan.

From 10:21 this installation used AdGuard's unfiltered service (`94.140.14.140`) instead, and four scans ran with no DNS
failures. Those scans were not compared like for like with the morning's load, so this does not show that AdGuard would
hold up where Quad9 did not.

### Seen in the first tests

- Pings to Quad9 lost nothing, so the address was reachable.
- At about 08:05 the scanner was opening only 3 to 8 new TCP connections a second, and Quad9 was still failing.
- The same host failed to reach Quad9 without sf-dns, so sf-dns itself is not the fault.

## What the server was doing

Sampled with scans running, from about 08:00:

| Measure | Seen |
|---|---|
| Virtualisation host | about 75% of CPU idle, no memory pressure, little disk wait, no network errors |
| Connection tracking | a few thousand entries at most, limit 262,144 |
| Reverse proxy | 60 to 75% of its one core: the tightest spot |
| Scan worker | peak 4.6 GB of its 6 GB |
| Scanner to the proxy | peak about 3,186 requests a second, including refused ones |
| Proxy rate limit | 4,000 to 43,000 refusals a minute |

After the second core the proxy had headroom, and the refusals went on: the rate limit causes them, not the CPU. The fall
in sf-dns failures began before the core was added, so the core did not cause it.

## Not proven

- Whether Quad9, the internet provider or the network gateway drops the connections. The gateway could not be read.
- Whether the scan load caused it. Failures started as the scans did, but went on at a low connection rate.
- What the server was doing during the first burst, which was not measured.

## What is left open

The cause. To look for it, set Quad9 again and run a load like the morning's, repeating the port 853 test during it. If it
fails only then, the failures follow load. If it fails when idle too, try from another internet connection, and read the
gateway's logs for blocked or intercepted traffic on port 853 or to `9.9.9.10`, and its CPU, memory and session count.

Changes merged after these tests make scans open fewer DNS lookups while many fail, and add
**Settings > Network Tuning**. A later test therefore does not put the same load on the server.

Whatever the server, repeat any scan that ran while lookups failed. Cloudflare was a test control only, not a
replacement.

## The reverse proxy's rate limit

Separate from DNS, and triggered by the same scans. A scan of sites behind your own rate limiting reverse proxy
brute-forces paths far faster than the limit, and everything from the scanner's address shares one count. That includes
SpiderFoot's own searches, if SearXNG is behind the same proxy.

- The limit here was raised to 300 requests a second per visitor address. In the logs, apart from the scanner, the busiest
  second was 211 requests, and 99% of busy seconds had 34 or fewer.
- A higher limit does not make room for a scan. Slow the tools instead: ffuf's `rate_limit` (it was unlimited, with 40
  threads) and gobuster's threads (10).
- ffuf and gobuster treated a refused request (HTTP 429) as "path not found", so results could be lost without a word.
  This was found in the code and reproduced against a test server, not counted in these scans. Refused paths are now
  asked again more slowly, and what stays unchecked is named ([refused paths](refused-paths.md)).
