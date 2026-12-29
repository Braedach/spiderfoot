# Gentle scans: hosts that drop what comes too fast

Many firewalls limit the new connections one address may open, often to 50 per second or 50 at a time, and drop the rest
without a word. A port scanner then reports an open port as closed, and a TLS tool waits until its time is up. The same
target showed 6 open ports in one scan and 1 in the next, with the same settings. That such a limit was the cause is likely
but not proven.

## Pace

| Tool | Default | Before |
|---|---|---|
| naabu | 40 probes a second | 1,000 |
| nmap, one host | at most 40 probes a second (`max_rate`, 0 = no limit) | no limit |
| nmap, a network block | unchanged: its probes go to many hosts | |
| ffuf | 15 requests at a time, 10 minutes at most | 40 requests, 5 minutes |

The 100 most common ports take about 8 seconds at this pace. A long port list is sent as fast as it needs to be done in half
of the tool's time limit (`spiderfoot/scan_pace.py`), so scanning all ports still works. A naabu rate you set yourself is
kept as it is. A saved setting that equals the old default gives way to the new one.

There is no limit over all tools together: several can still work on one host at the same time.

## A second look when the scan is quiet

Some answers are missing only because the host was busy with the other tools. These modules keep such hosts and ask again in
`finish()`, when everything else is done. First they open one plain connection to each, eight at a time. Only a host that
accepts it is asked again, so a hundred names without a server cost about two minutes at worst.

| Module | Asked again | How |
|---|---|---|
| naabu | hosts without an open port, where 443 or 80 does answer | at half the pace, once for each address, reported for every name on it |
| nikto | servers that did not answer its first request | twice the time for each answer |
| sslscan | hosts that did not finish, connect or answer in time | twice the time; what the first run had printed is kept when the second gives no more |
| sslcert | hosts that did not answer in time or cut the connection | twice the time |
| spider | hosts and ports that gave no page | 20 seconds for a page |
| testssl.sh | servers it could not connect to | one more run. Addresses of a range that stay silent are not counted: most are not in use |
| sslyze | servers it could not connect to, and single checks that did not finish (not one the server refuses without a client certificate) | one more run, of only what gave no answer |
| Interesting File Finder | linked files whose check got no answer | twice the time; after three files without an answer the rest of that site is left |
| katana | sites that refused part of the crawl | one slow crawl, see below |

What still gives no answer is named in the scan log and under "Sources not fully checked". For testssl.sh and sslcert, a host
that says itself that nothing listens on the port is not a gap.

## Sites that say "too many requests"

A web server or reverse proxy often allows a number of requests per minute from one address. For modules that open the pages
of the target (not for tools, which are separate programs), an HTTP 429 does this:

1. The request is made again after the time in Retry-After, or after 5 and then 15 seconds. A site that asks for more than
   60 seconds is not waited for at once. A module waits no more than 5 minutes in all for this in one scan.
2. From then on 0.25 seconds pass between two requests to that address, doubled with each new refusal, at most 1 second.
   The pace holds for all modules and scans, and for all sites on the same address, because a proxy counts them together.
   It ends ten minutes after the last refusal, however many requests were made in the meantime.
3. The **spider** keeps the pages that were still refused. After 5 in a row it leaves the rest of that site alone too. At the
   end of the scan it asks for them slowly, follows their links, and repeats this while pages keep coming, for 15 minutes at
   most. The limits on pages and levels hold over both rounds.
4. Pages that stay unread are counted per site in the scan log, stored with the code 429, and listed under "Sources not
   fully checked" as "Rate limited". The text of the refusal is not stored as the content of the page.

A 503 with Retry-After counts as a refusal for the spider too.

**katana** is a separate program, so none of this reaches it. It crawls at up to 150 requests a second and drops an answer whose
text it has seen before, so of all refused pages with the same text it reports only the first. One HTTP 429 in its output
therefore means: some pages were refused, and how many is not known. At the end of the scan all such sites are crawled once more
in one run, with at most 5 requests a second (the spider reads its refused pages at the same time) and `-disable-unique-filter`. katana then reports every refusal, and waits longer
after each one, up to 30 seconds. The run takes 15 minutes at most. It adds what is new, and the pages that were refused again
are counted and named.

ffuf and gobuster, which guess paths, are the exception among the tools: see [refused paths](refused-paths.md).

## https on TLS ports

`http://host:443/` is what a crawler makes of an open port without its scheme. Web tools that got it spoke plain HTTP to a
TLS port, and ffuf spent about 95 seconds on each such address for nothing. `web_url()` in `spiderfoot/url_targets.py` turns
it into `https://host/` for all of them. The spider tries https first on 443, 4443, 8443 and 9443, and on any port it no
longer takes an HTTP 400 for the site when https gives a page.
