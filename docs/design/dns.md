# DNS in scans (sf-dns)

Every lookup a scan makes goes through one DNS server in the stack, **sf-dns**. That covers SpiderFoot's own modules and the external tools (nmap, httpx, katana, nuclei, testssl, nikto, gobuster, ffuf and the rest) alike. The two scan workers have sf-dns as their only DNS server, so one policy applies to all of them.

## Why

Many home and small-office gateways intercept every plain DNS query on port 53 and answer it themselves. If the gateway's local domain is the same as a domain you scan, it answers for the whole zone: it returns its own LAN records and says "no such name" for the public ones. A scan of that domain then sees the LAN, not the internet. Encrypted DNS (DNS over TLS on port 853, or DNS over HTTPS) cannot be answered by the gateway in the real server's place.

## The policy

| Query | Answered by |
|---|---|
| Stack names (`sf-redis`, `sf-postgres` ...), any single-label name, `.local`, `.lan`, `.internal`, `.home.arpa`, `.localdomain`, `.dns.podman` | this network's DNS |
| Reverse lookups of private addresses (RFC 1918, 100.64/10, loopback, link-local, IPv6 ULA and link-local) | this network's DNS |
| Every other name | the **DNS server in Settings**, encrypted |
| A name the public DNS does not know (no such name, or no IPv4 and no IPv6 address at all) | then this network's DNS, so a local SearXNG or an internal scan's devices still resolve |
| ... and this network's DNS answers `0.0.0.0` or `::` | the public answer: the name does not exist, or has no address. A filtering DNS service gives these addresses for every name on its block list, also for one that is gone. sf-dns's own log names it |
| The public DNS cannot be reached | an error (SERVFAIL). There is no silent fallback, because this network's answer for a public name may be a rewritten one |

A DNS server setting that was never changed is the default, `94.140.14.140#unfiltered.adguard-dns.com`. With the setting saved empty, sf-dns forwards everything to this network's DNS, and the scan log says its answers may be rewritten.

A name only this network knows is **refused by the scope guard in an External scan**, whatever its address: private IPv4, IPv6 ULA, or a global IPv6 address on your LAN. You do not list your internal names or ranges anywhere. Whether a name is internal is decided by what the internet says about it. A scan marked **Internal** on New Scan keeps those names ([Scope guard](scope-guard.md)). A name with both a public and an internal answer (split-horizon DNS) gets its public answer, in an internal scan too.

The setting is read from the database every 60 seconds, so changing it in Settings needs no restart. Each scan also checks at start that sf-dns answers and that the DNS server can be reached. Each is tried four times, after pauses of 5, 15 and 30 seconds, with every failed try in the scan log. If one still
fails, the scan stops and says why.

### A private address in the results

`INTERNAL_IP_ADDRESS` says that a name led to a private address **as seen from the scanner's own network**. That proves
nothing about the internet, because this network's DNS answers for names the internet does not know. So the encrypted DNS
server is asked about the name as well. When it gives the same private address, `INTERNAL_IP_IN_PUBLIC_DNS` is added, with a
finding of its own ("A private address is disclosed in public DNS", Medium). Without that, the finding is Low and says it
is not confirmed from outside, and the AI report has to say the same. With no DNS server in Settings nothing can be confirmed.

The same goes for the names themselves. A name that resolved, while the public DNS has no address for it, gets the result
`INTERNET_NAME_INTERNAL_ONLY` and an informational finding ("Names known only on the scanner's own network", one for all of them). It stays an
`INTERNET_NAME` too, so nothing is lost. The AI report marks it wherever it is listed and may not call it reachable or raise
a rating for it; for a scan made before this result existed, the names that led to a private address are marked. An
Internal scan leaves the mark out, because there it is what every name is expected to be.

## The DNS server setting (Settings > Network)

| Form | Meaning |
|---|---|
| `94.140.14.140#unfiltered.adguard-dns.com` (the default) | DNS over TLS on port 853. The certificate chain is checked, and the certificate against that name |
| `9.9.9.10` | DNS over TLS on port 853. The certificate chain is checked; the name is not |
| `tls://9.9.9.10#dns10.quad9.net` | DNS over TLS, with the certificate also checked against that name. `tls://` may be left out |
| `tls://192.0.2.1:8853` | DNS over TLS on another port |
| `https://cloudflare-dns.com/dns-query` | DNS over HTTPS on port 443. Use it where outbound 853 is blocked |
| empty | everything goes to this network's DNS (rewritable by a gateway) |

A value in none of these forms is refused when it is saved. Whether the server answers, and whether the name after `#` is right, only shows when it is used.

The server must be given by address for DNS over TLS. DNS over HTTPS takes a URL, and that host name is itself looked up by this network's DNS.

sf-dns itself listens with plain DNS on the stack's own networks only. No port is published. Encryption is used on the way out, where a gateway sits.

## Which DNS server to choose

The default, and the recommendation, is AdGuard's unfiltered resolver:
`94.140.14.140#unfiltered.adguard-dns.com`. The name after `#` is checked against the certificate.

- **Use a resolver that does not filter.** A filtering resolver such as Quad9's `9.9.9.9` or Cloudflare's `1.1.1.2` hides
  domains on its block list, and those are domains a scan should see. SpiderFoot asks the filtering services through its own
  DNS-filter modules, so this setting does not need to filter.
- **The server you choose sees every public name your scans and their tools look up.** Choose an operator you accept for that.
- **Some DNS blocklists answer some public resolvers differently, or not at all.** A list that is not answered can not report
  a listing.

SURBL's public test names were looked up over DNS over HTTPS from a cloud host on 2026-12-26:

| Resolver | Answer | Meaning |
|---|---|---|
| Quad9 `9.9.9.10`, Google `8.8.8.8`, NextDNS | `127.0.0.254` | SURBL answers: listings can be seen |
| Cloudflare `1.1.1.1` (the earlier default) | SERVFAIL | SURBL can not be checked |
| DNS.SB | `0.0.0.0` | not a SURBL answer: listings can not be seen |

This covers SURBL only, over DNS over HTTPS, from one place on one day. DNS over TLS, other networks and how other
blocklists answer each of these resolvers were not tested. Spamhaus needs a DQS key whichever public resolver is set.

### Why the default is AdGuard unfiltered

The default was Quad9's `9.9.9.10` until 2026-12-29. In tests on that day, from one network:

| Server | Result over DNS over TLS |
|---|---|
| AdGuard unfiltered `94.140.14.140` | 20 of 20 lookups answered, then a burst of 600 with none failed. SURBL's test names were answered. Scans started afterwards had no failed lookups while they ran |
| Quad9 `9.9.9.10` | under and after scan load, up to 18 of 20 lookups failed |

The cause of the Quad9 failures is not proven, and other networks may see something else. This is a short test, not a
long-term measurement. AdGuard [publishes](https://adguard-dns.io/en/public-dns.html) the address and the host name of its
non-filtering server; no rate limit for the public service was found there, so a heavier load could still meet one.

After changing the setting, start a scan: its log says `Names are resolved by ... over encrypted DNS`, or the scan stops
and says why. Where outbound port 853 is blocked, use an `https://` DNS over HTTPS address, for example
`https://unfiltered.adguard-dns.com/dns-query`.

## Failures under load

On one installation, many connections to Quad9 on port 853 failed while several scans ran, and Quad9 was replaced. The
cause is not proven:
[Quad9 and scanning under load](dns-under-load.md).

## Address

The workers' `dns:` needs an IP address, so sf-dns has a fixed one on its own network `spiderfoot-dns-net`:

- the subnet is set by `SF_DNS_SUBNET`: `172.30.253.0/24` by default with Docker, `10.89.253.0/24` with Podman;
- the address is set by `SF_DNS_ADDRESS`: `172.30.253.53` by default with Docker, `10.89.253.53` with Podman.

If that subnet is used on your network, set both variables in the stack's environment and change them together.

The default sits inside `10.89.0.0/16`, the range Podman gives its own networks, so a host firewall that already lets
containers reach DNS keeps working. A host firewall that admits only some container ranges must admit this one too:
the first test on a Podman host used `172.31.253.0/24`, and the host's firewall dropped every query to sf-dns.

On Podman the workers' `/etc/resolv.conf` lists Podman's own DNS forwarder (aardvark-dns), not sf-dns: the forwarder
answers the stack's names and passes everything else to sf-dns, the address in `dns:`. On Docker the embedded resolver
(127.0.0.11) does the same. Either way every lookup reaches sf-dns. Podman also copies the host's `/etc/hosts` into each
container, so the host's own name resolves to 127.0.1.1 inside the workers.

## System Health

The dashboard's System Health lists **DNS (sf-dns)** as a core service. sf-api joins sf-dns's network only to ask it, at
the same fixed address the workers use:

| Shown | Meaning | What to do |
|---|---|---|
| healthy | sf-dns answers; the DNS server in Settings answers over encrypted DNS (or none is set) | nothing |
| degraded | sf-dns answers, but cannot reach the DNS server in Settings: scans stop at their start check | allow outbound TCP 853 (443 for an https:// server), or change the server in Settings |
| down | sf-dns does not answer at its fixed address: no scan can start | check the sf-dns container, and that `SF_DNS_ADDRESS` and `SF_DNS_SUBNET` match in the stack |

Any core service that is down or degraded is shown first, in a "Needs attention" box with what to do.

## Many lookups at once

sf-dns answers 96 queries at a time and keeps up to 32 connections open to its upstream server; further queries wait.
That is room for two scans at once. DNSTwist and TLD Searcher each look up thousands of made-up names, so within a scan
they share one limit of 32 open lookups (`spiderfoot/sflib/name_lookup.py`). A
name whose lookup fails is tried twice more, 8 at a time, after a pause of 5 and then 20 seconds. A name that still has no
answer is listed as unconfirmed; it never counts as "does not exist". DNSTwist only makes up the names: its own lookups
could not share the limit, and it drops a name without a word when a lookup times out.

Every other module's lookup that gets no answer is tried twice more, after 1 and then 5 seconds
(`spiderfoot/sflib/dns_retry.py`). "This name does not exist" is an answer and is not asked again. Names that never got an
answer are listed in the scan log when the scan ends, and a failed lookup is not kept in the cache.

The DNS-filter modules (CleanBrowsing, AdGuard and the others) leave a provider's server alone for a minute once it has
been silent twice in a row, and use the provider's other server. CleanBrowsing logs how many names it could not check.

CleanBrowsing and Comodo block by answering "no such name", so they count a name as blocked only when an unfiltered
resolver does find it. That is AdGuard's (`94.140.14.140`, `94.140.14.141`), with Cloudflare's (`1.1.1.1`, `1.0.0.1`) as
backup when AdGuard's does not answer, both over DNS over TLS. With neither, the name is not checked.

Every ten minutes sf-dns logs its totals. `servfail` counts lookups it could not complete, and `refused` counts lookups
that the DNS server in Settings answered with an error. `blocked` counts answers of `0.0.0.0` or `::` from this network's DNS
that were not used, because the public DNS has no address for the name.

## Tools that do not use sf-dns, or that need care

| Tool or module | Resolver | Notes |
|---|---|---|
| dnsx | the worker's resolv.conf (sf-dns, or Podman's forwarder that sends to sf-dns) | automatic |
| naabu | sf-dns in the stack (`-r`), plus `-system-resolver` | never its bundled public resolvers, which use plain port 53 |
| massdns | sf-dns in the stack, with at most 100 lookups in flight | Outside the stack it uses `resolvers_file` (public resolvers, plain port 53) |
| DNS-filter modules (AdGuard, CleanBrowsing, OpenDNS, Cloudflare) | the provider's own filtering server, over DNS over TLS | They ask what that provider blocks, so they must not use sf-dns |
| Comodo, Yandex, OpenNIC, DNS for Family | the provider's server, plain DNS | Reported as "not checked" when the gateway intercepts plain DNS |
| sfp_dnszonexfer | the target's own name servers | A zone transfer must ask them directly |
| Spamhaus and other DNS blocklists | through sf-dns, to the DNS server in Settings | Spamhaus refuses queries that arrive through public resolvers such as 1.1.1.1 or 8.8.8.8 ("Rejected DNS Query"). Use a free Spamhaus DQS key (Modules page). Some lists (for example `rbl.megarbl.net`, `dnsbl.spfbl.net`) answer every address the same way: their results are not listings |
| testssl | sf-dns | Reports "Internal error" for a name that does not resolve |
| sf-api (Web Search, AI connections, the GUI) | this network's DNS, never sf-dns | Your own services (SearXNG, Ollama) resolve as before |

Outside the stack (a scan run from the command line, or a stack file without sf-dns), the scanner uses its own in-process encrypted resolver, which external tools do not see. There, only DNS over TLS is available: DNS over HTTPS is done by sf-dns itself (dnspython's own needs the `httpx2` package, which is not installed).

## Tested

On a Docker host (2026-12-04), with the real base image and a gateway that intercepts plain DNS:

- with the setting blank, public names under the gateway's own domain did not resolve, as before;
- with `1.1.1.1`, `tls://9.9.9.9#dns.quad9.net` and a DNS over HTTPS address, they resolved publicly, while LAN-only names, stack names and private reverse lookups still resolved;
- 1,000 lookups from 100 threads finished in 1.5 s (DoT) and 6.3 s (DoH) with no errors;
- sf-dns used 23 to 52 MB of its 128 MB and stopped cleanly.
