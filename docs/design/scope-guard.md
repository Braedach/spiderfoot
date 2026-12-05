# Scope guard: design

Status: IMPLEMENTED and **enforced by default from rc.63** (log-only from 2026-11-16 to rc.62).
`spiderfoot/scan/scope_policy.py` holds the policy; the dispatch gate (`shouldDispatchToModule`) and the egress check
(`fetch_url`) both use it. Setting `_scope_guard_mode`: `enforce` (default), `log` (decisions are recorded in the scan
log, nothing extra is blocked) or `off`. Written after the rc.39 validation scans; the DNS section was added after rc.62.

### rc.62: why log-only was not enough

The rollout below stopped after its first two steps, so every profile but the three active-testing ones stayed in
log-only mode. The rc.62 domain scan of the owner's own domain then showed what that costs, and a gap enforcing alone
would not have closed:

- The owner's gateway redirects every plain DNS query to itself, whatever server it is addressed to (proven: a query to
  an address with no DNS server behind it was answered). Its split-horizon records gave the domain's names LAN addresses,
  although the setting said 1.1.1.1. Of 32 local names, 30 do not exist publicly at all.
- Active modules were handed those names: nmap scanned the gateway and a server, the crawler crawled internal services,
  and arjun sent 161 requests to a third-party site whose form it found on one of them. The guard logged all of it.
- A domain target authorised every name under the domain, whatever it resolved to, so enforcing would still have let
  the tools reach the LAN by name. And the tools resolve names through the network's DNS, not the scan's.

## DNS: which resolver a scan uses

The person starting the scan chooses **External** (the default) or **Internal** on New Scan. The choice is stored with
the scan (`_scan_scope`), shown in Scan Settings, and kept by a rerun or a clone. A scan stored without it (started
before the choice existed, or from the command line) is internal when its target is a private address or range.
The online check under the target box looks the name up the same way.

| Scope | Resolver | Why |
|---|---|---|
| External (default) | The server in Settings (`_dnsserver`), over **DNS over TLS** (port 853) | A gateway cannot rewrite TLS, so the answers are the public ones. If the server cannot be reached over TLS the scan stops and says why; it never falls back to plain DNS on its own. With the setting empty, every scan uses the network's own resolver, and the scan log says its answers may be rewritten. |
| Internal | The network's own resolver for the names only it knows | Only it knows the printer, the streaming box and the laptops, and private reverse lookups must not be sent to a public server. |

In the stack, both scopes resolve through **sf-dns**, whose policy is the same for every scan ([DNS](dns.md)): the
server in Settings first, encrypted, and this network's DNS for stack names, private reverse lookups and names the
internet does not know. What the scope changes is what the guard allows: an internal scan keeps the names and private
addresses that an external scan refuses. One consequence: a name that has both a public and an internal answer
(split-horizon DNS) resolves to its public answer, in an internal scan too. The online check on New Scan asks this
network's DNS for an internal scan. The table above is also what a scan run outside the stack does.

- Modules that need their own resolver start from `dns_override.scan_resolver()`, never a bare
  `dns.resolver.Resolver()` (which reads resolv.conf) or `nameservers = [_dnsserver]` (plain DNS).
- The external tools resolve through the container's DNS, which is the network's. So the guard also asks the network's
  DNS (`dns_override.system_addresses()`): for a public target, a name that resolves to a private address by either the
  scan's DNS or the network's is refused (split-horizon DNS). Such a name is still recorded as data: that internal names
  of the target can be found publicly is itself a finding.
- The resolver is per process. The scan worker runs each scan in its own process (Celery prefork, two at a time), so two
  scans never share one.
- Not covered yet: the DNS-filter reputation modules (Quad9, AdGuard, CleanBrowsing, OpenDNS and others) query their
  provider over plain DNS, which the same gateway answers itself, so on such a network they report the gateway's view.
  They need each provider's encrypted endpoint (a separate change).

### What was built, and what it was checked against

- The active modules are those whose declared type contacts the target (`scope_policy.active_modules()`; see
  [classification.md](../modules/classification.md)): the invasive modules, the web, TLS and crawling modules,
  `sfp_intfiles` (it requests the files it reports), and since step 4 of the module plan the DNS modules that guess
  names under the target's domain, `sfp_binstring` and `sfp_crossref`. Until then this was a hand-kept list of 31.
  The type refuses an invasive module that does not contact the target.
- The egress check sits in `SpiderFootModernPlugin.fetch_url`, which 188 modules use, including the spider. Active modules
  are held to scope; every other module is only logged.
- Replay on real data: the rc.39 IP scan's 3,536 discovered hosts, run through the policy, allow contact with 2 (the
  address and its reverse-DNS name). The demo.testfire.net domain scan's 7,712 active-module events: zero out of scope.
  The phone, email, name and dark-web scans: no active module produced output, so nothing changes for them.
- Shared edge networks: Cloudflare, Fastly, CloudFront, GitHub Pages, Imperva and Bunny CDN (published lists, with offline
  fallbacks).
- Built (rc.40): the ASN-based block for providers with no published range list (Akamai, Sucuri, Edgio/Limelight,
  Edgecast, CDN77, and the Cloudflare, Fastly, Imperva and Bunny networks again by ASN). The origin ASN of a target's
  resolved address comes from Team Cymru's DNS service; each number in `cdn_ranges.CDN_ASNS` was checked against it live
  on 2026-11-16. Cloud platforms and bulk hosters are deliberately not listed. A failed lookup never marks an address
  shared; `_cdn_asn_check = False` switches it off.
- Not built: `sfp_tool_*` batch re-checks (those modules only receive events that passed the dispatch gate).


## Why

A live scan of a single IP address (the full-footprint profile) made TLS connections to 193 hostnames and web requests to
80 hosts that were not the target's. The port scanners stayed on the target, but the scope gate only covers modules
flagged `invasive`, and most modules that connect to a host are not flagged. A code audit of the 297 modules found:

- 13 modules go through the gate (`invasive` flag).
- 23 more clearly contact event hosts and bypass it (`sslcert`, `httpx`, `whatweb`, `wafw00f`, `testsslsh`, `sslscan`,
  `sslyze`, `tlsx`, `subfinder`, `dnsx`, `gau`, `gowitness`, `snallygaster`, `nbtscan`, `onesixtyone`, `massdns`,
  `dnstwist`, `filemeta`, `trufflehog`, `gitleaks`, and others).
- Some modules (`spider`, `cloudfront`) fetch through helper functions, so a code search cannot classify them.
- For name, phone and username targets, `target.matches()` returns True for everything, so even the existing gate lets
  any host through on those scans.
- For an ASN target, `isDirectlyAuthorisedScope()` returns True for every address, and that also disables the CDN check.
  This path has never been exercised live (there is no authorised ASN scope).

## Principles

1. **Intelligence must not shrink.** Passive and vendor modules, and the identity tools, behave exactly as today. The guard
   only restricts *contact with hosts outside the authorised scope*. Every change ships first in log-only mode.
2. **Scope is defined once, per search case**, in one place, and every layer reads it.
3. **Deny by default for anything that contacts a host.** A module that connects to event-derived hosts and has not been
   classified is treated as active, so a new module cannot slip through.
4. **Defence in depth:** dispatch gate, egress check, and a test that fails when a module is unclassified.
5. **Visible:** the scan log and report say what the guard blocked and why.

## Scope per search case

| Target | In scope for ACTIVE contact | Passive lookups |
|---|---|---|
| IP / IPv6 | the address itself, plus names verified to resolve to it now (reverse-DNS name set at scan start); for a public address, never a private address or a name that resolves to one here | allowed for any related data |
| Netblock | addresses inside the block; names resolving into it. A private address or block is an **internal** scan (network DNS) | allowed |
| Domain / hostname | the name, its parents and subdomains, unless the name resolves to a private address (by the scan's DNS or the network's); resolved IPs only if not shared (CDN range or proven shared) and never a private address | allowed |
| ASN | **none by default.** Active contact requires an explicit per-scan authorisation option and a hard address cap | allowed |
| Email, phone, name, username | **none.** No active contact with hosts found along the way. Vendor lookups and the identity tools only | allowed |

Co-hosted sites, passive-DNS names, affiliates and similar-domain results are **data only** until verified.

## Module classes

Each module has one scope class (central table `spiderfoot/scan/scope_policy.py`, reviewed, with a reason per module):

- `vendor`: calls a vendor or public data API with the event data. Not contact with the target. Never blocked.
- `active`: connects to the host in the event (web, TLS, port, DNS probing, scanners). Gated by the scope for the target.
- `identity`: sends a person's identifiers to many sites (`sfp_accounts`, `maigret`, `user-scanner`). Runs only on person
  scans (`person_targets_only`), capped by its own limits. Never blocked on person scans.
- `local`: parses data already collected. Never blocked.

A module that contacts hosts and is in no class fails a unit test (lint), so it must be classified when it is added.

## Layers

1. **Dispatch gate** (`shouldDispatchToModule`): runs for every `active` module (not only `invasive`), checks scope, the
   CDN and shared-edge ranges, and the shared-IP marks.
2. **Egress check** in `fetchUrl`, `fetchBytes`, `safeSocket`, `safeSSLSocket`: the calling module is known from a thread
   context set around `handleEvent`. An `active` module may only reach in-scope hosts; blocked attempts are logged. Covers
   modules the code audit cannot classify. For `vendor` modules this layer is log-only (it learns, never blocks).
3. **Tool launch:** modules that start external tools (30 of them) only receive events that passed layer 1; batch
   modules re-check each host before adding it to a tool's input file.
4. **Event provenance:** events derived from co-hosted, passive-DNS or affiliate sources are tagged data-only.
5. **CDN and shared-edge ranges:** extend `cdn_ranges.py` with CloudFront, GitHub Pages, Imperva and Bunny (published
   lists, fetched with caching and a static fallback), an ASN-based block for providers with no list (Akamai, Sucuri,
   CDN77, DDoS-Guard and similar; numbers verified live before shipping), and a short verified static list of known
   shared platform addresses. Google Cloud and AWS Global Accelerator lists are NOT used (customer VMs and dedicated
   anycast).

## Rollout (so the intelligence side cannot regress)

Status: steps 1 and 2 done (rc.39 to rc.62); from rc.63 the guard enforces for every target type at once (steps 3 and
4), with the DNS rules above, because rc.62 showed the cost of waiting. The rc.63 verification scans are compared with
rc.62's: anything the guard now refuses must match rc.62's "would block" lines, and no passive, vendor or identity module
may lose output.

1. Ship all layers in **log-only** mode: they record what they would block.
2. Compare against the saved baselines of the rc.39 scans (phone, email, name event counts per module). Any passive, vendor
   or identity module whose output changes is a bug in the guard.
3. Switch to enforcing for the IP scan case first, rerun the IP scan, and compare the hosts touched by active modules: they
   must be the IP and its verified names only.
4. Then enforce for the other target types, ASN last and only with synthetic data.

## Tests

- One test per target type (IP, IPv6, netblock, domain, ASN, email, phone, name, username): feed discovered events from
  inside and outside scope and assert which modules receive them. Synthetic data only, no real people, hosts or IPs.
- ASN: assert that active modules receive nothing without the explicit authorisation option, and that with it the hard
  cap applies.
- A lint test that fails when a module with network contact is unclassified.
- A no-regression test per target type: passive, vendor and identity modules receive the same events as before.
- An egress test: an `active` module calling `fetchUrl` for an out-of-scope host is blocked and logged; a `vendor` module
  is not.

## Open questions for the owner

1. For a domain target, should hosts that resolve to a shared IP still be contacted by *hostname* (web request to the
   name, as today), with only the bare-IP scans blocked? (Recommended: yes, as today.)
2. For ASN: is "passive only unless an explicit per-scan authorisation" the right default? (Recommended: yes.)
3. Log-only for how long? (Recommended: one full set of validation scans, then enforce.) **Answered by rc.62: enforce
   from rc.63.**
4. Which resolver? **Decided 2026-12-03:** the server in Settings, over DNS over TLS, for public targets; the network's
   own resolver for internal ones (a public resolver would hide the internal devices an internal scan is for).
