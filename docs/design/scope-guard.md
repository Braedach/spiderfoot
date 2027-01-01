# Scope guard

The scope guard keeps **active modules** on the target: a module that connects to hosts (port scanners, web and TLS
probes, crawlers, DNS modules that guess names) may only contact hosts that belong to what the person chose to scan.
Passive lookups, parsers and the identity tools are not restricted by it; outside services are covered by the
private-data rule instead (below).

The policy is `spiderfoot/scan/scope_policy.py`. Setting `_scope_guard_mode`:

| Mode | Effect |
|---|---|
| `enforce` (default) | out-of-scope contact is refused and counted in the scan log |
| `log` | decisions are counted in the scan log ("would block"); nothing extra is refused |
| `off` | the policy is not consulted |

The Web Application Test, Network Service Test and Vulnerability Assessment profiles always enforce.

## Which modules are active

A module is active when its declared module type has `target` in `contacts`
([How modules are classified](../modules/classification.md)): 40 modules in 6.3.0, including every invasive module
(the type refuses an invasive module that does not contact the target). There is no hand-kept list; a new module is
covered as soon as its type says it contacts the target.

## Whose name it is

In a domain scan, a host name is the target's when it is under the target's name or under the same registered domain. Any
other name on one of its addresses, such as the reverse DNS name a cloud provider gives the address, is stored as an
affiliate: it stays in the results, but modules do not search on from it as if it were the target. A module that gets names
from an address or a search index uses `self.hostNameType(name)` to choose the type. The look-alike modules (TLD Searcher,
DNSTwist, Similar Domains) start only from names for which `self.isTargetsName(name)` is true.

## External or Internal

The person chooses **External** (the default) or **Internal** on New Scan. The choice is stored with the scan
(`_scan_scope`), shown in Scan Settings, and kept by a rerun or a clone. A scan stored without it (started from the
command line, or before the choice existed) is internal when its target is a private address or range.

| | External | Internal |
|---|---|---|
| Private addresses | never contacted | contacted when they are the target's |
| A name that resolves to a private address on this network (split-horizon DNS) | refused | kept |
| A name only this network knows (the public DNS has no address for it) | refused | kept |
| Modules left out at scan start (rule 2) | `reach: internal` modules | `reach: public` modules |
| Online check under the target box | the public DNS | this network's DNS |

Every lookup goes through sf-dns, whose policy is the same for both scopes ([DNS](dns.md)): the DNS server in Settings
first, encrypted, and this network's DNS for stack names, private reverse lookups and names the internet does not know.
A name with both a public and an internal answer therefore resolves to its public answer, in an internal scan too.
Addresses are judged by their value, not by the type a module reported them as. In an Internal scan dnsx reports a private
address as `IP_ADDRESS`, because the port scanners listen for that type, so such a scan of a domain also tests the private
addresses its names lead to. In an External scan it reports `INTERNAL_IP_ADDRESS`.

The guard also asks this network's DNS (what the external tools see), so a name that leads to a private address by
either route is recognised.

Such names are still recorded as data: that internal names of a target can be found publicly is itself a finding.

## Scope per target type

| Target | Active contact allowed with | Passive lookups |
|---|---|---|
| IP / IPv6 address | the address itself, its reverse-DNS name, and names that resolve to it now | allowed |
| Netblock | addresses inside the block, and names that resolve into it | allowed |
| Domain / host name | the name, its parents and subdomains, and their resolved addresses, unless an address is a shared edge (CDN) or proven shared with another site; never a private address in an external scan | allowed |
| ASN | **nothing by default.** With `_scope_asn_authorised` on, the ASN's registered addresses, up to `_scope_asn_max_addresses` (256) | allowed |
| Email, phone, name, username | **nothing.** Outside services and the identity tools only | allowed |

Co-hosted sites, passive DNS names, affiliates and similar-domain results are data: an active module reaches them only
if they pass the rules above.

## Where it is checked

1. **Dispatch gate** (`shouldDispatchToModule` in the scanner): before an event that names a host is given to an
   active module, the policy decides; shared-edge and shared-address checks run here too.
2. **Private-data rule** (same gate, every scan, whatever the guard mode): a module whose type contacts a third party
   is not given a private address, a range including one, an internal host name or one of this network's own service
   hosts. The scan log counts what was withheld, per module and reason.
3. **Egress check** on outbound web requests (`fetch_url` in `SpiderFootModernPlugin`, used by most modules including
   the spider): an active module may only reach in-scope hosts. For any other module a request to a discovered,
   out-of-scope host is only logged; its own declared data source is never flagged.
4. **External tools** receive only events that passed the dispatch gate.
5. **Redirects** (`enforce` mode, active modules): each address a redirect points at is judged like the first one. See
   below.

## Redirects

A redirect that leaves the scope is not followed. It is not a failure: the module gets the redirect itself (status,
`Location`, body), `realurl` names where it pointed, and the scan log counts it as `egress blocked`. Redirects that stay
in scope are followed as before.

- `fetch_url`, `fetch_bytes` and the `requests` sessions under them check every hop
  (`spiderfoot.sflib.network.redirects_checked`).
- External tools cannot ask the policy, so they are told not to follow, and SpiderFoot follows what is in scope:

| Tool | Under the guard | What stays followed |
|---|---|---|
| httpx | `-follow-host-redirects` | same host by httpx; another in-scope host is probed afterwards |
| katana | `-dr -disable-unique-filter` | in-scope redirect targets are crawled afterwards (three rounds) |
| gobuster, ffuf | no `-r` | a redirecting path is reported as found; gobuster first moves to where a whole folder went |
| arjun, sqlmap, Dalfox, wafw00f | not followed | the address is followed by SpiderFoot first and the tool is given the end |
| gowitness, headless katana | start address followed first | no run when it forwards out of scope |
| nuclei | templates rewritten in the image to `host-redirects` | same host only; other template folders get `-dr` |

At the end of a scan the log summarises what was refused (or would have been, in `log` mode) and what was withheld.

## Shared edges

An address of a shared edge network is never contacted as the target's own, so a scan does not reach other people's
sites behind the same CDN:

- published range lists, fetched with caching and an offline fallback: Cloudflare, Fastly, CloudFront, GitHub Pages,
  Imperva and Bunny CDN;
- an ASN-based check for providers without a list (Akamai, Sucuri, Edgio/Limelight, Edgecast, CDN77, and the
  Cloudflare, Fastly, Imperva and Bunny networks again), using Team Cymru's DNS service for the origin ASN
  (`cdn_ranges.CDN_ASNS`). A failed lookup never marks an address shared; `_cdn_asn_check = False` switches it off.
  Cloud platforms and bulk hosters are deliberately not listed.

## Resolvers for modules

A module that needs its own resolver starts from `dns_override.scan_resolver()`, never a bare
`dns.resolver.Resolver()` (which reads resolv.conf) or `nameservers = [_dnsserver]` (plain DNS). The resolver is per
process, and each scan runs in its own worker process, so two scans never share one.

## Known gaps

- A real browser (gowitness, headless katana) still loads what a page asks for and obeys redirects made by scripts or
  meta refresh, which can reach other hosts. Only the start address is checked.
- Nmap's HTTP scripts and testssl.sh keep their own redirect rules and have not been tested against this.
- A nuclei template that names another address itself (not a redirect) is not checked.
- Modules that run a tool over a batch of hosts do not re-check each host when writing the tool's input file; they
  rely on the dispatch gate.

## Tests

`test/unit/test_scope_policy.py` (every target type, both scopes, egress), `test_scanner_strict_scope.py`,
`test_private_data_rule.py`, `test_cdn_asn.py` and `test_rc63_dns_and_scope.py`. Synthetic data only.
