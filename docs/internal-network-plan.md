# Internal network scans: plan

Status: **proposed** (owner's question, 2026-12-02). Nothing here is built.

## What happens today with an internal address or range

Read from the code, not run:

- A private address (`192.168.x.x`, `10.x`, `172.16-31.x`, `100.64/10`, IPv6 ULA) or a private range is accepted as an IP or
  netblock target. Nothing marks it as internal.
- Every passive module still runs and sends the internal addresses to outside services (AbuseIPDB, ThreatFox, Shodan, Netlas,
  the blocklists...). They can know nothing about a private address, so the result is empty, the quota is spent, and third
  parties learn the internal addressing.
- Active modules (nmap, naabu, nikto, httpx, TLS tools) do scan the internal host, because the server sits on the LAN. For a
  range, the scope guard treats every address in the block as in scope (log-only for most profiles).
- No authorisation step, no warning, no profile made for it. The New Scan online hint also probes a private address.
- The reverse case is also unhandled: a **public** target whose names resolve to private addresses (published internal DNS)
  hands internal hosts to the active modules.

## Proposal

### 1. An "Internal network" search type
- **Detected automatically** on New Scan when the target is a private address or range; the page says so and selects it.
- **Profile `internal-network`**, built on the existing Network Service Test profile:
  - active, read-only modules only: ports and service versions (`nmap`, `naabu`), NetBIOS (`nbtscan`), SNMP (`onesixtyone`,
    read-only community check), TLS (`tlsx`, `sslscan`, `sslyze`, `testssl.sh`), web (`httpx`, `whatweb`, `wafw00f`, `nikto`,
    `nuclei` with the detection-only template set), CVEs by service version (`sfp_cve_by_version`, which only asks public
    advisory feeds about software names and versions, never about addresses);
  - **no third-party lookups about the target**: nothing about the internal network leaves the building, no quota spent;
  - internal DNS: reverse lookups through the network's own resolver.
- **Authorisation required** (as for Web Application Test): the scan does not start until the person confirms they are
  authorised to test the network; the statement is stored with the scan and a rerun asks again.
- **Scope guard enforced** to the given address or range. Range size capped (default /24, 256 addresses; larger needs an
  explicit option), with a per-scan host limit.
- **Warnings on the page**: IDS/IPS and endpoint protection will notice and may block; results are the view from inside, not
  the internet's view; scanning devices you do not own (a landlord's router, a neighbour's) is not authorised just because
  they are reachable.

### 2. Public targets stay public
For a public target, a discovered **private** address (or a name that resolves to one) is out of scope for active modules,
enforced, not logged. It is still reported as a finding ("this public name publishes an internal address"), because for an
analyst that leak is itself the finding.

### 3. Report for an internal scan
Grouped by host: open ports and services with versions, weak TLS, web findings, SNMP/NetBIOS disclosure, CVEs by version
with severity, and hosts that answered but exposed nothing. A comparison with the previous internal scan of the same range
(new hosts, new ports, closed ports) is the most useful view for repeated runs.

## Is the result worth a cybersecurity analyst's time?

Honest answer: **as an unauthenticated exposure and inventory sweep, yes; as an internal penetration test or vulnerability
assessment, no.**

What it would give an analyst:
- an asset and service inventory of the range, with versions, and the delta between runs;
- known-CVE candidates from service versions (leads to verify, not confirmed vulnerabilities);
- TLS weaknesses, exposed admin and management interfaces, default web pages, anonymous or unsigned SMB, open SNMP,
  open DNS resolvers, outdated web servers: the usual "low-hanging" internal findings;
- the published-internal-address finding for public targets.

What it would not give (and should not claim to):
- **credentialed checks** (patch levels, local misconfigurations): that is the job of OpenVAS/Greenbone or Nessus with
  credentials;
- Active Directory analysis (BloodHound-style paths, Kerberos, GPO), lateral-movement testing, password audits or exploitation:
  SpiderFoot is detection-only by design;
- segmentation testing between VLANs, unless the server is placed in each segment;
- wireless, physical or IoT protocol testing beyond IP services.

So the right positioning is: **a quick, repeatable, read-only internal exposure check**, good for a home lab, a small office
or the first hour of an internal assessment, with its limits printed in the report. Building it is worthwhile because most of
the pieces exist (Network Service Test, the web tools, the CVE module, the scope guard); the new work is detection of
internal targets, the no-third-party rule, the enforced range scope with a cap, the warnings, and the per-host report.

## Order of work
1. Public targets: private addresses out of scope for active modules (fixes a live problem now).
2. Internal detection on New Scan and the `internal-network` profile, with authorisation and the range cap.
3. The per-host report and the comparison with the previous scan.

## Decisions for the owner
1. Range cap: /24 by default, larger only with an explicit option? (Recommended: yes.)
2. SNMP community check (`public`/`private`, read-only): include it? It is a login attempt in a narrow sense.
   (Recommended: include, read-only, off for ranges larger than /24.)
3. Should the online hint on New Scan check private addresses? (Recommended: yes for an internal search, since that is the
   network being tested.)
