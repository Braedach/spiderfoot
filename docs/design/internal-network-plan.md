# Inside and outside: plan for testing a network from both views

Status: **partly built** (6.2.0). Second version of the plan (2026-12-02), with the owner's three decisions recorded
below; the first version was rejected because it threw intelligence away.

**Built in 6.2.0:**

- **The scope is the person's choice**, not detected: New Scan offers **External** (the default) and **Internal**
  (owner's decision, 2026-12-05: most scans are external, and detection guessed wrong for host names). The choice is
  stored with the scan, and a rerun or clone keeps it.
- **No private data to outside services**, in every scan: a private address or internal name is never sent to a module
  that asks an outside service; the withheld deliveries are counted in the scan log ("Skipped only where nothing can come
  back", below).
- **Modules that do not fit the scope are left out** at scan start, and New Scan lists them.
- **Authorisation**: any scan that would run an invasive module needs the statement on New Scan; a rerun asks again.
- nmap scans an internal range itself and reports the live hosts, which the other tools then follow.

**Not built yet:** the outside vantage point (Mode 2), labelling every active result with the view it came from, the
comparison report, and the /16 range cap (nmap's `max_netblock` option still defaults to /24).

## The aim

An end user wants to find the holes in their own network from both sides:

- **outside in:** what an attacker on the internet can see and reach;
- **inside out:** every host, port and service inside the network;
- and, most useful of all, **the difference between the two.**

Both views keep the full intelligence the scanner can gather. Nothing is dropped; things are labelled.

## What happened before 6.2.0 (read from the code, 2026-12-02)

- A private address or range (`192.168/16`, `10/8`, `172.16/12`, `100.64/10`, IPv6 ULA) is accepted as a target, but nothing
  marks it as internal, there is no authorisation step and no warning.
- Passive modules send private addresses to outside services, which cannot know anything about them: empty answers and
  spent quota.
- The scanner sits **inside** the owner's network. When it probes the network's own public address, the traffic loops back
  to the gateway (hairpin NAT): the rc.59 IP scan of the owner's address saw the gateway's own "UniFi OS" page on 443. So
  today's "external" result for one's own address is really an inside view, and nothing says so.
- A public name that resolves to a private address (published internal DNS) is probed from inside without being labelled.
  **Changed in rc.63:** a public scan no longer contacts such a name or any private address, and resolves names over DNS
  over TLS; a private address or range is scanned with the network's own resolver (see `docs/design/scope-guard.md`,
  "DNS: which resolver a scan uses").

## Mode 1: Internal (inside out)

- **Chosen on New Scan** (Internal), not detected automatically (see the status above).
- **Full active coverage**, read-only, built on the Network Service Test profile: ports and versions (`nmap`, `naabu`),
  NetBIOS, SNMP (including a read-only check of the default community strings `public` and `private`, owner's decision),
  TLS (`tlsx`, `sslscan`, `sslyze`, `testssl.sh`), web (`httpx`, `whatweb`, `wafw00f`, `nikto`, `nuclei`
  detection-only), internal reverse DNS.
- **Full enrichment of everything public it discovers:** the network's public egress address, domains and names found in
  certificates, banners and web pages, software versions (CVE matching through public advisory feeds). These go through the
  normal passive modules exactly as in an external scan.
- **Skipped only where nothing can come back:** an outside service is not asked about a *private* address, because it cannot
  know anything about it. This is the only lookup that is left out, and the report says so.
- **Authorisation required** (as for Web Application Test): the scan does not start until the person confirms they are
  authorised to test the network; stored with the scan; a rerun asks again.
- **Scope guard enforced** to the given address or range, with a default cap of a **/16** (owner's decision: most networks
  use VLANs), changeable in the scan options.
- **Discovery first, then depth:** a /16 is 65,536 addresses, so the scan first finds which addresses answer (a fast host
  discovery sweep) and runs the deep checks (versions, TLS, web, nuclei) only on live hosts. A per-scan live-host limit and a
  visible estimate of the run time keep a large range from running for days unnoticed.
- **Warnings:** IDS/IPS and endpoint protection will notice and may block (the New Scan filtering note applies); a reachable
  device is not authorised just because it is reachable.

## Mode 2: External (outside in)

- Today's public scans, plus an **outside vantage point** for the active modules, so the view really is the internet's:
  - **Option A, a remote scanner:** a small cloud server running the active scanner image as a remote worker. It gives the
    true external view for every active tool (ports, TLS, web). Costs a few dollars a month; the owner decides.
  - **Option B, a proxy:** web and TLS requests go through an outside proxy (the existing proxy setting). Cheap, but port
    scanners cannot use it, so port results would still be the inside view.
  - **No vantage point configured:** the scan runs as today, and the report says plainly that active results were gathered
    **from inside the network** (for the network's own addresses, through the gateway).
- **Private addresses found during a public scan are kept, not dropped:** reported as a finding ("this public name publishes
  an internal address"), labelled with the view they were reached from, and offered as the starting point of an internal
  scan.

## The comparison (the point of having both)

For the same network, with one internal and one external scan:

| Category | Meaning |
|---|---|
| Reachable from the internet, intended | what the owner meant to expose (the owner marks these once) |
| Reachable from the internet, **not intended** | the holes: services, admin pages or ports an attacker can reach |
| Inside only | expected, or a sign of weak segmentation if sensitive services sit on the same network as everything else |
| Published but internal | internal addresses or names leaked through public DNS, certificates or pages |
| Changed since the last pair of scans | new hosts, new ports, closed ports, new versions |

The report groups findings by host and service, with severity from weak TLS, exposed management interfaces, CVE matches and
nuclei findings.

## What this is, and is not, for an analyst

It is a repeatable, read-only exposure check from both sides, with the difference spelled out: good for a home lab or small
office, and for the first hours of an assessment. It is not a credentialed vulnerability assessment (OpenVAS/Greenbone,
Nessus), Active Directory analysis, password auditing or exploitation; the report says so.

## Order of work

1. **Label the view.** Every active result records whether it came from inside or outside; private addresses from a public
   scan become a labelled finding. No change to what is collected.
2. **Internal mode:** detection on New Scan, the profile, authorisation, the enforced range scope with the /24 cap.
3. **Outside vantage point: both options** (owner's decision), each with its own setup guide: the proxy option first
   (cheap, web and TLS only), then the remote scanner (true external view for every tool). The guides cover what each
   option sees and misses, the cost, how to secure the remote worker, and how to tell from the report which view a result
   came from.
4. **The comparison report.**

## Decisions (owner, 2026-12-02)

1. **Range cap: /16 by default**, changeable per scan (most networks use VLANs).
2. **Outside vantage point: both** the proxy and the remote scanner, each with documentation.
3. **SNMP default-community check: included** in internal mode, read-only.
