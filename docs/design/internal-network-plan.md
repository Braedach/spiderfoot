# Internal and external testing

An end user wants to find the holes in their own network from both sides:

- **outside in:** what an attacker on the internet can see and reach;
- **inside out:** every host, port and service inside the network;
- and, most useful of all, **the difference between the two.**

Both views keep the full intelligence the scanner can gather. Nothing is dropped; things are labelled.

Status in 6.3.0: **internal scans work, and a scan of the network's own public address is marked as seen from inside. The outside
vantage point and the comparison are not built yet.**

## What works today

- **The scope is the person's choice:** New Scan offers **External** (the default) and **Internal**. The choice is
  stored with the scan, shown in Scan Settings, and kept by a rerun or a clone. Detection was tried first and guessed
  wrong for host names (owner's decision, 2026-12-05).
- **An internal scan reaches the network:** the scope guard lets its active modules contact private addresses and
  names only this network knows ([Scope guard](scope-guard.md)). Every lookup still goes through sf-dns: public names
  get their public answer, internal names are answered by this network's DNS ([DNS](dns.md)).
- **No private data to outside services,** in every scan: a private address or internal name is never sent to a module
  that asks an outside service. This is the only lookup left out, because an outside service cannot know anything about
  a private address; the scan log counts what was withheld. Everything public the scan finds (the network's public
  address, domains in certificates and banners, software versions) goes through the outside services as in any scan.
- **Modules that do not fit the scope are left out** at scan start: an internal scan drops the modules that only ask
  public services, an external scan drops the internal-only ones. New Scan lists them.
- **Authorisation:** any scan that would run an invasive module needs the authorisation statement on New Scan, and a
  rerun asks again.
- **Range scans:** nmap scans an internal range itself and reports the live hosts, which the other tools then follow.
  Its `max_netblock` option limits a range to a **/24** by default.
- **Network Service Test** is the read-only profile for one host: ports and service versions (`nmap`, `naabu`),
  NetBIOS names, and TLS (`tlsx`, `sslscan`, `sslyze`, `testssl.sh`). It never tries logins, exploits or denial of
  service, and always asks for authorisation.

**What an external scan sees today.** The server sits inside the network. When it probes the network's own public
address, the traffic loops back through the gateway (hairpin NAT), so an "external" result for your own address is
really an inside view. Since 6.3.0 the scan says so: such results are marked "not confirmed from outside", and the AI
report may not raise a rating for them ([Scanning your own address](scanned-from-inside.md)). Names and private addresses that only
your own network's DNS knows are marked too ([DNS](dns.md#a-private-address-in-the-results)).

**IDS/IPS and endpoint protection** will notice internal scans and may block them; the New Scan filtering note
applies. A reachable device is not authorised just because it is reachable.

## Not built yet

### Labelling the view

Partly built in 6.3.0 (above): the mark covers the network's own public address, and names and private addresses the public DNS
does not know. The plan goes further. Every active result records whether it came from inside or outside; private addresses found by an external scan
become a labelled finding ("this public name publishes an internal address") and the starting point of an internal
scan.

### A larger internal range

A default cap of a **/16** (owner's decision: most networks use VLANs), changeable per scan, with discovery first: a
fast sweep finds which addresses answer, and the deep checks (versions, TLS, web, nuclei) run only on live hosts. A
per-scan live-host limit and an estimate of the run time keep a large range from running for days unnoticed. An
internal profile adds SNMP (with a read-only check of the default community strings `public` and `private`, owner's
decision), web (`httpx`, `whatweb`, `wafw00f`, `nikto`, `nuclei` detection-only) and internal reverse DNS.

### The outside vantage point

So the external view really is the internet's (owner's decision: both options, each with its own setup guide):

- **a proxy:** web and TLS requests go through an outside proxy (the existing proxy setting). Cheap, but port scanners
  cannot use it, so port results stay the inside view;
- **a remote scanner:** a small cloud server running the active scanner image as a remote worker, giving the true
  external view for every tool. A few dollars a month.

Without either, the report says plainly that active results were gathered from inside the network. (Today it says so for the
network's own public address.)

### The comparison

For the same network, one internal and one external scan, grouped by host and service:

| Category | Meaning |
|---|---|
| Reachable from the internet, intended | what the owner meant to expose (marked once) |
| Reachable from the internet, **not intended** | the holes: services, admin pages or ports an attacker can reach |
| Inside only | expected, or a sign of weak segmentation if sensitive services share a network with everything else |
| Published but internal | internal addresses or names leaked through public DNS, certificates or pages |
| Changed since the last pair of scans | new hosts, new ports, closed ports, new versions |

Severity comes from weak TLS, exposed management interfaces, CVE matches and nuclei findings. A workspace is where the
pair of scans and the comparison will live ([Workspaces](workspaces.md)).

### Order of work

1. Label the view (partly done).
2. The larger range, with discovery first, and the internal profile.
3. The outside vantage point: the proxy first, then the remote scanner, each with its guide (what it sees and misses,
   the cost, securing the remote worker, telling from the report which view a result came from).
4. The comparison report.

## What this is, and is not

A repeatable, read-only exposure check from both sides, with the difference spelled out: good for a home lab or small
office, and for the first hours of an assessment. It is not a credentialed vulnerability assessment
(OpenVAS/Greenbone, Nessus), Active Directory analysis, password auditing or exploitation.
