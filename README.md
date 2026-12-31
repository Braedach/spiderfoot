# SpiderFoot (braedach)

A self-hosted OSINT and reconnaissance platform: give it a domain, an IP address or range, an email address, a phone
number, a person's name or an ASN, and it gathers what can be found about it from 280 modules (33 of them run external
tools such as nmap, nuclei and testssl.sh), then shows the results, a graph, a map and an optional AI-written report.

This is an independent continuation of SpiderFoot. SpiderFoot was created by Steve Micallef
([smicallef/spiderfoot](https://github.com/smicallef/spiderfoot)), up to version 4.0. poppopjmp
([poppopjmp/spiderfoot](https://github.com/poppopjmp/spiderfoot)) turned it into the microservices version 6.1, which
this project started from (6.1.0). The original MIT copyright notice is kept in [`LICENSE`](LICENSE).

**Status:** the newest release is **6.2.1** (tag `v6.2.1-bd.2`, also `:latest`). The next one, **6.3.0**, is being tested:
its newest release candidate is the pre-release `v6.3.0-bd.1-rc.5`. It is not for general use yet. **This page and the
guides in `docs/` on the `main` branch describe 6.3.0**; for 6.2.1, read them at the
[`v6.2.1-bd.2` tag](https://github.com/Braedach/spiderfoot/tree/v6.2.1-bd.2). See the [changelog](CHANGELOG.md) for what
each build changed, and [`UPGRADING.md`](UPGRADING.md) before moving between builds.

Version 6.2.0, the first public release, was an extensive rewrite: the code had aged, the services' APIs had moved on, some
services that fed particular modules had gone, and much of the interface was rewritten. In short, 6.3.0 adds notifications and
domain monitoring, schedules that run, scans that lose no result without saying so, gentler port scans, and AI reports
checked against the scan's own numbers. It also
adds sources: exploited-flaw scores (CISA KEV and EPSS), more ransomware leak sites, email spoofing checks and US company
and broker registers, and replaces the ones whose data had stopped.

## What it does well

- **Every module says what it is.** Each module declares one **module type**: its category, whom it contacts, which
  networks it may reach, whether it is invasive, its key, speed and service. Scan selection, the scope rules and the
  pages all read it ([how modules are classified](docs/modules/classification.md)).
- **You choose the scope.** New Scan asks whether a scan is **External** (the default) or **Internal**. The scope
  decides which DNS answers, which modules run, and what the scope guard allows; a rerun keeps it.
- **Private data stays private.** A private address or an internal name is never sent to an outside service, in any
  scan.
- **Stays in scope.** Active modules (port scanners, crawlers, web tests) are checked against the target before they
  run and on every request. Shared CDN edges are recognised, so a scan does not wander onto other people's servers.
- **One DNS policy for every lookup.** A stack DNS server (sf-dns) sends every lookup a scan and its tools make to the
  DNS server you choose, encrypted. Your own network's DNS answers only the names that exist only there.
- **Finishes scans.** Scans run in worker processes with heartbeats; a scan whose worker dies is marked failed, not
  left running. Two scans run at a time without making each other's modules fail, and the scan page shows what is still working.
- **Asks again instead of giving up.** A source that does not answer or says "too many requests" is
  [asked again later in the scan](docs/design/second-chances.md), and port scans are slow enough for
  [firewalls that limit new connections](docs/design/gentle-scans.md).
- **Honest results.** A source that could not be checked (a refused key, a used-up quota, an unreachable service, a tool
  that did not run) is listed with the reason under **Sources not fully checked**, in the exports and in the AI report. The
  **Test key** button checks a key before you scan.
- **Tells you.** [Notifications](docs/guide/notifications.md) by email, chat, phone or webhook when a scan ends, and
  monitoring that reports new, gone and moved hosts of a domain. Scans can repeat on a schedule.
- **Active testing for authorised targets only.** Any scan that would run an invasive module (port scanners, web
  vulnerability tests) asks for an "I am authorised to test this" statement on New Scan, and a rerun asks again. The
  Web Application Test, Network Service Test and Vulnerability Assessment profiles always ask. They detect; they do
  not exploit.
- **Secure by default.** Two-factor sign-in, roles enforced on the server, and saved keys and passwords never
  shown again, in the interface or the API.
- **Reproducible, scanned builds.** Three slim images on pinned Debian 13 and Alpine bases, hash-locked Python with
  only the packages the code uses, and a Trivy and Grype gate that blocks a release on any fixable critical or high
  finding.

## Quick start

You need a Linux host with Docker (or Podman) and Compose, 16 GB of RAM, 4 CPU cores and 30 GB of free disk.

```bash
git clone https://github.com/Braedach/spiderfoot.git && cd spiderfoot
git checkout v6.2.1-bd.2                             # the newest release; the Releases page also lists candidates

sudo mkdir -p /srv/spiderfoot/{postgres,redis,qdrant,embeddings-cache}
sudo chown -R 1000:1000 /srv/spiderfoot/embeddings-cache
./deploy/bootstrap-spiderfoot-env.sh                 # writes the env file, prints the secrets once
sudo nano /srv/spiderfoot/stack-spiderfoot-env.env   # set SPIDERFOOT_TAG=<tag>

export COMPOSE_PROFILES=scan
docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env -f deploy/stack-docker.yml up -d
```

Open http://localhost:5001 and log in as `admin` with the password the script printed. Then set the DNS server
(Settings > Network) and add API keys on the Modules page. The full walk-through is in the
[installation guide](docs/guide/install.md).

## Documentation

| | |
|---|---|
| **Using it** | [Install](docs/guide/install.md) · [Searches and profiles](docs/guide/searches-and-profiles.md) · [API keys](docs/guide/api-keys.md) · [Settings](docs/guide/settings.md) · [Accounts and sign-in](docs/guide/accounts.md) · [Results and the AI report](docs/guide/results.md) · [Notifications and monitoring](docs/guide/notifications.md) · [Links to pages](docs/guide/addresses.md) · [The REST API](docs/guide/api.md) · [System Health and troubleshooting](docs/guide/troubleshooting.md) |
| **How it works** | [How a scan runs](docs/design/scan-flow.md) · [Second chances](docs/design/second-chances.md) · [Gentle scans](docs/design/gentle-scans.md) · [Simultaneous scans](docs/design/simultaneous-scans.md) · [Module outcomes](docs/design/module-outcomes.md) · [Quota guard](docs/design/quota-guard.md) · [DNS](docs/design/dns.md) · [Scope guard](docs/design/scope-guard.md) · [Scanning your own address](docs/design/scanned-from-inside.md) · [Internal and external testing](docs/design/internal-network-plan.md) · [Workspaces](docs/design/workspaces.md) |
| **Running and building** | [Deployment reference](deploy/README.md) · [Upgrading](UPGRADING.md) · [Building and releasing](docs/development/building.md) · [Testing](docs/development/testing.md) · [Contributing](CONTRIBUTING.md) |

Everything is indexed in [`docs/README.md`](docs/README.md).

## Responsible use

Only scan targets you own or are authorised to investigate. Active profiles touch the target directly, and an
IDS/IPS may react to the scans and to Tor. Report security problems in this project as described in
[`SECURITY.md`](SECURITY.md).

## Licence

MIT (copyright Steve Micallef, see [`LICENSE`](LICENSE)), except `modules/sfp_tool_sqlmap.py`, which is
GPL-2.0-or-later because it runs sqlmap. Contributors to the original project are credited in [`THANKYOU`](THANKYOU).
