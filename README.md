# SpiderFoot (braedach)

A self-hosted OSINT and reconnaissance platform: give it a domain, an IP address or range, an email address, a phone
number, a person's name or an ASN, and it gathers what can be found about it from about 268 modules and 28 external
tools, then shows the results, a graph and an optional AI-written report.

This is an independent continuation of SpiderFoot. SpiderFoot was created by Steve Micallef
([smicallef/spiderfoot](https://github.com/smicallef/spiderfoot)) verson 4.0; poppopjmp ([poppopjmp/spiderfoot](https://github.com/poppopjmp/spiderfoot)) 
 version 6.1, turned it into the microservices version this project started from (6.1.0). 
The original MIT copyright notice is kept in [`LICENSE`](LICENSE).

**Status:** release candidates only, tested with live scans before any public release. The first public release will
be **6.2.0**. See the [changelog](CHANGELOG.md) for what each build changed, and [`UPGRADING.md`](UPGRADING.md) before
moving between builds.

Version 6.2.0 when released as had an extensive rewrite due to the age of the code, API evolution of services, the 
loss of some of the services that fed particular modules, and massive interface rewrites.  It is ongoing work but we are getting close.

## What it does well

- **Stays in scope.** Active modules (port scanners, crawlers, web tests) are checked against the target before they
  run and on every request. Shared CDN edges are recognised, so a scan does not wander onto other people's servers.
- **One DNS policy for every lookup.** A stack DNS server (sf-dns) sends every lookup a scan and its tools make to the
  DNS server you choose, encrypted. Your own network's DNS answers only the names that exist only there.
- **Finishes scans.** Scans run in worker processes with heartbeats; a scan whose worker dies is marked failed, not
  left running. Slow modules are bounded, and the scan page shows what is still working.
- **Honest results.** A module that cannot do its job (a refused key, a used-up quota, an unreachable service) says so
  in the scan log instead of returning nothing quietly. The **Test key** button checks a key before you scan.
- **Active testing for authorised targets only.** The Web Application Test, Network Service Test and Vulnerability
  Assessment profiles need an "I am authorised to test this" statement. They detect; they do not exploit.
- **Secure by default.** Two-factor sign-in, roles enforced on the server, and saved keys and passwords never
  shown again, in the interface or the API.
- **Reproducible, scanned builds.** Pinned base images, hash-locked Python, and a Trivy and Grype gate that blocks a
  release on any fixable critical or high finding.

## Quick start

You need a Linux host with Docker (or Podman) and Compose, 16 GB of RAM, 4 CPU cores and 30 GB of free disk.

```bash
git clone https://github.com/Braedach/spiderfoot.git && cd spiderfoot
git checkout <tag>                                   # the newest release candidate on the Releases page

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
| **Using it** | [Install](docs/guide/install.md) · [Searches and profiles](docs/guide/searches-and-profiles.md) · [API keys](docs/guide/api-keys.md) · [Settings](docs/guide/settings.md) · [Accounts and sign-in](docs/guide/accounts.md) · [Results and the AI report](docs/guide/results.md) · [System Health and troubleshooting](docs/guide/troubleshooting.md) |
| **How it works** | [How a scan runs](docs/design/scan-flow.md) · [DNS](docs/design/dns.md) · [Scope guard](docs/design/scope-guard.md) · [Internal and external testing](docs/design/internal-network-plan.md) · [Workspaces](docs/design/workspaces.md) |
| **Running and building** | [Deployment reference](deploy/README.md) · [Upgrading](UPGRADING.md) · [Building and releasing](docs/development/building.md) · [Testing](docs/development/testing.md) · [Contributing](CONTRIBUTING.md) |

Everything is indexed in [`docs/README.md`](docs/README.md).

## Responsible use

Only scan targets you own or are authorised to investigate. Active profiles touch the target directly, and an
IDS/IPS may react to the scans and to Tor. Report security problems in this project as described in
[`SECURITY.md`](SECURITY.md).

## Licence

MIT (copyright Steve Micallef, see [`LICENSE`](LICENSE)), except `modules/sfp_tool_sqlmap.py`, which is
GPL-2.0-or-later because it runs sqlmap. Contributors to the original project are credited in [`THANKYOU`](THANKYOU).
