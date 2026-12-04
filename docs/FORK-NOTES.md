# braedach/spiderfoot: fork notes

A hardened fork of [poppopjmp/spiderfoot](https://github.com/poppopjmp/spiderfoot) (the microservices SpiderFoot, v6.1.0),
kept public for licence reasons (MIT). For general SpiderFoot documentation go upstream. This page says what is different
here, how a scan runs, and how to deploy it.

SpiderFoot was created by Steve Micallef ([smicallef/spiderfoot](https://github.com/smicallef/spiderfoot));
poppopjmp turned it into the microservices version this fork started from. The original MIT copyright notice is
kept in [`LICENSE`](../LICENSE).

## Current state

- **Release candidates only.** Every build so far is a test build (`v6.1.0-bd.1-rc.N`); the first public release will be
  `v6.5.0-bd.1`, once testing is finished. The current candidate and what was verified on it are in its
  [release notes](https://github.com/Braedach/spiderfoot/releases).
- **What changed, build by build:** [CHANGELOG.md](../CHANGELOG.md). This page does not repeat it.
- **How it is tested:** [docs/development/testing.md](TESTING-PLAN.md), including its list of known gaps.
- **Priorities:** stay in scope (never act on what the user is not authorised to touch), report honestly ("not checked" is
  never shown as "nothing found"), and do not lose intelligence.

## What is different from upstream

**Build and supply chain**
- Fork-owned Dockerfiles; base images pinned by digest; Python packages hash-locked (`deploy/requirements.lock`).
- A scan gate on every build: Trivy and Grype on all five images, `npm audit` on the frontend; a finding blocks the push.
- Builds run on a dedicated build host (`deploy/publish.sh`); production only pulls published images.
- The interface shows the exact build it belongs to.

**Safety and scope**
- A scope guard checks every active module (port, web and TLS probes, crawlers) against the target's scope. It is log-only
  for most scans and enforced for the active-testing profiles.
- Active-testing profiles (Web Application Test, Network Service Test, Vulnerability Assessment) need an "I am authorised
  to test this" confirmation; a rerun asks again.
- Passive Only runs no module that contacts the target.
- No API keys or passwords are stored in scan records; the scan settings view masks any old ones.
- Modules say when they could not check something (no key, a refused key, a service that has moved) instead of reporting
  "not listed".

**Scanning and intelligence**
- Scans run on scan workers, never inside the API; a scan whose process dies is marked failed, not left running.
- Rerun keeps the options the scan was started with.
- Searches by type (domain, IP address, email address, phone number, person name, ASN), each with its own profile.
- Modules added or rewritten: phone registrations (phonsint), Netlas (current API, keyless), DeHashed (API v2), abuse.ch
  and ThreatFox (Auth-Key), Spamhaus (DQS key), CVEs by software version, Web Search (your own SearXNG).
- Modules removed because their service is gone or closed: Talos, APIVoid, EmailCrawlr, Mandiant.
- Module API keys are entered on the Modules page and can be exported and imported as one encrypted file.

**Testing**
- The unit suite runs in an image built from the production lock file, with a time limit per test and a guard that fails
  any test leaving a standard function replaced (`scripts/run-tests.sh`).
- An endpoint audit finds modules whose service has moved or died (`scripts/endpoint_audit.py`).
- A profile audit test checks every profile can use the modules it selects.

**AI reports:** see [docs/ai-report.md](ai-report.md).

## How a scan flows

A target becomes one starting event. Every module that watches that kind of event receives it and may produce new events,
which go back on the queue. The scan ends when every queue is empty and every module is idle.

```mermaid
flowchart TD
    T["Target<br/>domain, IP, range, ASN, email, phone, name"] -->|one starting event| Q(["Event queue"])
    D["sf-dns: every lookup of the scan and its tools<br/>stack names, private reverse lookups: this network's DNS<br/>everything else: the DNS server in Settings, encrypted (TLS or HTTPS)<br/>a name the internet does not know: this network's DNS"] -.- Q
    D -.->|"sf-dns or the DNS server unreachable at scan start"| XF["scan stops and says why<br/>(no silent fallback)"]
    Q --> W{"does the module watch<br/>this event type?"}
    W -->|no| X1["not sent"]
    W -->|yes| A{"does the module contact hosts?<br/>(active module)"}
    A -->|no: lookups, parsers| MQ
    A -->|yes| G["scope guard (enforced by default)<br/>is this host the target's?<br/>public scan: never a private address,<br/>nor a name that resolves to one here"]
    G -->|"out of scope: refused"| X2["counted in the scan log"]
    G -->|in scope| MQ["module's own queue"]
    MQ --> R["module runs<br/>(shared worker pool)"]
    R --> E["new events"]
    E --> Q
    Q -.->|"all queues empty, all modules idle"| F["scan finished"]
```

### Where a scan runs

```mermaid
flowchart LR
    C["New Scan or API"] -->|"start scan"| A["sf-api<br/>checks authorisation, stores the settings"]
    A --> Q[("Redis scan queue")] --> W["sf-celery-worker-active<br/>runs the scan (2 at a time; others show Queued)"]
    W --> H["heartbeat every 15 s"]
    H -.->|"no heartbeat for 180 s"| X["marked failed"]
```

- Every lookup a scan makes, by SpiderFoot's modules and the external tools (nmap, httpx, katana ...) alike, goes to
  sf-dns, the stack's DNS server (rc.64, [docs/design/dns.md](dns.md)). It asks the DNS server in Settings over DNS over TLS
  (or DNS over HTTPS for an `https://` address), so a gateway that redirects every plain DNS query to itself (UniFi does)
  cannot answer for it; the rc.62 domain scan's active modules reached the owner's LAN that way, and in rc.63 the tools
  still resolved through the gateway. Stack names and private reverse lookups, and names the internet does not know,
  are answered by this network's DNS, so internal scans and your own services (a local SearXNG) still work.
- For a public target the scope guard refuses a name that resolves to a private address, and a name only this network
  knows (the public DNS has no address for it), whatever its address: private IPv4, ULA or a global IPv6 on your LAN.
  A private address or range is an internal scan and keeps those names.
- The server sits inside your network, so its probes of your own public address reach your router from the inside, not as
  the internet sees it (see `docs/design/internal-network-plan.md`).
- Network filtering (IDS/IPS, ad blockers, DNS filters) can hide results without an error; New Scan warns about it.

### What a scan runs

| New Scan tab | What runs |
|---|---|
| By Search Type, a search | the profile for that kind of target (`full-footprint`, `ip-address`, `email-address`, `phone-number`, `person-name`, `asn`) |
| By Search Type, All Modules | every reliable module (error-prone and retired ones left out) |
| By Profile | the profile's modules, thread limit and options; keyed modules join once their key is saved |
| By Required Data | the modules producing the chosen data, plus those that feed them |
| By Module | exactly the modules ticked |

Modules that require an API key are not enabled by default unless an API key is entered (Modules page).
On the Modules page, **Test key** asks the service whether it accepts the key, without running a scan: Spamhaus, DNSDumpster, OpenCorporates, Shodan, SecurityTrails, Hunter.io and VirusTotal so far. Other modules say they have no test yet.

## Deploying this fork

Step by step for a first install. The commands are for Docker; Podman works the same with `podman-compose` and
`deploy/stack-podman.yml`. More detail, building your own images and publishing: [deploy/README.md](../deploy/README.md).

**What you need**
- A Linux machine or virtual machine with **16 GB of RAM** (the services together may use about 11 GB), at least **4 CPU cores**
  and **30 GB of free disk**.
- Docker with the compose plugin (or Podman with `podman-compose`), and `git`.
- A user that can run `sudo`.

**1. Get the files for the release you want**
```bash
git clone https://github.com/Braedach/spiderfoot.git
cd spiderfoot
git checkout v6.1.0-bd.1-rc.N          # the release you are installing; see the Releases page
```
The stack file must come from the same release as the images.

**2. Create the data folders** (the database, cache and search index live here, so they survive upgrades)
```bash
sudo mkdir -p /srv/spiderfoot/{postgres,redis,qdrant,embeddings-cache}
sudo chown -R 1000:1000 /srv/spiderfoot/embeddings-cache
```

**3. Create the settings file and its passwords**
```bash
./deploy/bootstrap-spiderfoot-env.sh
```
It writes `/srv/spiderfoot/stack-spiderfoot-env.env` and prints the generated secrets **once**: the database password,
the `SF_JWT_SECRET_KEY` and the admin password. Save them in a password manager now. Keep `SF_JWT_SECRET_KEY` unchanged
afterwards: the AI provider keys you save later are encrypted with it.

**4. Tell it which release to run**
```bash
sudo nano /srv/spiderfoot/stack-spiderfoot-env.env
```
Set `SPIDERFOOT_TAG=v6.1.0-bd.1-rc.N` (the same release as step 1). There is no default.

**5. Start it**
```bash
export COMPOSE_PROFILES=scan
docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env -f deploy/stack-docker.yml up -d
docker ps --format '{{.Names}} {{.Status}}'
```
The first start downloads the images and takes a few minutes. You should see **nine** containers marked `healthy`.

**6. Sign in**
Open `http://<server>:5001`, sign in as `admin` with the password from step 3, and change it (Users page). For access from
other machines, put a reverse proxy with HTTPS in front of it; do not expose port 5001 to the internet.

**7. Add API keys** (optional but recommended)
On the **Modules** page, open a module and paste its key; the tiles show how many modules need a key and how many have one.
Free keys worth adding: abuse.ch (ThreatFox and abuse.ch modules), Netlas, Spamhaus DQS, AbuseIPDB. To move keys from another
install, use **Export keys** and **Import keys**. Choose the AI provider on **AI Connections**.

**8. Run a first scan**
**New Scan**, tab **By Search Type**, type a target you own or are authorised to test (your own domain or address), and
press **Launch Scan**. The scan page shows progress; the Log tab shows anything that could not be checked.

**9. Upgrade to a newer release**
Read the release notes first (they say if anything is breaking). Then:
```bash
cd spiderfoot && git fetch --tags && git checkout v6.1.0-bd.1-rc.M
sudo nano /srv/spiderfoot/stack-spiderfoot-env.env          # SPIDERFOOT_TAG=v6.1.0-bd.1-rc.M
docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env -f deploy/stack-docker.yml pull
docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env -f deploy/stack-docker.yml up -d
```
Use `pull` then `up -d`; stopping and starting reuses the old containers. If the interface then shows a blank page,
reload it (the browser kept the previous version).

**10. Back up**
The database holds scans, results, settings and keys:
```bash
docker exec sf-postgres pg_dump -U spiderfoot -d spiderfoot | gzip > spiderfoot-$(date +%F).sql.gz
```
Keep the settings file from step 3 with it, somewhere safe: it holds passwords.

**Common problems**
| What you see | Why, and what to do |
|---|---|
| fewer than nine healthy containers | `docker logs <name>` for the one that is not; usually a folder permission from step 2 |
| a blank page after an upgrade | the browser kept the old page: reload |
| a module reports a refused or missing key | the key is missing or wrong on the Modules page |
| Spamhaus "refused the lookup" | your DNS goes through a public resolver: add a free Spamhaus DQS key |
| a module quietly finds nothing it found before | a DNS filter or IDS/IPS on your network may block that service (New Scan explains) |

## Security review

Dependabot alerts on this repository are reviewed and fixed where a fix exists; the build gate audits the frontend's
packages and scans every image.
