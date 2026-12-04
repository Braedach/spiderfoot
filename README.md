# braedach/spiderfoot

A hardened fork of [poppopjmp/spiderfoot](https://github.com/poppopjmp/spiderfoot) (the microservices SpiderFoot, v6.1.0),
kept public for licence reasons and run internally. For general SpiderFoot use, documentation and issues, go to
upstream.

SpiderFoot was created by Steve Micallef ([smicallef/spiderfoot](https://github.com/smicallef/spiderfoot));
poppopjmp turned it into the microservices version this fork started from. The original MIT copyright notice is
kept in [`LICENSE`](LICENSE).

**Current release candidate: `v6.1.0-bd.1-rc.63`.** Release candidates are built, deployed and tested with live scans
before any public release; a public build takes no new fixes. See the [changelog](CHANGELOG.md) for what each build
changed and [`UPGRADING.md`](UPGRADING.md) before moving between builds.

## What this fork does differently

- **Stays in scope.** Active modules (probes, port scanners, crawlers) are checked against the target's scope before
  they run and again on every web request. Shared CDN edges are recognised by published ranges and by ASN, so a scan
  does not wander onto other people's servers.
- **Finishes scans.** Scans run in worker processes with heartbeats, and a scan whose process dies is marked failed
  instead of staying `RUNNING`. Modules that could hang a scan are bounded.
- **Better intelligence, fewer false positives.** Every module's `setup()` is tested, tools that never worked were
  fixed, and result floods are collapsed.
- **Active testing, authorised targets only.** The Web Application Test and Network Service Test profiles add
  detection-only checks (cross-site scripting, SQL injection, nuclei templates, service checks) and need an "I am
  authorised" statement. Nothing is exploited or extracted.
- **Reproducible, scanned builds.** Pinned base images, hash-locked Python, a Trivy and Grype gate that blocks a push on
  any fixable critical or high finding. Production only pulls published images.

The long version, with the scan-flow diagrams, is in [`docs/FORK-NOTES.md`](docs/FORK-NOTES.md).

## Run it

You need Docker or Podman with Compose. The stack runs nine containers and publishes one port, the web UI on 5001.

```bash
git clone https://github.com/Braedach/spiderfoot.git && cd spiderfoot
git checkout v6.1.0-bd.1-rc.63

sudo mkdir -p /srv/spiderfoot/{postgres,redis,qdrant,embeddings-cache}
sudo chown -R 1000:1000 /srv/spiderfoot/embeddings-cache
./deploy/bootstrap-spiderfoot-env.sh        # writes /srv/spiderfoot/stack-spiderfoot-env.env, prints secrets once
# edit that file: SPIDERFOOT_TAG=v6.1.0-bd.1-rc.63

COMPOSE_PROFILES=scan docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env \
  -f deploy/stack-docker.yml up -d
```

Open http://localhost:5001 and log in with the admin password the script printed. Set an AI provider on the
*AI Connections* page if you want AI reports. Details, Podman, upgrades and building your own images:
[`deploy/README.md`](deploy/README.md).

Guides: [AI report, search indexing and scan progress](docs/ai-report.md).

## API keys worth adding

Everything works without keys, but keys add intelligence. Enter them on the **Modules** page (never in the environment).
**Modules that require an API key are not enabled by default unless an API key is entered**: a scan leaves them out until their
key is saved. Free plans change, so check a plan's current limits before relying on it. Free first, then one
or two paid options per search type:

| Search type | Free keys, best first | Worth paying for |
|---|---|---|
| **Email address** | Have I Been Pwned (its own small fee), IntelligenceX, EmailRep, LeakIX; Hudson Rock needs no key | DeHashed (breach records, pay by credit) |
| **Phone number** | NumVerify (the free plan is HTTP only), Abstract, Neutrino, IntelligenceX | OSINT Industries (planned module) or Twilio Lookup (pay per lookup) |
| **Domain** | SecurityTrails, VirusTotal, AlienVault OTX, Censys, Shodan, GreyNoise, LeakIX | SecurityTrails paid tier (DNS history, subdomains): the best single upgrade for domains |
| **IP address** | AbuseIPDB, GreyNoise, IPinfo, Shodan, VirusTotal, Censys, AlienVault OTX, Pulsedive | Shodan membership or Censys paid |
| **Person name** | Google Custom Search (social profiles), IntelligenceX | Social Links (broad account discovery; commercial and costly) |
| **ASN / netblock** | Censys, Shodan, VirusTotal, IPinfo | none needed |

Best value overall: SecurityTrails for domains, IntelligenceX and DeHashed for people. Shodan, VirusTotal, Censys and
IntelligenceX each help more than one search type. Commercial-only options such as SEON and Spur are not recommended until a need is clear.

Only scan targets you are authorised to test.

## Licence

MIT, as upstream (copyright Steve Micallef, see [`LICENSE`](LICENSE)), except `modules/sfp_tool_sqlmap.py`, which is
GPL-2.0-or-later because it runs sqlmap.
