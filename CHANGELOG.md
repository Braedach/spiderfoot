# Changelog

Notable changes to this fork of SpiderFoot, newest first, in the style of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The detailed entries up to `v6.3.0-bd.1` are in the
[changelog archive](docs/changelog-archive.md), and what to do when updating is in [UPGRADING.md](UPGRADING.md).

| Version | Tag | Date | Status |
|---|---|---|---|
| [Unreleased](#unreleased) | `main` | | not built or released |
| [6.3.0](#630--2027-01-01) | [`v6.3.0-bd.1`](https://github.com/Braedach/spiderfoot/releases/tag/v6.3.0-bd.1) | 2027-01-01 | latest release |
| [6.2.1](#621--2026-12-12) | `v6.2.1-bd.2` | 2026-12-12 | tag only |
| [6.2.0](#620--2026-12-06) | `v6.2.0-bd.1` | 2026-12-06 | tag only |

The [Releases page](https://github.com/Braedach/spiderfoot/releases) keeps the three newest releases: `v6.3.0-bd.1` and
the candidates [`v6.3.0-bd.1-rc.5`](https://github.com/Braedach/spiderfoot/releases/tag/v6.3.0-bd.1-rc.5) and
[`-rc.4`](https://github.com/Braedach/spiderfoot/releases/tag/v6.3.0-bd.1-rc.4). Older ones were removed; their git
tags remain.

## [Unreleased]

On `main`, not in `v6.3.0-bd.1`. Add new entries here.

### Before you upgrade

- **Firewall:** if you limit outbound TCP 853, allow `94.140.14.140`, `94.140.14.141`, `1.1.1.1` and `1.0.0.1`.
- **Open Bug Bounty is disabled by default.** Enable it on the Modules page if you may use the service.
- **Removed modules:** `sfp_quad9`, `sfp_skymem` and `sfp_ipapico` (use `sfp_ipapico_modern`, the same service). A saved
  scan setup that names a removed module logs "Failed to load module" and goes on.
- **Dalfox findings changed type** to "Vulnerability - High" (`VULNERABILITY_HIGH`). Add it to your own filters on
  `VULNERABILITY_CVE_HIGH`. Finished scans keep the old label.
- Stack files 2.24.3 (Podman) and 2.14.3 (Docker) differ in their header comments only; no redeploy is needed for them.

### Added

- **sqlmap `level` and `risk` (1 to 3, default 1) on the Modules page.** **`risk` 3 can change or delete data on the
  target.** Raise `timeout` with either.
- **Enable and Disable for each module** on the Modules page (administrators), with a **Disabled** filter. The choice is
  saved and scans obey it; before, the API routes forgot it.
- **`sfp_maltiverse` takes an optional API key**, with **Test key**. A free account allows 25 requests a day.
- **`sfp_ipapico_modern` takes an optional API key**, with **Test key**, and settings for the pause between lookups and
  how long an answer is kept.
- **`sfp_abusech` setting `holdperiod`:** hours the last good URLhaus list may stand in when a download fails
  (default 168).

### Changed

- **Dalfox reports verified or high-severity cross-site scripting as "Vulnerability - High"**, not "CVE High".
- **arjun is given only pages worth testing** (no build and asset folders, language copies, broken addresses or repeated
  front pages). The scan log counts what was left out.
- **arjun limits:** 20 targets per host name (`max_targets_per_host`, new) and 250 in a scan (was 50). A saved 50 is
  treated as the old default.
- **Maigret asks unanswered sites once more**, and the scan log names every site not checked (was the first 40).
  Searches can take longer.
- **Web Spider follows the links of a matching page once for each host name**, so scans of many hosts behind one sign-in
  page fetch more.
- **Web Application Test places the host on the map with `sfp_ipapico_modern`.**
- **CleanBrowsing and Comodo confirm a block with AdGuard's unfiltered resolver**, with Cloudflare as backup, instead of
  Quad9.

### Fixed

- **An address first seen as an affiliate's, with affiliate checks off, was skipped when it later came up as your own**
  (IntelligenceX, AbuseIPDB, AlienVault OTX, Maltiverse, Pulsedive, Spur, VirusTotal, VXVault, Zone-H, Custom Threat
  Feed).
- **Limits that skipped work now list it as not checked** (sqlmap, katana, gau, gobuster, ffuf, CVE by version, AI
  Endpoint Probe, Edge Gateway Probe). The limits are unchanged.
- **Gobuster brute-forces a host whose page matched another host's.** Only a folder of the same host name counts as a
  copy, and a skipped copy no longer uses up `max_targets`.
- **ffuf lists a site skipped as another host name's copy as not checked.**
- **Maltiverse reports a used-up daily quota and stops asking.**
- **ipapi.co (Modern) lists a refused request as not checked** instead of "no location". The service answered this
  project's server with a Cloudflare bot check (HTTP 403); it is not proven that a key gets past it.

### Removed

- **Quad9 (`sfp_quad9`):** a scan no longer says whether Quad9 blocks a name.
- **Skymem (`sfp_skymem`)** and the older ipapi.co module (`sfp_ipapico`).

## [6.3.0] – 2027-01-01

Tag [`v6.3.0-bd.1`](https://github.com/Braedach/spiderfoot/releases/tag/v6.3.0-bd.1), also `:latest`. It was first
called `v6.2.1-bd.3`. [Full entries](docs/changelog-archive.md#630-v630-bd1).

### Before you upgrade

Follow [the upgrade guide](UPGRADING.md#upgrading-to-630-v630-bd1-and-its-candidates).

- **Back up the database.** AI reports of scans you deleted earlier are permanently removed about two minutes after the
  start.
- **Take the new stack file.** There are three images now; `spiderfoot-api` and `spiderfoot-scanner` are no longer
  published.
- **Everyone signs in again.** Access tokens keep working.
- **Check saved schedules:** they now really run, and an overdue one starts within a minute.
- **DNS:** an unchanged DNS Server setting now means AdGuard unfiltered (DNS over TLS, `94.140.14.140`, TCP 853).
- **Censys:** create a Personal Access Token; the old API ID and secret no longer work.
- **Google searches:** Site Search, PasteBin and Social Media Profile Finder need your own SearXNG server.
- **SAML** is off until an administrator checks it and turns it on.
- **API scripts:** `/api/v1/webhooks`, `/webhook-delivery`, `/notification-rules`, `/scans/schedules`, `/sso/...`,
  `/enrichment`, `/user-input`, `/config/api-keys` and `/config/credentials` are gone. `SF_NOTIFY_*` is removed.

### Added

- **Notifications** to Slack, Discord, Teams, ntfy, email or a webhook, with one mail server under Settings.
- **Domain monitoring** that reports new, gone, returned and moved hosts without contacting them.
- **New sources:** known exploited CVEs with EPSS scores, RansomLook, Ransomware.live, email spoofing checks (SPF,
  DMARC, DKIM), Cloudflare Radar and Threat Intelligence, Scamalytics, package typosquats, SEC EDGAR, FINRA BrokerCheck,
  StopForumSpam, C2IntelFeeds, monosans proxy list, cryptomining domain lists, and PhishStats again.
- **AI and LLM Exposure** and **AI Endpoint Probe** for exposed model servers and agent tools.
- **Edge Gateway Exposure** and **Edge Gateway Probe** for Fortinet, Cisco, MikroTik, Ivanti, Palo Alto, Citrix,
  SonicWall, Barracuda, Check Point, Juniper, Sophos, WatchGuard, F5, Zyxel, Array Networks and Ubiquiti.
- **Settings > Network Tuning:** a request ceiling per target and the number of scanning tools run at once.
- **Sources not fully checked** on the scan page, in exports and in the AI report, each with its reason.
- **AI report Scan facts section** that no AI writes, and marks on CVE numbers and findings that are not confirmed.
- **Recommended filter** for modules worth an API key, and "How to get a key" on each module.
- **Address bar links** for every page, tab and section.
- **SAML sign-in, rebuilt** (off by default, under development).
- **How to enter a target** on New Scan. ASNs typed as `AS64496`, names with apostrophes or accents and spaced phone numbers are now read correctly.
- **SSRF tests** in Web Application Test, and nuclei templates v10.5.4.

### Changed

- **Expect different results from the same target.** Correlation rules now run as written, leak and breach records
  appear as findings, and failed lookups no longer count.
- **Scans are gentler and can take much longer:** slower port scans, one request ceiling per target, slowing down when a
  site refuses, and a limit on tools run at once.
- **Sources are asked again** after a failure, a timeout or a rate limit; one failure no longer switches a module off.
  A module stops only for a refused key or a used-up quota.
- **Several scans at once** no longer make each other's modules fail.
- **Only an administrator can make or change access tokens.** Users, Single Sign-On, AI Connections and Access Tokens
  are tabs in Settings.
- **Social Media Discovery crawls the target's own site** to find the profiles it links to.
- **Defaults:** AI models `deepseek-flash` and `gpt-6-luna`; gowitness 250 pages; Account Finder 40 checks at a time.
- **Smaller images** (three instead of five), Node 26 and nginx 1.30.9, and about 500 MB less memory for the API.
- **Updated scan tools**, including SSLyze 7, and the Censys v3, Geocoding v4, SEON, Snov.io and ZoomEye v2 APIs.

### Fixed

- **A check that did not finish no longer reads as clean**, including unanswered DNS lookups, refused requests and
  tools that did not run.
- **Long results are kept whole.** Only web pages are still shortened (they were all cut at 1,024 characters).
- **Deleting a scan also deletes its AI report, notifications and search entries**, and stops it first if running.
- **Scans survive a database restart** and a lost DNS start check.
- **Schedules, Clone, Retry, settings Reset, exports, tags, notes, archive, scan comparison and GraphQL** work.
- **Expired and wrong certificates are found**, and CVEs get their scores again.
- **Many tools and modules that returned nothing work again**, among them gau, dnsx, gitleaks, testssl.sh, RocketReach
  and the certificate, ROBOT and Heartbleed checks.
- **A slow or rate-limiting site no longer holds up the whole scan**, and paths a proxy refused are asked again.
- **A blocked or private name is no longer reported as a live public one.**

### Removed

| Module | Use instead |
|---|---|
| `sfp_cleantalk` | `sfp_stopforumspam` |
| `sfp_cybercrimetracker` | `sfp_c2intelfeeds` |
| `sfp_coinblocker` | `sfp_cryptominer_lists` |
| `sfp_multiproxy` | `sfp_monosans` |
| `sfp_alienvaultiprep` | AlienVault OTX (`sfp_alienvault`) is separate and stays |
| `sfp_malwarepatrol` | none |
| `sfp_document_analyzer`, `sfp_doc_upload` | none; workspace import is the only file upload |

Also removed: the abuse.ch Feodo Tracker and SSL Blacklist checks, the Bambenek command-and-control feeds, the
Settings > AI & Search tab, the unused `/api/v1/...` routes listed above and code that was never loaded.

### Security

- **Stricter sessions:** signing out, a new password, a disabled account or a new role applies at once. Locked accounts
  unlock after 30 minutes.
- **API keys and passwords are masked in the logs.**
- **Libraries and tools updated** for published flaws, among them Vite, pypdf, axios, es-toolkit, filelock, Go 1.27.5,
  and the development-only packages minimatch and js-yaml.
- **The build leaves no registry sign-in behind** and never asks for a token (`publish.sh` 1.5.0).

## [6.2.1] – 2026-12-12

Tag `v6.2.1-bd.2`. [Full entries](docs/changelog-archive.md#621-v621-bd2).

### Before you upgrade

- **Every REST route is under `/api/v1/`.** The old `/api/...` paths answer 410, and GraphQL, the agents service and the
  SSO callback addresses moved with them. Update scripts, custom proxy rules and your identity provider.
- **Roles are checked on every route** (default deny), and access token limits (endpoints, rate, modules) are enforced.
  Check existing tokens. `SF_RBAC_ENFORCE=false` is the emergency switch.

### Added

- YouTube and Google Web Risk modules; Have I Been Pwned works without a key and searches verified domains.
- Cross-scan correlations, workspace Launch Scan, workspace report export and exports that include their scans.
- A [REST API guide](docs/guide/api.md).

### Fixed

- Twilio (Lookup v2), ipstack (HTTPS), Google Safe Browsing (v5), MySpace, and key tests for several modules.
- IaC bundles pass their own checks; CSV and Excel downloads have the right columns; rate limits apply to `/api/v1/`.

### Removed

- gRPC, the Go command-line client, MinIO (with `POST /api/reports/pdf` and `/export`), Vector.dev and upstream files
  nothing built.

### Security

- **The AI agents service requires a sign-in.** It had none; treat earlier builds exposed to a shared network as open.

## [6.2.0] – 2026-12-06

Tag `v6.2.0-bd.1`, the first public release of this fork. It holds everything from the release candidates built on
upstream 6.1.0. [Full entries](docs/changelog-archive.md#620-bd1--2026-12-06).

### Added

- Two-factor sign-in, roles enforced on the server and saved secrets never returned.
- sf-dns (one DNS policy for every lookup), sf-tor, and scans run by worker processes.
- Web Application Test and Network Service Test profiles, New Scan By Search Type, and workspace reports over time.
- Your own SearXNG server for people searches; AI reports written from every event, with progress.
- Test key for every module that takes a key, and encrypted export and import of keys.

### Changed

- Scope guard enforced for active modules; public names resolve over encrypted DNS.
- Modules whose service was gone or that invented results were removed, among them Bing, Talos, APIVoid and WeChat.

### Security

- Active modules could reach the owner's own network during a public scan; fixed by the scope guard and DNS policy.
- API keys and passwords are no longer copied into each scan's record.

## Upstream releases

This fork started from SpiderFoot 6.1.0. Earlier history:
[6.1.0 (2026-06-02)](docs/changelog-archive.md#610--2026-06-02), 6.0.1, 6.0.0, 5.9.x and 5.3.3, all in the
[archive](docs/changelog-archive.md).

[Unreleased]: https://github.com/Braedach/spiderfoot/compare/v6.3.0-bd.1...main
[6.3.0]: https://github.com/Braedach/spiderfoot/releases/tag/v6.3.0-bd.1
[6.2.1]: https://github.com/Braedach/spiderfoot/tree/v6.2.1-bd.2
[6.2.0]: https://github.com/Braedach/spiderfoot/tree/v6.2.0-bd.1
