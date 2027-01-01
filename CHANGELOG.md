# Changelog

Notable changes to this fork of SpiderFoot, newest first, in the style of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Each release has a short summary, with the full entries folded
away below it. What to do when updating is in [UPGRADING.md](UPGRADING.md).

| Version | Tag | Date | Status |
|---|---|---|---|
| [Unreleased](#unreleased) | `main` | | not built or released |
| [6.3.1 candidate 1](#631-rc1--2027-01-01) | [`v6.3.1-bd.1-rc.1`](https://github.com/Braedach/spiderfoot/releases/tag/v6.3.1-bd.1-rc.1) | 2027-01-01 | release candidate (pre-release) |
| [6.3.0](#630--2027-01-01) | [`v6.3.0-bd.1`](https://github.com/Braedach/spiderfoot/releases/tag/v6.3.0-bd.1) | 2027-01-01 | latest release |
| [6.2.1](#621--2026-12-12) | `v6.2.1-bd.2` | 2026-12-12 | tag only |
| [6.2.0](#620--2026-12-06) | `v6.2.0-bd.1` | 2026-12-06 | tag only |

The [Releases page](https://github.com/Braedach/spiderfoot/releases) keeps only the newest releases and candidates. Older
ones were removed; their git tags remain.

## [Unreleased]

On `main`, not in `v6.3.1-bd.1-rc.1`. Add new entries here, as short lines.

## [6.3.1-rc.1] – 2027-01-01

Tag [`v6.3.1-bd.1-rc.1`](https://github.com/Braedach/spiderfoot/releases/tag/v6.3.1-bd.1-rc.1), a **release candidate** (pre-release)
for testing. It does not move `:latest`: 6.3.0 is still the latest release.

### Before you upgrade

Follow [the upgrade guide](UPGRADING.md#upgrading-to-631-v631-bd1-candidates-from-630).

- **Back up the database.**
- **Firewall:** if you limit outbound TCP 853, allow `94.140.14.140`, `94.140.14.141`, `1.1.1.1` and `1.0.0.1`.
- **Open Bug Bounty is disabled by default.** Enable it on the Modules page if you may use the service.
- **Removed modules:** `sfp_quad9`, `sfp_skymem` and `sfp_ipapico` (use `sfp_ipapico_modern`, the same service). A saved
  scan setup that names a removed module logs "Failed to load module" and goes on.
- **Dalfox findings changed type** to "Vulnerability - High" (`VULNERABILITY_HIGH`). Add it to your own filters on
  `VULNERABILITY_CVE_HIGH`. Finished scans keep the old label.
- **No new stack file is needed** from 6.3.0; change `SPIDERFOOT_TAG` only. Stack files 2.24.3 (Podman) and 2.14.3
  (Docker) differ in their header comments only.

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
- **arjun limits:** 50 targets per host name (`max_targets_per_host`, new) and 250 in a scan (was 50). A saved 50 is
  treated as the old default.
- **Maigret asks unanswered sites once more**, and the scan log names every site not checked (was the first 40).
  Searches can take longer.
- **Web Spider follows the links of a matching page once for each host name**, so scans of many hosts behind one sign-in
  page fetch more.
- **Web Application Test places the host on the map with `sfp_ipapico_modern`.**
- **CleanBrowsing and Comodo confirm a block with AdGuard's unfiltered resolver**, with Cloudflare as backup, instead of
  Quad9.
- **Redirects stay inside the scan scope** (`enforce` mode). One that leaves it is not followed; the redirect and where
  it pointed are kept. A file the target hands off to an outside host is no longer downloaded from there.
- **nuclei checks follow a redirect on the same host only.** One that needs another host, also one in scope, no longer
  follows it.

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
- **A redirect could take an active module, or a tool it ran, outside the scan scope.** A browser (gowitness, headless
  katana) can still reach other hosts for what a page itself asks for.

### Removed

- **Quad9 (`sfp_quad9`):** a scan no longer says whether Quad9 blocks a name.
- **Skymem (`sfp_skymem`)** and the older ipapi.co module (`sfp_ipapico`).

<details>
<summary>Full entries</summary>

#### The version is 6.3.1

- Its candidates are `v6.3.1-bd.1-rc.N`. No code change.

#### The older ipapi.co module is removed

- **`sfp_ipapico` is gone; `sfp_ipapico_modern` replaces it** (the same service). The Web Application Test profile now
  uses the newer module to place the host on the map. ipapi.co refused both modules behind a Cloudflare bot check when
  tried in January 2027; this change does not alter that.

#### Modules can be disabled, and Open Bug Bounty ships disabled

- The **Modules** page has **Enable** and **Disable** for each module (administrators) and a **Disabled** filter. A
  disabled module is left out of every scan. The choice is saved; the API's enable and disable routes used to forget it
  and scans never read it.
- **Open Bug Bounty (`sfp_openbugbounty`) is now disabled by default**, with a note on who may use the service. To keep
  using it, enable it on the Modules page.

#### Skymem removed

- `sfp_skymem` is removed, and the Social Media profile no longer names it. With `sfp_ipapico` also gone, the module count is 278.

#### Ipapi.co (Modern) takes an API key

- `sfp_ipapico_modern` has an optional **API key**, with a **Test key** button and the steps for getting a key. New
  settings: seconds between lookups, and how long an answer is kept.
- A refused request now stops the module and is listed as not checked, instead of reading as "no location".
- ipapi.co answered this project's server with a Cloudflare bot check (HTTP 403). It is not proven that a key gets past it.

#### Arjun is given pages worth testing

- **`sfp_tool_arjun` leaves out addresses that only use up its runs:** a page already tested on another host name that
  shows the same front page on the same extra port (a proxy's admin page), files in build and asset folders (a route
  such as `/api/assets/search` is still tested), the same documentation page in another
  language, broken addresses, and http/https or trailing-slash copies. A script page, or an address that already carries
  parameters, is not left out as a build file, even when the same path without parameters was seen first, and is not
  left out as a copy of another host's page either. The scan log says how many of each were left out.
- **Limits:** up to 50 targets on one host name (`max_targets_per_host`, new) and 250 in a scan, up from 50. A saved 50 is
  treated as the old default, also if you chose it yourself.

#### The Quad9 module is removed

- **Removed: Quad9 (`sfp_quad9`).** A scan no longer reports whether Quad9 blocks a name.
- **CleanBrowsing and Comodo confirm a block with AdGuard's unfiltered resolver** (`94.140.14.140` and
  `94.140.14.141`, DNS over TLS) instead of Quad9's, and with Cloudflare's (`1.1.1.1` and `1.0.0.1`) when AdGuard's
  does not answer. A firewall that limits outbound TCP 853 must allow all four.
- Stack files 2.24.3 (Podman) and 2.14.3 (Docker): the module count in the header only, no redeploy needed.

#### Maltiverse takes an API key and says when its daily quota is used up

- **`sfp_maltiverse` takes an optional API key**, with a **Test key** button (the test uses one lookup). A free account
  allows 25 requests a day; without a key it was 20 when checked. The module is now listed as taking an optional key and
  as limited rather than unlimited.

- **`sfp_maltiverse` reports a used-up quota and stops asking.** Without an account Maltiverse allows a few lookups a day
  and then answers "API quota limit exceeded". The scan log said only that it did not answer, and the module kept asking.
  It now says the quota is used up and when it resets.

#### Maigret asks unanswered sites once more

- **Sites that gave Maigret no usable answer are asked once more** before they are reported as not checked. An account
  found on the second try is reported like any other. A search with many unanswered sites takes longer.
- **The scan log names every site that was not checked**, where it named the first 40.
- Sites that refuse automated requests still do so, and are still reported as not checked.

#### An affiliate sighting no longer hides your own address

- **An address first seen as an affiliate's, with affiliate checks off, was skipped when it later came up as your own.**
  Fixed in IntelligenceX (where affiliate checks are off by default) and in the same code in AbuseIPDB, AlienVault OTX,
  Maltiverse, Pulsedive, Spur, VirusTotal, VXVault, Zone-H and Custom Threat Feed (only when a setting was switched off).

#### Limits say what they left out

- **Limits that skipped work now list it as not checked:** sqlmap (endpoints and form pages), katana (start addresses, hosts
  and results), gau, gobuster, ffuf (sites and sub-folders), CVE by version (lookups and CVEs per version), the AI Endpoint
  Probe and the Edge Gateway Probe. Most of these were only in the log, or said nothing. The limits themselves are unchanged.

#### The spider follows matching pages on other hosts

- **A page already seen on another host was recorded, but its links were not followed** (Web Spider). Links are now followed
  once for each host name. The content is still stored only once. Scans with many hosts behind one sign-in page fetch more.

#### Ffuf lists the sites it did not fuzz in full

- **A site taken for a copy of another host name's site is now listed as not checked** (Tools - ffuf). Which sites are
  skipped is unchanged.

#### Gobuster no longer skips another host as a copy

- **A host whose page matched an earlier one was never brute-forced** (Tools - Gobuster). Only a folder of the same host
  name, over another scheme or port, now counts as a copy, and only once the first one was really brute-forced. A skipped
  copy no longer uses up `max_targets`.

#### The URLhaus hold time is a setting

- **`sfp_abusech` has a `holdperiod` setting:** how many hours after its download the last good URLhaus list may stand in
  when a new download fails. The default is 168 (seven days), as before. At `cacheperiod` or lower, an old list is never
  used. The other downloaded lists are unchanged.

</details>


## [6.3.0] – 2027-01-01

Tag [`v6.3.0-bd.1`](https://github.com/Braedach/spiderfoot/releases/tag/v6.3.0-bd.1), also `:latest`. It was first
called `v6.2.1-bd.3`.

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

<details>
<summary>Full entries</summary>

#### Documentation for 6.3.0 release candidate 5

- **The documents are brought up to `v6.3.0-bd.1-rc.5`:** release status and example tags, the upgrade guide (new sources,
  removed modules and their replacements, two removed API addresses), module and correlation rule counts, the documentation
  index, System Health, the testing plan and the in-app Documentation page.
- **Out-of-date text is removed:** old build stories in the deployment reference, finished items in the testing plan, and
  descriptions of this project's own host as Podman.
- Stack files 2.24.1 (Podman) and 2.14.1 (Docker): comments only, no redeploy needed. No code change.

#### Six modules taken up from SpiderFoot forks

- **New: CVE exploitation (`sfp_cve_kev_epss`).** Each CVE a scan finds is compared with CISA's Known Exploited
  Vulnerabilities catalogue and given FIRST's EPSS score. Exploited and likely ones are reported as vulnerabilities, and a
  new correlation, "A vulnerability found is known to be exploited", lists the exploited ones.
- **New: RansomLook (`sfp_ransomlook`).** A second ransomware leak-site source that needs no key. Its whole list is
  downloaded and compared on your server. Data: RansomLook, CC BY 4.0.
- **PhishStats (`sfp_phishstats`) is back** on the service's new address. It was removed while the service was offline.
  An API key is optional.
- **New: Email spoofing protection (`sfp_mail_spoofing`)**, checking the target domain's SPF, DMARC and DKIM records.
- **New: SEC EDGAR (`sfp_sec_edgar`), a US source.** Company and person names are looked up among the filers of the US
  Securities and Exchange Commission. No key. A contact email, which the SEC asks of automated callers, is an optional
  setting and is blank by default.
- **New: FINRA BrokerCheck (`sfp_brokercheck`), a US source.** Company and person names are looked up among US brokers,
  brokerage firms and investment advisers. No key. FINRA limits what its data may be used for.
- The ideas come from the forks cbxss/spiderfoot, boredchilada/spiderfoot-revival, TeraByteCoder/spiderfoot-revival and
  nmadd57/spiderfoot-revival; the code is written for this fork.
- Profiles: see [Searches and profiles](docs/guide/searches-and-profiles.md#exploited-flaws-phishing-and-email-spoofing)
  and [US registers](docs/guide/searches-and-profiles.md#us-registers-sec-and-finra).

#### Ffuf asks less for the same answers

On a Full Footprint, ffuf was the last tool running for hours, held by the request ceiling.

- A folder that has matched more paths than are kept (`catchall_threshold`) is not asked further. Its matches were thrown away at the end before, too.
- A plain http folder that only forwards each path to the same one over https is fuzzed over https.
- A site with the same address, scheme, port, front page and missing page as one already fuzzed is only asked for the paths found there. It no longer counts against `max_targets`. A path that exists on one copy alone is missed: turn **skip_copies** off to fuzz every copy in full.

#### Steadier System Health

- **Tor is checked twice before it shows degraded or down.** One slow or failed request through Tor no longer marks it,
  and the API log says why each try failed.
- **The Tor row keeps its last result while it is checked again**, where it showed "n/a" every few minutes.
- **PostgreSQL, Redis, Celery, Qdrant and sf-dns are asked a second time before they show down.**
- **Health checks no longer hold up other API requests** while they wait for a slow service.

#### Downloaded lists are kept and reused

- **`sfp_abusech`, `sfp_botvrij`, `sfp_stopforumspam`, `sfp_c2intelfeeds` and `sfp_subdomain_takeover`** fetch their
  lists when a scan first needs them and keep them for every scan for 24 hours (the `cacheperiod` setting, in hours). If
  a download fails, a copy up to seven days old is used and the scan says so. With no copy, nothing is compared and the
  scan says that; it never reads as clean.
- **The URLhaus export is read line by line** and only its hosts are kept, so its 84 MB no longer has to fit in the
  worker's memory.

#### MalwarePatrol is removed

- **`sfp_malwarepatrol` is removed.** Its free block list is no longer offered: the sign-up page now leads to a
  different product, so no new key can be had. A saved scan setup that names it logs "Failed to load module" and goes on.

#### More services in the subdomain takeover check

- **`sfp_subdomain_takeover` also reads [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)**
  (CC BY 4.0) and adds the services it marks vulnerable that subjack's list does not have, such as ngrok, Bitbucket,
  Ghost and Elastic Beanstalk. subjack's list is still used as before, and either one works without the other.

#### The Feodo Tracker check is removed

- **`sfp_abusech` no longer checks Feodo Tracker** (`abusefeodoip`). Its list is down to five addresses and was last
  updated in March 2026. ThreatFox and `sfp_c2intelfeeds` cover command and control servers. URLhaus addresses are now
  also matched within netblocks and subnets, which only Feodo was before. The module now does nothing without an
  Auth-Key.

#### C2IntelFeeds replaces CyberCrime-Tracker

- **`sfp_cybercrimetracker` is removed.** The newest entry on CyberCrime-Tracker is from December 2023.
- **New module `sfp_c2intelfeeds`** checks addresses, netblocks and host names against command and control servers seen
  in the last 30 days, from [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) (CC BY-NC-SA 4.0, non-commercial).
  It is in the IP address and ASN searches.

#### StopForumSpam replaces CleanTalk

- **`sfp_cleantalk` is removed.** The copy of CleanTalk's list it read has not changed since July 2025.
- **New module `sfp_stopforumspam`** checks addresses, affiliates, owned netblocks and subnets against the addresses
  [StopForumSpam](https://www.stopforumspam.com) saw spamming in the last seven days, read from FireHOL's daily copy
  (free for non-commercial use). The scan says so if that copy stops changing for 30 days.
- A saved scan setup that names `sfp_cleantalk` logs "Failed to load module" for it and goes on. Add the new module
  to it.

#### AlienVault IP Reputation is removed

- **`sfp_alienvaultiprep` is removed.** AlienVault's IP reputation file has not changed since November 2021, so its
  findings described addresses as they were then. The AlienVault OTX module (`sfp_alienvault`, needs a free key) is
  separate and stays.
- A saved scan setup that names `sfp_alienvaultiprep` logs "Failed to load module" for it and goes on.

#### The retired abuse.ch SSL Blacklist check is removed

- **`sfp_abusech` no longer has the SSL Blacklist IP check** (`abusesslblip`). abuse.ch retired that list on 2025-01-03
  and the file is empty, so it could never match. It was already off by default; a saved setting for it is ignored.
  The Feodo Tracker and URLhaus checks are unchanged.

#### Botvrij.eu reads its current indicators

- **`sfp_botvrij` compares names with botvrij.eu's current `ioclist.domain` and `ioclist.hostname` files.** The file it
  read before (`blocklist_full.csv`) has not changed since October 2021. The current lists hold recent indicators
  only, so they are far shorter.

#### Custom Threat Feed checks IPsum by default

- **`sfp_customfeed` now has a feed out of the box:** IPsum level 3
  (`https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt`), IP addresses found on 3 or more public
  blacklists. It is public domain (Unlicense) and updated daily. `cacheperiod` is now 24 hours (was 0).
- The IP address search (IP Address Intelligence) now includes the module, beside its other reputation feeds.
- Any scan that already includes the module now downloads this list and can report malicious IP addresses. The list
  holds IP addresses only, so it flags no host names.
- A saved empty `url` or a saved `cacheperiod` of 0 counts as the old default, so existing installs get the new values
  without changing settings. To stop the check, leave the module out of the scan; clearing the `url` no longer does it.
- The feed is now really kept for `cacheperiod` hours (the shared cache dropped it after one), changing `url` fetches
  the new feed at once, and an error page is no longer kept as the feed.

#### Cryptomining is checked against lists that are kept up

- **`sfp_coinblocker` is removed.** The CoinBlocker lists are no longer public, so it compared nothing.
- **New module `sfp_cryptominer_lists`** ("Cryptomining domain lists") checks hostnames, affiliates and co-hosted
  sites against the [University of Toulouse cryptojacking list](https://dsi.ut-capitole.fr/blacklists/download/)
  (CC BY-SA 4.0, read from its Firebog copy) and the [NoCoin list](https://github.com/hoshsadiq/adblock-nocoin-list)
  (MIT). A subdomain of a listed domain is a match. Each list has a second download address.
- **ThreatFox now checks hostnames too**, against its file of malware domains from the last six months, using the same
  abuse.ch Auth-Key. It covers all malware, not only miners, and matches the exact name. IP addresses are asked about
  one at a time, as before.
- **The downloaded files are compared on your server**, so no hostname is sent anywhere. They are fetched when a scan
  first needs them and kept for 24 hours (the `cacheperiod` setting of each module, in hours).
- If a download fails, or the file has lost half its entries, the last good copy is used for up to seven days and the
  scan says how old it is. With no copy the scan says nothing was compared. A file unchanged for 30 days is named.
- The copies are held in the container's temporary storage, so a restart fetches them again.

#### Open proxies are checked against a list that exists

- **`sfp_multiproxy` is removed.** multiproxy.org no longer publishes a proxy list, so it compared nothing.
- **New module `sfp_monosans`** checks addresses, affiliates, owned netblocks and subnets against
  [monosans/proxy-list](https://github.com/monosans/proxy-list) (MIT licence, checked hourly), including the address
  each proxy's traffic leaves from. Findings name monosans as their source.
- The list is volunteer run and collected from public sources, so an entry can be stale.
- A saved scan setup that names `sfp_multiproxy` logs "Failed to load module" for it and goes on. Add the new module
  there to keep the check.

#### Cloudflare Threat Intelligence no longer calls a good token refused

- **A used-up Intel allowance is reported as a quota, not as a bad token.** Cloudflare gives a free account 100 Intel
  lookups a month and answers HTTP 403 ("intel.api_domain_limit exceeded") after that. The module read every 403 as a
  refused token, both in scans and at **Test key**. The scan now shows "Quota used up", and Test key says the token was
  accepted.
- WHOIS still answered when the other lookups were refused, so the module keeps asking for it until it is refused too.

#### The Bambenek module reads its feed again

- **Bambenek Consulting is checked again.** All three feed addresses answered "Permission denied", so every scan
  compared nothing. The DGA domain feed is now read from `faf.bambenekconsulting.com`.
- **The two command-and-control feeds are no longer checked**, as they now need a login from Bambenek Consulting. The
  options `dga_feed` and `c2_feed` are gone, and the module no longer takes IP addresses.
- A finding now names the domain. A feed that cannot be read is named in the scan's gaps.
- The feed is free for non-commercial use with attribution (CC BY-NC-SA 4.0). For-profit use needs a licence.

#### The unused `frontend/Dockerfile` is removed

- **Removed `frontend/Dockerfile`.** It was upstream's, still built on Node 20 (no security fixes since April 2026), and
  nothing here used it. The frontend image is built from `deploy/docker/Dockerfile.frontend`, on Node 26.

#### Js-yaml 4.3.3 in the development tools

- **`js-yaml` is now 4.3.3** (was 4.3.2), for GHSA-2xrw-5p2q-h55j (high, uncontrolled resource use). `npm audit` also
  listed the three `@hey-api` packages that depend on it. Used by the lint and API client generator tools only; it is
  not in the images.

#### Minimatch 11.0.25 in the lint tools (Dependabot alert 273)

- **Dependabot alert 273 (medium, CVE-2026-162207).** The lint tooling's `minimatch` is now 11.0.25 (was 11.0.10).
  Development dependency only; it is not in the images.
- A named exception to the 14-day rule: 11.0.25 and the `@isaacs/nonrecursive-glob-match` 1.1.13 it needs were
  released on 25 December 2026.

#### Gowitness screenshots up to 250 pages

- **The gowitness page limit (`max_targets`) is now 250, up from 100.** Pages past the limit are still named in the
  scan's gaps. A saved value of 100 is treated as the old default, so the new one applies without changing settings.
  This also applies to a 100 that was chosen on purpose: set another number to keep a lower limit.
- A scan with more than 100 pages takes longer, as each page can take up to 60 seconds (`run_timeout`).

#### No company read out of part of a name, and Maigret names the sites it could not check

- **The company name extractor no longer cuts a name in two.** It read "Domains Inc." out of the registrar
  "Tucows Domains Inc.", which led to GLEIF identifiers and addresses of other firms. Full names are reported as before.
- **A site that blocks or does not answer Maigret is reported as not checked**, not passed over as "no account". The
  scan page and the AI report count them, and the scan log names them.

#### The build never asks for a token and leaves no sign-in behind

`deploy/publish.sh` 1.5.0:

- **It never asks for a token and never writes the token file.** Create the file first (see
  [deploy/REFERENCE.md](deploy/REFERENCE.md#build--publish)). Without it, the script stops with nothing built.
- **A failed sign-in is tried three times**, 10 seconds apart. Then the script stops with nothing built and names the file.
- **No sign-in is left on the build host.** Docker's sign-ins go to a temporary folder that is deleted on every exit.
  Earlier versions left one: remove it once with `docker logout ghcr.io`.
- **Other projects' builds are left alone.** The shared build cache is cleared only when no other build is running, and
  only this project's untagged images are removed.

#### A slow site no longer holds up the whole scan

On v6.3.0-bd.1-rc.3 a Full Footprint that had taken about an hour ran for more than 11.

- **ffuf and gobuster work in runs of about a minute.** Each takes its share of the request ceiling at the start and
  gives it back at the end, so a scan already running picks up capacity that has become free.
- **A tool working alone on an address gets the whole ceiling** (ffuf and gobuster), not half.
- **The pace recovers while the bulk of requests succeed.** A few refused or unanswered paths no longer hold it back;
  they are asked again. A lowered ceiling doubles with each good run instead of staying down.
- **A tool that is waiting for a share gets its turn.** Room is kept for it, so a tool that starts run after run can not
  keep another one out.
- **Slow folders obey the retry time.** A folder on a site that limits requests gets its usual run time and the retry
  time, no more. What could not be checked is counted and named. Time spent waiting for a share is not counted.
- **Nuclei takes a new share for each of its passes.**
- **The time estimate respects tool limits.** Targets past a tool's limit no longer count as hours of work.

#### The GitHub module asks for less when GitHub refuses requests

- **For a user name, only that account's repository list is asked for.** The module used to ask for the list of every
  account the search found (up to 30), though only the list of the account with that exact name could give a result.
  Without an API key GitHub allows 60 requests an hour, so these used the allowance up. Domain targets still ask for
  every list, because each one can hold a matching repository. No result is lost.
- **What GitHub already answered is not asked again** when the refused requests are asked later in the scan.
- **One line in the scan log at the end** says how many requests GitHub never answered and why. It replaces one error
  for each request, including requests that were never sent. The module is still listed under "Sources not fully
  checked".
- **Optional GitHub API key.** A personal access token with read-only access to public repositories raises GitHub's
  limit. Settings has **Test key** for it. A refused key is reported once and the scan goes on without it.

#### Two unused API addresses are removed

- **`/api/v1/config/api-keys` and `/api/v1/config/credentials`, with the addresses below them, are gone.** They could not
  read back what they saved, and no page used them. A script that calls them now gets "not found". Module API keys
  (Settings) and Access Tokens are not affected. Anything saved through the removed addresses stays in the database,
  unused.

#### The tests that need a database work again

- **83 tests that had failed whenever a database was present are repaired.** The API tests now sign in as a real
  administrator, and check that a request without a sign-in is refused. The rest expected request and reply shapes, or
  objects, that the code no longer has. Sign-in and the permission checks are unchanged.
- **Stored reports are cleared between tests.** The helper that empties the report store did nothing with PostgreSQL.
  Only tests call it.
- **The schema version table can be written.** `spiderfoot/db/migrate.py` recorded versions with SQL that PostgreSQL
  rejects. Nothing in the application calls it yet.
- **Known fault found by these tests:** two unused API addresses could not read back what they saved. Removed, see above.

#### A failed check no longer reads as clean

- **DNS lookups that get no answer are reported.** A module no longer reads them as "not listed" or "does not exist"
  without saying so: the scan page and the AI report name what was not checked, and DNS block lists, filters and resolvers
  try again later in the scan.
- **A refused request is not "no account".** GitHub and Account Finder report it as not checked, and a rate limit sent as
  HTTP 403 is waited out like any other. Account Finder now lists more sites as not checked.
- See [failed checks](docs/design/failed-checks.md).

#### The build reads the shared token file

- **`deploy/publish.sh` reads the build token from `/etc/davros/ghcr-token` by default**, the one file the build host
  keeps for every project. It read `/etc/spiderfoot/ghcr-token`, which does not exist there, so a build asked for the
  token. `GHCR_TOKEN_FILE` still changes the path.

#### One failed DNS check no longer fails a scan

- **A scan asked the DNS server once before starting, and failed if that try was lost.** A scan on a busy network
  collected nothing. The check is now tried four times, after pauses of 5, 15 and 30 seconds, for sf-dns and for the DNS
  server in Settings. Each failed try is in the scan log. A server that really cannot be reached still stops the scan,
  about a minute to a minute and a half later. How sf-dns resolves names is unchanged.

#### Quad9 and load findings are written down

- **[Quad9 and scanning under load](docs/design/dns-under-load.md):** Quad9 was found unreliable on one
  network under scan load and was replaced by AdGuard unfiltered. The page records the failures, the load measured and
  what is not proven, the cause included.

#### The SearXNG rate limit is explained

- **A rate limit set in front of SearXNG must be above 300 requests a second** for each address, or intensive scans have
  their web searches refused. This is now said on Settings > Web Search, on the in-app Documentation page, in the scan
  log when searches are refused, and in the settings, upgrading and troubleshooting guides.
- Text only: no new settings, routes or database changes.

#### AdGuard unfiltered is the default DNS server

- **The default of DNS Server is `94.140.14.140#unfiltered.adguard-dns.com`** (DNS over TLS), no longer `9.9.9.10`
  (Quad9). In tests from one network on 2026-12-29, Quad9 failed many lookups under and after scan load (cause not proven)
  and AdGuard did not. AdGuard's public rate limit was not found published.
- A setting you saved, or saved empty, is kept. An unchanged setting follows the new default.
- How sf-dns resolves is unchanged.
- **A DNS Server value that cannot be read is now refused on save** (Settings and the API), with the reason. It was
  saved as typed before. A wrong name after `#` can still only show when it is used.

#### Settings > Network Tuning

- **A new section in Settings** holds the request ceiling and the number of tools at once, and shows the scan worker's
  cores and memory, lowered ceilings and recent slowdowns.
- New route `GET /api/v1/tuning/status` (needs `config:read`).

#### Scans slow down on signs of trouble

- **A target that refuses requests gets a lower ceiling for ten minutes,** for all tools and scans.
- **DNSTwist and TLD Searcher open fewer DNS lookups at once while many of them fail.** Nothing is dropped: failed names
  are tried again as before.

#### Scanning tools wait for room

- **Only so many scanning tools run at once,** worked out from the CPU cores of the scan worker and its memory (2 GB kept for the worker itself, so 4 on a 6 GB worker), over all
  running scans. With little memory free, the next tool waits. Nothing is skipped; large scans can take longer.
- New setting, Network > Scanning Tools at Once (0 = automatic).

#### One request ceiling per target

- **New setting, Network > Requests a Second per Target (default 100).** ffuf, gobuster, nuclei, httpx and katana share
  it for each target address, across all running scans. 0 removes it.
- **Scans of one server take longer.** A slower tool gets more time, so nothing is cut from its list.
- Other tools and SpiderFoot's own page requests are not counted.

#### Paths a proxy or WAF refused are no longer lost

- **ffuf and gobuster took a refused request for a path that does not exist.** A proxy or WAF that limits requests answers
  HTTP 429, and both tools report only the status codes they are told to. Pages were missed with nothing in the scan log.
- **Refused and unanswered paths are now asked again, more slowly.** The pace comes from what the server accepted.
  The limit is obeyed, not worked around. A scan of a limited site takes longer.
- **What still could not be checked is named** in the scan log and under "Sources not fully checked".
- Two new settings per module: `retry_seconds` (900 per folder) and `retry_total_seconds` (7200 per scan).
- **ffuf file extensions work as documented.** `php` asked for `adminphp`; it now asks for `admin.php`.

#### The Docker and Podman stack files are in step again

- **`stack-docker.yml` 2.14.0 can reach Ollama.** `sf-api` and `sf-agents` now join `llm-net`; the file was missing it.
- **Join an existing Ollama network from the environment** (Docker): `SF_LLM_NETWORK` and `SF_LLM_NETWORK_EXTERNAL=true`.
  No hand edit of the file.
- **Docker's default sf-dns network is `172.30.253.0/24`** (sf-dns at `172.30.253.53`); Podman keeps `10.89.253.0/24`.
- The Homepage labels (`SF_HOMEPAGE_URL`) are in both files. `stack-docker.yml` is for production as well as
  development. A test keeps the two files in step.
- `stack-podman.yml` 2.24.0 gets `sf-juiceshop` behind the `testing` profile.

#### Quad9 `9.9.9.10` is the default DNS server

- **The default of DNS Server is `9.9.9.10`** (Quad9 without threat blocking), no longer `1.1.1.1`. A setting you saved is
  kept.
- **An installation that never changed the setting now really uses the default.** Settings showed `1.1.1.1`, but sf-dns
  reads only a saved setting and asked your own network's DNS. A setting saved empty still means your network's DNS.
- The documentation, the in-app Documentation page and the help text advise against filtering resolvers and say who sees
  the names. The help text named `9.9.9.9`, which filters, as an example.

#### SSLyze says what it did not check

- **A check that did not finish is no longer silent.** SSLyze can lose one check, such as ROBOT, and report all the others. SpiderFoot then showed nothing for it, which read as "not vulnerable". The check is now run once more at the end of the scan, alone. What still fails is named in the scan log and under "Sources not fully checked", and told to the AI.
- **A server SSLyze could not connect to is treated the same way,** unless nothing listens on the port: then there is no TLS to test.
- **A check refused because the server asks for a client certificate** is listed at once and not run again.
- **A result file that is missing or unreadable** is counted as a failed run of the tool.
- No new settings, routes or database changes.

#### SSLyze 7

- **SSLyze is updated from 6.3.1 to 7.0.1** (with nassl 7.0.0). Old and new were run through the module against 22 local test servers.
- **Found now and missed before:** a server that accepts only post-quantum key exchange for TLS 1.3 gave no result at all; a server with an Ed25519 certificate has all its TLS 1.2 ciphers counted (7 instead of 1); two anonymous Camellia ciphers are tested over TLS 1.2.
- **Kept:** every certificate, trust, weak-protocol, Heartbleed, CCS and ROBOT finding. sslyze 7 alone stops testing the IDEA cipher over TLS 1.2, so the active scanner image corrects that.
- **Changed lists of trusted roots:** sslyze brings newer copies of the Mozilla, Microsoft and other lists, so "Certificate chain not trusted" can change for a certificate under a root that was added or removed.
- A target gets about 75 more connections (about 630 instead of 560). The image grows by about 7 MB.
- The `cryptography` override in the tools lock is gone: sslyze 7 accepts version 50.
- No new settings, routes or database changes.

#### No needless slow pace, and no gap that the report leaves out

Faults found in the test scans of 6.3.0, release candidate 1.

- **The slow pace after a refusal ends.** When a site answers "too many requests", SpiderFoot asks it more slowly for ten minutes. Each new request renewed those ten minutes, so checking about 2,000 nikto finds on one site stayed at one a second for over 30 minutes. The ten minutes now count from the last refusal. Every find is still checked.
- **nikto finds with more than one reference are read correctly.** The line was split at the comma between the references. The path was lost, the check for sites that answer every address with a page was skipped, and false finds were stored as real. A CVE that nikto names only among the references is now part of the find, so the find is stored as a CVE.
- **A find is no longer dropped because the check itself was refused.** While a site refused requests, all its answers looked alike, as on a site that answers everything with the same page.
- **katana crawls a site that refused pages once more, slowly,** at the end of the scan, for 15 minutes at most. katana shows only the first of its refused pages when their text is the same, so links were lost without a word. Pages that stay refused are counted in the scan log and the report.
- **testssl.sh, the certificate check and Interesting File Finder ask again at the end of the scan** when a server was too busy to answer, and name the servers and files that were never checked.
- **More gaps are listed under "Sources not fully checked"** and told to the AI: certificates that crt.sh listed but did not deliver, pages gowitness could not open, names TLD Searcher got no answer about, servers nikto did not reach or test, and targets left out by a tool's limit in its settings.
- **crt.sh's "not found" is no longer believed for a name or certificate it listed or failed on earlier in the scan.** It gives that answer when it is overloaded too, and the scan then recorded a clean run with most certificates missing.
- **Mnemonic and multiproxy.org are no longer called "Not set up".** Mnemonic's limit counts as a rate limit, and it is asked again later instead of being switched off. An empty list from multiproxy.org is named as such, and is not kept for the next scans.
- No new settings, routes or database changes.

#### A blocked name no longer looks alive

- **A name that is gone no longer shows up at `0.0.0.0`.** For a name the internet does not know, sf-dns also asks this network's own DNS. When that filters malware, it answers `0.0.0.0` (or `::`) for every name on its list, and a dead look-alike or malicious domain looked like one that exists. Such an answer now counts as "no such name". sf-dns's log names each one, because being on such a list says something about the name, and its totals count them as `blocked`.
- Names the internet does know were never affected: their lookups go encrypted to the DNS server in Settings.
- With the DNS server setting empty nothing changes: this network's DNS then answers everything.
- No new settings, routes or database changes.

#### Documentation for 6.3.0

- **All documentation is brought up to date with 6.3.0**: the README, the guides, the design notes, the deployment documents, the upgrade guide, the comments at the top of the stack files, and the Documentation page in the app. They say that 6.3.0 is still a release candidate and that 6.2.1 is the newest release.
- **The upgrade guide for 6.3.0 is rewritten** as one list for coming from 6.2.1 or from an earlier candidate: what to do before, which stack file to take, what changes after, how to set `SF_PUBLIC_ADDRESS`, and how to go back.
- **Corrected:** the REST API guide promised an estimate of the time a scan has left, which the API does not give, and named the removed `/api/...` paths wrongly. The deployment reference counted 9 services (there are 10) and left out sf-dns. The list of correlation rules missed three (there are 105) and gave one the wrong risk. The stack files counted 295 modules (there are 276).
- **New in the app's Documentation page:** a guide to notifications and monitoring, and how long a scan takes.
- `deploy/stack-podman.yml` 2.23.2 and `deploy/stack-docker.yml` 2.13.2 differ from 2.23.1 and 2.13.1 in comments only. No redeploy is needed. No new routes.

#### 6.3.0, release candidate 1 (`v6.3.0-bd.1-rc.1`)

A pre-release of 25 December 2026, for testing. In short:

- **Scans lose no result without saying so:** sources and tools that fail are asked again, two scans at once do not disturb each other, and what was still not checked is listed with the reason.
- **Gentler port scans**, newer scan tools and nuclei templates, and tests for server-side request forgery.
- **Notifications, domain monitoring and schedules that run.**
- **AI reports** with a Scan facts section that no AI writes, and marks on what is not confirmed.
- **Deleting a scan deletes its AI report.**
- **Administrator pages are in Settings**, only administrators make access tokens, and every page has its own address.
- **Three images instead of five**, and an API service that needs about 500 MB less memory once in use.
- **SAML sign-in** is rebuilt, off by default and under development.

#### Fewer lost results in busy scans, and an AI report that does not overstate

- **Port scans are gentler.** A firewall that limits new connections drops what comes faster, and those ports look closed. naabu sends 40 probes a second (was 1,000), nmap at most 40 to a single host (new option `max_rate`), and ffuf makes 15 requests at a time (was 40) with 10 minutes for each site (was 5). A long port list is still sent as fast as it needs to be. Saved settings equal to the old defaults give way to the new ones.
- **Hosts that seemed closed get a second look at the end of the scan,** when the other tools are done: by naabu at half the pace when a web port does answer, by the certificate module, by sslscan and by the spider. See `docs/design/gentle-scans.md`.
- **The spider slows down for a site that answers "too many requests".** It went on at full speed, up to a third or more of its pages were refused, and the refusal was stored as if it were the page. It now waits as long as the site asks (Retry-After, up to a minute) or 5 and 15 seconds, and every module that opens pages leaves up to a second between requests to that address. Pages still refused are read at the end of the scan, with what they link to. Those that stay unread are counted in the scan log and listed as "Rate limited" under "Sources not fully checked". This can add up to about 15 minutes to the end of a scan of a site that keeps refusing.
- **nikto tries a server again that did not answer its first request.** It gave such a server up at once. The second try is at the end of the scan, with twice the time for each answer. The scan log no longer says "found 0 findings" for a server that was not tested.
- **dnsx reports a private address as a private address in an External scan.** It called every address public. An External scan did not contact such an address before either, whatever its label, and a test now checks that for every active module.
- **The "I am authorised" box says more for an Internal scan:** the scan also tests the private addresses that the target's names lead to, and other sites may share them. Only the wording changed.
- **A scan can no longer end in the instant in which a source is being asked again.** The check for work in progress could miss it, and the result was then listed as not checked. It was seen once in the tests; in a scan it was very unlikely, because the check is made twice.
- **sslscan finishes on slow servers.** It opens about 90 connections one after the other and waited up to 75 seconds for each, more than its whole limit of 60. It now waits 15 seconds for a connection, skips parts SpiderFoot does not read, and has 3 minutes. A server that accepts connections but says nothing is no longer reported as "every protocol off", and one that can not be reached no longer gives an empty result. The certificate's name is read from the output of sslscan 2 too.
- **Web tools use https on port 443.** ffuf, gobuster, arjun, dalfox, sqlmap, katana, gowitness, httpx and nuclei could be given `http://host:443/` and spoke plain HTTP to a TLS port. ffuf lost about 95 seconds on each.
- **The spider finds sites on other TLS ports.** It asked over http first and took the server's "plain HTTP request sent to HTTPS port" page for the site, so an application on port 8443 was not crawled.
- **arjun tests pages that answer with an error.** arjun 2.2.7 crashes on HTTP 400, 413, 418, 429 and 503; the active scanner image corrects that line. When arjun stops without testing a page, which it reports as success, the page is tried again later and then listed as not checked.
- **A recognised product is no longer presented as a flaw.** AI & LLM Exposure and Edge Gateway list the flaws attackers use in a product. The finding now says first when the version is unknown, and that the list is not matched against the version. These listings no longer count towards "Multiple MEDIUM or LOW-rated vulnerabilities". The AI report marks such CVE numbers "listed for the product, not confirmed" and is told not to raise a rating for them.
- **The AI report says "not observed" only for what was checked.** It claimed for 17 sites that HTTP was not redirected to HTTPS, which no module had looked at.
- **The AI report gives a port to a service only when something identified it.** Ports found on names that share an address are marked as such, because a reverse proxy usually answers for all of them.

#### Less memory for the API

- **The API service needs much less memory once it is in use.** Each of its four workers loaded the phone number tables and the Telegram library when it listed the modules, though only a scan uses them. They are now loaded when a scan needs them: with four workers in use about 1,260 MB became 700 to 750 MB in a test.

#### Telegram Channel Monitor

- **A scan with this module ends again.** With its API ID, hash and channels filled in, the module never told the scan that it was done, so the scan ran forever. It now reads the newest messages of each channel once and finishes. The setting for the polling interval is gone.
- **Its messages are stored.** Every message was refused because the module did not say what it came from, and a message was dropped when another channel had one with the same number.
- **It says that it needs a signed-in Telegram account.** Telegram shows channels only to one, and SpiderFoot has no way to sign in yet. Without the session file the module is listed as "Not set up" under "Sources not fully checked".

#### AI Connections and Access Tokens in Settings

- **AI Connections and Access Tokens are tabs in Settings**, next to Users and Single Sign-On, for administrators only. Their entries in the side menu are gone. The old addresses `/ai-connections` and `/api-keys` open the tabs (`/settings?tab=ai`, `/settings?tab=tokens`).
- **Only administrators make access tokens, and the server enforces it.** The API now follows the same rule as the page (`user:create`). Making or changing a token takes a signed-in administrator; an access token can not do either. **Tokens that exist keep working**, whoever owns them.
- **Everyone sees their own access tokens on the Account page**, and can revoke or delete them there. The menu showed Access Tokens to every role, but the link took anyone but an administrator to the dashboard.
- The AI provider routes were administrator-only already. Starting a scan and making an AI report need the same roles as before.

#### Tools and sources that failed without a word

- **testssl.sh works again in the active scanner.** v6.2.1-bd.3-rc.5 left out the DNS tools as unused, but testssl.sh needs one and stops without it, so no TLS test was done. `dig` is back (about 5 MB), and the image build now starts testssl.sh against a closed port, because its `--version` works without the tool. Other active scanner tools do not call it.
- **A command-line tool that can not run is listed under "Sources not fully checked"**, on the scan page, in the exports and in the AI report, as "Tool did not run" with the tool's own message. It counted as "ran, found nothing". This covers every module that runs a tool; subfinder, katana, sslscan, nbtscan and TruffleHog did not even log it. Gobuster, Nuclei and the edge gateway probe also count runs stopped at their time limit.
- **HackerTarget no longer reads a refusal as "no hosts".** When its free requests of the day are used up it answers like any other time (HTTP 200) with a sentence, and nothing was logged. SpiderFoot now reads the allowance HackerTarget sends with every answer (21 requests a day were seen, not a fixed number), takes any line that is not a host name for a message, logs it, and lists the source as not fully checked. A used-up day stops the module; any other message is asked about once more.
- **HackerTarget's allowance goes further.** An answer of the last 24 hours is used again, also by another scan, and the scan log gives its date (option `reuse_hours`, 0 = always ask). A domain is asked about once in a scan, and a network block stops after three refusals in a row. An API key of a paid membership can be entered; it is optional. The scan log says how many hosts were left out because they no longer resolve to the address or because of the `maxcohost` limit.
- **The same fault is fixed for every module that asks one service.** "Too many requests", "quota exceeded" or "invalid API key" sent as an ordinary answer looked like "nothing found" in 144 modules when tried with simulated answers. The scan now logs the service's words, lists the source as not fully checked with the reason, asks again later after a passing limit, and stops the module when two requests in a row get the same message about a used-up quota. Pastes, commits or host names that only contain such words are left alone, and nothing is removed from what a module gets ([details](docs/design/quota-guard.md#refusals-that-look-like-answers)).
- **Leak-Lookup and Have I Been Pwned no longer report a breach from an error message.** An error sent in place of a list was read letter by letter as names of breaches. Package Typosquats took a refusal as proof that a package exists.
- **A refusal is never kept in the cache** as if it were a blocklist or an answer.
- **Maltiverse** took every failed request for "no information". The scan log now gives the reason, and an address it does not know no longer ends the check of the rest of a network block.
- **A scan of the address the scanner itself sits behind is marked as such.** The router answers such a scan as it answers a device at home, and an AI report rated the risk High for an admin page the internet can not reach. The results are kept. Those that only the scanner itself saw are marked "not confirmed from outside", and may not raise a rating; a port that Shodan or another outside source lists too is rated as usual. To know its public address, the scanner asks Cloudflare once at the start of a scan that connects to its target ([details, and how to switch it off](docs/design/scanned-from-inside.md)).
- **"Request refused"** is a new reason for services without a key that turn requests away. They were listed as "Key refused".

#### Newer scan tools

- **The bundled scan tools are up to date**, each at its newest release that is at least 14 days old: httpx 1.13.1, naabu 2.8.0, katana 1.9.0, tlsx 1.5.3, testssl.sh 3.2.5, sqlmap 1.10.12, dalfox 3.3.0, TruffleHog 3.100.1, gowitness 3.2.2, Maigret 0.6.7 and user-scanner 1.5.2.7, plus the Telegram library (Telethon 1.46.0) and the phone number data (phonenumbers 9.0.45, now the same version for the application and the tools). The old and the new versions were run side by side against local test servers, most of them through their SpiderFoot module, and the new ones found everything the old ones did.
- **Maigret knows about 11,000 sites instead of 5,900**, and dozens of checks that claimed any username were corrected or switched off. Its option `top_sites` is now 510 by default (was 500): newly added popular sites would otherwise have pushed seven sites out of the search. A saved value of exactly 500 is taken for the old default.
- **dalfox finds two more kinds of cross-site scripting:** text that lands inside a script which runs it, and template expressions on AngularJS and Vue pages. It is not sure of the second kind, so SpiderFoot reports that as a general finding, not a high one.
- **katana** also follows links given in a page's `Link` header, and no longer garbles links with spaces around them.
- **naabu's `top-1000` list now matches Nmap's:** ports 5985 and 5986 (Windows remote management) are in, 3007 and 3013 are out. The default list, `top-100`, is unchanged.
- **testssl.sh** now adds a note to its own report when it is given an address instead of a name. SpiderFoot does not report it as a finding.
- **Not taken yet:** tlsx 1.5.4, TruffleHog 3.101.0 and phonenumbers 9.0.46 were less than 14 days old, and sslyze 7 is a major version that is tested separately.

#### Faults found by testing every scan profile

- **Social Media Discovery finds the profiles a domain links to.** The module that recognises them reads the links on the target's own pages, and the profile had no crawler, so it got nothing. The profile now crawls the target's site lightly: at most 30 pages for each host, 2 levels deep. That is new contact with the target, and the profile's description says so. Scans of a name, username, email address, phone number or IP address crawl nothing, as before (new Web Spider option `domainscansonly`, off everywhere else).
- **Links to profiles are recognised in the forms sites use today:** x.com, TikTok, Threads, Bluesky, Pinterest, Reddit, Vimeo, Medium, Telegram, Discord and WhatsApp are new, and so are LinkedIn names with a hyphen, YouTube handles and channels, Facebook groups and numbered profiles, and addresses that end in a slash. Share buttons and links to single posts are not profiles. A profile linked in several spellings is one finding.
- **Leak and breach records now reach the findings.** Several kinds were stored but no rule read them, so a Dark Web scan with 25 Intelligence X records showed no findings. New rules cover records in leak and paste indexes, email addresses in a single breach, accounts and phone numbers in breach data, possible credentials in public code, code files that mention the target, and defaced sites. Records are summed up in one finding for each thing searched for, which holds them all. The wording and rating follow what a record proves: a mention in a leak index is rated low and says that it is not proof of a compromise. No result is dropped or changed.
- **The AI report quotes real numbers.** It was given counts for the 25 most common result types and the 15 busiest modules only, and log messages with their numbers blanked out, so it filled in its own ("15 modules ran", of 116). It now gets every count, and how many modules were switched on, gave results and could not check their source.
- **The AI report has a Scan facts section that no AI writes:** the module counts, the sources that were not fully checked and why, which module reported each open port, vulnerability and listing, and the count of every result type.
- **A CVE number the scan does not contain is marked** in the report's text and named at its top. The AI is told to take the source of a finding from the data and never to add one.
- **The tokens a report used are stored with it.** `total_tokens_used` was always 0.
- **A cloud provider's name for an address is no longer taken for the target's.** The reverse DNS name of one of the target's addresses was stored as the target's own, whatever its domain, and TLD Searcher then listed look-alikes of the provider. In a domain scan such a name is now an affiliate, still in the results. Censys, FOFA, Intelligence X and Deepinfo did the same with names they returned. TLD Searcher, DNSTwist and Similar Domains start only from the target's own names.
- **BuiltWith** stopped with an error when it reported a name on a shared address.
- **Web searches no longer settle for a thin answer.** SearXNG answers with whatever its search engines gave it, also when Google said "too many requests" and DuckDuckGo asked for a CAPTCHA. Those engines are now asked again later in the scan, all running scans search more slowly meanwhile, and the searches and engines that were still missing are named on the scan page and in the AI report. So are searches the limit in Settings stopped. Modules of one scan share their searches, so none is sent twice.
- **Username and phone site checks name the sites that gave no answer** (`sfp_tool_user_scanner`, `sfp_tool_phonsint`), in the log, on the scan page and for the AI. They counted as "no account there".
- **ipapi.co** asks again after an empty or unreadable answer, which counted as "no data". **TikTok** tells a page that asks for a sign-in or a check from a name nobody has, and asks again. **OnionSearch** asks the dark web engines that did not answer once more at the end of the scan and names those that stay silent.
- **A private address is called public only when the public DNS gives it.** Addresses that only the scanner's own network knows were reported as "publicly resolvable". The results are kept; the finding now says where it was seen (Low), and the new result type `INTERNAL_IP_IN_PUBLIC_DNS` has a Medium finding of its own.
- **A name only the scanner's own network can resolve is marked as such.** It counted as resolved like any other, and a report rated the risk High because such hosts "might be reachable". It stays in the results; the new type `INTERNET_NAME_INTERNAL_ONLY` has an informational finding, and the AI report has to say "not confirmed from outside" and may not raise a rating for it.
- **The AI report counts leak and dark web records by what they matched.** It gave 437 as the number for a domain, of which 425 had matched two addresses the domain shares with other sites.
- **ipstack, ipapi.com and numverify read the provider's error code.** A used-up month is recorded as a quota, a refused key as that, a passing limit is asked again later, and an error about one address no longer stops ipstack. ipapi.com took every error for "no data".
- **Shodan** was also asked for the target's domain name as if it were an address and answered "Invalid IP". That request is gone, and an error now names what was asked.
- **The AI report tells "asked, nothing found" from "not asked"** for breach and leak databases. It said that no breach service was consulted when Hudson Rock had answered with nothing.

#### The version is 6.3.0

- **The next build is 6.3.0**, not another 6.2.1: its candidates are `v6.3.0-bd.1-rc.N` and the release is `v6.3.0-bd.1`.
  Everything still marked "Unreleased" below, and what was tested in the `v6.2.1-bd.3` candidates, is part of it.

#### Deleting a scan deletes its report

- **Privacy fault fixed: a deleted scan's AI report stayed in the database.** Every way of deleting a scan (one, several at once, the API, GraphQL) now also deletes its AI reports and the notifications about it, in the same transaction, and then its entries in the search index, its "indexed" marker and its agent results. GraphQL used to leave the search entries too. The Scans page also removes the browser's own copy of the report, and the delete prompt says what goes.
- **Existing leftovers are deleted by the update, for good.** Two minutes after it starts, and once a day after that, the agents service removes reports, scan notifications and search entries whose scans no longer exist, and logs how many of each. **To keep any, back up first** ([UPGRADING.md](UPGRADING.md)). It removes nothing when the database has no scans at all (it may be the wrong database or an unfinished restore), and keeps and counts a report when it cannot tell whether one of its scans still exists.
- **A workspace report stays while any scan it draws on exists**, the older ones it was only compared with included, so it can still hold details of a deleted scan. Delete it on the workspace's AI Report tab, or with the last of its scans. Workspace reports made before this change do not list every scan they used: one is removed only when no scan is left that is older than the report.
- A scan deleted while its report is being written, or while it is being indexed, leaves nothing behind either. Reports are no longer served from a copy in the API's memory after they are deleted.
- **A running scan is stopped before it is deleted.** Deleting one used to remove only its row: the scan went on contacting the target, with nothing on screen to stop it and nowhere to store what it found. Now the scan is stopped, SpiderFoot waits up to two minutes for its modules and tools to end, and only then deletes it. A scan that needs longer stays in the list, stopped, with a message to try again. This holds for one scan, several, the API (which answers 409) and GraphQL. A scan deleted while it waits in the queue does not start, and a scan whose row is gone stops by itself.
- **Deleting several scans says which could not be deleted**, instead of always reporting success.
- No new routes, settings or tables.

#### Newer nuclei templates and SSRF tests

- **The nuclei templates are updated from v10.5.0 (5 October 2026) to v10.5.4 (4 December 2026):** 597 more templates, many of them for flaws published since. They are used by every scan that runs nuclei. The Edge Gateway Probe gets more checks for Cisco, Ivanti, Fortinet, Citrix, Check Point and Ubiquiti devices, and its first two for MikroTik.
- **The Web Application Test profile looks for server-side request forgery (SSRF).** It runs nuclei's `ssrf` templates that see the flaw in the application's own answer. Blind SSRF needs a callback server and is still not tested ([details](docs/guide/searches-and-profiles.md#server-side-request-forgery)). Templates tagged dos, fuzz or intrusive stay excluded, and nuclei still runs without a callback server.

#### A Recommended filter for modules

- **The Modules page has a Recommended filter**: the 27 modules worth getting an API key for, each with a one-line reason, what the key costs, and whether it proved useful in test scans or is recommended for what the source offers. New Scan has the same filter on its By Module tab, where **Select Shown** ticks the filtered modules. It only filters the list; no module is turned on or off and no profile changes. Address: `/modules?show=recommended`.
- A module carries the recommendation itself, as `keyRecommendation` in its `dataSource` ([how](docs/modules/classification.md#7-writing-a-module)). No new routes.
- The [API keys guide](docs/guide/api-keys.md#keys-worth-adding) is corrected: SecurityTrails is no longer listed as a free key, since its free plan may have ended, and a free GreyNoise key now needs a business e-mail address.

#### No result lost to a timeout

- **Sources get time to answer.** Most modules gave the service they depend on the general limit for web pages, 5 seconds, and took no answer for "nothing found" or switched themselves off for the rest of the scan. A source now gets at least 30 seconds, and a `.onion` address 60.
- **A source that fails is asked again, twice over.** A failed request (no answer, HTTP 408, 429, 502, 503, 504, 520 to 524) is repeated after 3 seconds. If that fails too, the result it was for is kept and handled again later in the same scan. Results already reported are not reported twice.
- **One failure no longer switches a module off.** 179 modules could do that after any unexpected answer. They still stop for a refused key and a used-up quota.
- **A service that is down holds nothing up.** After two failures it is left alone and tried again from time to time, while new work for it waits. When it stays dead, the scan waits about 3 to 5 minutes at its end, then says how many results were not checked, on the scan page and to the AI too.
- **External tools that run out of time keep what they had found**, or, when they only write at the very end, run once more on that target with twice the time. It used to be thrown away.
- **Account Finder is about twice as fast** (in a simulation of 689 sites, with the same accounts found) and misses less: sites that did not answer are asked again before the scan ends, about every name they missed. Its default is now 40 checks at a time (`batch_size`); a value you saved stays.
- **Web pages that do not come are asked for once more** by the web spider and the other modules that read pages.
- **Wayback Machine:** its own limit was a tenth of a second. **CVEs by Software Version** waits out rate limits and no longer loses a product when NVD is slow. **crt.sh** fetches only the certificates it missed. **WHOIS** answers cut short by throttling are asked for again. **Subdomain takeover, Account Finder and abuse.ch** try again when their list does not come, instead of being off for the whole scan. **Blockchain Analytics** crashed when a source of transactions failed.
- **A scan that finds nothing new for a while says what it is doing.** Every five minutes the scan log names the busy modules, how much each still has to do and roughly how long that takes. The scan page shows it beside each module, and `GET /api/v1/scans/{id}/progress` has it too.
- **A rate limit of up to 15 minutes is waited out**, not taken for a used-up quota (it was 2 minutes). Netlas, DeHashed and RocketReach now follow the same rule as the rest; Netlas gave up for the whole scan after one short wait.
- How it works, and what a module has to do for it: [second chances](docs/design/second-chances.md). No new routes and no change to the stack file.

#### Several scans at once, with nothing lost

- **Two scans at the same time no longer make each other's modules fail.** Scans share your API keys, your address, SearXNG and the DNS server. A provider that answers "too many requests" used to switch the module off for the rest of the scan. Now every running scan pauses, the request is made again, and requests to that provider take turns for a while. A quota that is really used up still stops the module, with the reset time in the log.
- **DNS lookups that get no answer are tried again.** With a slow DNS server, two scans kept sf-dns so busy that lookups timed out, and the modules read that as "this name does not exist": hosts went missing without a word. sf-dns now answers 96 queries at a time (was 32), a lookup is tried twice more, a failure is not remembered as an answer, and names that never got one are listed in the scan log.
- **Stop works while a scan is starting**, and ends the external tools (nmap, nuclei and the rest) the scan is running. A stopped scan used to go on when it had not finished starting, and a running tool carried on until it was done. After a stop, modules send no more requests.
- **A module's last results are kept.** A scan could end while a module was still finishing, or between a module taking an event and starting on it.
- **Cached lists are written in one step**, so a scan cannot read a list another scan is still saving.
- **A profile's time is now shown as the time it usually takes**, not as a limit. It never was applied, and applying it would lose results. A scan that passes it says so in its log and on the scan page, and goes on. Quick Reconnaissance now says 60 minutes instead of 30; a measured run took 84, partly because of the CleanBrowsing fault below.
- **CleanBrowsing:** a filter server that does not answer is left alone for a minute at a time instead of holding up every name, the quickest server is asked first, and the three filters are asked at the same time. A Passive Only scan spent 20 seconds on each of hundreds of names. The log says how many names were not checked. One of its server addresses was wrong. The other DNS-filter modules skip silent servers too.
- **External accounts are one finding for each user name**, listing every account, instead of one finding for each account (1,280 of 1,302 findings in a test scan). No account is left out.
- **Common SRV records work again:** the module asked the DNS library in a way it does not support, so every lookup failed and it never found anything.
- **Account Finder** no longer counts a site that answers "too many requests" as "no account there": it asks again at the end of the scan, and lists the site as not checked if that fails too.
- **VirusTotal's 15-second pause and the pause between web searches count over all scans**, not for each module.
- The raw DNS module no longer logs an error for a name that does not exist, nor Custom Threat Feed when no feed is set.
- New page: [what simultaneous scans share](docs/design/simultaneous-scans.md). No change to the stack file.

#### The AI and the scan page say why a source was not checked

- **A used-up quota is no longer mistaken for a faulty module, or for "nothing found".** Each scan now records how every module ended and why a source was not fully checked: quota used up (with the time it resets, when the provider says so), rate limited, key refused (or "key refused or quota used up" when the provider does not say which), no key set, service not reachable, timed out, not set up, or an error in the module itself.
- **The AI report gets that list, and the modules that ran.** It must name the sources in a short section, may not call such a source clean, and may not describe a quota stop as a fault. The appendix, which no model writes, repeats the list. AI answers to a search over scans get it too.
- **The scan's Summary tab shows "Sources not fully checked"**, grouped by reason, also while the scan runs. The Excel export has a Modules sheet and the JSON export a `modules` list.
- New route: `GET /api/v1/scans/{id}/modules` (anyone who can read scans). The table `tbl_scan_metadata` gets one more column at start-up. Scans made before this show nothing here. How it works: [module outcomes](docs/design/module-outcomes.md).

#### Every page, tab and section has an address

- **What is open is now in the address bar**, so it can be bookmarked or linked to, survives a reload, and the browser's Back button steps through it: the tabs of a scan, a workspace, New Scan, Notifications, Documentation and Settings; the type of finding open in Browse; the open workspace (`/workspaces/<id>`); a Settings section; a module and a guide; and the status filter and page of the scan list. [The list of addresses](docs/guide/addresses.md).
- **Signing in opens the page you asked for**, not always the Dashboard: after opening a link while signed out, after a session ends, and through single sign-on.
- Search texts and scan targets are never put in an address. The one address with a domain in it, a watched domain in Monitoring (`/monitoring?domain=...`), is as before, because the links in notifications use it.
- A workspace that no longer exists says so. No new API routes, and earlier addresses still work.

#### The AI & Search tab is removed

- **Settings > AI & Search is removed.** Its 27 fields (embeddings, reranker, vector search) were saved but never read: the services take these values from the stack file. The features stay. **AI Connections** now shows which embedding model is in use, whether it works, the Qdrant address and whether Qdrant answers. The old address `/settings?tab=ai` opens AI Connections. Values saved there earlier, or in an imported settings file, are ignored. New route: `GET /api/v1/rag/status` (analyst and above); the agents service gains `GET /embedding`.
- **A search index that cannot work says so.** If the local embedding model was missing or did not support the model named, SpiderFoot used placeholder vectors with only a log line, so searches returned unrelated findings. Now the search answers 503 with the reason, and the scan is not marked as indexed. The same goes for a remote provider that fails or returns too few vectors.
- **GraphQL `semanticSearch` returned unrelated findings.** It always searched with placeholder vectors, whatever the stack was set to. It now uses the model the findings were indexed with.
- **Removed choices that no longer work:** `sentence_transformer` and `cross_encoder` (not installed since the switch to fastembed) and `huggingface` (Hugging Face closed the address it used). A stack file that still names one gets an error. `cohere` and `jina` now use their own default model when none is set.
- The Settings guide explains the choices, what applies when Ollama is the AI provider, and [how to change the embedding model](docs/guide/settings.md#changing-the-embedding-model). The stack files change in comments only.

#### Long results kept whole, and look-alike searches that lose no names

- **Results are no longer cut off at 1,024 characters.** The limit was meant for web pages but applied to everything: certificates, WHOIS records, HTTP headers, replies from services such as Shodan, and the list of look-alike names that could not be checked (about 30 of 4,517 names were kept). Now only downloaded web pages are shortened, still to 1,024 characters by default, and every other result is stored whole, up to 1,000,000 characters. A result over that is cut and the scan log says so. Modules always read the full result; only the saved copy was short. Results of earlier scans stay as they are.
- **Database Storage's "maxstorage" option now covers web pages only**, so a value saved earlier does not cut other results.
- **DNSTwist and TLD Searcher can run in the same scan without losing names.** Together they sent more lookups than sf-dns answers at once, and about a third of DNSTwist's failed. They now share one limit, and a name whose lookup fails is tried twice more, more slowly.
- **DNSTwist now only makes up the names, and SpiderFoot looks them up.** DNSTwist's own lookups dropped a name without a word when they timed out. Its five-minute limit is gone too: a domain's names get up to 15 minutes, and any not reached are listed as unconfirmed.
- **TLD Searcher reports the names it could not check.** A failed lookup used to count as "does not exist". They are now listed in one *Similar Domains - Unconfirmed* result.
- **Names under a domain that answers to any name are marked, not mixed in or dropped.** TLD Searcher lists them in their own *Similar Domains - Unconfirmed* result, and points out any whose address differs from the one a made-up name gets. The wildcard check now also sees IPv6-only wildcards, and no longer remembers a failed check as "no wildcard".
- TLD Searcher logs its progress about once a minute instead of the full list of names for every batch, and asks far fewer questions: it checks a TLD for wildcard DNS only when a name under it exists.
- **Excel exports say when a cell was cut.** A cell holds 32,767 characters; a longer result now ends with a note that points to the CSV and JSON exports, which are whole. A control character in a result no longer makes the Excel export fail.
- **AI search index:** it stores the first 1,024 characters of a result, as before, so that long results do not make Qdrant refuse a batch. A scan with results that could not be stored is no longer marked as indexed.
- sf-dns counts the lookups that the DNS server in Settings answered with an error ([DNS in scans](docs/design/dns.md)). In Browse, the unique view scrolls inside a long result. No new routes.

#### Administrator pages moved into Settings

- **Users and SSO Settings are now tabs in Settings**, named Users and Single Sign-On. Only administrators see them, and the Administration group is gone from the menu. The old addresses `/users` and `/sso-settings` open the tabs, and the addresses entered at sign-in providers do not change.
- The open Settings tab is in the page's address (`/settings?tab=...`), so it survives a reload and can be linked to. No new routes.

#### Documentation for the slimmer images

- **Docs say which image each container runs, and why the images are small.** The install guide's container table names each one's image (three SpiderFoot images: five containers share `spiderfoot-base`). "Building and releasing" gains "The images": what each of the three holds, what is deliberately left out of every image and why, and how to keep it that way when adding a package. Troubleshooting covers an upgrade with an old stack file (`spiderfoot-api` "not found"). The README's build bullet is updated.
- **In the interface:** Documentation > How it runs gains "The images", and "The services" now says the active worker runs the scans and sf-celery-worker does reports and exports (it said both ran scans).
- Documentation only: goes with the image cleanup above.

#### Image cleanup

- **Smaller images, nothing a scan uses removed.** Every package below was checked against the code on 2026-12-24 (no import, no command line, no stack setting uses it).
  - **Operating-system packages.** The base image (sf-api, the general worker, sf-agents, sf-dns and sf-tor) installs only `ca-certificates` and `tor` on top of `python:3.12-slim-trixie`. Removed: `dnsutils` (nothing calls `dig`, `nslookup` or `host`; DNS goes through dnspython), `libxml2`, `libxslt1.1` and `libjpeg62-turbo` (the lxml, xmlsec and Pillow wheels carry their own copies: lxml 6.1.3's and xmlsec 1.3.18's extensions link nothing but libc, and both report libxml2 2.14.6), and `zlib1g` (already in the slim image). The active scanner drops the same five and swaps `bsdmainutils` for `bsdextrautils`, the package that provides the `hexdump` testssl.sh uses (bsdmainutils only adds the calendar tools on top of it).
  - **Application Python packages** (`requirements.txt`, so also `deploy/requirements.lock`): `elasticsearch`, `flower`, `openai` (the OpenAI and DeepSeek providers talk to the API over httpx), `passlib` (bcrypt is called directly), `markdown`, `slowapi`, `secure`, `bleach`, `werkzeug`, `email-validator` and `pygexf` (GEXF export uses networkx), plus the eight packages only they needed. `pytest` and `pytest-asyncio` leave the production lock too: `Dockerfile.test` and the CI job install them. Every other package keeps its exact version and hashes. About 30 MB per image that carries the venv.
  - **The active scanner's application venv has no local-embedding stack.** fastembed, onnxruntime, numpy, tokenizers, huggingface-hub and seven smaller packages only fastembed needs (about 150 MB) are removed in a build stage (`deploy/docker/prune-venv.py`). Only sf-api and sf-agents embed; the active worker indexes nothing into Qdrant.
  - **Tools venv** (`deploy/requirements-tools.lock`): 24 declared dependencies of maigret, user-scanner and dnstwist that the modules never load are left out, about 54 MB: IPython and its stack (only maigret's `--graph` needs it), Flask (maigret's `--web`), reportlab and Pillow (user-scanner's PDF report, dnstwist's `--phash`). Every tool starts, and maigret writes its JSON report, without them. The lock is compiled with `--no-emit-package` for each; `deploy/REFERENCE.md` "Bumping pins" says so.
  - **Go tools are linked with `-s`** (no symbol table or debug data), which usually takes about a quarter off each binary. Scanners still read their module versions from the build info.
- **Three images per release instead of five.** `spiderfoot-api` and `spiderfoot-scanner` held exactly the base image's files plus a start command, so they are no longer built: sf-api and sf-celery-worker run `spiderfoot-base` with that command, role and healthcheck in the stack file, as sf-agents, sf-dns and sf-tor already did. Disk use does not change (the layers were shared); each release builds, scans and pushes two images fewer. **Breaking for deploys:** take `deploy/stack-podman.yml` 2.23.0 (or `stack-docker.yml` 2.13.0) from the new tag and redeploy from it (UPGRADING.md). publish.sh 1.4.0; `Dockerfile.api` and `Dockerfile.scanner` are removed, and the CI image checks use the base image.
- **filelock 4.2.4 → 4.4.1** (application lock; huggingface-hub and onnxruntime need it). 4.2.4 has 30 published advisories, all fixed in 4.3.0; 4.4.1 is the newest release past the 14-day cool-down and has none.
- **Node 26 and nginx 1.30.9 for the web interface.** The frontend builds on `node:26-alpine` (26.15.1, the Active LTS line; 24 is in maintenance) and is served by `nginx:1.30-alpine` 1.30.9, the newest stable release. The interface builds and all 470 frontend tests pass on Node 26. The publish script's npm audit and the CI jobs use Node 26 too.
- **Base images re-pinned** to their newest builds: `python:3.12-slim-trixie` (3.12.16) and `debian:trixie-slim`. Dockerfile.base 1.2.0, Dockerfile.active-scanner 1.2.0, Dockerfile.frontend 1.1.0, publish.sh 1.4.0, stack-podman.yml 2.23.0, stack-docker.yml 2.13.0.
- Housekeeping: the security-scan workflow runs Python 3.12 like the images (was 3.11), CONTRIBUTING.md names the Python and Node versions in use, and a stale `docker/Dockerfile.base` reference in the embedding service is corrected. No route change.
- Not yet built: the scan gate on davros is the check for these images.

#### How to get a key, on the Modules page

- **The Modules page now shows how to get a module's key.** Every module that takes a key already carried the steps, but no page showed them. They are now under "How to get a key" above the options: open while a key is missing, folded once it is saved.
- **Cloudflare Radar and Cloudflare Threat Intelligence** give the full steps for one token that serves both: the link to Cloudflare's API Tokens page, the three permissions (Radar, URL Scanner and Intel, all Read) and limiting it to your own account.
- **Google Maps** says what it needs: the Geocoding API enabled on a Google Cloud project with billing set up (10,000 free requests a month, then US$5 per 1,000). The old steps named neither. No new routes.

#### Outdated tests corrected

- **Six tests that failed on correct behaviour now pass.** Test only: SpiderFoot itself does not change. Three event type tests called the endpoint without signing in, which it has required since roles were enforced; they now sign in, and a new test checks that a caller who has not signed in is refused. Two tests of the sign-in check failed, depending on the order of the run, because the RAG correlation tests switched sign-in off for the whole run; it is now off for those tests only. The cross-scan correlation test ran a workspace rule through a single scan's rules, which leave workspace rules out on purpose; it now runs the rule across a workspace's scans, checks that a value shared by two scans is found, and that one repeated inside a single scan is not.

#### SAML sign-in, rebuilt (under development)

- **People can sign in through a SAML 2.0 service**, such as Microsoft Entra, Google Workspace, Authentik or Keycloak. An administrator sets it up under **Settings > Single Sign-On**, where it is marked "Under development". A new provider starts switched off, and signing in with a SpiderFoot password works beside it. Setup steps for the four services: [SAML sign-in](docs/guide/saml.md).
- It is rebuilt on the maintained `python3-saml` library. New people become viewers; only a group named in the settings can make someone an administrator, and an existing account is never joined to a SAML sign-in because of its email address.
- Tested in a browser against Keycloak 26.4 and Authentik 2026.11. Not yet tried against a real Entra or Google Workspace.
- **A SAML provider saved by an earlier version stays off** until an administrator checks its settings and turns it on. Its settings must be complete before it can be turned on.
- Not included: starting from the service's own app page, signing out of the service, encrypted assertions and signed requests.
- An SSO provider's protocol can no longer be changed after it is made: add a new provider instead.
- A first OpenID Connect sign-in joins an existing account by email address only when the account was made in SpiderFoot and belongs to no other provider. Accounts made through SAML have no SpiderFoot password, and nobody can set one.
- `GET /api/v1/auth/sso/providers`, the sign-in page's list, returns only `id`, `name`, `protocol` and `enabled` of each provider. Administrators read the rest at `/api/v1/auth/sso/providers/all`.
- New routes, public like the other sign-in routes: `GET /api/v1/auth/sso/saml/login/{provider}`, `POST .../saml/acs/{provider}`, `GET .../saml/finish` and `GET .../saml/metadata/{provider}`. They have their own rate limit tier, `saml` (60 a minute).
- **Removed:** the unused `/api/v1/sso/...` routes, which kept providers in memory and could not sign anyone in. The routes in use are under `/api/v1/auth/sso/`.
- New Python packages: `python3-saml`, `isodate` and `xmlsec` (compiled, about 4 MB to download). The database gets one column at start-up; no migration step.

#### Correlation rules run as written

- **The correlation engine now does what the rule files say.** It handled only part of the rule language, so most of the 67 single-scan rules gave no result or the wrong one:
  - a rule with several `collect` blocks ran with only the last one (10 rules, such as *Stale host found* and *Host found only through bruteforcing*);
  - `not X` was looked for as text instead of excluding it (12 rules), and an exact match against a list never matched;
  - `source.`, `child.` and `entity.` fields were not looked up, so *considered malicious by multiple sources*, *email in multiple breaches*, *cloud bucket open* and *found in Whois* never fired, and results that should be grouped by host were not;
  - the `outlier`, `first_collection_only` and `match_all_to_first_collection` analysis methods and the `count_unique_only` and `maximum` thresholds were ignored;
  - titles showed `{entity.data}` instead of the host's name.
- **Expect different correlations on the next scan**: more results from the rules above, and fewer from rules that reported too much because their conditions were ignored. Earlier scans keep their results until correlations are run again.
- **Rule fixes.** *Malicious by multiple sources* (and its affiliate and co-host versions) counts the modules that reported it, because one module often reports both "malicious" and "blacklisted", and it now reads the `BLACKLISTED_` types it misspelled. *Test or development system* also finds hosts named "stage", and its text says that it goes by the name alone. *Internal host* also covers 172.16.0.0/12. *External JavaScript* reads the event type the page reader really produces. *High-risk cryptocurrency activity* needs cryptocurrency findings; any two kinds of malicious result used to be enough for the rule text. The `template.yaml` example no longer runs as a rule.
- **Faster at the end of a scan**: a scan's results are read once for all rules instead of once per rule (about 70 times), and the extra per-result lookups whose answers were thrown away are gone.
- Writing rules: `collections` may be a list of `- collect:` blocks ([correlations/README.md](correlations/README.md)). No new routes.

#### AI provider models brought up to date

- **DeepSeek uses `deepseek-flash` by default.** The old default, `deepseek-chat`, is a name DeepSeek said it would drop on 24 July 2026.
- **OpenAI uses `gpt-6-luna` by default.** OpenAI shuts down the old default, `gpt-4o-mini`, on 14 January 2027, along with `gpt-4o` and `gpt-4.1`. If you chose one of those yourself under AI Connections, choose another model there.
- **Answers no longer come back empty because the model used up its limit on reasoning.** DeepSeek and current OpenAI models reason before they answer, and that counts towards the output limit, which SpiderFoot set as low as 256 to 2,048 tokens for some tasks. They now get at least 32,768, and Ollama 8,192. DeepSeek is asked not to reason when it only scores search results.
- **Current OpenAI models work.** They refuse the old name of the output limit and can refuse a set temperature; SpiderFoot now sends what each model accepts.
- **Fixed: OpenAI reports and analysis failed when the API base URL was left blank**, as AI Connections suggests. Blank now means OpenAI's own address.
- **Clearer errors.** An empty answer is reported as an error that says why, instead of being saved as an empty result. A refused request (such as a retired model name) shows the provider's message and is not sent again.
- Not yet run against live DeepSeek or OpenAI accounts: provider answers are simulated in the tests. No new routes.

#### Stop API calls when a quota runs out

- **A module whose API key's quota is used up stops asking for the rest of the scan.** At the first "429 Quota Exceeded" (or the provider's own code for used-up credits), the module logs one error naming the provider and when the quota resets, goes into error state, and every later request to that provider is refused without being sent. Before, a module could keep sending: a VirusTotal sweep of a netblock asked about every address after the daily allowance was gone. Applies to every module with an API key, through the module base class ([Quota guard](docs/design/quota-guard.md)).
- The reset time comes from the provider's Retry-After or rate-limit headers, or from the provider's calendar. A 429 that asks for a short wait (two minutes or less) is a rate limit, not a used-up quota, and modules keep their own waiting and retrying.
- **VirusTotal** says which allowance ran out: on a 429 it asks VirusTotal's quota summary, then reports the daily reset (00:00 UTC next day), the monthly one (00:00 UTC on the 1st) or the hourly one. A 429 from the per-minute limit (4 a minute on a public key) now waits a minute and carries on instead of stopping the module. Relationship lookups (siblings, subdomains) stop too, and a refused key (401/403) says so.
- Modules tuned for the guard: DeHashed and Netlas (they retry once), Datalastic, SubDomainRadar, LeakCheck and AbstractAPI (a single 429 is usually a per-second limit), Intelligence X, X-Force, SubDomainRadar, ipregistry, NeutrinoAPI, WhoisFreaks and Blockchain Analytics (402 means credits used up), and AbstractAPI, Blockchain Analytics, Bug Bounty and CVEs by Software Version (they use several providers, so only the one out of quota is cut off).
- **RocketReach works again, and is covered by the guard.** It called an address the API does not have (`/v2/person/search` with GET), so every lookup failed, and it bypassed the shared request code. It now uses RocketReach's v2 API: for a domain, a people search (POST `/api/v2/person/search`, current employer; no credits) that reports each person's name and LinkedIn and social links; for an email address, a person lookup (`/api/v2/person/lookup`) that reports their other addresses and phone numbers. Lookups use a credit when RocketReach has the person, so there are two new settings: `lookup_emails` (on) and `max_lookups` (25 a scan, 0 for no limit). A refused key stops the module. Not yet run against the live API: the answers are mocked, and whether the employer search accepts a domain still needs a live check.
- No new routes. Not yet run against a live used-up quota: the provider answers are mocked in the tests.

#### Google searches move to SearXNG

- **Three modules stop using Google's search API, which closes on 1 January 2027** ([Google's notice](https://developers.google.com/custom-search/v1/overview)): Google (`sfp_googlesearch`, now shown as Site Search), PasteBin (`sfp_pastebin`) and Social Media Profile Finder (`sfp_socialprofiles`). They now search through your own SearXNG server, as Web Search already does. Turn it on and enter its address under Settings > Web Search; without it they are skipped with one line in the log.
- They need no API key any more. A saved Google key stays in the database unused. Each module follows the search limits set on that page, counted per module and scan.
- PasteBin and Social Media Profile Finder now run in the Email Address profile, and Social Media Profile Finder in the Person Name profile, without a key.
- Social Media Profile Finder no longer looks for Google+, which closed in 2019.

#### How to enter a target

- **New Scan shows how to enter each kind of target.** Under the target box, "How to enter a target" lists one or more examples for each kind the scanner accepts (domain or host name, IP address, network range, email address, phone number, person name, username, ASN and Bitcoin address), with a short tip on the format, such as "start with + and the country code" for phone numbers. The kind the typed target matches is highlighted. Every example is checked by a test against the server's own reading of targets, so an example always starts the scan it promises.
- **The target badge now names the type the scan will run with.** It follows the server's target rules step for step (it used to guess differently: `pat_example` showed as a username, but the server refuses it). A target the server would refuse shows "Not recognised" and opens the examples. Nothing new is refused: the server's existing checks decide, as before.
- **Fixed: an ASN typed as `AS64496` was scanned as a host name**, so none of the ASN modules ran. It is now an ASN, and the scan hands the modules the number alone (`64496`).
- **Fixed: 4-byte ASNs could not be scanned.** A bare number of 7 or more digits is read as a phone number, so `4200000000` became a phone scan. Typed as `AS4200000000` it is now an ASN. Bare numbers keep their meaning (up to 6 digits an ASN, 7 to 15 a phone number).
- **Fixed: names with apostrophes, hyphens, initials or accents were refused.** `John O'Brien`, `Mary-Jane Smith`, `J. R. Example`, `José García` and names in other alphabets were an "Invalid target". A name is now two or more words of letters in any alphabet, and a word may contain an apostrophe or hyphen or end with a full stop. Digits still make it a username (`"Pat Example 2"`), and a lone space is no longer read as a name.
- **Fixed: phone numbers written with spaces, dashes or brackets could be refused.** The phone check counted those characters towards its 15-character limit, so `+1 (415) 555-2671` was an "Invalid target". It now counts digits: 7 to 15, as E.164 allows. No new routes.

#### The scan log keeps up with a quiet scan

- **A scan's Log tab no longer stays empty while the scan is quiet.** Log lines were saved in groups of five (100 with debugging on), so a scan with little to say showed nothing until it was nearly done. A waiting line is now saved after about three seconds.
- **The last lines of a scan are saved as soon as it ends**, and each scan's log thread now stops with it; the worker kept one thread for every scan it had run.
- **DNSTwist says what it is doing**: how many look-alike names it checks, and at the end how many exist, how many could not be checked and how long it took.
- **A domain that DNSTwist cannot finish in five minutes no longer loses its look-alike names.** The run was dropped with only a debug line, so the scan looked clean. It is now an error in the scan's log, and SpiderFoot looks the names up itself for up to five more minutes. Names it still gets no answer for go into the *Similar Domains - Unconfirmed* result.
- When a SearXNG server answers "too many requests", the message also names a reverse proxy in front of it, or another scan searching at the same time, as possible causes.

#### Failed lookups are no longer findings

- **A DNS filter that did not answer no longer marks a host malicious.** Quad9, CleanBrowsing and Comodo Secure DNS block by answering "no such name", and the modules took every failure for a block: a timeout, a server error, or a name that only the local network knows. Now only "no such name" counts, and only when Quad9's unfiltered service does find the name. A host with only an IPv6 address is no longer reported either.
- CleanBrowsing's family filter uses its real second address (185.228.169.168), and Quad9 has a second address to fall back on.
- **DNSTwist separates look-alike names that exist from ones it could not check.** When a DNS lookup failed, DNSTwist itself counted the name as registered, so a slow resolver could turn thousands of made-up names into look-alike domains, each followed by a Whois lookup. Each failed name is now looked up once more (for up to five minutes per domain). Names that exist are reported as before. Names still without an answer go into one new *Similar Domains - Unconfirmed* result (`SIMILARDOMAIN_UNCONFIRMED`), which no other module follows up; scan a name yourself to look into it.
- **SSLyze no longer reports the ROBOT attack on safe servers** ("NOT_VULNERABLE" was read as "VULNERABLE"). It now really checks which TLS versions a server accepts, and reports SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 as weak; those checks were never asked for. A check that sslyze could not finish no longer ends the module's work on that host.
- **SSLScan reports Heartbleed.** It looked for the wrong wording, so a vulnerable server was never reported.
- Recorded Future and Luminar no longer store "No results found" as a vulnerability or as threat intelligence, Cisco Umbrella no longer stores an empty answer, and TikTok OSINT no longer stores an empty profile for a user name nobody has.
- UCEPROTECT counts only the answers that mean "listed" (127.0.0.x), not the address of a resolver's search or block page.
- Results already stored by earlier scans are not changed.

#### Security upgrades

- **Four dependencies move to versions with published security fixes**: Vite 6.4.6 (CVE-2026-140097, critical: code execution through a development server exposed to the network), pypdf 7.3.1 (CVE-2026-150312, high: a crafted PDF could use a very large amount of memory), es-toolkit 1.53.2 (CVE-2026-144776, high: code injection through its `template` function; comes in with Mermaid) and axios 1.22.0 (CVE-2026-139876, high: a crash in request clean-up when another flaw has already polluted object prototypes). No way to exploit any of them was found in the standard deployment.
- `requirements.txt` now asks for pypdf 7.2.0 or later (below 8). All four releases were more than 14 days old when adopted. No settings or routes change.
- **The active scanner's Go tools are built with Go 1.27.5 and golang.org/x/net 0.64.0** (were 1.27.3 and 0.62.0). The release scan stopped `v6.2.1-bd.3-rc.1` on five high-severity flaws published on 10 December 2026 (CVE-2026-97044, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050 and CVE-2026-97053), so that candidate was never published. The versions of the tools themselves do not change.
- **Three packages used only to build and test the pages are updated**: parse5 8.1.1 (GHSA-wp8c-jm64-5g84, high), postcss-selector-parser 6.1.6 (GHSA-67xj-gfww-g738, moderate) and semver 7.8.6 and 6.3.2 (GHSA-rfgr-cjwv-66j6, moderate). With each, crafted input could slow it down or make it hang. None of them is sent to browsers, and the built pages are identical. All were more than 14 days old when adopted.

#### Scans survive a database restart

- **A database restart no longer costs a scan its results.** When PostgreSQL went away during a scan, even for a few seconds, the storage module gave up and every later result was thrown away, and the scan could stay "running" for good. A scan now waits for the database (up to 15 minutes, `SF_SCAN_DB_WAIT` in seconds), gets a new connection and carries on. A result that still can not be stored is counted in the scan log, and later ones are stored as normal.
- The API, the scan log and the other services also replace a broken connection by themselves.
- **A scan that stops with an error is marked failed at once**, instead of staying "running" until the clean-up finds it.
- **Far fewer database writes.** Each time a part of SpiderFoot opened the database it set up all tables again and rewrote about 170 event types in as many transactions, and the clean-up of dead scans did this in every API worker, every minute, around the clock. Set-up now happens once when a process starts and writes only what changed, and one worker does the clean-up.
- **Results are stored faster.** Four indexes that repeated others or that no query used are removed the first time this version starts; on a database with many results that can take a few seconds.
- The storage module opens no second database connection, which failed for a database password with special characters, and its PostgreSQL settings, which repeated the server's own, are gone. All results now have their time in milliseconds; the timeline reads both old and new ones.
- A result that contains a NUL character is stored without it, instead of being lost.

#### Richer phone number lookups

- **Phone lookups keep what their services already return.** Before, numverify dropped the line type, NeutrinoAPI kept only the location (and nothing at all when it had none), Twilio asked only for the caller name, and IPQualityScore kept its full record only for numbers it judged malicious. Now:
  - **numverify** also reports the line type (mobile, landline, toll free, premium rate, special services and so on). A refused, deactivated or over-quota key now stops the module: numverify reports these in the answer body with HTTP 200, so they were missed before.
  - **NeutrinoAPI** also reports the network the number's prefix belongs to and the line type (or Mobile when it only says the number is a mobile), and always keeps its record.
  - **Twilio** asks for Line Type Intelligence: the carrier the number is on now, after any porting, and its line type, including fixed and non-fixed VoIP, worldwide (Canadian numbers need Twilio's approval). The caller name is asked only for US (+1) numbers, the only ones Twilio has names for, so no other number is charged for it, and a consumer's caller name is now a person's name rather than a company. Line status (active, reachable, switched off, or not assigned to anyone; Twilio public beta) can be turned on. Each package is a module option. Twilio charges for each package: with the defaults a US number costs one Line Type Intelligence lookup more than before.
  - **IPQualityScore** also reports the carrier, the owner's name and linked email addresses where its plan includes them (the emails option turns these off), the number as compromised when it is in leaked data, and a one-line summary of its active status and prepaid, VoIP, risky, abuse, spammer, leaked and do-not-call flags. A number reported as a spammer is malicious whatever its score. A lookup with no fraud score no longer fails.
- Line types from every service are written the same way as the offline Phone Number Extractor writes them ("Mobile", "Fixed line", "VoIP (non-fixed)", "Toll free"), so the same answer from several services is one result. Placeholder answers ("N/A", "Unknown") are left out. Numbers are sent without spaces, brackets or hyphens.
- Not yet run against the live services: tested with recorded answers in the shape each service documents. No new routes.
- The older Twilio unit test now expects both packages in the request, as the module has asked for them since this change. Test only.

#### Tools that never ran

- **gau, dnsx and gitleaks now work.** gau and dnsx were started with arguments they reject, and gitleaks never found the repository address in the event it was given. All three ended at once and the log said "found 0".
- **testssl.sh results are kept.** Its exit code counts doubtful results, and any code but 0 threw the results away.
- **A tool that fails says so.** A tool that ends with an error and no output is now an error in the scan log, with its exit code and message, instead of "0 found". Reaching a module's target limit is reported once and names the setting.
- **Fewer processes.** dnsx, httpx and nuclei take all targets that are waiting in one run. Results are still linked to the target they came from.
- **gowitness** records the page's title, status, technologies and a look-alike hash. It used to record the path of a picture it had deleted. Set `screenshot_dir` to a folder mounted into the scan worker to keep the pictures.
- masscan banners are reported, wafw00f no longer reports a "None None" firewall, and tools no longer inherit the worker's standard input, which could leave them waiting for ever.

#### More edge gateway vendors

- **Edge Gateway Exposure and Edge Gateway Probe cover eight more vendors**: Barracuda (Email Security Gateway, CloudGen Firewall, Web Application Firewall, SSL VPN), Check Point Quantum Security Gateways (Gaia, Mobile Access, SSL Network Extender), Juniper SRX / Junos OS (J-Web, Dynamic VPN) and ScreenOS, Sophos Firewall (XG / SFOS), SG UTM and Cyberoam, WatchGuard Firebox (Fireware), F5 BIG-IP (management interface and APM), Zyxel firewalls (ZyWALL / USG FLEX / ATP / VPN, ZLD) and Array Networks AG / vxAG. They are recognised by product names and banners, login paths (`/cgi-mod/`, `/sslvpn/Login/`, `/clients/MyCRL`, `/jsdm/`, `/dynamic-vpn/`, `/webconsole/webpages/`, `/userportal/webpages/`, `/sslvpn_logon.shtml`, `/tmui/`, `/mgmt/tm/`, `/my.policy`, `/ztp/cgi-bin/`, `/prx/000/`), cookies (Barracuda WAF's `barra_counter_session`, BIG-IP's `BIGipServer*` and APM's `MRHSession`), default certificates (Sophos, WatchGuard, Zyxel, BIG-IP's `O=MyCompany, L=Seattle`) and management ports that only they use (Check Point TCP 264 and 18264, WatchGuard TCP 4117, Barracuda CloudGen TCP 807).
- Each is reported with CISA's exploited flaws for that product line only: Check Point's gateway flaws without SmartConsole or the management servers, Sophos without the Web Appliance, F5's BIG-IP flaws without AI Guardrails, and Zyxel's firewall flaws without its NAS, DSL, router and switch flaws. Today that is 4 Barracuda, 4 Check Point, 8 Juniper, 6 Sophos, 4 WatchGuard, 10 F5, 7 Zyxel and 2 Array Networks entries.
- The probe also asks for the Barracuda, Check Point, Sophos, WatchGuard and BIG-IP login pages, and for the J-Web, Zyxel and Array Networks login pages at the root, known by their page title or a login-page file, not by a mention of the brand. The root page, now shared by four devices, is fetched once per port. HTTPS port 4444 (Sophos admin) and HTTP port 8000 (Barracuda admin) are added to its default ports. Nuclei runs with the barracuda, checkpoint, sophos/cyberoam, watchguard/firebox, f5/bigip, juniper/junos, zyxel and array-networks tags.
- **CVEs by Software Version** knows these vendors' NVD names: Barracuda's per-model Email Security Gateway firmware and the WAF, Check Point's Gaia OS, Gaia Embedded and Quantum gateway firmware, Junos and ScreenOS, SFOS (also filed as XG Firewall firmware), SG UTM and CyberoamOS, Fireware, every BIG-IP module (LTM, APM, ASM and so on, not NGINX), Zyxel's ZLD and per-model firewall firmware, and ArrayOS AG. A version may start with R, as Check Point's do (`R81.20`). Checked live against NVD: Gaia R81.20 is affected by CVE-2024-24919, Junos 22.4R2 by CVE-2023-36845 and 22.4R2-S2 is not, SFOS 18.5.3 by CVE-2022-1040 and 19.0.1 is not, Fireware 12.11.3 by CVE-2025-9242 and 12.11.4 is not, BIG-IP 16.1.2 by CVE-2022-1388 and 16.1.2.2 is not, ZLD 5.37 by CVE-2024-11667 and 5.39 is not, ArrayOS 9.4.0.481 by CVE-2023-28461 and 9.4.0.484 is not, and ESG 9.2.0.006 by CVE-2023-2868 and 9.2.0.007 is not.
- Not yet run against real devices of these vendors. The probe's page markers come from ProjectDiscovery's nuclei panel templates.

#### Modules keep working on unexpected replies

- **About 70 modules no longer raise an error when a service replies with something they did not expect** (an error page, `null`, an empty list, a missing field). After a few of these errors the scanner switched the module off for the rest of the scan, so one odd reply could cost every later result. Every module was run against 16 kinds of bad reply, and each one that raised is fixed. The new `json_object` and `json_records` helpers check a reply's shape, and are described in [Writing a module](docs/modules/classification.md).
- **SEON uses the current API**: email v3 and phone v2 (both POST) and IP v1. The addresses it called before are retired. It no longer produces people's names, company names or social media profiles, which the current replies do not carry in the old form; the full reply is kept as raw data.
- **Snov.io uses the v2 domain search**, which starts a search and then collects its pages. There is a new `max_pages` setting.
- **ZoomEye uses the v2 search on api.zoomeye.ai.** Names that are not confirmed as the target's are still reported, but as affiliates (found by domain) or co-hosted sites (found on the target's address); before, they were reported as the target's own. The full record of each match, with its address, is kept as raw data.
- **BinaryEdge and Coin Blocker Lists are no longer started.** BinaryEdge closed on 31 March 2025, and the Coin Blocker list has moved behind a sign-in. Scans that select them log why. A module can now declare this with `service_closed`.
- **grep.app reads every page again**: the total had moved in its reply, so only the first page was used.
- **StackOverflow** reports addresses and names again: it failed on the first one it found. **Intelligence X** keeps a paste that has no address of its own, and no longer drops records dated without fractions of a second.
- **GreyNoise Community** no longer takes netblocks, which its API refuses. **Social Links** no longer runs its Skype search (Skype closed in May 2025).
- **crt.sh** checks that a downloaded certificate is one, and lists the ones it could not read in a single error.
- **NeutrinoAPI** no longer stores an empty location. **CIRCL.LU** no longer mistakes a message in the reply for an address.
- No new routes. SEON, Snov.io and ZoomEye follow their published documentation but have not been run with a real key.

#### Ubiquiti edge devices

- **Edge Gateway Exposure and Edge Gateway Probe cover Ubiquiti**: UniFi OS gateways and consoles (Dream Machine, Cloud Gateway, Cloud Key, NVR), the UniFi Network application, EdgeRouter / EdgeOS and airOS. They are recognised by product names and banners, the `unifises` and `AIROS_` cookies, Ubiquiti's default certificates, the UniFi Network login path and an open discovery port (UDP 10001, which floods use for amplification). Each is reported with CISA's exploited flaws for Ubiquiti (three UniFi OS flaws added in June 2026, and one airOS flaw). The probe looks at the root page of each open web port for the UniFi OS, UniFi Network, EdgeOS or airOS login page, by its title or cookie, and runs nuclei with the ubiquiti, unifi, edgeos and airos tags.
- **CVEs by Software Version** knows Ubiquiti's NVD names (vendor `ui`). NVD files UniFi OS flaws once for each console model (`unifi_dream_machine_pro_firmware`, `unifi_cloud_gateway_ultra_firmware` and so on), so a UniFi OS version is checked against all of those models' records, but not against UniFi switch and access-point firmware, which have their own version numbers. EdgeOS is checked against the EdgeRouter records and airOS against airOS. Checked live against NVD: UniFi OS 4.1.13 is affected by CVE-2026-34908 and 5.1.12 is not, airOS 5.3.4 is affected by CVE-2010-5330 and 8.7.11 is not, and EdgeOS 2.0.9-hotfix.7 is past CVE-2023-2373 (fixed after hotfix.6).
- Not yet run against real Ubiquiti devices. The probe's page titles come from published descriptions of these pages.

#### Sessions and sign-in

- **Everyone signs in once more after this update.** API keys keep working.
- **Sign-in and session handling are stricter.** Signing out, a new password, and disabling or deleting an account end the sessions concerned at once, and a new role applies at once. Signing out can also end all your sessions (`?everywhere=true`). See [Sessions](docs/guide/accounts.md).
- **Locked accounts unlock by themselves** after 30 minutes. An administrator can still unlock one sooner.
- **The sign-in service recovers by itself** when the database restarts. While the database cannot be reached the API answers 503, and the page keeps you signed in.
- **LDAP sign-in works.**
- **SAML sign-in was switched off** here, and has since been rebuilt: see "SAML sign-in, rebuilt". OpenID Connect and LDAP are not affected.
- Single sign-on needs a user id or email address from the provider.
- Editing a user with an empty email, an unknown status or an unknown role is refused with a clear message.
- No new routes. No database migration.

#### Cloudflare Radar

- **New: Cloudflare Radar** (passive, free Cloudflare API token). For the target's domains: the popularity rank or rank bucket, the countries where the domain ranks highest and its content categories, with a link to its Radar page. For addresses: the network (AS) they belong to, and the hosting provider when Radar classes the network as hosting, cloud or content delivery. With the account ID set, it also reads the recent public URL Scanner scans of each domain and reports the domain as malicious when a scan of the domain itself was judged malicious, linking each scan. It never starts a scan.
- Needs a custom token with Account > Radar > Read, plus Account > URL Scanner > Read for URL Scanner results. "Test key" makes one Radar rank lookup. A refused token stops the module; a token without the URL Scanner permission skips only URL Scanner results. Checked against a live Cloudflare account on 2026-12-18: rank, network and URL Scanner search answer on the free plan.
- Classified as a passive Search Engines module that asks one third-party service, free with a key; it joins Full Footprint, Passive Only, API-Powered Scan and Investigation Mode once its token is saved. No new routes.

#### Pages and buttons that did nothing

- **Scheduled scans now run.** A schedule was saved and shown, but nothing ever started it, and "Run now" failed. The API now starts each scan when it is due (one worker takes each run) and once after a restart if it was missed. A schedule has a scan profile and says whether its target is on the internet or on this network, and the page shows the next run, the last scan and why a run did not start. A run is skipped while the previous one is still going. Scheduled scans leave out the modules that probe a target for weaknesses, because each such scan has to be confirmed when it starts.
- **Clone and Retry start a scan.** Clone made an empty copy that never ran, and Retry failed. Both now start a new scan with the modules and options of the first, as Rerun does. Rerun answers at once instead of waiting for a scan worker to be free, and rerunning several scans says which were refused and why. A scan that tested its target still has to be started again from New Scan.
- **Settings: Reset resets, and a failed save says so.** Reset only read the saved settings again. It now deletes them, API keys included, in every API worker. A value out of range, or a database that can not be reached, was reported as saved; it is now an error with the reason. Import takes the values of the settings that exist here, says how many changed, and no longer replaces what this installation knows about its modules.
- **Exports have the right date, and the F/P column is filled.** Dates in the CSV, Excel and JSON downloads were wrong for results stored in milliseconds, and F/P was always empty. The download of several scans had the wrong value under Module and Source, and the graph of several scans (GEXF) failed. The timeline showed an identifier instead of the module.
- **Live progress keeps up.** An update split over two network packets was dropped, and the page did not reconnect after a lost connection. New results sent over the WebSocket were sometimes old ones, because results are not in order of time.
- API: `POST /api/v1/config/reset` is new. `/api/v1/scans/schedules`, a second list of schedules that nothing read, is gone: use `/api/v1/schedules`. `PATCH /api/v1/config` answers 422 for a value out of range and 503 when nothing was saved, where it answered 200 before. No stack or settings-file change: schedules use the Redis that is already there.

#### Cloudflare Threat Intelligence

- **New: Cloudflare Threat Intelligence** (passive, free Cloudflare API token and account ID). Domains: Cloudflare's content and security categories and recent resolutions, reported as a description, the domain as malicious when it is in a threat category (malware, phishing, command and control and so on; new and parked domains are only described), and the WHOIS record and registrar. Addresses: the AS and hosting provider, Tor exit, VPN and proxy addresses from Cloudflare's lists, and malicious addresses from its malware and botnet lists. IPv4 addresses also get the host names seen on them in the last 7 days (in the target: host names; others: co-hosted sites, unless more than 100 share the address). An AS the target owns gets its announced networks, unless there are more than 500.
- Needs a custom token with Account > Intel > Read and the account ID. "Test key" reads one ASN overview. A refused token stops the module. Checked against a live Cloudflare account (free plan) on 2026-12-18: domain, domain history, IP, passive DNS (at most 7 days back), WHOIS and ASN lookups answer; URL Intelligence returned nothing there and is not used.
- Classified as a passive Reputation Systems module that asks one third-party service, free with a key; it joins Full Footprint, Passive Only, API-Powered Scan, Investigation Mode and Vulnerability Assessment once its token and account ID are saved. No new routes.

#### Certificates, DNS and scan settings

- **Expired and wrong certificates are found.** The certificate check refused exactly the certificates it was looking for: one that was expired, self-signed or for another name ended the connection before it was read, and the date comparison failed for all others, so "expired" and "expiring" were never reported. Wildcard names and certificates for an address no longer count as a mismatch, nor do certificates without a common name. The expiry date is shown instead of "Unknown", and the subject and issuer without `<Name(...)>` around them.
- **All module lookups go through the scan's DNS.** Some modules asked the server from Settings directly, unencrypted, instead of through sf-dns, and a setting such as `tls://1.1.1.1` broke those lookups. The zone transfer check also works when the name server has only an IPv6 address, and reports the names in the zone correctly.
- **A scan no longer fails because the list of internet domain endings can not be downloaded.** It uses the last copy, or the one that comes with SpiderFoot. An error page is no longer taken for the list.
- **The stealth level covers every web request of SpiderFoot's own modules.** Modules that use the newer request code ignored it. The user agent, proxy and timeout settings now also apply from the next scan; a scan worker kept those of its first scan. A user agent list is used one line per scan; the whole file was sent as one header, which failed.
- **Scan task records are much smaller.** They hold only the outcome of a scan.
- sf-dns keeps its answers packed, in about a quarter of the memory.
- Marking a result as a false positive reaches everything found from it; from the third level down only one branch was marked.

#### Have I Been Pwned stealer logs

- **Have I Been Pwned lists stealer log captures for the target domain.** With a Pro subscription (Pro 1 or higher, from US$379 a month on annual billing), each address on a domain verified on your HIBP dashboard whose login was captured by infostealer malware is reported as compromised, with every website the login was captured for ("jane@example.com [Stealer log: netflix.com]"), plus one summary of them all. The module asks the subscription status once per scan and skips stealer logs, saying so in the scan log, when the plan does not include them. An unverified domain is noted in the log, not treated as an error.
- **Optional: captured logins to the target's own website** (`stealer_website_logins`, off by default). Lists every address, of any domain and customers included, whose login to the target's website was captured. It can be large and names people outside the organisation, so turn it on only when that is in scope.
- On by default for keys whose plan includes stealer logs (`stealer_logs`); no new routes, no change for Core plans or for scans without a key. Not yet run against the live service with a Pro key.

#### CVE ratings

- **Vulnerabilities get their score again.** CIRCL, which SpiderFoot asked first, now answers in the CVE Program's own format. SpiderFoot could not read the score in it, reported "Score: Unknown" as a general vulnerability, and never went on to ask NVD. It now reads that format, and asks NVD whenever CIRCL has no score. This affects the vulnerabilities found by Shodan, InternetDB, Onyphe, BinaryEdge and testssl.sh.
- **Many CVEs take few requests.** The first four of these modules ask NVD for all CVEs of a host together, 50 in a request, and CIRCL only for what NVD does not rate. Requests to NVD keep to its limit of 5 in 30 seconds, or 50 with the NVD API key saved in "CVEs by Software Version". When NVD does not answer, scans go on with CIRCL alone and the log says so.
- A CVE that was withdrawn is reported as rejected, with the reason, and gets no rating.
- No new settings or routes.

#### Ransomware leak sites

- **New: Ransomware.live** (passive, free key). Reports when the target's domain or organisation name, or a supplier listed in its "Suppliers" setting, is named on a ransomware or extortion group's leak site, using Ransomware.live's API PRO. Each listing is a dark-web mention with the group, the date the listing was seen, the attack date when given, and the victim's website, country and sector, linked to Ransomware.live. Only listings about the name itself are reported (`example.com` does not match `notexample.com`; `ACME Pty. Ltd` matches `Acme Pty Ltd`). Affiliates are checked only when turned on; old listings can be left out by age.
- Needs the free API PRO key from my.ransomware.live (500,000 calls a month, fair use). Ransomware.live's terms allow non-commercial use; commercial use needs its written approval. "Test key" uses its key check. A refused key or the fair-use limit stops the module and says so in the scan log.
- Classified as a passive Leaks, Dumps and Breaches module that asks one third-party service, free with a key; it joins Full Footprint, Passive Only, API-Powered Scan and Investigation Mode once its key is saved. Not yet run against the live service with a real key.

#### API keys stay out of the logs

- **Keys and passwords are masked in the logs.** The scan worker's log, the log files and a scan's Log tab show `***` in place of a key. Values shorter than 8 characters are left alone, because hiding them would blank out ordinary text.
- **Telegram's API hash is treated as a secret**: Settings shows it masked.
- No new settings or routes.

#### Exposed AI and LLM services

- **New: AI and LLM Exposure** (passive, no key). Recognises self-hosted AI services in what the scan found: Ollama, OpenAI-compatible model servers (vLLM, LM Studio, LocalAI, llama.cpp), Open WebUI, ComfyUI, Langflow, Flowise, LiteLLM, Ray, MLflow, n8n and MCP servers. It reads the full Shodan, Censys and Netlas host records service by service (so each finding names the port), and the products, banners, headers and technologies other modules report. Page bodies and host names are not searched, so a site that writes about these tools is not taken for one. Each service is reported once, with why an exposed one matters and the flaws CISA's Known Exploited Vulnerabilities catalogue lists for it (Langflow, LiteLLM, Ray, MLflow and n8n have entries), newest first. A version seen is passed on to CVEs by Software Version. An open port 11434 is reported as a possible Ollama server (setting "report_default_ports"). In Passive Only, Quick Reconnaissance, IP Address Intelligence, Vulnerability Assessment, Full Footprint and Investigation Mode.
- **New: AI Endpoint Probe** (invasive, for authorised targets). Asks the open ports these tools use (11434, 1234, 3000, 4000, 5000, 5678, 7860, 8000, 8080, 8188, 8265, 80, 443, 8443) what they are, with GET requests only: the root page, `/v1/models` for an OpenAI-compatible API that lists its models without a key, and `/mcp` for an MCP server. On a match it reads what the product shows anyone: Ollama's model list and version, whether Open WebUI needs a login or has sign-up open, ComfyUI's system stats, Ray's and MLflow's open APIs, and the version of the others. It never sends a POST, runs a model or logs in. Any scan with it asks for the authorisation statement. In Vulnerability Assessment, Full Footprint and Investigation Mode.
- Neither module has been run against a real exposed service yet: the markers come from these projects' documentation and source.

#### Smaller faults in the pages, the API and the modules

**Pages**

- **Scan search** finds a scan by its name or ID as well as its target.
- **Correlations** show what they are about in the title, and opening one lists the results it was made from.
- **Browse** loads 200 results at a time instead of all of them, and its filter searches every page.
- **GeoMap** counts places that end in a country's name, not only a two-letter code, knows every country, and draws the
  markers where the countries are on the picture. They were about 25 pixels off.
- **New Scan** no longer starts with nothing ticked. The page said "0 modules selected", but every module ran.
- **Workspaces:** two changes at the same moment no longer undo each other. "Set as active" is gone, because nothing
  used it (`POST /api/v1/workspaces/{id}/set-active` too).

**API**

- **Tags, notes, annotations, archive and clear now work.** They answered "success" and kept nothing. They are stored in a
  new table, `tbl_scan_metadata`, which is made when the new version starts. Clear refuses a scan that is still running.
- `/scans/{id}/events` can return pages (`limit`, `offset`), search (`q`) and list the results behind a correlation
  (`correlation_id`). `/scans/search` takes `q`, and its `tag` and `module` filters work.
- Comparing two scans gives their real differences. It reported every pair as equal, or failed.
- `/data/sources`, `/config/sources`, `/config/environment`, `/health/startup` and `/health/shutdown` answer instead of
  failing, and a request body sent without a length is accepted.
- GraphQL gives the right values for scans, correlations and workspaces. `startScan` and `rerunScan` only wrote an entry that
  never ran, so they now point to the REST API. `stopScan` stops the scan.
- A scan that failed or was stopped is no longer called completed in its task result and its notification.

**Modules**

- Name-guessing modules (sfp_dnsbrute, sfp_tldsearch) skipped one name in every batch. The Azure, S3, Google and
  DigitalOcean storage modules never checked the last batch, often the only one. They now check every name, so expect
  more requests and more results.
- sfp_hosting uses a maintained copy of its list of hosting providers and reads it once per scan.
- A module's lines in the scan log show the module's name instead of "plugin".

#### Package typosquats

- **New: Package Typosquats** (passive, no key). For each of the target's domains, looks on npm and PyPI for packages named after the brand (the domain's keyword, plus any names in its Brands setting): the brand itself, the brand with common suffixes and prefixes such as -sdk, -internal and py-, one-letter misspellings, and npm search results that copy it. Each one found is reported with its maintainers and first publication date; packages that link to the target's own domains, or whose maintainers are listed as the target's own accounts, are left out. At most 50 a brand are reported, the most telling first (known-malicious, misspellings, the bare brand, then the brand with a suffix or prefix). Every lookalike name is checked against OSV, which carries OpenSSF's malicious-packages list (MAL- records): a match, or an npm "0.0.1-security" holding package, is reported as a known-malicious package, also when the registry has already taken it down. In Passive Only, Quick Reconnaissance, Full Footprint and Investigation Mode.
- Not yet run against the live services from a scan: OSV (api.osv.dev) cannot be reached from the cloud test environment, so the OSV answers are mocked in the tests. npm and PyPI were checked by hand.

#### Workspace import size

- **Fixed: importing a workspace export over 1 MB failed with "413 Request Entity Too Large".** nginx in the frontend container refuses larger request bodies by default, although the API accepts up to 50 MB for an import, and an export holds every result of its scans (6,000 results came to 1.8 MB). The import route now takes 50 MB there too; every other route keeps the 1 MB limit. If another proxy stands in front, check its limit too. No new routes.

#### Ivanti, Palo Alto, Citrix and SonicWall gateways

- **Edge Gateway Exposure and Edge Gateway Probe now cover Ivanti Connect Secure (and Pulse Secure), Ivanti EPMM (MobileIron Core), Palo Alto PAN-OS / GlobalProtect, Citrix NetScaler ADC / Gateway and SonicWall SMA / SonicOS**, as well as Cisco, Fortinet and MikroTik. Each is recognised by its product names, login paths (`/dana-na/`, `/mifs/`, `/global-protect/`, `/logon/LogonPoint/`, `/cgi-bin/welcome`), cookies (DSSignInURL, NetScaler's NSC_) and banners, and reported with its CISA exploited-flaw list. CISA files older Pulse Secure flaws under "Pulse Secure"; they are included. Ivanti EPM, Citrix ShareFile and SonicWall Email Security are other products and are left out.
- The probe asks for each new vendor's login page and runs nuclei with that vendor's tags (ivanti, pulsesecure, mobileiron, paloalto, globalprotect, citrix, netscaler, sonicwall). The same safety exclusions apply. An open port with none of the pages now gets up to nine requests, one for each page.
- **CVEs by Software Version matches version ranges, and versions NVD writes in two parts.** Asked for one version, NVD only returned records that list that exact version: FortiOS 7.2.4 did not bring back CVE-2024-21762 (7.2.0 to 7.2.6), nor IOS XE 17.9.4 CVE-2023-20198, nor RouterOS 6.48.6 CVE-2023-30799. The module now fetches a product's records once (kept 24 hours, new setting "nvd_cache_hours") and compares the version with each record's ranges and listed releases itself. PAN-OS hotfixes (10.2.4-h4 is "10.2.4" plus "h4" in NVD), Ivanti Connect Secure releases (22.7R2.3), NetScaler builds (13.1-49.13) and SonicWall firmware (10.2.1.2-24sv) compare correctly. A version seen on any of these gateways is passed on in NVD's product names. Checked live against NVD for 16 cases across all nine products (affected and fixed versions both).
- A record that marks every version of a product as affected, with no range, is no longer reported for a particular version.
- The gateway modules have not yet been run against real devices of these vendors.

#### The mail server belongs to the administrator

- **The mail server is now a global setting**, under Settings, Mail Server. Only an administrator can change it, and a test message can be sent from there. An email destination names only its recipients. Before, anyone who could edit notifications could send through any mail server.
- **Email set up in v6.2.1-bd.3-rc.3 is carried over.** Its mail server becomes the global one. If destinations had different servers, the newest one that has delivered a message is kept. A destination that used another server is switched off instead of sending through the kept one, says which server it used, and is named in Recent alerts.
- **Only an administrator can tick "This address is on my own network"** on a destination, or change where such a destination sends.
- **Mail errors say what to change**: whether the server lacks STARTTLS or sign-in, uses no TLS on that port, or refused the recipients, with the setting to choose instead. A server on your own network without encryption or sign-in works with Security set to None.
- New routes: `GET`, `PUT` and `DELETE /api/v1/config/mail-server` and `POST /api/v1/config/mail-server/test` (reading needs the analyst role, the rest admin). Guide: [the mail server](docs/guide/notifications.md#the-mail-server).

#### Notifications and monitoring

- **New Notifications page.** Messages go to Slack, Discord, Microsoft Teams, ntfy, email or any webhook when a scan finishes, fails or is stopped, or when a watched domain changes. Rules choose the events, the targets, a lowest risk, and whether only correlations that the previous scan of the target did not have count. Saving a destination sends a test message. History shows what arrived, what is being tried again, and why something was not sent.
- **New Monitoring page.** Watches a domain for hosts that appear, disappear, return or move to another network, using public certificate logs, finished scans and DNS. It never contacts the hosts. A DNS failure is reported as a failed check, not as hosts that are gone.
- **The bell in the sidebar shows events from the server.** A scan that ended while the page was closed is there, and so is one whose worker died. Before, it only showed scans that finished while their page was open.
- **Why the old ones did not work:** webhooks, notification rules and monitoring lived in the memory of one API process, so each of the four had its own list and a restart emptied them. No scan ever triggered a rule, and nothing ran the domain checks. They now live in the database (new tables, made at start-up) and survive restarts. One API process sends the messages, and the general worker (`sf-celery-worker`) checks the domains.
- Webhook addresses, passwords and secrets are stored encrypted and never returned. Private addresses need a tick on the destination, and the stack's own networks, loopback and link-local are refused.
- API: `/api/v1/notifications/...` replaces `/api/v1/webhooks`, `/api/v1/webhook-delivery` and `/api/v1/notification-rules`. `/api/v1/monitor/...` has new routes. Operators change notifications; analysts add domains. Guide: [Notifications and monitoring](docs/guide/notifications.md).
- **Removed: upstream's `SF_NOTIFY_*` variables** and `spiderfoot/notifications/channels.py`, which sent a second message for the same scan. The stacks never set them; if you do, add a destination and a rule on the Notifications page instead. The API reference now says that a schedule's `notify_on_change` has no effect, because rules cover scheduled scans too.

#### Cisco, Fortinet and MikroTik gateways

- **New: Edge Gateway Exposure** (passive, no key). Recognises FortiGate (FortiOS, FortiProxy), Cisco ASA and Firepower Threat Defense, Cisco IOS XE and MikroTik RouterOS in what the other modules found: products, banners, headers and cookies, default certificates, login paths and the Winbox port. Each device is reported with the flaws CISA's Known Exploited Vulnerabilities catalogue lists for it, newest first, ransomware use marked. A version seen in a banner is passed on to CVEs by Software Version. The catalogue comes from cisa.gov, or CISA's copy on GitHub when cisa.gov does not answer, and is kept for a day.
- **New: Edge Gateway Probe** (invasive, for authorised targets). Asks open web ports for the FortiGate SSL VPN, Cisco ASA WebVPN, Cisco IOS XE and MikroTik WebFig login pages, then runs nuclei on a match with only that vendor's templates. dos, fuzz, intrusive, default-login and bruteforce templates never run. Any scan with it asks for the authorisation statement. In Vulnerability Assessment, Full Footprint, Investigation Mode and External Tools Only.
- **CVEs by Software Version finds CVEs for FortiOS, Cisco ASA, IOS XE and RouterOS.** It asked NVD for these as applications, but NVD files them as operating systems, so it found none, even for a declared version. It also knows the names banners and Censys use for them (asa, fortigate, ios-xe, mikrotik and others).
- Neither module has been run against a real gateway yet: the login-page markers come from published descriptions of these pages.

#### Unused code and the document analyzer removed

- **The document analyzer is gone.** It was meant to read files a user uploads, but it never ran: nothing sent it files, and the Tika service it needs is not part of the stack. Accepting any file from a user is also a risk not worth taking. Removed: the `sfp_document_analyzer` module and its older disabled version `sfp_doc_upload`, its AI agent, and the five event types only it used (`DOCUMENT_UPLOAD`, `DOCUMENT_TEXT`, `REPORT_UPLOAD`, `USER_DOCUMENT`, `USER_INPUT_DATA`). `RAW_FILE_META_DATA` stays: other modules use it. 276 modules remain.
- **API addresses removed:** everything under `/enrichment` and `/user-input` (the old upload services inside the API process), and `/agents/analyze`. No page used them. Importing a workspace from its JSON file still works, and is now the only file upload.
- **Code that SpiderFoot never loads is gone.** Nothing used any of it: the WAF bypass, DNS stealth, stealth enforcement and adversarial validation engines in `spiderfoot/recon/` (the stealth settings that scans use stay), the module marketplace tooling (`spiderfoot/ecosystem/`), the API gateway (`spiderfoot/api/gateway.py`), the old configuration and scan managers (`spiderfoot/core/config.py`, `spiderfoot/core/scan.py`), the empty or deprecated `spiderfoot/module_mgmt/` and `spiderfoot/scan_service/` packages, and the notice for the removed command line client (`spiderfoot/services/__main__.py`).
- In all, 9,840 lines of code and 4,467 lines of tests that only tested them. Tests that read default settings from the removed `core/config.py` now read the ones scans use (`spiderfoot/config/app_config.py`).

#### Scamalytics module

- **New: Scamalytics.** Scores each IP address in the scan for fraud risk (0 to 100) and gives the risk of its ISP. An address at or over the threshold (60, "high", by default) is reported as malicious, with the ISP's risk and a link to its Scamalytics page. Addresses on the external blocklists Scamalytics checks (ipsum, Spamhaus DROP, FireHOL, IP2Proxy, X4BNet) are reported as blacklisted, and VPN, Tor, proxy and data-centre addresses as such. IPv4 and IPv6.
- Needs the free API username and key (5,000 lookups a month) and the account's node, US or EU. Affiliate addresses are looked up only when turned on, to save credits. "Test key" uses Scamalytics' test mode and spends no credit. A refused key or used-up credits stop the module and say so in the scan log.
- Classified as a passive reputation module that asks one third-party service, free with a key; it joins the IP address search and the keyed profiles once its key is saved. Not yet run against the live service with a real key.

#### BREAKING for Censys users, Censys Platform API v3 and Google Geocoding v4

- **Censys** uses the Platform API v3. The old API ID and secret no longer work: create a Personal Access Token at platform.censys.io and enter it (paid plans also enter the Organization ID). Host names now come from the same answer, so each address costs one request instead of two. Not yet run against the live service with a real token.
- **Google Maps** uses Geocoding API v4. The same API key and the same "Geocoding API" switch in Google Cloud work. The key is sent in a header, not in the address. Coordinates are now reported (the old code read them from the wrong place and never did). Not yet run with a real key.
- The other Google modules were checked and are already current: YouTube Data v3, Web Risk v1, Safe Browsing v5. Custom Search v1 has no newer version and Google ends it on 1 January 2027.

#### Client calls that used the wrong method or address

- Six update calls in the interface's API client (tags, groups, webhooks, report templates, notification rules, retention rules) sent PUT where the backend takes PATCH. Four others (webhook event filter, asset ingest, correlation rule test, multi-scan graph) pointed at addresses or methods with no route. No page calls any of these yet, so nothing visible was broken. A test now checks the method of every call as well as its address.

</details>


## [6.2.1] – 2026-12-12

Tag `v6.2.1-bd.2`.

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

<details>
<summary>Full entries</summary>

Release `v6.2.1-bd.2`, built from the commit of `v6.2.1-bd.1-rc.8` (rc.7 was stopped by the scan gate and never published).
See [`UPGRADING.md`](UPGRADING.md) for what to check when moving from `v6.2.1-bd.1`.

#### Build fix

- **The active scanner image's Go tools use `klauspost/compress` 1.20.5** (was 1.18.7). A newly published high-severity advisory (CVE-2026-116591, GHSA-fpmh-frq8-7rj8: a crafted zstd frame can crash the decoder) in the version they carried stopped the rc.7 build at the scan gate. 1.20.2 is the fix; 1.20.5 is the newest, and both are more than 14 days old.

#### Account sites that did not answer

- **Account Finder says which sites it could not check.** A site that times out, refuses the connection or answers 502, 503 or 504 was counted as "no account"; the scan log now says how many did not answer and names each one the first time (in one scan, 77 mostly Russian and Chinese sites did not answer).

#### MySpace

- **MySpace waits 20 seconds** for an answer (a new module setting) instead of the global 5, and says in a warning, not an error, when MySpace is unavailable. It often is: its servers answer many requests with HTTP 503 or 500.
- An email address containing `+` is now searched correctly.

#### Workspaces

- **Launch Scan works.** It starts one scan per chosen target, using the search for that kind of target, with the same authorisation check as New Scan.
- **Usernames, "AS13335" style ASNs and IPv6 addresses can be added** as targets; they were refused.
- **IaC no longer hangs** on "Generating" when a scan has no results. A deleted or unlinked scan leaves the list and map, an out-of-date bundle is cleared, newly linked scans are included, and two scans of one target no longer overwrite each other's files.
- Removing a target asks first and says its scans will be unlinked. Linking, unlinking and removing update the page at once, and name scans sit under their target.
- Cross-scan correlations are recalculated when a linked scan finishes.

#### YouTube and Google Web Risk modules

- **New: YouTube.** Finds the channel whose handle is a username in the scan (name, description, country, age, counts). Needs a free Google API key with the YouTube Data API v3 enabled.
- **New: Google Web Risk.** Checks hosts and addresses against Google's unsafe-site lists, for commercial use. Needs a Google API key on a project with billing.
- Both join profiles once their key is saved.

#### Safe Browsing fix

- **Google Safe Browsing works with a valid key again.** The v5 upgrade asked for JSON, which Google refuses ("Unsupported Output Format"); the module now reads the binary answer.

#### Twilio and Safe Browsing terms

- **Twilio** is now labelled as a paid service. It was shown as free with a key, but Twilio charges for each lookup.
- **Google Safe Browsing** now says its free key is for non-commercial use only (Google's terms).

#### Twilio, ipstack and Google Safe Browsing

- **Twilio** uses Lookup v2 (v1 is legacy). A number Twilio calls invalid reports nothing; a refused key stops the module.
- **ipstack** uses HTTPS, so the API key is no longer sent in the clear. A plan without HTTPS falls back to HTTP and says so
  in the scan log.
- **Google Safe Browsing** uses the v5 `urls:search` API. The same API key works.

#### Key tests

- **"Test key" for CVE by Version no longer crashes** (the module had no request method for the test to call) and **for DNSDumpster no longer fails** (it looked up example.com, which the service rejects as an invalid domain; it now looks up github.com). Found by running every saved key test on baden.

#### Have I Been Pwned module

- **Works without a key** (it used to need one): lists known breaches of the target's own website, with date, size and
  what was exposed (free public API).
- **Domain search** (paid key, domain verified on your HIBP dashboard; option, on by default): reports every breached
  address on the target domain, including addresses the scan never found.
- Account lookups now also report each breach's date and exposed data; addresses are URL-encoded (`+` and `#` were sent
  raw); `429` waits for `Retry-After`; error answers are no longer parsed as results; the retired v2 fallback is gone.
- Because the key is now optional, the module can be selected on installs without one.
- Classified as an identifier check and as slow (rate limited): it runs in Full Footprint, Passive Only and
  Investigation Mode without a key, and with a key also in the Email, Phone and API-Powered scans. Quick
  Reconnaissance no longer includes it. A website breach list alone does not count as a breach check in the AI report.

#### BREAKING, the older `/api/` paths are removed

- **Fixed 20 unused client calls that pointed at addresses with no route.** None of these is used by a page yet, but each
  would have answered 404. Now they call the real routes: `frontend-data/*` became `frontend/*` (POST with the data in the
  body, `GET /frontend/facets`); tags assign/unassign, ASM asset link, report-template render, notification-rule evaluate
  and history, retention preview and enforce, webhook history and the three rate-limit calls use the existing routes with
  their real bodies. The report `preview` and `pdf` calls were removed: the backend has no such route (use export).
  `KNOWN_NO_ROUTE` in `test_frontend_urls_resolve.py` is now empty.
- **Access token limits are now enforced.** The allowed endpoints, rate limit and allowed modules saved with a token used
  to do nothing. Now: an address outside the endpoint list answers `403` (a pattern written for the removed `/api/...`
  paths is read as `/api/v1/...`); over the rate limit answers `429` with `Retry-After` (counted per API process); a scan
  started with a module-limited token may use only its modules (`POST /scans` with another module answers `403`; the
  routes that start a scan from a stored list, such as rerun, clone and schedules, are refused for such a token). A limit that cannot be read
  fails closed. A token never acts above its owner's role (demoting the owner demotes the token), and **a token can no
  longer create tokens** (it could have shed its own limits). The limits apply even with `SF_RBAC_ENFORCE=false`.
  **Check existing tokens:** a token that had an endpoint list it never obeyed is now held to it.

- **Security: every `/api/v1/` route now checks the caller's role (default deny).** An audit found that 364 of 429 routes
  checked only that you were signed in, so a viewer (or a viewer token) could start and delete scans, create users' tokens
  and change settings through the API. One rule now maps each route to a permission; a route nobody mapped needs the
  admin role; a route's own stricter check is kept. A refused request answers `403` naming the permission, with an
  `X-Required-Permission` header; `/api/docs` shows the permission on every route. GraphQL mutations check it too.
  **Everyone signed in may read the audit log.** Administrators are not affected. **Emergency switch:** `SF_RBAC_ENFORCE=false`
  turns the rule off (every signed-in user is then effectively an administrator); documented in the accounts page and
  the API guide. **Check your scripts' tokens:** a token that relied on the gap, a viewer token that writes, now gets `403`.

- **Every REST route now lives under `/api/v1/` only.** The unversioned `/api/...` paths had been kept "for a while"
  with a `Deprecation` header whose sunset date (2026-01-01) had long passed. They doubled every route that has to be
  protected, so they are gone. A request to one answers **410 Gone**, before any sign-in check, with the new path in the
  message and in a `Link` header. **Scripts and integrations must add `v1`**: `/api/scans` becomes `/api/v1/scans`.
  Unchanged: `/api/docs`, `/api/redoc`, `/api/openapi.json`, `/health`, `/version` and the `/ws/` WebSockets.
- **Also moved by this:**
  - GraphQL is at `/api/v1/graphql`;
  - the AI agents service, reached through the interface's proxy, is at `/api/v1/agents/` (the bundled nginx is updated; a reverse proxy that forwards the whole host to port 5001, as Zoraxy does, needs no change;
    **a proxy that routes `/api/agents/` itself, straight to the agents service (a Traefik rule), must route `/api/v1/agents/` instead**, at the
    same time as the deploy; the two stack files say so in comments);
  - **single sign-on:** the callback addresses are now `/api/v1/auth/sso/callback/<provider>` (OAuth2/OIDC) and
    `/api/v1/auth/sso/saml/acs/<provider>` (SAML). **Update the redirect URI / ACS URL registered at your identity
    provider**, or sign-in through it fails. The SSO settings page shows the new addresses.
- The interface was moved to `/api/v1/` throughout. A new test reads every address the interface calls and checks that it
  is a real route.
- **Found by that test, not changed here:** the interface calls 20 addresses that have no route behind them, and they
  answered 404 before this change too. Features affected: the scan page's filter, timeline, threat map, scan comparison
  and module health data (`/frontend-data/...`; the route is `/frontend/...`), the rate-limit tiers and reset buttons,
  report PDF and preview, tag assign and unassign, retention preview and enforce on a single rule, notification rule
  evaluate and history, webhook history, template render and an ASM asset link. They are listed, and can only be removed from the
  list once fixed, in `test/unit/test_frontend_urls_resolve.py`.

#### Security fix, agents service

- **The AI agents service now requires a sign-in.** It had no authentication at all, and the frontend's proxy passes
  `/api/agents/` straight to it, so anyone who could reach the interface's port could start an AI report (which spends LLM
  tokens), run analysis, index scans and read report results without signing in. It now uses the same sign-in as the main
  API (password sign-in or access token) and checks the role: starting reports, analysis and indexing need `report:create`
  (analyst and above); reading status and results needs `report:read`; `/status` and `/metrics` need `system:health`.
  Only `/health` stays open. The interface is not affected (it already sends its token). The search indexing call from the
  main API passes the caller's own credentials on.
  **If you run the agents service on a network others can reach, treat earlier builds as exposed.**

#### C (6.2.1)ross-scan correlations, IaC checks and documentation

- **Cross-scan correlations now work.** The rules that compare scans (`scope: workspace`: the `cross_scan_*` and
  `outlier_*` rules) were being run inside every ordinary scan, so a single scan reported "found in multiple scans", and
  the workspace tab only listed those per-scan rows and could not run anything. Now:
  - an ordinary scan skips those rules;
  - a workspace runs them across all its linked scans, counts a value as shared only when it appears in more than one
    scan, and stores the findings on the workspace (no scan is changed);
  - this runs on its own when a scan is linked or unlinked, and when a scan is deleted (a deleted scan now also leaves
    its workspaces; before, the workspace kept a dead entry), and from a new **Run Correlations** button on the
    workspace's Correlations tab (`POST /api/workspaces/{id}/correlations/run`);
  - the workspace tab no longer lists earlier per-scan rows of those rules.
  Earlier rows stored against scans by these rules are untouched and still show on each scan's own tab.
- **Workspace "clear"** did not work: it passed the wrong values to remove each scan and target, so no scan was removed
  and the first target raised an error. It now empties the workspace.

- **Dependabot alert 265 (low).** The lint tooling's `minimatch` is now 11.0.10 (the override was `^11.0.1`, which resolved to the
  affected 11.0.8). Development dependency only; it is not in the images.

- **The IaC generator's own files now pass its own checks.** Every generated bundle failed validation (12 of 24 files
  for any provider), for three reasons:
  - `playbook.yml` and `group_vars/all.yml` were really invalid: a template trick (`textwrap.dedent` with a multi-line
    block inserted) left them indented, so Ansible could not read them. Fixed in the generator.
  - Terraform variables declared in `variables.tf` were reported as undeclared in `main.tf`. Terraform reads a folder's
    files as one module, and the check now does too.
  - Ansible role files (`tasks/`, `handlers/`, `defaults/`) were judged as playbooks ("missing hosts"). They are now
    checked as what they are: a list of tasks, or a mapping of variables. Real faults are still reported.
- **Documented:** [Results](docs/guide/results.md#infrastructure-as-code) and the in-app Documentation page now say what
  IaC produces, and that the diagram exists only on a workspace's IaC Map tab; a single scan's IaC tab has the file
  list and the checks, with no map.

#### T (6.2.1)est key sent no key in a header

- **The Test key button now sends the key for modules that authenticate with a header.** The test builds a throwaway
  module with no HTTP service, and that fetch path dropped the module's `headers`, so a service such as host.io, which
  reads the key from `Authorization: Bearer ...`, saw no key at all and answered HTTP 400 ("API Access Token
  Required"). SpiderFoot reported "host.io gave an unexpected answer (HTTP 400)". Scans were not affected: they use the
  HTTP service, which passed the headers.

#### W (6.2.1)orkspace report export

- **A workspace's AI Report can be exported.** The workspace report card had no Export menu. It now offers Markdown
  (.md) and PDF (print), the same as a scan's report. Both screens share one export helper.

#### I (6.2.1)nterface wording

- Settings > Data & Storage no longer mentions an object storage service (MinIO was removed in 6.2.1).
- Access Tokens no longer promises fine-grained permissions: the page says a token acts with its owner's role, and the
  allowed modules, allowed endpoints and rate limit fields are marked as saved but not enforced yet.

#### R (6.2.1)esults download columns

- **The CSV and Excel download of a scan's results has the right columns again.** The Module column held each result's
  internal hash and the Source column held the module name. Module now holds the module, and Source holds the result it
  was found from (the target, for the first results), as upstream's download did. The same fix applies to the download
  of search results, which also now shows the date in the same form.

#### R (6.2.1)ate limits on /api/v1/ paths

- **The rate limits now apply to `/api/v1/` paths.** The limiter only knew the older `/api/` paths, so every `/api/v1/`
  request fell to the general limit of 60 a minute: sign-in allowed 60 attempts a minute there instead of 5 (the account
  lockout after 5 wrong passwords still applied), and a client could double its allowance by alternating the two
  prefixes. Both prefixes now share one limit per group. The interface uses `/api/` and is not affected.

#### R (6.2.1)EST API guide

- **New guide, [The REST API](docs/guide/api.md):** signing in with an access token or a password, starting a scan,
  following it, getting and exporting the results, workspaces, paging, errors and rate limits, and what the API can and
  cannot do. Every example was run against a 6.2.0 install. It is linked from the README, the documentation index, the
  accounts and workspaces pages and the in-app Documentation page.
- [Accounts and sign-in](docs/guide/accounts.md) now says that a token's allowed modules, allowed endpoints and rate
  limit are stored but not enforced yet.

#### G (6.2.1)RPC removed

- **The gRPC data-service backend and the gRPC side of the service client are removed.** The stubs they needed were
  never generated in this project, so the backend could not start and every service call already went over HTTP.
  `spiderfoot.services.grpc_service` is now `spiderfoot.services.service_client` (JSON over HTTP only), and
  `SF_DATASERVICE_BACKEND` accepts `local` or `http` (anything else falls back to `local`, as before).
- `grpcio`, `grpcio-tools` and the direct `protobuf` requirement are removed; `protobuf` stays in the lock for
  onnxruntime (embeddings), at the same version. The `SF_GRPC_*` and `SF_DATASERVICE_GRPC_*` variables are gone.
- Qdrant's `grpc` backend option is unchanged: it was always an alias for HTTP.

#### G (6.2.1)o CLI removed

- **`cli/`, upstream's Go command-line client, is removed**, with its two CI jobs (the Go build in `ci.yml` and the CLI
  integration job in `deploy-test.yml`). This project never built, released or tested it against this stack. Use the
  interface or the REST API (`/api/docs`); git history keeps the client.

#### U (6.2.1)pstream leftovers, MinIO and Vector.dev removed

Nothing that this stack builds, runs or shows is removed. Git history keeps all of it.

- **Folders and files nothing built or ran:** `docker/` (upstream's compose set, build script and Dockerfiles; every
  image is built from `deploy/docker/`), `helm/`, `packaging/` (deb, rpm, snap, Homebrew), `infra/` (Traefik, Grafana,
  Loki, Prometheus, Jaeger, LiteLLM), `proto/`, the root `docker-compose.yml`, `.env.example`, `generate-certificate`
  and `MANIFEST.in`, the five disabled workflows (build-artifacts, deploy, docker, helm, release) and 23 one-off
  upstream scripts. Kept in `scripts/`: `run-tests.sh`, `audit-deps.sh`, `endpoint_audit.py`, `validate_modules.py`,
  `migrate_module.py` and `find_bare_opens.py`.
- **MinIO:** the storage package, the `/api/storage` routes, the scan-end summary archive, the enrichment and
  user-report uploads, the MinIO settings, and `minio` with the three packages only it needed (argon2-cffi and its
  bindings, pycryptodome) in the lock. **`POST /api/reports/pdf` and `POST /api/reports/export` are removed**: the
  interface never called them, and with the stack's worker they uploaded to MinIO and returned a dead `minio://` link.
  Reports and exports in the interface use the direct download routes, which are unchanged.
- **Vector.dev:** the log sink, its bootstrap and log handler, the scan start and end status messages, the settings,
  and `config/vector.toml` (the base image no longer copies `config/`). Qdrant and the vector correlation settings
  (`SF_VECTOR_CORRELATION_ENABLED` and the like) are a different thing and stay.
- **Tracing** is off unless `SF_OTEL_ENDPOINT` is set (it pointed at the Vector.dev collector, which the stack never
  had). The image has no OpenTelemetry SDK, so nothing changes in use.
- Settings saved by an older install for MinIO or Vector.dev are ignored and stay hidden in Settings.

#### W (6.2.1)orkspace targets and export

- Version **6.2.1**: every build after the 6.2.0 release is 6.2.1 or later (`VERSION`, `frontend/package.json`, the
  code's fallback).
- **A name scan no longer adds its name to a workspace twice.** A name scan stores its target in quote marks
  (`"Pat Example"`), and a workspace compared it with the unquoted target already there, so adding the scan added a
  second copy. Targets are now matched ignoring quote marks and case, everywhere a workspace adds one (the API, adding
  a scan, import, merge).
- **A workspace export includes its scans.** The file held only the details and targets, so an import gave an empty
  copy. It now carries each scan and its results (`"format": 2`), and an import links every scan that exists in that
  install's database and lists the rest in `scans_missing`. Older export files still import.

</details>


## [6.2.0] – 2026-12-06

Tag `v6.2.0-bd.1`, the first public release of this fork. It holds everything from the release candidates built on
upstream 6.1.0.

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

<details>
<summary>Full entries</summary>

The first public release of this fork, built from the commit of `v6.2.0-bd.1-rc.2` after it was tested on a live stack.
Upgrade notes are in [`UPGRADING.md`](UPGRADING.md). The sections below list each release candidate's changes, newest
first; everything down to the 6.1.0 entry is part of this release.

##### rc.2: internal scan of a domain

- **An Internal scan of a domain reaches its internal names.** A name under the domain that resolves to a private
  address was still refused by the scope guard, although the scan was marked Internal (IP and range targets were not
  affected). External scans refuse those names as before.

##### rc.2: leftover API clients

- **Removed the interface's clients for distributed scans and the module marketplace.** Both features were removed in
  rc.1 and nothing in the interface called them. No visible change.

##### rc.2: profile descriptions

- **Profile descriptions say what the profiles run.** Full Footprint, Investigation Mode, Infrastructure Analysis and
  Passive Only described their old selections (Infrastructure Analysis promised ports and certificates it never
  scanned), and New Scan described All Modules with the retired "error-prone" wording. Text only: what each profile
  runs is unchanged.

##### rc.2: name badge

- **New Scan labels a quoted name as a name.** `"Pat Example"` showed "Username" under the target box, although the
  server scans it as a person's name. The label now follows the server's rule. Display only: scans were not affected.

##### rc.2: key count

- **Modules: "Need an API Key" counts only modules that need one.** It counted the 6 modules whose key is optional
  (botscout, cve_by_version, netlas, spamhaus, stackoverflow, tiktok_osint) as well: 105 instead of 99. The Needs API
  Key and Key Missing filters leave them out too. Their key box is unchanged.

##### rc.2: network address is not a host

- **nmap leaves out a block's network and broadcast addresses.** On a network whose gateway answers for every address
  (DNS interception), nmap reported the network address (for example 10.20.30.0) as a live host, and sslscan and tlsx
  then probed it and timed out. IPv4 blocks of /30 or larger only; every real host is still probed.

##### rc.2: web application test locates its host

- **Web Application Test fills the GeoMap.** The profile had no module that locates an address, so its GeoMap was
  always empty. It now runs `sfp_ipapico` (no key; sends the target's public address to ip-api.com) and `sfp_ipinfo`
  (joins once its key is saved on the Modules page).

##### rc.2: System Health tidy

- **Tor reads like every other service.** The System Health panel showed Tor as "working" or "not working"; it now
  says healthy, degraded, down or n/a like the rest (the detail is still in the hover text).
- **The status and latency columns line up.** Each has a fixed width, right-aligned; latency from 10 ms up is shown in
  whole milliseconds.

##### rc.1: unused settings hidden

- **Settings no longer shows MinIO, Elasticsearch or Vector.dev options.** None of those services is part of the stack and
  the options had no effect (Object Storage and Elasticsearch on the Data tab, two Vector.dev options under Vector
  Search, and the Elasticsearch options under Other). The code behind them is still there and is removed in a later
  release; saved values are kept.
##### rc.1: module reference and guides

- **The Documentation page says how each module touches the target.** Every module is marked **Passive** (asks
  third-party sources, never contacts the target), **Active** (contacts the target as a visitor would) or **Invasive**
  (probes it like an attacker; needs authorisation), with filters for those and for "Needs a key" and "External tool".
  A module's page explains its kind and flags (slow, Tor, error-prone), the program it runs and the website it asks.
  The flags list it had before was always empty.
- **The Guides tab is rewritten** for this version: running a scan and authorised profiles, reading results, modules and
  keys (Test key, masked keys), workspaces, roles and two-factor sign-in, and the services in the stack. It described
  Traefik, Flower and MinIO, Grafana audit dashboards and an "Access Control" settings page, none of which exist.
- "Online Docs" pointed at the original project's website; "Full documentation" now opens this repository's `docs/`.
- The Modules page said keys "are stored encrypted". Module keys are stored as plain text (only AI provider keys are
  encrypted); it now says so, and that database backups are secrets.
##### rc.1: interface leftovers

- **The sidebar's Services menu is gone.** It linked to Grafana, Jaeger, Prometheus, Traefik, MinIO, Flower and Vector,
  none of which this stack runs, so every link but AI Agents went nowhere. AI Agents is in the main menu.
- **System Health no longer lists MinIO or Vector.** Neither is part of the stack; both showed "Not configured" on every
  installation. Their checks are removed.
- The Modules page counts data collection modules without the three storage modules (it said 266; it is 263).
- **The Modules page was unusable in Chrome with a saved sign-in.** Opening a module showed its API key box; Chrome
  treated it as a sign-in form (it ignores "autocomplete off" on a password box), filled the saved password into it and
  the user name into the module search box, so the list showed "No modules found" until the page was opened again. Key,
  secret and passphrase boxes (Modules, key export and import, AI Connections, SSO) are now marked as new passwords, which
  browsers and password managers do not fill, and search boxes are search fields with autofill off.

##### Version 6.2.0

- Version **6.2.0**: `VERSION`, `frontend/package.json` and the code's fallback. Release candidates are tagged `v6.2.0-bd.1-rc.N`; `deploy/publish.sh` (1.3.0) refuses a tag whose version differs from `VERSION`, and a test keeps the three in step.
- Every Dockerfile is in `deploy/docker/`: `Dockerfile.api`, `Dockerfile.scanner` and `docker-entrypoint.sh` moved from upstream's `docker/`. publish.sh, the CI workflows, `deploy/README.md` and `deploy/REFERENCE.md` follow.
- `test/unit/test_docker_security.py` checked upstream's Dockerfiles and `frontend/Dockerfile`, which are not the ones built. It now checks `deploy/docker/` and the frontend's real `nginx.conf` (security headers, server_tokens), and checks for what the fork does (pip removed from the runtime image, hash-locked dependencies) instead of upstream's pinned pip.

##### workspace reports over time

- **The workspace AI report reads one scan per target.** With the same targets scanned again (an email address, a phone
  number and a name every month), it reported every run side by side and judged every scan's scope against the
  workspace's name. It now reports on the newest finished scan of each target, each against its own target; lists the
  identifiers and findings that more than one target's scan found, once, with the targets that found them; and compares
  each target with its previous finished scan: new, no longer found, unchanged, and a note when the two scans ran
  different modules. Older scans are used only for that comparison.
- The workspace report runs as a background job with its steps shown, like a scan's AI report (it used one long request).
- **Workspace basics fixed.** The workspace table is created with the database schema. Linking a scan that does not exist
  answered "already linked" (so did every other failure); it now answers 404. A name scan could not be added (its stored
  target has no quote marks, so it had no type). A scan is listed in a workspace once.
- `SF_TEST_POSTGRES=1 scripts/run-tests.sh ...` runs the tests that need PostgreSQL against a throwaway database.
- A test still expected 280 modules after the removals; the floor is now 260, like the other module-count test.

##### BNB, TRON and Mastodon rebuilt

Three of the modules removed as stubs come back as working modules, on keyless public APIs:

- **`sfp_bnb`: BNB Smart Chain.** Each 0x address found in the scan (by `sfp_ethereum`) is checked on BNB Smart Chain through BNB Chain's public node: balance, transactions sent, wallet or contract. Unused addresses are skipped unless `report_unused` is on. (Etherscan's API covers BNB Chain only on paid plans, so it is not used.)
- **`sfp_tron`: TRON.** Finds TRON addresses in scraped pages, checking each one's Base58Check checksum so look-alike words are not reported, and looks each up on TronGrid: balance, when it was created, TRC-20 tokens held.
- **`sfp_mastodon`: Mastodon.** Each username found in the scan is looked up on a list of servers (`servers`, seven large ones by default). An account is reported only on its own server, not where another server keeps a cached copy. As with any username check, a match may be someone else with the same name.

Reddit stays removed: Reddit now refuses requests that are not signed in, and `sfp_accounts` already checks for Reddit accounts.

##### retired services removed or moved

- **Etherscan and Arbitrum moved to Etherscan API V2.** Etherscan retired its old API (and the separate Arbiscan API) in 2025; both modules, and the Etherscan part of Advanced Blockchain Analytics, were asking an address that now only answers "deprecated". They use `api.etherscan.io/v2` with the chain's ID (1 for Ethereum, 42161 for Arbitrum One). One Etherscan key works for both: an Arbiscan key no longer does, so the Arbitrum module's key must be an Etherscan key.
- **Bing removed.** Microsoft retired the Bing Search APIs in August 2025. `sfp_bingsearch` and `sfp_bingsharedip` are removed, and Social Profiles searches with Google only (Bing was its default, so it found nothing unless switched to Google); its `method`, `count` and `bing_api_key` options are gone. The Bing search helpers in the core library are removed.
- **`sfp_criminalip` removed.** It was built from another service's template and called addresses Criminal IP does not have, so it never found anything. Shodan, Censys, GreyNoise, ONYPHE and others in the same profiles cover the same ground.
- 265 modules remain. A saved key for a removed module stays in the database unused.

##### every API key can be tested

- **Test key works for every module that takes a key** (101 more modules; it was 7). Where the service has an account or status endpoint, the test uses it and costs nothing; otherwise it makes one lookup of a fixed, harmless value (8.8.8.8, example.com) and says it used one request of the quota. Modules with several keys (AbstractAPI, bug bounty platforms, blockchain explorers, Social Profiles) test each key that is entered and show every result.
- Services that report a bad key inside a normal answer (APILayer's ipstack/ipapi/numverify/AviationStack, Etherscan-type explorers, abuse.ch, Google Maps, WhatCMS, Whoxy and others) are read properly, so a refused key or a used-up quota is no longer shown as "accepted".
- Two modules cannot be tested and say why: Telegram (its ID and hash are only checked when an account signs in) and TikTok (the module does not use its keys).
- `sfp_archiveorg` no longer counts as a module that needs a key: its "password pages" switch was mistaken for a password.

##### modules that did nothing or invented results are removed

- **Removed three modules that invented results.** `sfp_wechat`, `sfp_douyin` and `sfp_xiaohongshu` never contacted their service: given a list of accounts, they reported made-up messages and videos ("Test message 1 from ...") as findings. A scan with those options set showed fiction as intelligence.
- **Removed fifteen modules that did nothing.** `sfp_bnb`, `sfp_tron`, `sfp_instagram`, `sfp_mastodon`, `sfp_matrix`, `sfp_mattermost`, `sfp_reddit`, `sfp_rocketchat`, `sfp_whatsapp`, `sfp_unwiredlabs`, `sfp_openwifimap`, `sfp_rubika`, `sfp_soroush`, `sfp_wificafespots` and `sfp_wifimapio` made no request and produced nothing, yet most asked for an API key and were counted on the Modules page as "needs a key".
- **`sfp_ethereum` works again.** The original module found Ethereum addresses in web pages; a later rewrite turned it into a stub that asked for an API key and found nothing, so `sfp_etherscan` never had an address to look up. The extractor is restored (no key needed): each address is reported once per scan, transaction hashes and the zero address are ignored.
- 268 modules remain. A saved key for a removed module stays in the database unused; nothing else changes.

##### quieter worker and AI logs, warnings in the scan log

- **"Cannot publish: event bus not running" is gone.** A Celery worker registers an in-process event bus but never connects it (nothing in the worker listens), and the scan's start and finish events were sent there anyway, logging a warning twice per scan. They are now sent only to a connected bus.
- **No more "Unverified HTTPS request" warnings.** Modules fetch target sites with certificate checks off on purpose (a site with a bad certificate must still be read; the certificate problem is reported separately), and urllib3 warned on every such request: about 3,500 lines in one web app scan.
- **Warnings reach the scan's log.** Modules now have `self.warning()`, kept in the scan's log as WARNING (the Log tab already shows it). Errors from the shared network helpers (`fetch_url`, the DNS lookups, storing an event, a module's `finish()`) now carry the scan ID, so they appear in the scan's log rather than only in the worker's.
- **sf-agents runs as the image user (1000:1000)** like sf-api and the workers. As root with all capabilities dropped it could not read the model cache files the other services write, and logged "Ignoring corrupted tree cache file ... Permission denied" on start. Takes effect when the stack is redeployed.
- **The local embedding model gets an explicit thread count** (`SF_EMBEDDING_THREADS`, else the CPUs the container may use, at most 4). Left unset, onnxruntime pinned threads to CPUs the container does not have and logged "pthread_setaffinity_np failed".

##### two-factor authentication

- **Two-factor sign-in (TOTP).** On the new **Account** page a user turns on a second step at sign-in: scan the QR code with any authenticator app (Aegis, Google or Microsoft Authenticator, 1Password, Bitwarden ...), confirm with a code, and save the ten one-time recovery codes shown once. Sign-in then asks for the six-digit code after the password; a recovery code works in its place, once.
- The secret is stored encrypted (derived from `SF_JWT_SECRET_KEY`, as the AI provider keys are); recovery codes only as hashes. A code is never accepted twice, one 30-second step of phone clock drift is allowed, and wrong codes count towards the account lockout (5, then 30 minutes), so restarting the sign-in gives no extra guesses. The second step expires after 5 minutes.
- Turning it off, or making new recovery codes, needs the password and a current code. An administrator can reset it on the **Users** page for someone who lost both phone and codes.
- Local accounts only: LDAP and single sign-on use the provider's own second factor; access tokens for the REST API are not affected.
- New dependency `segno` 1.6.6 (pure Python, no dependencies) draws the QR code.

##### roles enforced, secrets never returned

- **Roles are enforced.** `SF_RBAC_ENFORCE` defaulted to true in the auth settings but to false where permissions are checked, so a stack that never set it (the shipped stack files did not) checked no permission at all: any signed-in user, a viewer included, could create users, change every setting and read every key. Roles are now enforced unless `SF_RBAC_ENFORCE=false`.
- **The configuration routes need a role.** Reading the configuration needs `config:read` (analyst and above); changing it, the Settings export, the platform API keys and stored credentials need `config:write` (administrators). Testing a module key and switching modules on or off need `config:write`.
- **No API response contains a saved secret.** `GET /api/config`, the Settings export, `/api/config/diff`, `/api/config/sources`, `/api/config/environment`, `/api/module-config/{name}` and `/api/data/modules` returned module API keys, the database password and the AI provider key in plain text. Each secret is now shown as `********`; a save, import or key test that sends `********` back keeps the saved value. The Modules page and Settings show a saved key as "Saved (hidden)".
- A test calls every GET route of the API (about 480) with a canary planted in every kind of secret and fails if any response contains it.

##### rc.67

- sf-dns: Cloudflare closes an idle DNS-over-TLS connection after 10 to 15 seconds. sf-dns kept up to four open, and after a quiet spell the retry took a second closed one, so the lookup failed and System Health showed sf-dns degraded (seen every few minutes after the rc.66 deploy; no scan lookup had failed yet). Connections idle longer than 8 seconds are no longer reused, and a retry always opens a new connection.
- Internal scans: the scan's own range (for example `10.20.30.0/24`) never reached nmap, so an internal scan stopped at 2 events (rc.61 to rc.66). The scope gate in front of invasive modules asks `SpiderFootTarget.matches()`, which knew an address inside a netblock target but not the target's own range. A range inside a netblock target now matches; a wider or different range still does not. nmap then scans the range and reports each live host as an IP address for the other modules.

##### rc.66

- DOMPurify 3.4.18 to 3.5.1 for GHSA-hrxw-jjj6-2g2j (high; a SAFE_FOR_TEMPLATES bypass). It failed the rc.65 build's scan gate, so rc.65 was never published: rc.66 holds everything listed under rc.65 and rc.64.

##### rc.65, never published

- **Test key** on the Modules page: asks the service behind a module whether it accepts the key (the value typed, saved or not), with one cheap request and no scan. The answer is shown under the button: accepted, refused, limit used up, or not reachable. The key is never sent back. Tests for Spamhaus (its permanent test entry), DNSDumpster (looks up example.com, which uses one of the 50 daily requests), OpenCorporates, Shodan, SecurityTrails, Hunter.io and VirusTotal (account or status endpoints). Other modules say they have no test yet.
- Spamhaus: a DQS key that Spamhaus does not recognise made every lookup fail quietly, so every address looked clean. The module now checks the test entry at the start of a scan and stops with an error if it does not answer.
- DNSDumpster: a free key allows 50 requests a day. The module now asks only for the target's own names (the target and its aliases), once each, so a scan normally spends one request. Before, it also asked for every name outside the target (on IP and netblock scans, every name found) and then dropped the answers. When the daily limit is reached it stops for the rest of the scan instead of asking again for each new name.

##### rc.64: one DNS policy for every lookup, and fixes from the rc.63 scans

- **New service sf-dns** ([docs/design/dns.md](docs/design/dns.md)): the scan workers' DNS server, so the external tools follow the same policy as SpiderFoot's modules. Public names go to the DNS server in Settings over DNS over TLS or DNS over HTTPS. Stack names, private reverse lookups and names the internet does not know go to this network's DNS. Stack files 2.20.0 / 2.10.0 (breaking: redeploy from the file).
- System Health: sf-dns is a core service (sf-api checks it at the workers' fixed address, so it joins `spiderfoot-dns-net`). A core service that is down or degraded now opens a "Needs attention" box at the top of the panel with what to do; problems are listed first and core services are marked.
- The DNS server setting accepts `tls://ADDRESS#NAME` and `https://` (DNS over HTTPS) as well as an address.
- Scope guard: for a public target, a name only this network knows (the public DNS has no address for it) is refused, whatever its address, IPv6 included.
- naabu and massdns ask sf-dns in the stack instead of their bundled public resolvers on plain port 53.
- `sf-api` no longer applies the DNS server setting to itself: Web Search (a local SearXNG) broke on rc.63 when it was set. Your own service hosts (SearXNG, Ollama, Tika ...) always resolve with this network's DNS.
- nmap: an address whose first run found fewer than 2 open ports is run once more (rc.63's duplicate filter kept only the first run, which masscan and naabu starve at scan start). Stealth, timing and scan type are unchanged.
- sslcert and the other TLS sockets resolve through the scan's resolver (they connected by name and bypassed it).
- nmap: SYN (stealth) scans, UDP scans and OS detection now run in the active worker. It runs as uid 1000 with raw-socket permission and `NMAP_PRIVILEGED=1`, but the module only counted root, so every such choice silently became a TCP connect scan (`-sT`) or was dropped. The default scan type is now a SYN scan there.
- sf-dns network default `10.89.253.0/24` (sf-dns at `10.89.253.53`): inside Podman's own range, so a host firewall that lets containers reach DNS keeps working. Tested on a Podman host (podman 5.4, podman-compose 1.3) and a Docker host.
- Internal scans: nmap scans the private range the scan targets (host discovery, then the usual scan type, timing and scripts) and reports each live host, so the other modules follow on them. Before, an internal range scan produced 2 events. Other netblocks still need `scan_netblocks`.
- crt.sh: a request that times out is retried (it counted as an answer), and one lost query no longer switches the module off for the rest of the scan.
- nbtscan and onesixtyone find the binary installed in the image when their path setting is empty (they stopped with an error).
- Telegram is labelled as needing credentials (API ID, API hash and channels), so scans leave it out until they are saved.
- Modules that require an API key are not enabled by default unless an API key is entered (README).

##### rc.63: scope, DNS and fixes from the rc.62 scans

##### Security
- **Active modules reached the owner's LAN during a public domain scan.** The scope guard only logged, and a gateway that redirects all plain DNS to itself gave split-horizon LAN answers even to queries addressed to a public resolver. A public target's names are now resolved by the DNS server in Settings over DNS over TLS (port 853); the scan stops if it cannot be reached. Internal targets (private addresses and ranges) use the network's own DNS. The scope guard is enforced by default and, for a public target, refuses private addresses and names that resolve to one. Person searches make no active contact with any host.

##### Fixed
- The API failed every request after a Postgres restart (dead pooled connections); connections are now checked and replaced. Postgres memory limit 256 MB to 512 MB.
- nmap scanned the same server once per name pointing at it; each address is now scanned once (settings unchanged).
- ffuf fuzzed only 5 of about 70 sites at their root: roots and sub-folders now have separate budgets, the limit is reported, catch-all sites are dropped.
- gobuster gave up on sites answering every path; it retries with that page excluded.
- CommonCrawl, trufflehog, subdomain takeover and DNSDumpster (now its API, free key) were not working.
- DNS filter modules (Quad9, AdGuard, CleanBrowsing, OpenDNS, Cloudflare) are asked over DNS over TLS; those offering only plain DNS say "not checked" when the network redirects it.
- OpenCorporates now requires a key and no longer blames a key that was never saved; four other keyed modules were labelled key-optional.
- Name scans lost every account lookup after a cached site list (sfp_accounts).
- Project links pointed at the upstream repository.

##### Added
- ASN profile checks announced netblocks against reputation feeds.

##### rc.62: fixes from the rc.61 verification scans

##### Fixed
- **Keyed modules picked by a profile's category ran without a key** and logged a setup error each ("Discord bot token is required." and the like: 8 of the 14 log entries of a Social Media scan of a domain). A keyed module chosen by category, flag or use case now joins a scan only once its key is saved, like a profile's optional modules, and the profile lists it as inactive until then.
- **Hudson Rock dropped every rate-limited lookup** (HTTP 429): one Quick Recon lost 260, each an address or username never checked for infostealer exposure. A rate-limited lookup is retried after the server's Retry-After, or after 5, 15 and 45 seconds, and only one that still fails is reported.
- **The StevenBlack hosts list was lost for the whole scan** when a line held only whitespace (`IndexError`). Such lines are skipped.
- **WHOIS logged two errors for every private range** (an internal scan). A private or reserved netblock is now noted once as having no public record.

##### Changed
- The E2E tool workflow checks the tool modules and binaries the image actually ships (it named seven modules removed in rc.40 and always failed). CI only.

##### rc.61: frontend base image security fixes

##### Security
- **The frontend image's Alpine packages had new high-severity fixes** (the rc.60 scan gate stopped the build): BusyBox 1.37.0-r31 (CVE-2026-140044, fixed in r32) and OpenSSL 3.5.9 (CVE-2026-107494, CVE-2026-124709, fixed in 3.5.10-r0). The nginx base is re-pinned to the newest 1.30 image (1.30.8), which still carried them, so they are upgraded from Alpine during the build like the earlier brotli, expat and libxml2 fixes. Trivy finds no fixable high or critical issue in the rebuilt image.

##### rc.61: cross-spawn

##### Security
- **cross-spawn 7.0.6 to 7.1.2 in the frontend's development tools** (Dependabot alert 263, critical: command injection on Windows when spawning batch files). It came in through the API client generator (`@hey-api/openapi-ts`, which pins 7.0.6) and eslint; neither is part of the frontend image, and builds run on Linux. Forced with an npm override; `npm audit` now finds 0 vulnerabilities including development packages, and the generator still runs.

##### rc.61: workspaces under review

##### Fixed
- **Workspace "Launch Scan" claimed to start scans and started none.** The page sent an empty module list, and the server answered "Multi-target scan started for N targets" without starting anything. The server now answers that launching scans from a workspace is not available yet, the button is off, and the Workspaces page says the feature is under review. Creating workspaces, adding targets and adding finished scans are unchanged.

##### Documentation
- `docs/design/workspaces.md`: what a workspace is, four examples of use, what does not work yet, and the plan to rebuild it (launching scans the New Scan way, a workspace report, the inside-and-outside comparison, scans over time).

##### rc.61: profile audit

##### Fixed
- **"Passive Only" ran a module that contacts the target.** `sfp_intfiles` (which requests each file link it reports) and `sfp_cloudfront` carried the "Passive" use case, so the Passive Only profile included them; `sfp_httpx` carried it too. All three are in the scope guard's list of modules that contact hosts; they no longer claim to be passive. A test now fails if any such module is marked passive.
- **Vulnerability Assessment ran the invasive tools without asking.** It selects sqlmap, ffuf, dalfox, nuclei, masscan, gobuster, katana and nikto, like Web Application Test, but did not require the "authorised to test" confirmation or enforce the scope guard. It now does both. A test fails if another profile runs invasive tools without them, except the four listed as waiting for the owner's decision.
- **Social Media Discovery could not work on a domain.** It selected the social modules, which need an email address, username or name, but nothing that finds one, so 19 of its 38 modules never ran. It now also runs free modules that find a domain's people and addresses first (WHOIS, PGP keyservers, email format and search modules, Keybase, ARIN, the email extractor). The identity tools (maigret, user-scanner, phonsint, web search) still only act on person targets, as set by their own `person_targets_only` option. `sfp_wigle` (WiFi networks near map coordinates) is no longer in it.
- **Quick Reconnaissance had eight page analysers and no crawler**, so they never ran. It now makes one light crawl of the target's own site (at most 30 pages, 2 levels deep); the description says that this is its only contact with the target.
- The Domain, IP Address, Investigate and External Tools Only profiles keep running invasive tools without the confirmation: the owner's decision (2026-12-02), recorded in the profile audit test.
##### rc.61: "By Search Type"

##### Changed
- **New Scan: the "By Use Case" tab is now "By Search Type"** (owner's decision). It lists the six searches (domain, IP address, email address, phone number, person name, ASN), each running its own profile; "By Profile" next to it still lists every profile.

##### rc.61: interface shows the real version

##### Fixed
- **The sidebar and the About box said "SpiderFoot v6.0.1"** on a v6.1.0 rc.59 deployment: the number was typed into the interface by hand and never updated. The frontend image is now built with the release tag (`deploy/publish.sh` 1.2.0 passes `SF_VERSION=<tag>`), so the interface shows exactly what is deployed, for example `v6.1.0-bd.1-rc.60`. A build without it says "development build". A test fails if a hand-typed version comes back.

##### rc.61: network filtering warning

##### Added
- **New Scan warns that network filtering changes results.** An IDS/IPS, firewall, ad blocker or DNS filter on the server's network can block a scan's lookups and requests, and a blocked service looks the same as one that found nothing. The note gives the two cases found by the endpoint audit: a DNS filter blocking `googletagmanager.com` and `api.ipstack.com` silently stopped the Google Tag Manager and ipstack modules until both were allowed.
##### rc.61: dead modules removed, Netlas rewritten

##### Removed
- **`sfp_apivoid`, `sfp_emailcrawlr` and `sfp_mandiant_ti`.** Their API hosts no longer exist (`endpoint.apivoid.com`, `api.emailcrawlr.com` and `api.mandiant.com` have no DNS answer from any resolver, found by the endpoint audit on 2026-12-02), so they could never return anything. None was in a scan profile, and each covered ground the free reputation, email and threat sources already cover. APIVoid now has a different paid API; Mandiant's data is part of Google Threat Intelligence.

##### Fixed
- **`sfp_netlas` was a placeholder calling an API host that no longer exists** (`api.netlas.io`). It is rewritten for the current Netlas Host Info API (`GET https://app.netlas.io/api/host/<address or domain>/`, key as a Bearer token, from the vendor's API reference): for an IP address it reports the open TCP and UDP ports Netlas's own scans saw, the location, and the record (with the co-hosted domain list cut to a sample: a public address can carry tens of thousands). It is passive: Netlas, not this server, contacted the host. It works without a key at a lower rate; a free key raises the limit. A 429 waits for Netlas's Retry-After once; a refused key is one clear error. A per-scan lookup limit (`max_hosts`, default 50) applies. Checked live without a key against a public resolver address: ports 443, 53 and 853, location and the record came back.

##### rc.61: DeHashed API v2

##### Fixed
- **`sfp_dehashed` used DeHashed's retired API and could never return anything.** It called `GET https://api.dehashed.com/search` with a username and key; that address now answers 404 ("Need Help? Visit .../documentation/api", checked 2026-12-02), and DeHashed's documentation says the old API "has been entirely deprecated and replaced". The module is rewritten for API v2 from the vendor's documentation (2 July 2026): `POST /v2/search` with the key in a `Dehashed-Api-Key` header, search-guide queries (`email:` for an address, `email_domain:` for a domain), de-duplication on, and the list-valued fields v2 returns. Only the target's own address is reported from a record that lists several. Each refusal is one clear error and stops the module (400: a key made before v2 must be refreshed; 401: a search subscription AND API credits are needed; 403: no credits; 429 is retried once). A per-scan request limit (`max_requests`, default 10) protects credits. The `api_key_username` setting is gone (v2 uses the key alone).

##### rc.60: rerun restores list options

##### Fixed
- **A rerun restored list options as text** (found by the rc.59 verification). The rc.59 rerun fix put back the original scan's options, but a list (the crawler's start schemes `http://,https://`, file-type filters and similar) came back as one string. The crawler then walked it letter by letter and asked for `h<address>`, so a rerun of an IP scan found 94 events where the original and a fresh control scan found 257 (crawler 95 to 0, nikto 57 to 9). Lists are now restored as lists, with the same rules as the configuration loader. A new test sends every option type through the real serialiser and back.

##### rc.59: rerun keeps its options, no secrets in scan records, API key export and import, log fixes, interface wording

##### Added
- **Export and import of the modules' API keys.** On the **Modules** page, **Export keys** saves every module API key (`api_key`, `dqs_key`, tokens, passwords) to one file, always encrypted with a passphrase you choose (at least 12 characters; scrypt and AES-256-GCM, a fresh salt and nonce each time; the passphrase is never stored, so a lost one cannot be recovered). **Import keys** reads such a file and shows a **preview first**: which keys would be added, which are already the same, which would replace an existing key, and which are skipped (no such module here, no such setting). Nothing changes until you press Apply. An import only sets key settings of modules that exist, fills keys that are blank, replaces an existing key only if you tick "Replace keys that are already set here", and never deletes anything. Values are never shown in the preview or written to a log, and the audit log never records the body of a request about keys. Administrators only (`POST /api/settings/api-keys/export` and `/import`). The older `GET /api/config/export`, which returns the whole configuration as plain JSON, is unchanged.
- **"API Key Exists" on the Modules page.** A module whose key is set now shows an **API Key Exists** badge next to the unlocked padlock, there is an **API Key Exists** filter beside Needs API Key and Key Missing, and a fourth tile counts them. Modules with two credential settings count only when both are set.

##### Security
- **API keys and passwords are no longer copied into every scan's record.** Each scan stored a copy of the whole global configuration in `tbl_scan_config`, including the LLM, embedding, storage and database passwords and every module API key, in plain text, once per scan. Nothing reads them back (a rerun uses the current keys), so `scanConfigSet` now leaves them out. Matching is by word in the option name (153 of the 1,153 distinct stored option names on the production database: `api_key`, `dqs_key`, `*_token`, `*password`, `*pwd`, `*secret`, and the connection strings that can carry a password); usernames, `keyserver_*`, `passwordpages` and `max_tokens` are kept. `SpiderFootDb.scanConfigScrubSecrets()` deletes the copies earlier scans left behind; it is safe to run twice and leaves the rest of each scan's stored configuration alone.

##### Fixed
- **Rerun used the global defaults instead of the options the original scan ran with.** The Rerun button (and rerun-multi) restarted a scan with the same module list but the current default settings, so everything the scan was started with was lost: a profile's own settings (the IP Address Intelligence profile turns netblock, subnet and ASN expansion off and uses 4 threads) came back as netblock and subnet lookups on, ASN expansion on and 24 threads. A rerun of an IP address scan therefore expanded across the whole network that owns the address (956 netblocks, about 115 other hosts with open ports and 98 probed by httpx in one scan). A rerun now puts back the options the scan started with (profile settings, thread count, scope guard mode, stealth level). Credentials and infrastructure settings are not restored: the current ones are used. A scan that was started with the "authorised to test" confirmation (an active-testing profile) is not rerun: Rerun refuses it, and rerun-multi skips it, until the confirmation is given again from New Scan. Before this, a rerun of such a scan started with no confirmation and with the scope guard back in log-only mode.
- **A module never loaded.** `sfp__ai_threat_intel` failed discovery on every scan start ("'NoneType' object has no attribute '__dict__'") because a module that defines a dataclass under `from __future__ import annotations` looks itself up while it is being imported, and the registry had not registered it yet. The registry now does, for the import only.
- **A contract warning for about 260 modules at every scan start.** Modules write `apiKeyInstructions` as a list of steps; the contract model only accepted a string. It accepts both.
- **`sfp_internetdb` emitted an event it did not declare** (`IP_ADDRESS`, for the addresses in a netblock) and was warned about it 31 times in one scan. It is declared.
- **Postgres logged `column "scan_id" does not exist` 190 times at every scan end.** The correlation executor probed for a simplified test schema on every rule. A failed probe is now remembered.
- **The scope note on New Scan claimed more than the scope guard does.** It said active modules "only act on the target itself" and that other hosts are "never probed". The guard has been in log-only mode since it was built (it records what it would block and does not stop it; only the active-testing profiles enforce it), and one IP scan, rerun with the wrong options, probed about 98 other hosts. The note now says so.
- **Stale "Data Source Credentials" wording.** That page was folded into Modules; the Access Tokens page, the Documentation page, and two "needs an API key" tooltips still sent people to it. They now point at the Modules page.
- **An IP address was called "a name that resolves"** in the online hint on New Scan. It now says it is a valid IP address.
- **The Failed tile on the Dashboard and Scans pages counted aborted scans** without saying so. It now reads "Failed or aborted".

##### rc.58: Spamhaus through a public resolver

##### Fixed
- **The Spamhaus Zen check could never answer on a home or small network, and said so only as "denied query via public/open resolver".** Spamhaus refuses its free zone (`zen.spamhaus.org`) with `127.255.255.254` when the lookup arrives through a public or shared resolver. On the production host the chain is the container, then the host, then the UniFi gateway, then Cloudflare, so every lookup is refused; querying Spamhaus's own name servers directly from the same address, and Telstra's resolvers, were refused too. `sfp_spamhaus` now has a **DQS key** setting (free for non-commercial use): with a key it asks `<key>.zen.dq.spamhaus.net`, which works through any resolver. Without one the module still stops after the first refusal, and the error now says what happened and what to do. The key is never put in a message or a finding.

##### rc.57: Talos module removed

##### Removed
- **`sfp_talosintel` (Talos Intelligence) is removed.** It never worked and said nothing: snort.org now answers HTTP 200 with Cisco's "Testing IP Block List Terms and Conditions" page instead of the IP list, the module parsed that page, found no addresses, and reported every IP address as not listed. Cisco licenses the list only "to test IP blocking functionality" and the terms must be accepted before download, so it cannot be fetched on its own. It is also out of the IP address profile. Free replacements already in the profile: blocklist.de, CINS Score, Emerging Threats, GreenSnow, Spamhaus DROP and AlienVault IP reputation.

##### rc.56: abuse.ch needs an Auth-Key

##### Fixed
- **ThreatFox and URLhaus stopped working because abuse.ch now needs a free Auth-Key.** ThreatFox answered HTTP 401 and the URLhaus export answered 410 (since 21 October 2026), so an IP scan logged one error for each and checked nothing against them. `sfp_threatfox` and `sfp_abusech` now have an API key setting (free from https://auth.abuse.ch/; one key works for both). ThreatFox sends it as the `Auth-Key` header; URLhaus uses abuse.ch's new export address, which carries the key in the path, and the key is never put in a message or a finding. Without a key each module says so plainly in the scan log and checks nothing, instead of failing with a bare HTTP code. A rejected key (401/403/404) is reported as that.
- **One failing abuse.ch list no longer stops the others.** `sfp_abusech` used to stop completely after any one list failed; it now skips only that list, once.

##### Changed
- **The abuse.ch SSL Blacklist check is off by default.** abuse.ch retired that list on 2025-01-03 and the file is empty, so it could only ever report "not listed". The Feodo Tracker list is still served but now holds only a handful of addresses (last updated March 2026), so a clean result there is weak evidence.

##### rc.55: nikto errors, phone search noise, memory limits, New Scan online hint, stealth honesty

##### Added
- **New Scan page: an online / offline hint for a domain or IP address.** After you stop typing, a small line under the target says whether it answers. It is advice only and never blocks Start. `GET /api/target/online` (signed-in users) checks one host name or IP address: a name lookup always; and a plain TCP connect to ports 443 and 80 (3 second limit, nothing sent) **only when the scan about to start tests the target actively**, so a passive search still makes no contact with the target. Network ranges, URLs with other targets, loopback, link-local (cloud metadata), multicast and reserved addresses are never probed, and the answer is one word (`online`, `offline`, `resolves`, `unresolved`, `not_checked`). This is only the New Scan page part of the reachability idea; the scan-start check and the `TARGET-UNREACHABLE` status are **not built**.

##### Fixed
- **Stealth level on the New Scan page: said honestly and no longer silent on failure.** The level applies to the web requests SpiderFoot's own modules make; external tools (nikto, nmap, gobuster, naabu and similar) are separate programs that never used it, and the page now says so when a level is chosen. A failed stealth setup used to be swallowed (the scan ran without stealth and nothing said so); it is now an error in the scan log, once per scan, and a warning in the worker log. When the scan queue is unavailable and the API runs the scan in a detached process, "maximum" was passed to the engine unmapped, and the engine does not know that name, so the setup failed (silently) and the scan ran unprotected; the name is now mapped to the engine's "paranoid" in both paths through one helper (`engine_level`).
- **nikto stored its own connection errors as findings.** Its results file contains lines such as "Unable to connect to 44.228.249.3:80."; the module stored any line it could not classify as `VULNERABILITY_GENERAL`, so a dead web server produced a vulnerability. Seen on 3 scans (3 of the 17 findings nikto had stored). Error lines are now recognised (unable to connect or SSL-connect, no reply, connection refused or reset, could not resolve, host down, network unreachable, `ERROR:`), counted as a failed run for that server, logged as "nikto could not test ... (not recorded as a finding)", and listed in the scan's end-of-scan summary. Real findings in the same report are kept.
- **A phone-number web search returned pages that do not contain the number.** The search was already in quotes; the search engine still matched digit fragments (a Japanese landline directory came back for an Australian mobile number). A phone result whose title, link or snippet does not contain the whole number is now left out and counted in the log ("1 left out: the number is not in the result"). Other search types are unchanged. Known gap: the check joins the digits of the title, link and snippet, so a page listing several numbers side by side can still match by accident (seen once in the rc.55 verification scans).
- **The report called true phone registrations "Unconfirmed".** A site that says the exact phone number is registered (phonsint) is now scored Confirmed in the account-confidence list, as a site confirming an exact email address already was. Before, the AI report told the reader to verify Amazon and Microsoft accounts that the number's owner had already confirmed.
- **No more MinIO retries at the end of every scan.** The scan-end archive to MinIO defaulted to on with `localhost:9000`, which this stack does not run, so every scan end spent about 6 seconds on five failing retries and logged warnings. It now runs only when `SF_MINIO_ENDPOINT` is set (and `SF_MINIO_ENABLED` is not false).

##### Changed
- **`sfp_tool_phonsint` checks Facebook by default** (`include_facebook` is now on; the owner's decision, 2026-12-01). Facebook's check walks the account-recovery flow to read the masked email, and it is not known whether that can alert the number's owner. Set `include_facebook` to false to stop it. A run on the owner's own number returned "not registered" and no message was reported.
- **Memory limits are in the stack files.** `deploy/stack-podman.yml` 2.18.0 and `deploy/stack-docker.yml` 2.8.0 give every service `mem_limit` and `memswap_limit` (no swap): active worker 6g, api 2.5g, agents 1.5g, celery worker 512m, postgres and qdrant 256m, tor 128m, redis and frontend 64m (Juice Shop 768m in the Docker file). They had been set only in the production Dockhand copy, so a deploy from the repo file would have dropped them. See `deploy/REFERENCE.md`, "Memory limits".

##### rc.54: phone number registrations

##### Added
- **`sfp_tool_phonsint`: which sites a phone number is registered on.** Uses phonsint 0.1.0 (MIT) to ask Microsoft, Amazon, Instagram and Zoho's own account-lookup pages whether a number is registered, and keeps the details a site discloses about the account's owner (display name, recovery method) as labelled third-party details in a `RAW_RIR_DATA` record. It is in the Phone Number Intelligence profile and acts only in a scan about a person (`person_targets_only`). **Facebook is off** (`include_facebook`): phonsint's Facebook check walks the account-recovery flow to read a masked email, and it is not known whether that can alert the owner; turn it on only after testing with a number and account of your own. phonsint's own "loud" guard is an empty list, so the module never passes `--allow-loud`, and it is not an option. A site that could not be asked (a block, a changed page, a timeout) is logged as not checked, never as not registered. Profile photo links are not read or stored. The number must be in international form (`+` and 6 to 15 digits); none is guessed. The tool and `phonenumbers` 9.0.43 are pinned and hash-locked in `deploy/requirements-tools.lock` (phonsint v0.1.0 is a new project, one author; its source was read before it was pinned). Run once from a container against the owner's own number: Amazon and Microsoft registered (both the owner's), Instagram and Zoho not; Microsoft returned the number itself as the 'display name', so a detail that merely echoes the number is dropped. Not yet run inside the stack (that is this build).

##### Fixed
- **`sfp_intelx` crashed on a phone-number scan.** A result page can carry `records: null`, which the module iterated (`TypeError: 'NoneType' object is not iterable`). It also logged 'Found IntelligenceX leak data' when the search had returned nothing; it now says 'Found N IntelligenceX record(s)' only when there are records.

##### Documentation
- The README lists recommended API keys by search type (free first, one or two paid options each).

##### rc.53: scan progress panel details, AI report page fix

##### Added
- **Each module in the scan progress panel shows how long it has been working and how many results it has stored** (for example "nikto: 55 of 118 servers tested so far, 1h 12m, 1,235 results"). A module's clock starts when it is first seen working and starts again if it runs again later.
- **A plain "slow tail" note.** When most of the scan's modules have produced results and only a few are still working, the panel says so and names them, and that the scan ends when they do. It does not appear early in a scan, or while many modules are still working.
- **A shorter, more useful module list.** Early in a scan about 40 modules work at once; the panel now leaves out the internal storage module, lists the eight most relevant (those with a progress line of their own first, then the longest running) and says "and N more working".

##### Fixed
- **A finished AI report was thrown away, and the page said "No report generated".** When the job finished, the page changed its state to "done" before it had fetched the result, and that change cancelled the fetch, so the finished report never reached the screen (it was saved on the server, and showed after leaving the tab and coming back). The result is now fetched and shown first. The "No report generated" message also no longer appears under the progress steps while a report is being written. The job-following logic is its own hook with tests, including one that fails on the old behaviour.

##### rc.52: AI report on large scans, and honest scan progress

##### Added
- **The AI report shows its progress.** It now runs as a background job on the AI service: the page gets an id at once and shows the steps (reading the scan's events, preparing the context, writing the report, formatting), the time spent, and a clear message if it fails. A refresh picks the same job up again. (`POST /report/start`, `GET /report/status/{id}`, `GET /report/result/{id}` on the agents service; `POST /report` still works.)
- **The scan page shows what the scan is doing.** Under the progress bar: the modules working now, each with its own progress line where it has one (nikto, nuclei and naabu say "55 of 118 servers tested so far"), how many events are waiting, results a minute, and how long since the last result, with a plain warning after ten quiet minutes. The bar is labelled as modules that have produced results, not time remaining.

- **Finished scans are indexed for search in the background.** The agents service (the only one with the real vector store) queues every recently finished scan (14 days, `SF_INDEX_RECENT_DAYS`) that is not indexed yet, one at a time at low priority, in small batches, so a scan is searchable minutes after it ends and older scans are picked up too. A marker stored in Qdrant makes "indexed" exact and survives restarts. `SF_INDEX_AUTO=false` switches the polling off.
- **Searching one scan asks for it to be indexed, and says how far it has got.** `POST /api/rag/search` with a `scan_id` starts that scan's indexing ahead of the queue if it is not done, and answers `202` with `indexed`, `total` and `percent` (a first search of a large scan now reports "indexing, 40% done" instead of returning nothing). New: `GET` and `POST /api/rag/index/{scan_id}`, and `GET`/`POST /index/{scan_id}` and `GET /index` on the agents service. The API now has the Qdrant and agents settings in the stack files (`SF_QDRANT_*`, `SF_AGENTS_URL`); before, it used an in-memory store and could never see the indexed data.

##### Fixed
- **The first AI report of a large scan timed out.** Before writing, the report agent indexed every event of the scan into the vector store by embedding it on the CPU (about 50 events a second: a 42,000-event scan took 16 minutes), and the agent gives up after 600 seconds, so the model was never called. The index was kept, so a second try worked. The scan digest now carries the report and the vector context is a few hundred characters, so the indexing is skipped when a digest is present. `SF_REPORT_BACKFILL` can set it to `always` (the old behaviour) or `never`.
- **On a large scan the report saw only the first findings discovered.** Each finding type listed its first 200 items in discovery order, so findings from hosts reached later never reached the model (1,119 nikto findings: 200 listed, all from the earliest hosts). Items are now confirmed-before-unconfirmed and spread across hosts, and a type that is cut says how many findings each host has. The account-confidence list (1.4 million characters on a 42,000-event scan) could take the whole budget and starve related context, other event types and third-party data; it is now limited to a fifth of it. The digest budget is raised from 300,000 to 900,000 characters (about 225,000 tokens; the model's context window is 1,000,000), still settable with `SF_REPORT_DIGEST_MAX_CHARS`.
- **Correlations in the report no longer depend on the page.** The agent reads them from the database, highest risk first, with their risk and event count (the page used to send 30 of them without either). The page no longer sends findings or correlations.
- **The scan progress bar showed 0%.** The server sent `overall_pct` and `modules_completed` while the page read `overall_percent` and `modules_finished`; both names are now sent. The progress stream also only sent an update when the percentage changed, so with the percentage at its cap for hours the page received nothing but heartbeats; it now sends whenever anything changes.

##### Removed
- Scan workers no longer embed every finished scan into an in-memory store that is discarded with the process (6 minutes and a held worker for 39,000 events, with no result). A worker with no Qdrant server configured now skips it and logs why.
- The mock AI report routes `POST /api/reports/generate` and `POST /api/reports/preview`. They used a hard-coded mock model (since February) and the web page did not call them; the AI report is `POST /api/agents/report`. The routes that list, fetch, export and delete stored reports are unchanged.

##### rc.51: nikto and nuclei coverage

##### Added
- **GitHub advisories are kept between scans.** `sfp_cve_by_version` keeps each project's advisories for `github_cache_hours` (default 12; 0 = always ask), so one request serves many scans and a shared, rate-limited address keeps its findings. After that the list is re-checked with the ETag from the last fetch. If GitHub refuses, the last copy is used and the log says how old it is.

##### Fixed
- **nuclei tested only the first 20 targets of a scan.** The limit (`max_targets`, default 20) was reached in the first few minutes, so later hosts were never tested, though a run takes about 10 seconds. The default is now no limit, and the three profiles that run nuclei pin it so an older saved value cannot bring the cap back.
- **nikto spent its time on addresses that cannot answer.** A plain-http address on a TLS port (`http://host:443`) waited out the full 300 seconds. It is now treated as the https server and tested once, with the default ports left out so one server is one test. A non-http URL is no longer passed to nikto as a host name.
- **Time limits that cut a scan short.** The default total budgets for nikto and nuclei are now off (each run is already bounded by its own timeout; set a budget to opt in). When a budget is set, runs are shortened past 70% of it and nothing new starts past 150%, instead of stopping at 100%. The long profiles (tools-only, web-app-test, network-service-test) had a 120-minute limit that ended a scan of a 50-server site while nikto was still working; it is now 240.
- **Skipped servers are named when they are skipped.** The end-of-scan summary never ran in rc.50 because the module used the wrong hook name (`finished`, which the scanner does not call; the hook is `finish`). It now uses `finish`, and each skip is also logged as it happens.
- **A changed code default now beats an old saved value.** The Settings screen saves every option it shows, so a value that was only a default stayed in force after a release changed it (nikto and nuclei `max_targets` 20, naabu 50, nikto `total_budget` 7200, the old arjun settings). Saved values equal to a retired default are now ignored, for every scan including one with your own module list, and Settings no longer shows them as in force. A value you chose on purpose is kept, unless it is exactly a retired one. nuclei's excluded template tags are also pinned in the profiles that run it.
- **A setting saved a moment ago now reaches the next scan.** Each API worker kept its own copy of the settings for up to two seconds, so a scan created through another worker straight after a save could run with the old value. Scan creation now reads the settings fresh.
- **naabu's skipped-host list now runs, too.** Same wrong hook name as nikto (`finished` instead of `finish`), and each skipped host is logged when it is skipped.
- **Two races when events arrive on several threads.** nuclei could switch itself off at the start of a scan (a second thread saw its availability check half done), and all three modules could count a server twice or lose time from the budget. Counters and the seen-set are now locked.

##### rc.50: nikto and naabu test every host, CVEs by software version

##### Added
- **New module `sfp_cve_by_version`: known CVEs for the software versions a scan finds or is told about.** A banner such as `nginx/1.18.0` or a technology string such as `jQuery 3.4.1` is looked up in the NVD, open-source packages can be looked up in OSV, and a project's own published GitHub security advisories can be read (`github:owner/repo`; many projects publish there before NVD or OSV list anything). Advisory version ranges are matched in code, so a fixed version is never reported. The database does the version matching; a language model is not used for it. Findings are CVE events with the score, a "known to be exploited" mark from CISA's list when NVD carries one, the fixed-in version when OSV gives it, and a note that a listed version does not prove the flaw is exploitable here (fixes are often backported, and some need a setting). Highest score first, 25 per version by default.
- **Declared software.** Some applications hide their version from outsiders (one test app answers 401 on every version endpoint without a login). The `declared_software` option takes one line per application, `host | product | version | vendor | purl`, so the scan can still check it. It is in the Web Application Test profile. An optional free NVD API key raises the NVD rate limit from 5 to 50 requests per 30 seconds.

##### Fixed
- **nikto tested only the first 20 web servers a scan found.** The limit (`max_targets` 20) was a count, so on a scan with 80+ servers the servers found last were silently skipped, and which 20 got tested depended on the order events arrived, so two scans of the same domain tested different servers (a rescan lost 24 nikto findings and gained 32 others for that reason). Saved global settings on the test host also held `max_targets=20`, so changing the default would not have helped. The limit is now off (0 = every server), nikto's time is bounded by a per-scan budget (`total_budget`, 7200 s) instead of a count, the Full Footprint, Tools Only, Web Application Test and IP Address profiles pin these values so a saved setting cannot override them, and any server not tested is named in the scan log (once when the first is skipped, and a full list when the scan ends).
- **naabu port-scanned only the first 50 hosts a scan found.** The same count limit as nikto (`max_targets` 50, also held in saved settings), and it counted hosts it had skipped, so every host after the 50th was dropped and a repeat scan checked different hosts (this is why host:port records changed between two scans of one domain). The limit is now off, a per-scan time budget (`total_budget`, 3600 s) bounds naabu instead, the Full Footprint, Tools Only, Network Service Test and IP Address profiles pin the values, and skipped hosts are named in the scan log.
- **nikto waited up to 300 seconds for a single answer.** The per-request timeout was set to the whole-server timeout, so one unresponsive server held the module for minutes. nikto now waits `request_timeout` (10 s) per answer and is given the per-server allowance as `-maxtime`.

##### rc.49: fixes found by rescanning on rc.48

##### Added
- **sqlmap reports unconfirmed leads.** On demo.testfire.net sqlmap's quick heuristic flagged the login form's `uid` and `passw` fields as "might be SQL injectable (possible DBMS: Apache Derby)", but its safe detection tests (risk 1) could not confirm an injection, so nothing was reported and the lead was lost. Such parameters are now reported as a general finding, "Possible SQL injection (unconfirmed)", with the parameter, the page and the likely database, so the pentester knows where to look by hand. A confirmed injection is still a critical finding and a parameter is never reported both ways. Risk stays at 1; nothing is extracted.

##### Fixed
- **arjun reported a parameter that does not exist.** On a single-page app test target (one that answers every path with its front page) arjun reported the same parameter, `GLOBALS`, on 23 different paths. `GLOBALS` (a PHP superglobal name in arjun's wordlist) is never reported, and a parameter set that arjun reports for 3 or more paths of one host is treated as a catch-all answer and dropped after the first two.

##### rc.48: fixes found by testing rc.47

##### Fixed
- **arjun still timed out in rc.47.** The rc.47 test scans stored `stable=1` and `run_timeout=180` for arjun, copied from an older saved copy of the global settings, so the new defaults never applied (every run ended at exactly 180 s; run by hand the same URL finishes in 19 s). The Web Application Test and External Tools Only profiles now pin `stable` off and `run_timeout` 300 for arjun. arjun also skips scripts, styles, images and documents, which take no parameters (the rc.47 scans spent runs on `.js`, `.css`, `.gif` and `.xls` files).
- **sqlmap never tested the login form.** A login page reaches the scan as a plain link, not as a form event, and sqlmap's 10 target slots were used up by links with query parameters within two minutes, so the POST login on demo.testfire.net was never tried. Any page-like URL (not a script, image or document) is now form-tested once, with its own budget (`max_form_pages`, 15) separate from `max_targets`.

##### rc.47: all fixes since rc.45; rc.46 was tagged but failed its scan gate and was never published

##### Added
- **katana: headless pass for single-page apps.** After a normal crawl of a host front page, if the result is scripts but almost no pages, katana runs once more in headless-browser mode with XHR capture (`-headless -no-sandbox -xhr`, depth 2) and reports the API calls the app makes. Found by running it by hand on a single-page app: the normal crawl saw only the JavaScript bundles; the headless pass found `/api/v1/public-settings` and `/api/v1/setup/status`. New options `spa_headless` (on), `spa_max_runs` (10), `spa_timeout` (240 s).
- **katana: every host gets a crawl.** The cap of 25 starting URLs was spent on blog pages of one host, so one test host was never crawled in the rc.45 scan. A host not crawled yet now always gets one crawl, with its own limit (`max_host_seeds`, 60).
- **sqlmap now tests forms, including POST.** For every `URL_FORM` page the module also runs sqlmap's `--forms` mode, which finds the page's forms, their method and their fields itself, so login, search and feedback forms are tested as well as links with query parameters. Findings name the form's own URL and the parameter place (POST or GET). Still detection only: risk 1, no stacked queries, nothing extracted. New option `test_forms` (default on). A `--forms` run counts as one target against `max_targets`.

##### Fixed
- **arjun never returned anything.** Two causes, both found by running arjun 2.2.7 by hand against demo.testfire.net. (1) The module defaulted to `--stable`, which makes arjun wait 6 to 12 seconds between requests, so one URL takes about 15 minutes and the 180 second limit always killed it (21 of 21 runs timed out in the rc.45 scan; 20 of 20 in the earlier one). Stable mode is now off by default (the same URL finishes in 19 seconds) and the per-URL limit is 300 seconds. (2) arjun 2.x writes `{url: {"params": [...]}}` but the module only accepted `{url: [...]}`, so a finished run would still have been discarded. Both formats are read now. Hidden parameters arjun finds feed the other web tools.
- **Network service test: nmap rejected the port range.** The `--top-ports 1000` setting was passed to nmap as one argument (`unrecognized option`), so the nmap service checks never ran. It is now split into two arguments. `-F` and `1-1000` style ranges behave as before.
- **NetBIOS scan had no tool path.** `sfp_tool_nbtscan` logged "did not set a path to the tool" in the network service test and tools-only profiles. Both profiles now point it at `/usr/bin/nbtscan`, where the active-scanner image installs it.

##### Security
- **Frontend image: libxml2 upgraded from Alpine.** The rc.46 scan gate failed on the frontend image: libxml2 2.13.9-r2 carries CVE-2026-86144 (HIGH, fixed in 2.13.9-r3) and the pinned nginx 1.30.7 base still ships r2. Nothing was pushed. The image build now upgrades libxml2 with the other distro packages (brotli-libs, libexpat, libxslt). Checked by hand: `apk upgrade libxml2` on the pinned base gives 2.13.9-r3.

##### Fork builds of 6.1.0 (`v6.1.0-bd.1-rc.N`)

Fork-specific changes since 6.1.0, shipped as release candidates. The per-build record and the build and deploy
procedure are in [`deploy/REFERENCE.md`](deploy/README.md).

##### Fixed (rc.46, from comparing the rc.45 test scans with the earlier ones)
- **One slow RIPEstat answer no longer loses an address's ownership intelligence.** In an rc.45 IP scan the RIPEstat whois request for the owning /11 timed out (the same second as an OTX timeout, so the network hiccuped), `sfp_ripe` gave up on the whole address, and the scan lost the netblock, the AS, the company, the RIPE record and the abuse contacts that the same scan had found two days earlier. RIPEstat requests are now retried (`retries` 2, `retrywait` 3 seconds, growing) with a minimum timeout of 20 seconds (`min_timeout`; the whois answer for a large netblock is about 50 KB), and a failed answer is not cached.

##### Added (rc.45)
- **`sfp_tool_sqlmap`: SQL injection detection in the Web Application Test profile (opt-in, authorised targets only).** It runs sqlmap against each endpoint that has query parameters and reports a confirmed injection point as a critical finding, with the parameter, the techniques that worked and the database type. **Detection only**: risk is fixed at 1, level is capped at 3, stacked queries are never used, and nothing is extracted (no database dump, passwords, OS shell or file access is ever requested); the command line is a fixed list, and a URL is only ever the value of `-u`. One run per endpoint and parameter set, at most 10 endpoints per scan by default, and the scope guard keeps it on the target. It is in no other profile.
  - **Supply chain:** sqlmap 1.10.11 (the tag of 2026-10-30, 20 days old at the time of review), pinned to its full commit (`6faa9bb9...`) like the other git-hosted tools. It is pure Python with its few dependencies vendored, so there is nothing to install. The compiled helper binaries, web shells, stagers, UDF libraries and tests are removed from the image because nothing here can reach them. Checked in a throwaway container: it still starts and finds the injection in its own test server with those files gone.
  - **Licence:** sqlmap is GPLv2-or-later with terms that treat a program that runs sqlmap and parses its output as a derived work. The module does that, so `modules/sfp_tool_sqlmap.py` is licensed GPL-2.0-or-later (marked in the file); the rest of the fork stays MIT. The released images carry sqlmap as source, with its licence file.

- **Authenticated application tests (optional request headers).** A Web Application Test scan can carry up to five request headers (for example `Cookie: session=...` or `Authorization: Bearer ...`) so the logged-in part of an application is tested. New `request_headers` field on the scan request and a box on New Scan > By Profile > Web Application Test. They are a credential and are handled as one: only a profile that requires the authorisation statement accepts them; they are validated (name and value characters, no `Host`, `Content-Length` or other framing headers, no control characters; error messages never repeat the value); they are held in Redis for the scan (six hours at most), read and deleted by the process that runs the scan, and are never written to the database (`scanConfigSet` skips them), never sent in Celery's task arguments and never logged (two modules that logged their command line, `sfp_httpx` and `sfp_tool_gobuster`, no longer do, and a test fails if any tool module logs one). Without Redis the scan is refused rather than holding the credential somewhere less safe. They reach katana, nuclei, httpx, ffuf, dalfox, arjun and sqlmap (each flag checked against the tool in the published image). `sfp_spider` and the other tools do not send them. Re-running or cloning a scan does not carry them over; enter them again.
- **Web Application Test: wider nuclei coverage, still detection only.** The cheap first pass now also runs the API and GraphQL exposure checks (introspection, swagger and openapi documents), CORS and JWT weaknesses, open redirects, CRLF injection, Joomla, Drupal and Magento checks, exposed files and misconfigurations (about 2,700 templates in the pinned set, counted at the pinned commit). WordPress and other CMS checks come from the automatic pass once the technology is detected. The exclusion of dos, fuzz and intrusive templates stays, and default-login (credential guessing) is not included.
- **New profile `network-service-test` (opt-in, authorised targets only).** Read-only checks of the services on one host: ports and versions, and what SSH, FTP, SMB, mail, remote access, database, LDAP, DNS, HTTP and SNMP services reveal (weak algorithms, anonymous access, missing signing, open resolvers), plus TLS strength. It uses `sfp_nmap`'s new `service_checks` option, a fixed list of read-only NSE scripts, with the scope guard enforced and neighbour expansion off. It needs the same "I am authorised" statement as the web profile, and takes a domain name or IP address.
- **`sfp_nmap` refuses scripts that could guess logins, exploit, fuzz or knock a service over.** `script_scan` was passed to nmap as typed, so `vuln`, `brute` or `intrusive` could be requested. Those categories, any script whose name says brute, dos, exploit, fuzz, slowloris, vuln, crack or backdoor, and anything that is not a plain name or category (expressions, paths, wildcards) are dropped before nmap runs.
- **Not added, and why.** Out-of-band detection (blind SSRF, XXE) needs a callback server that must be self-hosted; sending probes to a public one would hand the target's address to a third party. Schema-driven API fuzzing is fuzzing, which this profile does not do. A local CMS scanner (WPScan) has a licence that restricts use and a Ruby runtime; nuclei covers the common CMS cases. Dedicated JavaScript-library checks (retire.js) would add an npm supply chain for a thin gain over nuclei's technology templates. Command-injection and template-injection exploitation tools are not added.

##### Fixed (rc.44)
- **The frontend image is rebuilt on nginx 1.30.7.** The scan gate rejected rc.43's frontend for six fixable critical/high nginx CVEs in 1.30.6; the base image pin moves to 1.30.7 (digest-pinned, as before). rc.43 was never published. It also carries the unit-test fixes from PR #104 (test-only).

##### Fixed (rc.42, from the rc.41 IP address test scan)
- **An IP address scan no longer stalls on Tor exit-node checking.** `sfp_torexits` checked an owned netblock by listing every address in it and re-parsing the multi-megabyte Tor relay list for each one. For an address inside a /11 (about two million addresses) that never finished: one worker thread sat at 100% CPU and the scan stopped producing events. The relay list is now parsed once per scan and a netblock is checked by looking for exit nodes inside it, so a /8 costs the same as a /30. Address results are unchanged.
- **The Tor exit-node events from a netblock now hang off the right parent.** For an IPv4 netblock, the `TOR_EXIT_NODE` event was attached to the netblock instead of the `IP_ADDRESS` event created for it (an `if`/`if`/`else` that should have been `if`/`elif`/`else`).
- **The IP address profile no longer runs the "check every address in the owning netblock" sweeps.** `checknetblocks`, the option the reputation feed modules use for that, joins the options the "no expansion" setting turns off. A single-address scan stays on the address; other scans are unchanged.

##### Fixed (rc.41, from the rc.40 test scans)
- **An IP address scan no longer walks other people's networks.** The one module that turns an AS into netblocks (`sfp_ripe`) had no switch, so an address scan followed 958 netblocks, ran 1,063 WHOIS lookups and harvested 4,937 third-party email events, then stalled. It has a new option, `expandasnetblocks`, which the IP and ASN profiles' "no expansion" setting now turns off; the ASN profile keeps it on for its own AS, since listing what that AS announces is the scan. Other scans are unchanged.
- **The scan graph was empty for every scan.** The graph builders need 15-column event rows and were given 9-column ones, so they raised and returned nothing. A new query supplies the right rows; the multi-scan and GEXF exports pass their arguments in the right order.
- **GeoMap now has pins for IP addresses and a country for phone numbers.** `sfp_ipapico_modern` and `sfp_ipinfo_modern` emit the coordinates their service returns (`PHYSICAL_COORDINATES`), and `sfp_phone` always emits a `GEOINFO` that names the number's country.
- **Correlation results were stored twice.** The scanner, the correlation service and the manual "run correlations" action could each run the same scan and add a full copy. A run for one scan now replaces that scan's earlier results.
- **IntelX accepts the address as the account page shows it** (`https://free.intelx.io/`), and no longer asks the free or public tier for the phonebook search its key does not include.

##### Added (rc.40)
- **Web search for people through your own SearXNG server.** New module `sfp_searxng` and a new **Settings > Web Search** section. It searches the exact quoted name, email address, phone number (in its common written forms) or username through a SearXNG server you run, and reports each page that comes back, marked with whether the searched term really appears in it (the model decides what is useful). It acts only on person scans (`person_targets_only`). **Off, with no address, by default:** nothing is sent anywhere until you turn it on and enter your server's address (it must answer JSON: enable the `json` format under `search.formats` in its `settings.yml`; a refusal says so). The settings are `_searxng_enabled`, `_searxng_url`, `_searxng_max_queries` (6 per scan target), `_searxng_delay` (2 s between searches), `_searxng_timeout` and `_searxng_results`; environment variables `SF_SEARXNG_*`. How fast the search engines behind SearXNG may really be queried is governed by the SearXNG server (its rate limiter and engine settings); the two limits here only cap what SpiderFoot sends, and the settings page says so. **Test connection** button on that settings page (`POST /api/websearch/test`) sends one test search to the typed or saved address and says what is wrong (json format off, rate limit, no answer). The module is not yet in the email, phone or name profiles.

- **Web Application Test profile (`web-app-test`), opt-in.** Active testing of one web application: crawl it (spider, katana, httpx), fingerprint it (WhatWeb, wafw00f, screenshots), find hidden paths and parameters (ffuf, arjun), and test for cross-site scripting (dalfox), known weaknesses and misconfigurations (nuclei, nikto, snallygaster) and weak TLS (sslcert, sslyze, testssl.sh). It is found on **New Scan > By Profile**, and the scan **will not start** unless the request states `authorised_to_test = true`: the page shows an "I am authorised to test this target" box that must be ticked, the API answers 422 otherwise, and the statement and its time are kept with the scan (`_authorised_to_test`, `_authorised_to_test_at`). It accepts only a domain name or an IP address (not a person, phone number or ASN). Unlike the other profiles it runs the **scope guard in `enforce` mode**, so the active tools contact only the target's own hosts. SQL-injection tools and exploit frameworks are deliberately not included; each needs its own review of where its code comes from first. The confirmation is a guard against accidents and a record, not access control: anyone who can call the API with an explicit module list can still run these modules.
- **Egress health monitor: a broken connection can no longer pass for "nothing found".** When every request gets no answer, modules each log one error and the scan finishes with an empty result that reads as a clean one. Now: (1) at scan start the scan checks that the host can resolve a name and, when a proxy or Tor is configured, that it can connect to the proxy (no third party is contacted); (2) during the scan it tracks the share of web requests that got no answer at all (an error page counts as an answer) over a 5-minute window, and when 60% (degraded) or 90% (failing) of at least 20 requests got none it writes one warning to the scan log, saying so, naming a single dominant host when one service is the cause, and reminding that an empty result is not a clean result; it also announces recovery; (3) the scan-end summary repeats any problem. Hidden-service (`.onion`) requests are tracked apart, because a dead onion service is normal. It only reports; it blocks nothing.
- **Scans of the same subject can be linked (cross-scan "subject label").** A person searched by name, email address and phone number is three scans. Give them the same optional *Subject label* on the New Scan page (`subject_label` in the API, kept as `_subject_label` with the scan, never sent to any service) and the AI report of any one of them also gets a section built from the others: a scan's own target found inside another scan's results (the phone number turning up in the name scan, the name or email in the phone scan), and items found by more than one scan (usernames, profile URLs, email addresses, phone numbers in any written form). Items found once are not repeated there. Related scans are looked up by label (up to 8 most recent); a database failure leaves the report as before.
- **`sfp_onionsearch`: several dark-web search engines in one module.** Searches Tor66, Amnesia, OnionLand, Oniway, Search.gf and Tordex (each answered a live search through Tor on 2026-11-16; the list is an option, because these services move) for the scan's own name, email address, phone number (in its written forms) or domain, and reports the hidden-service pages whose result text mentions it. A dead engine costs only that engine. **Safety defaults:** it opens no hidden-service page (`verify` is off: the engines also show paid adverts for hidden services of every kind, and fetching an arbitrary page can bring unlawful content into the scan), skips results marked as sponsored, and searches only the scan's own target (`target_only`). It is in the email, phone and name profiles and, by its `tor` flag, the dark-web profile. Needs Settings > Tor on.
##### Changed (rc.40)

- **Web search joins the email, phone and name profiles, and IntelX joins the dark-web profile.** `sfp_searxng` runs in all three person profiles; it does nothing (and says so once in the log) until the owner turns it on and enters their SearXNG address in Settings > Web Search. The `dark-web` profile now includes `sfp_intelx` when its API key is saved.

- **Shared edge networks are also recognised by ASN.** Published IP lists go stale and some providers publish none, so the scope guard and the strict-scope gate now also look up the origin ASN of a target's resolved address (Team Cymru's DNS service, the lookup `sfp_asn` already uses; IPv4 and IPv6) and treat these networks as shared edge: Cloudflare, Fastly, Akamai, Imperva, Sucuri, Edgio/Limelight, Edgecast, CDN77 and Bunny CDN. Cloud platforms and bulk hosters (AWS, Google, Microsoft, DigitalOcean, OVH, Leaseweb) are deliberately not listed, because most of their addresses are one customer's own server. A failed lookup never marks an address shared. Switch off with `_cdn_asn_check = False`. The target's own authorised address is never judged shared.

##### Fixed (rc.40)
- **Name-scan false positives.** `sfp_accounts` no longer checks a dotted name (`jane.mary.example`) as a subdomain (`jane.mary.example.example.com` is a different, nested name, and sites that answer for any subdomain made the check "find" accounts that cannot exist). A check that asks a site's search page instead of a profile (for example a document site's `/search?query=...`) still reports what it found, but the event now says "weak evidence: this check requests the site's search page, not a profile", so the scoring and the report can weigh it. `sfp_tool_maigret` leaves dating sites out by default (`exclude_tags` now `porn,erotic,webcam,dating`: a name search there is noisy and sensitive) and keeps each site's country tags in the event (`(site countries: PL)`), which the report uses to weigh a hit.
##### Changed (rc.40)
- **The AI report is written from a digest of every event, and the report keeps everything it had.** The report used to see only the first N events the vector store returned (crawler pages came first), so its counts were counts of that sample and its findings could miss the scan's real results. A new digest (`spiderfoot/agents/report_digest.py`) is built from every event in the database and **added** to the existing vector context and instructions (nothing is replaced). It carries: exact totals by type and module; every in-scope finding, with the module that reported it and an UNVERIFIED mark when only one heuristic scanner did; the structured records of the person, phone and email modules (profile details, phone line type and carrier); related hosts that merely share the target's network or hosting, clearly labelled as context; third-party personal details found in public records, clearly labelled so the model can judge them; the scan log's failures as "Coverage and limitations"; and a plain "what this scan did not test" list. A finding is judged by the host it was found on, following its source chain, and anything found through a netblock by whether that netblock holds the target. Every event is counted in exactly one bucket and the buckets add up to the scan total (a test fails otherwise; on five real scans it reconciles to the event). New evidence rules in the system prompt cover every search type (domain, IP address or netblock, ASN, email, phone, person name): rate severity only from verified evidence, never present related hosts or other people's details as the target's exposure, say what failed and what was not tested. A complete inventory is appended to each report by code (Appendix A), not written by the model; if it ever has to be cut for length it says exactly how many lines were left out. Settings: `SF_REPORT_DIGEST_MAX_CHARS` (default 300000 when this was written; 900000 since rc.52) sets the digest's size budget; what does not fit is counted in the digest and listed in the appendix. The model no longer receives the same events twice with different numbers: when the digest is present, the vector section drops its sampled counts and sampled event listing and keeps what only the vector store adds (ranked and infrastructure matches). Every remaining event type is shown with examples next to its exact count, HTTP status codes and response headers are aggregated exactly over the whole scan, and a record about another host or party is context, not the target's. The report asks Claude to cache its prompt (its three attempts send the same prompt), `call_llm(cache_prompt=True)`, and each report records its prompt size (`prompt_chars`, `prompt_tokens_estimate`). Measured on five real scans, the digest is about 0.4k tokens for a phone number, 1.6k for an email address, 8k for a person name, 10k for a domain and 50k for an IP address scan (22,000 events about the neighbours' network). **Person searches now score every account** (`spiderfoot/agents/hit_scoring.py`): each is labelled Confirmed (the site confirmed the exact email address, or the profile publishes the target's email or phone number), Likely (at least two independent signals agree: the same profile name, a matching place, the email's local part), Unlikely (something points away: a similar-but-different profile name, a site for another country than the one the owner gave, a search-page check) or Unconfirmed (a username match and nothing else; one signal alone is never enough because names and handles are common). Every account stays in the report with its label and reasons; none is hidden. On the real scans: the email scan's 26 accounts score 9 Confirmed (sites that confirmed the address) and 17 Unconfirmed; the name scan's 211 accounts score none Confirmed, and none is called the target's on a name match alone. The optional subject context (country, place) is read from the scan configuration (`_subject_country`, `_subject_region`).
- **New Scan > By Use Case is by what you are searching for.** It offers Domain, IP address, Email address, Phone number, Person name and ASN (plus All Modules), each running the profile built for that kind of target. The page recognises the typed target and selects the matching search, warns when the chosen search does not fit ("The target looks like an Email address, but Domain is selected"), and shows each search's module count, the keyed modules still needing a key, and an example. The old Quick Scan, Footprint, Investigate and Passive Only use cases ignored the target type (Quick Scan hard-coded active modules, including port scanning and the crawler, for any target); the same scans are the `quick-recon`, `full-footprint`, `investigate` and `passive-only` profiles on the By Profile tab. New endpoint `GET /api/search-types`.
- **New profiles `ip-address` (IP Address Intelligence) and `asn` (ASN Intelligence).** The IP profile covers ownership, reputation, passive DNS, open ports and services, TLS and web fingerprints and known weaknesses for one address, with the active tools held to the address by the scope guard; keyed modules (Shodan, GreyNoise, AbuseIPDB, VirusTotal and others) join once a key is saved. Both set `disable_expansion`: the options that expand a scan to neighbouring netblocks and subnets (`netblocklookup`, `subnetlookup`, `netblockscan`, `scan_netblocks`) are switched off in every selected module. An IP scan under Full Footprint had followed 947 netblock owners and harvested the contact details of 82 unrelated people. The ASN profile is registry lookups only (`sfp_ripe`, `sfp_whois`, ...): nothing active, and no ASN has been tested live.

- **Optional subject context on person searches.** For an email, phone or name search the New Scan page offers "About the subject (optional)": the country and city or state the subject is based in. The country is pre-filled only from what the target itself says (a phone number's calling code, or an email address's country domain), never guessed from a name, and anything you type is kept. It is stored with the scan (`_subject_country`, `_subject_region`; API fields `subject_country`, `subject_region`) and is used only to weigh the accounts found in the report (a site for another country counts against a match). It is never sent to any data source.

##### Fixed (rc.40)
- **A scan profile's per-module options were ignored.** The scan router applied a profile's global overrides and thread limit but never its `module_options`. They are applied now, together with `disable_expansion`.
##### Removed (rc.40) - breaking for anything that names these modules
- **13 modules whose service is gone are deleted**, with their tests and documentation, instead of being left in the catalog marked deprecated: `sfp_sublist3r`, `sfp_duckduckgo`, `sfp_bgpview`, `sfp_sorbs`, `sfp_zonefiles`, `sfp_onionsearchengine`, `sfp_callername`, `sfp_trumail`, `sfp_searchcode`, `sfp_twitter`, `sfp_threatminer`, `sfp_tool_wappalyzer` and `sfp_tool_phoneinfoga`. Each was checked against its real service on 2026-11-14 (name no longer resolves, parked domain, API answers "joined another company" or 404, profile pages need a login, or a tool that is no longer maintained). The catalog is now 284 modules (277 reliable). A guard test (`test_removed_modules.py`) keeps them out and fails if any module is ever marked deprecated: a module that does not work is removed.
- **Upgrade note:** an API call, a saved schedule or a custom profile that names one of these modules will no longer find it. Remove the name from it; the profiles shipped with SpiderFoot already do not use them. Stored module settings for them are harmless and ignored.
##### Fixed (rc.40)
- **Events lost to NUL bytes.** An event whose data held a NUL (0x00) could not be stored in PostgreSQL ("A string literal cannot contain NUL"), and the event was lost. NUL bytes are now removed where every event is created, so no storage path can hit it.
- **`sfp_intfiles` no longer reports links as exposed files.** It flagged any discovered link whose text held a file extension. In a live scan `/admin/clients.xls`, which redirects to the login page, was reported as an exposed file and an AI report rated it Critical. It now requests the file (first 2 KB) and reports it only when the server serves it: HTTP 200, not empty, not a web page (option `verify`). On that scan's real data: the 6 `clients.xls` links are dropped, the 6 real PDF links kept.
- **Nikto findings about paths a catch-all server answers for every request are dropped** (`catchall_filter`). Against one server that returns the same page for every path, Nikto reported `/.htpasswd`, `/.bash_history` and a dozen more as exposed. The new `spiderfoot/sflib/catchall.py` asks the server for a path that cannot exist and compares. On the real findings from that scan: 15 of 37 dropped as catch-all, the 22 genuine header and certificate facts kept, and a real `/.well-known/assetlinks.json` (10 KB of JSON against the 1.5 KB catch-all page) kept.
- **The spider no longer stores and follows the same site once per origin** (`skipduplicatepages`). One scan crawled a 108-page site from 6 origins (http and https, by name and by IP, plus port 8080) and produced 7,050 events. A page whose content, ignoring host names, was already seen still records its status and headers but is not stored again or followed. Live check: 135 fetches (45 paths x 3 origins) were byte-identical across origins in 45 of 45 cases.
- **`sfp_tool_gobuster`** skips TLS verification (`tls_skip_verify`: every https target with an expired or by-IP certificate failed with a TLS error and found nothing), has a configurable wall-clock limit (`max_runtime`) and skips a directory whose page is identical to one already brute-forced under another origin (`skip_equivalent_directories`).
- **`sfp_crt` retries** a missing answer, rate-limit or server error from crt.sh with a growing pause (`retries`, `retrywait`). One scan lost 40 certificate lookups and its certificate history stopped a year short of the live certificate.
- **Less log noise.** An invalid OpenCorporates key is reported once and the module stops (it logged 10 errors per scan); the free-tier note is an information line shown once; three WiFi modules that need a user-supplied search term say "not configured" as information instead of an error.
- **The scan Graph tab showed nothing for every scan.** The graph request without a filter passed `None` as the event type to a database call that only applies its "all events" default when the argument is left out, so it raised and the API answered HTTP 500. It now asks for all events. The scan-service fallback path had the same flaw and is fixed too. The tests' fake database accepted `None`, which hid the bug; it now follows the real contract.
##### Changed (rc.40)
- **Phone numbers are described in full.** `sfp_phone` reported only the carrier and returned early when there was none. It now also reports whether the number is valid, the line type (mobile, fixed line, VoIP, toll free and so on), the region where the library knows one, time zones and the standard formats (E.164, international, national), as a structured record, with the line type and location also as their own events. The carrier is the original allocation: a ported number still shows the original, which the record says. No key is needed. Live carrier, line-type and leak data still come from the keyed modules (numverify, abstractapi and others) once their keys are saved.
##### Fixed (rc.40)
- **`sfp_torch` (TORCH) works again.** It dialled a hard-coded onion address that no longer answers and a search path TORCH no longer has, so every dark-web scan logged "Couldn't connect to TORCH". The address is now a setting (`torch_url`, current address by default), it uses TORCH's current search, and results are parsed from its current page layout. Emails are searched as the local part and the domain as separate words, because TORCH cannot match an `@` (verified live: even generic addresses returned nothing). The `errorprone` flag is removed, so it now also joins the Investigate profile and "All Modules".
- **`sfp_onioncity` is removed**: it needed a Google Custom Search key, onion.link no longer answers, and a module that does not work is removed rather than left in the catalog.
- **The Email Address and Person Name profiles now include the dark-web search modules `sfp_ahmia` and `sfp_torch`**, so a mention of the address or name on the dark web is looked for. They use Tor (Settings > Tor, on by default).

##### Fixed (rc.39)
- **`dnspython` 2.9.2** in both locks (high severity, GHSA-vvf4-9x63-8xvv; the rc.38 candidate failed the scan gate on 2.9.0 and 2.9.1, so it was never published and its tag has no release or images; rc.39 carries everything listed under rc.38). A named exception to the 14-day cool-down; nothing else moved.

##### Fixed (rc.38)
- **nuclei had never run in this stack.** It looked for its templates in its home directory, found none and exited at
  once, and the module reported "0 findings" and hid the error. It now gets the image's pinned templates, runs a
  cheap baseline pass (the `ssl` tag: expired certificates, weak ciphers) and an automatic technology-matched pass, scans
  each host or web origin once instead of every discovered URL, keeps findings printed before a timeout and reports a
  fatal error. Verified in the live worker against the authorised test host.
- **Three modules crashed on their first or an unusual event and were silently switched off for the whole scan:**
  `sfp_subfinder` read an attribute that does not exist (it never ran), `sfp_sslcert` crashed on every certificate
  mismatch because `parseCert` never returned the host list, and `sfp_cloudfront` read a header with the wrong case.
  Fixed, and a module failure is now written to the scan's error list with its message; a module is switched off only
  after 5 failures, not the first.
- **WHOIS throttling:** `sfp_whois` looks domains up over RDAP first (structured, and a busy server says so); port-43
  WHOIS is the fallback. Over 200 throttled answers in two scans had been discarded.
- **13 modules whose service is gone are marked deprecated** (`sfp_sublist3r`, `sfp_duckduckgo`, `sfp_bgpview`, `sfp_sorbs`,
  `sfp_zonefiles`, `sfp_onionsearchengine`, `sfp_callername`, `sfp_trumail`, `sfp_searchcode`, `sfp_twitter`, `sfp_threatminer`,
  `sfp_tool_wappalyzer`, `sfp_tool_phoneinfoga`), so nothing selects them; each was checked against its real service.

##### Added (rc.38)
- **The email-address profile now includes `sfp_tool_user_scanner` and `sfp_tool_maigret`; the person-name profile includes `sfp_tool_maigret`.** Both are key-free and act only in a scan about a person.
- **`sfp_tool_maigret`**: looks a username up on up to 5,900 sites and reports the profiles that exist and the details they publish.
- **`sfp_tool_user_scanner`**: checks which of about 200 sites an email address is registered on, and the username a site
  attaches to it. Sites whose check could send the owner a notification are skipped unless asked for.
- Both act only in scans about a person (a name, email address, username or phone number), never on staff details found
  on a company website, unless the user turns that restriction off. The tools venv grows by about 250 MB (69 packages).

##### Changed (rc.37)
- **Phone, email and name profiles follow what they find.** A name or email yields usernames and profile links, but the
  profiles listed only the modules that read the target itself, so those leads were never followed (the name profile ran
  3 working modules). They now include the follow-on modules that need no key: GitHub, Keybase, Venmo, Wikipedia edits,
  Hudson Rock, SlideShare and Myspace for names and emails (name profile 3 -> 10 modules, email 12 -> 15).
- **Keyed modules join a profile automatically.** Each profile lists the keyed modules it can use (14 phone, 25 email,
  5 name, including every free-tier service). They are skipped, with no error, until their API key is saved on the Modules
  page, then run in the next scan. The By Profile cards show how many are active.
- **Modules whose service is gone are no longer listed** (each checked against its real endpoint on 2026-11-14):
  `sfp_callername` (callername.com is a parked domain) from the phone profile; `sfp_trumail` (its API now says Trumail
  joined Emailable) and `sfp_searchcode` (API answers 404) from the email profile; `sfp_onionsearchengine` (its domain no
  longer resolves) from the Dark Web profile. `sfp_twitter` is not used either: profile pages need a login.
- `sfp_gravatar` is removed from the phone profile: it only reads email addresses, so it could never run on a phone number.
  A new test checks that every module named in these profiles can fire from the profile's own target.

##### Fixed (rc.37)
- **Name searches carried the quote marks into everything.** A name target is typed in quotes (`"Jane Example"`) to mark
  its type, but the API passed the quotes on as part of the value. The root event, and every username derived from it,
  contained them: sfp_accounts searched 500 sites for `"janeexample"` and reported `https://www.patreon.com/"janeexample"`
  as an account, and GitHub, Keybase and the other username modules looked up text no site has. The scanner now strips
  the type-marking quotes for name, username and bitcoin-address targets (the older command-line path already did).
  This is the main reason name scans came back thin and partly wrong.
- **Spider fetched every page twice:** `http://site:80/a` and `http://site/a` are one URL, but were treated as two, so a
  site reached both by name and by an open-port event was crawled, reported and stored twice (14% of one scan's URLs).
  The default port is now dropped and the scheme and host are lower-cased.
- **Shodan "no information available"** is Shodan's ordinary answer for an address it holds nothing on. It was logged
  as an error 1,150 times in one scan of a single address (85% of that scan's errors). It is no longer an error; every
  other Shodan error still is.
- **Tor status flickered** between "working" and "checking" depending on which API process answered. The result is now
  kept in Redis, so every process shows the same answer, and only one probes at a time.
- **Dashboard "vector: down"** was a check for the Vector log shipper, which is not part of the stack. It now reads "not
  configured", and a real Qdrant row (the vector database AI reports use) is added.

##### Breaking (rc.35)
- Needs the updated stack file (`deploy/stack-podman.yml` 2.16.0, `deploy/stack-docker.yml` 2.6.0): it adds the
  `sf-tor` service. Changing only the image tag leaves Tor reported as "not working".
- `sf-tor` is on by default and connects to the Tor network as soon as the stack starts. To run without it, remove the
  service from the stack file and turn off "Use Tor" in Settings.
- The outbound proxy setting now takes effect. It was ignored before, so an installation with a proxy configured will
  start sending its requests through that proxy.
- New Scan "All Modules" now leaves out error-prone and retired modules and includes the dark-web modules; "By
  Required Data" runs a selected set of modules instead of all of them.

##### Breaking (rc.31)
- Needs the updated stack file (`deploy/stack-podman.yml` 2.15.0, `deploy/stack-docker.yml` 2.5.0) and
  `chown -R 1000:1000 /srv/spiderfoot/embeddings-cache` on the host.
- Scans are now run by the Celery worker (2 at a time, the rest queue) instead of inside an API worker.
- Defaults changed: embeddings `fastembed` (was `mock`), reranker `llm` (sends candidate finding text to the active AI provider).
- The Data Source Credentials page is removed; module options and API keys are edited on the Modules page.

##### Added (rc.35)
- **Tor for dark-web modules:** a `sf-tor` service in both stack files (stack-podman 2.16.0, stack-docker 2.6.0), on by
  default, with no published port. A new Settings section "Tor" (Use Tor, host, port; default `sf-tor:9050`). Tor is used
  only for `.onion` addresses; ordinary requests never pass through it. The dashboard's System health shows Tor as
  working, not working or not configured.
- **Scan Settings shows how a scan was launched** ("Module selection": the profile, use case, required data or custom list).
- A scan waiting for a free worker is shown as **Queued**.

##### Changed (rc.35)
- **New Scan, All Modules** now means every reliable module: error-prone and retired modules are left out, dark-web
  modules are included.
- A scan **profile** now applies its own settings (thread limit, option overrides) as well as its module list.
- The Dark Web profile no longer rewrites the general proxy setting; it uses the Tor setting.

##### Fixed (rc.36)
- **httpx flood:** httpx ran once for every discovered link and reported the site's banner, technology and open port
  each time (2,449 of 5,560 events in one scan of a small site). It now probes each site (scheme, host, port) once and
  reports each fact once. `sfp_webserver` had the same habit (280 events, 2 distinct) and is fixed the same way.
- **File metadata never worked:** documents and images were downloaded as text, which no parser can read, so every
  file failed (121 errors in one scan); the PDF reader also used an API that newer pypdf removed. Files are now
  downloaded as bytes (`fetchBytes`), PDF, DOCX, PPTX, JPEG and TIFF are read with the current libraries, and a damaged
  file is no longer logged as a module error.
- **ffuf** reported Windows device names (`con`, `aux`, `com1`...) as pages in every directory of a Windows-hosted
  site, and fed them to the other tools. They are ignored.

##### Fixed (rc.35)
- **New Scan, By Required Data** ran every module: the server dropped the selected data types. It now runs the modules
  that produce the selected data plus the modules that feed them.
- **Outbound proxy setting had no effect:** the proxy type was used as a URL scheme (`5://`, `tor://`), which the HTTP
  library rejects, and one fetch path ignored the setting. SOCKS4, SOCKS5 and HTTP proxies now work.
- The dashboard health call took about six seconds on every refresh because it probed an object store that is not deployed.
- Scan Settings listed the response envelope instead of the scan's settings.

##### Fixed
- **Database connection leak (rc.34):** the rc.33 configuration refresh opened a database handle on almost every request and
  never returned it, so each API worker ran out of pooled connections within minutes of real use (dashboard stopped
  updating, scan launches and other calls answered 500). Every config read/write now closes its handle, and a dropped
  handle returns its connection by itself. Database error messages no longer contain the connection string (it carried the password).
- **Scope escape (security):** active modules followed discovery data onto shared Cloudflare/Fastly infrastructure and
  the strict-scope gate rejected every full-URL event; both fixed (deterministic CDN-range check, URL reduced to its FQDN).
- **Silent module failures:** seven modules' own `_maxthreads` option was overwritten by the global key; four modules had
  an unusable `setup()` signature; eight modules could hang a whole scan forever on one unresponsive host. All fixed and tested.
- **Dead scans:** scans ran inside API workers that uvicorn's supervisor SIGKILLs when slow to answer a health ping, and a
  dead scan stayed `RUNNING` forever. Scans now run outside the workers; a heartbeat and reaper mark dead scans failed.
- **DNS override:** the external DNS server applied to every name, so the API could not resolve `sf-redis` and scans never
  reached Celery. Internal names now always use the container network's DNS.
- **Embeddings:** the API and workers indexed findings with meaningless `mock` vectors while `sf-agents` searched with `fastembed`.

##### Added
- LLM reranker (default) that uses the provider chosen on AI Connections; grouped navigation, tabbed Settings, a Log text
  size setting and explainers in the web UI; a catalog-wide test that every module's `setup()` works.

</details>


## Upstream releases

This fork started from SpiderFoot 6.1.0. The releases before it are upstream's.

## [6.1.0] — 2026-06-02

<details>
<summary>Full entries</summary>

A hardening and test-maturity release. A multi-pass audit (the audit notes are in the git history) raised
the safety net and used it to surface and fix latent defects across the API,
core engine, and persistence layers. No breaking changes — see
[`UPGRADING.md`](UPGRADING.md) for the in-place adoption guide and the
behavioural corrections (IP/scope classification, URL dedup, fixed endpoints) to
expect.

### Fixed
- **Core IP scope/SSRF classification (security):** the netaddr 1.x upgrade
  silently broke the IP classifiers. `isValidLocalOrLoopbackIp` returned `False`
  for **every** RFC1918 private address (probed a removed `is_private`
  attribute), so `sfp_dnsresolve` mislabelled private IPs as public
  `IP_ADDRESS` (scope creep); `isPublicIpAddress` classified link-local
  (incl. the cloud-metadata address `169.254.169.254`) as public. The proxy
  helpers had the same misuse (one crashed with `AttributeError`). All rewritten
  on the netaddr 1.x API with adversarial tests.
- **Scan scope matching (security):** `SpiderFootTarget.matches()` compared the
  raw value against lowercased aliases, so mixed-case in-scope hosts
  (`Sub.Example.COM`) were treated as out-of-scope (under-scanning). The
  leading-dot suffix-bypass guard is preserved.
- **Config persistence:** boolean options flipped `True`→`False` on an in-memory
  serialize/unserialize round trip (`int 1` vs `str "1"`); normalised for both
  the in-memory and DB paths.
- **Event dedup:** `ContentNormalizer._normalize_url` mangled non-default ports
  (`:8080`→`80`) and collided distinct URLs, dropping real findings as
  duplicates in the live scan path; rewritten port-aware.
- **Correlation engine:** an invalid regex in any YAML correlation rule aborted
  the entire correlation run; bad patterns are now skipped with a warning.
- **API routing:** unreachable endpoints caused by parameterized routes
  shadowing literal siblings — fixed across `notification_rules`,
  `report_templates`, `scan_comparison`, `tag_group`, `data`, `webhooks`,
  `health`, `scan`, and `storage` (`/snapshots/all`); `POST
  /data/modules/bulk-disable` now accepts a JSON body (was always 400); and six
  handlers that turned intended 404/422/400 responses into 500s now preserve the
  status code.
- **Crashes:** `GET /data/modules/dependencies` (undefined fallback →
  `NameError`), `POST /asm/ingest` (ternary-precedence bug set `risk=None`), and
  a maintenance task’s undefined logger.
- Deprecation cleanup: Pydantic v1 `.dict()` → `model_dump()`,
  `datetime.utcnow()` → `datetime.now(timezone.utc)`.

### Added
- **Test coverage** raised from 66.6% to ~71% with a CI gate
  (`--cov-fail-under=70`). New suites cover all 28 API routers, all 7 Celery
  task modules, the LLM agents, and a parametrized contract over the 20 untested
  `sfp_tool_*` wrappers.
- **Real-PostgreSQL DB integration gate** in CI exercising the full
  scan/event/config persistence lifecycle (the DB layer is unit-untestable).
- **App-wide route-shadowing guard** test (all HTTP methods) to prevent
  regressions of the routing bug class.
- Reusable in-memory `FakeRedis` / `FakeScanService` test helpers.

### CI / Tooling
- Coverage gate ratcheted 66 → 70; Codacy/Codecov coverage upload wired.
- Fixed the integration job (wrong DB env var; un-failable `|| echo`) so the new
  DB gate actually runs and gates.
- Worked around a coverage C-tracer + threads `SystemError` flake via
  `concurrency = thread` in `.coveragerc`.

</details>

## [6.0.1] — 2026-05-31

<details>
<summary>Full entries</summary>

### Added
- **Containerized microservices architecture**: Docker Compose split into domain service files with service-integration support for running the scanner, API, agents, and workers as independent services.
- **Helm chart**: Kubernetes deployment chart (`helm/spiderfoot`) plus expanded per-module documentation.
- **Modular LLM analysis agents**: refactored AI analysis agents with an IaC advisor agent (`spiderfoot/agents/iac_advisor.py`) and structured-output integration.
- **E2E testing framework**: end-to-end test scaffolding, Docker Compose core-services profile, and supporting automation scripts.
- **CI**: Codecov coverage upload on every test run.

### Fixed
- Codebase audit & alignment pass (the audit notes are in the git history): corrected broken internal imports (`spiderfoot.correlations` → `spiderfoot.correlation`, `sflib` scanner import), removed a tautological SQL clause, made non-security `hashlib.md5` calls FIPS-safe, switched async handlers to `asyncio.get_running_loop()`, fixed a case-inverted GTM analytics filter, added a missing HTTP timeout in `sfp_zoomeye`, closed a leaked file handle in `sfp_tool_cmseek`, and removed an unused `pickle` import.
- Documentation alignment: removed stale `sfwebui.py` / port `:5001` references, corrected repository URLs and version strings, and fixed the malformed README header image.

</details>

## [6.0.0] — 2026-02-21

<details>
<summary>Full entries</summary>

### Added (Batches 40–45)
- **Docker Compose modularization** (Batch 40): Split monolithic `docker-compose.yml` into domain-specific include files using the Compose `include` directive for cleaner service management
- **OpenAPI TypeScript SDK** (Batch 41): Automated SDK generation pipeline via `@hey-api/openapi-ts v0.92.4` — produces fetch-based client with full type safety, JWT interceptor, and clean operation names from post-processed OpenAPI spec
- **JSONL streaming export** (Batch 42): Newline-delimited JSON export endpoint (`/api/scans/{id}/export/jsonl`) for large scan results; pipeline-friendly format for downstream tooling
- **SSE live event stream** (Batch 42): Server-Sent Events endpoint (`/events/stream`) for real-time scan event delivery to frontends and integrations
- **Native async I/O engine** (Batch 43): `SpiderFootAsyncPlugin` base class with native `aiohttp` HTTP client and `aiodns` DNS resolver — opt-in async path for scanner modules without affecting sync modules
- **AI structured outputs** (Batch 44): 12 Pydantic models in `spiderfoot/ai/schemas.py` for typed LLM responses; `chat_structured()` method using OpenAI `response_format: json_schema` mode with automatic validation
- **PEP 561 strict typing** (Batch 45): `py.typed` marker for downstream type checking; `mypy` configuration in `setup.cfg`; strict type annotations across DB layer, core models, and network utilities

### Added
- **Go CLI**: Full-featured cross-platform CLI (`spiderfoot-cli`) built with Cobra/Viper — scan management, module listing, STIX/JSON/CSV export, schedule CRUD, health check, config management
- **Command Palette**: Global `Ctrl+K` quick-navigate with fuzzy search over pages and recent scans, ARIA-compliant `combobox` pattern
- **Schedules CRUD page**: Create, edit, enable/disable, delete scan schedules from the frontend with PATCH support
- **STIX export**: Full STIX 2.1 bundle export from scan detail page
- **Emotional design system**: Tooltip component, risk pills, SSE-driven progress bars, scan completion celebrations, toast notifications
- **Comprehensive test coverage**: 282 tests across 27 test files — pages, components, utilities, auth, API client, scan tabs, CommandPalette

### Security
- **SQL injection fix** (P0): Parameterized `IN` clauses in `db_event.py` (`scanElementSourcesDirect`, `scanElementChildrenDirect`)
- **Jinja2 SSTI sandbox**: Replaced `jinja2.Environment` with `SandboxedEnvironment` in report templates
- **SSO tokens → hash fragment**: OAuth2/SAML callbacks redirect to `/#access_token=…` instead of query params
- **XSS in PDF export**: Escaped `scan.name`, `scan.target`, `scanId` in `document.write()`
- **Stored XSS in email notifications**: Escaped HTML in `_send_email` title/message/data interpolation
- **Login URL error sanitization**: Whitelisted SSO error codes via `SSO_ERROR_MAP`; unknown codes get generic message
- **API auth on all routers**: Added `Depends(get_api_key)` to ~170 previously unprotected endpoints
- **WebSocket authentication**: JWT/API-key verification on WS connect (code 4003 on failure)
- **Path parameter validation**: `SafeId` regex applied to 59+ route handlers across scan, workspace, reports, export routers
- **SSRF webhook URL validation**: Blocks private/loopback/link-local IPs and dangerous hostnames
- **Content-Disposition injection**: `safe_filename()` applied to all 16 download headers
- **SSE token leak fix**: Replaced EventSource with fetch+ReadableStream to avoid token in URL
- **Docker hardening**: `no-new-privileges`, `read_only`, `tmpfs` on 13/23 services
- **Content-Security-Policy** and optional **HSTS** headers
- **Error detail leak sweep**: 80+ `detail=str(e)` patterns replaced with generic messages across all routers
- **Hardcoded credentials removed**: MinIO `changeme123` and PostgreSQL `changeme` fallbacks eliminated
- **Export SafeID validation**: Added `validateSafeID` call in CLI export command

### Changed
- **Architecture: microservice-only** (Batches 34–36): Removed monolith entry points (`sf.py`, `sfcli.py`, `sfwebui.py`, `sf_orchestrator.py`) and the entire Python CLI package (`spiderfoot/cli/`, 30 files). SpiderFoot is now strictly: Python API (FastAPI), Node.js Frontend (React), Go CLI (Cobra), PostgreSQL
- **PostgreSQL-only database layer**: Removed all SQLite support — merged dual schema into single PostgreSQL `createSchemaQueries`, removed `createPostgreSQLSchemaQueries`, eliminated all `import sqlite3` statements, changed every `(sqlite3.Error, psycopg2.Error)` catch to `psycopg2.Error`, removed `SQLiteBackend` class from `report_storage.py` (~165 lines), made `build_config_from_env()` raise `EnvironmentError` instead of SQLite fallback
- **Renamed SQLite-named symbols**: `SpiderFootSqliteLogHandler` → `SpiderFootDbLogHandler`, `enable_sqlite` → `enable_db_handler`, `_store_sqlite` → `_store_default`, `_bulk_store_sqlite` → `_bulk_store_default`
- **`db_migrate.py`**: Replaced `SqliteAdapter` with `PostgresAdapter`, removed `SQLITE` from `DbDialect` enum
- **`auth/service.py`**: PostgreSQL-only with `RuntimeError` on missing DSN
- **Dockerfile**: API-only (port 8001), removed monolith/webui entry points
- **Go CLI User-Agent**: Dynamic `SpiderFoot-CLI/<version>` header via `client.Version` propagated from `root.go`
- **Go CLI input validation**: Added `validateSafeID` to schedule update, delete, and trigger commands
- **GrpcDataService import**: Wrapped in `try/except ImportError` for graceful degradation when gRPC stubs not generated
- **Debian packaging**: Removed stale `sf.py`, `sfcli.py`, `sfwebui.py` references from `packaging/debian/install`
- **Version bump to 6.0.0**: VERSION, package.json, CLI root.go/client.go, Layout.tsx, README badge
- **STIX API path corrected**: `/scans/` → `/api/scans/` prefix
- **Health CLI path corrected**: `/api/health` → `/health` (root-mounted router)
- **GeoMapTab**: Migrated 4 individual `useQuery` calls to single `useQueries()` for parallel fetching
- **Scans search pagination**: Search mode now uses server-side `limit`/`offset` pagination instead of fetching 200 results; pagination controls shown in search mode
- **Search/filter reset**: Page resets to 1 when search query or status filter changes
- **Event types type safety**: `unknown[]` → `Array<{ name: string; description?: string }>`
- **Empty catch blocks**: GraphTab and LogTab now log errors instead of silently swallowing
- **`@types/dompurify`** moved from dependencies to devDependencies
- **Node engines field**: Added `"engines": { "node": ">=18" }` to package.json
- **Layout version constant**: Extracted `APP_VERSION` constant, replacing 2 hardcoded `v5.9.2` references
- **Route-level code splitting**: 10 of 12 pages lazy-loaded via `React.lazy()`
- **AbortSignal support**: All 84 API methods accept `signal`; all 38 `queryFn` call sites forward TanStack Query's signal
- **Admin pages → React Query**: SSOSettings, Users, ApiKeys migrated from useState/useEffect to useQuery/useMutation
- **Concurrent token refresh deduplication**: Shared `refreshPromise` prevents race conditions
- **`useDocumentTitle`** on all 13 pages
- **Workspaces.tsx refactor**: Extracted `WorkspaceReportCard` component and `useWorkspaceMutations` hook — reduced from 1003 to 714 lines
- **Workspace scans cache isolation**: Separated `['workspace-scans', workspaceId]` query key from global scans list
- **TypeScript strict compliance**: Zero errors on `tsc --noEmit` — fixed mutation type mismatches, unused imports/parameters across all source and test files
- **Accessibility**: ARIA labels on scan tabs, forms, filters, checkboxes, GeoMap SVG, skip-to-content link

### Removed (Batches 34–36 — Microservice Cleanup)
- **Monolith entry points**: `sf.py`, `sf_orchestrator.py`, `sfcli.py` — all replaced by `sfapi.py` + Go CLI
- **Python CLI package**: Entire `spiderfoot/cli/` directory (30 files, ~3,500 lines) — replaced by Go CLI
- **SQLite support**: All SQLite connection paths, schema definitions, adapters, and `import sqlite3` removed from production code
- **`SQLiteBackend`**: Removed from `report_storage.py` (~165 lines) — PostgreSQL and in-memory backends remain
- **gRPC proto-generated stubs**: `spiderfoot_pb2.py` and `spiderfoot_pb2_grpc.py` removed from repo (regenerate with `scripts/generate_proto.py`)
- **Legacy test files**: `test_spiderfootdb.py`, `test_spiderfootdb_enhanced.py`, `test_spiderfootdb_extended.py`, `test_report_storage.py` (SQLite-dependent)
- **Obsolete test infrastructure**: `test_harness.py`, `benchmark.py` — monolith-era utilities

### Fixed
- **GraphQL subscription DB leak**: Connection created once before polling loop instead of per-iteration
- **Canvas animation memory leak**: Proper `cancelAnimationFrame` cleanup in GraphTab
- **localStorage QuotaExceededError**: `safeStorage.ts` with LRU eviction for report cache
- **Background polling**: `refetchIntervalInBackground: false` as QueryClient default
- **Token refresh → centralized `saveTokens()`**
- **Clipboard unhandled rejections**: `.catch()` on all `navigator.clipboard.writeText()` calls
- **useEffect dependency arrays**: Fixed stale closures in App.tsx
- **Report store thread-safety**: Added `threading.Lock` to in-memory fallback dict
- **Unbounded multi-scan batches**: Capped at 50 IDs per request
- **`__version__.py` VERSION tuple crash**: Pre-release suffix (e.g. `6.0.0-rc.1`) caused `ValueError` in `tuple(map(int, ...))` — now strips suffix before parsing
- **Go CLI Makefile stale version**: Changed from hardcoded `5.9.2` to `$(shell cat ../VERSION)`
- **Go CLI `GetRaw` User-Agent**: Fixed stale `5.9.2` in export request header
- **`sfcli.py` entry point**: Added `main()` function for `console_scripts` compatibility; guarded unconditional debug print behind `-d` flag
- **CI branch references**: Fixed 4 workflows targeting `master` instead of `main` (build-artifacts, wiki-sync, semgrep, codeql-analysis)
- **CodeQL `actions/checkout@v2`**: Updated to `@v4`
- **Build-artifacts packaging gates**: Changed from Python 3.9 (not in matrix) to 3.10 so .deb/.rpm/snap/Homebrew steps actually run
- **Acceptance tests**: Fixed port `5001`→`8001` and endpoint `/ping`→`/health` for v6 API
- **Dockerfile HEALTHCHECK**: Standardized to `/health` endpoint
- **`docker/build.sh`**: Added active-worker build step (5th image); added configurable `REGISTRY` prefix

### Added (CI/CD)
- **Go CLI in CI**: New `go-cli` job in `ci.yml` — `go vet`, `go test -race`, smoke build
- **Go CLI cross-compilation in releases**: 6-platform matrix build in `release.yml` with artifacts attached to GitHub Releases
- **Go vulnerability scanning**: `govulncheck` step in `security-scan.yml` for `cli/go.mod`
- **Full-stack deployment test**: New `deploy-test.yml` workflow — Docker build, API smoke test, Go CLI integration against live API, frontend production build validation, summary gate
- **Semgrep action**: Updated from pinned SHA to tagged `@v1`
- **Python 3.13 classifier**: Added to `setup.py`

### Documentation
- **Dual-CLI strategy**: README now documents both Go CLI and Python REPL CLI with comparison table and recommended use cases
- **Go CLI README**: Fixed `--cron` → `--interval` in schedule examples; added `update` subcommand
- **Pipfile**: Added deprecation notice — canonical deps are `requirements.txt`

</details>

## [5.9.2] — 2026-02-20 — Deep Security & Quality Hardening

<details>
<summary>Full entries</summary>

### Security — SSO & Hardening Polish (Batch 9)
- **SSO callback error sanitization**: Replaced `str(e)` in OAuth2 callback and SAML ACS error redirects with generic "SSO authentication failed" message; full exception logged server-side via `log.exception()`
- **Docker hardening documentation**: Added comprehensive comment block documenting which 13 services are hardened and why each of the 10 remaining services is excluded (writable filesystem requirements)

### Improved — Frontend Performance (Batch 9)
- **Route-level code splitting expanded**: Moved ScanDetail, NewScan, and Settings from eager imports to `React.lazy()` with `<Suspense>` boundaries — now 10 of 12 pages are lazy-loaded for smaller initial bundle

### Added — Test Coverage Expansion (Batch 9)
- **99 additional tests** across 3 new test files:
  - `auth.test.ts` (36): Zustand auth store — saveTokens, clearTokens, setTokensFromUrl, hasPermission (all roles), login/LDAP errors, token refresh, user fetch
  - `api.test.ts` (45): API utilities — formatEpoch/formatDuration edge cases, statusColor/statusBadgeClass all variants, getErrorMessage for all error shapes
  - `Layout.test.tsx` (18): Layout component — nav items, dropdowns, admin visibility, user menu, sign out, about modal, mobile header, theme toggle
- **Total: 230 tests across 11 files, all passing**

### Security — Final Hardening Pass (Batch 8)
- **Auth route info leak closure**: Sanitized `detail=str(e)` in token refresh (catch-all `Exception`) and LDAP login (`ImportError` could expose filesystem paths); generic messages returned, full details logged server-side
- **Gateway error sanitization**: Removed internal exception message from `GatewayError` in api_gateway.py; prevents service internals from reaching clients
- **Docker hardening expansion**: Added `no-new-privileges`, `read_only`, and `tmpfs` to 10 additional services (redis, frontend/nginx, qdrant, vector, tika, agents, celery-beat, flower, litellm, pg-backup) — now 13/23 services hardened

### Improved — Code Quality (Batch 8)
- **Workspaces.tsx deduplication**: Replaced 115-line inline `renderSimpleMd` with shared `MarkdownRenderer` component; removed unused `sanitizeHTML` and `inlineFormat` imports

### Added — Testing & CI (Batch 8)
- **92 component/page tests**: UI components (47 tests: StatusBadge, Toast, Tabs, ConfirmDialog, ModalShell, Expandable, EmptyState, PageHeader, ProgressBar), ErrorBoundary (8 tests), MarkdownRenderer component (16 tests), Login page (21 tests with mocked auth/API)
- **Frontend CI job**: Added to `.github/workflows/ci.yml` — Node 20, TypeScript type-check, ESLint, Vitest (131 tests), coverage reporting. Integration tests now gate on both backend and frontend

### Security — P1 Auth Gaps Closed (Batch 7)
- **WebSocket authentication**: Added `_verify_ws_token()` that validates `?token=<jwt_or_api_key>` query parameters; unauthenticated connections are rejected with code 4003 before `websocket_manager.connect()` (BaseHTTPMiddleware does not intercept WS)
- **Scan progress endpoint auth**: Added `Depends(optional_auth)` to all 6 scan_progress REST/SSE endpoints; sanitized 5 error messages that leaked scan IDs
- **Auth token localStorage safety**: Wrapped `saveTokens`/`clearTokens` and the refresh interceptor in try/catch to prevent QuotaExceededError from breaking auth flows

### Improved — Frontend Architecture (Batch 7)
- **AbortSignal for request cancellation**: Added optional `signal?: AbortSignal` to all 84 API methods in api.ts; updated all 38 `queryFn` call sites across 17 files to forward TanStack Query's signal — enables automatic cancellation on component unmount
- **Admin pages → React Query**: Migrated SSOSettings.tsx (1 query + 3 mutations), Users.tsx (1 query + 4 mutations), ApiKeys.tsx (1 query + 3 mutations) from manual useState + useEffect to useQuery/useMutation with signal support
- **Shared MarkdownRenderer**: Extracted 110-line `renderMarkdownToHTML()` and `inlineFormat()` into a shared component; replaced duplicate code in ReportTab.tsx and Workspaces.tsx
- **Settings.tsx DOM leak**: Replaced `document.createElement('input')` with a ref-based hidden `<input>` in JSX; added proper append/remove for the download anchor

### Added — Test Infrastructure (Batch 7)
- **Vitest frontend test foundation**: Added vitest + @testing-library/react + jsdom; 39 tests across 4 suites: sanitize (7 XSS tests), MarkdownRenderer (14 render tests), safeStorage (4 quota tests), API helpers (14 utility tests)

### Security — Defense-in-Depth (Batch 6)
- **Error detail leak sweep (25 more instances)**: Sanitized 5 GraphQL resolver `message=str(e)`, 13 health endpoint `str(e)` (leaking DSNs/URLs), and 7 scan bulk-op / reports / engines `str(e)` with generic messages; all server-side logging preserved
- **Path parameter validation**: Added `SafeId` (`^[a-zA-Z0-9_\\-]{1,64}$`) and `SafeName` type aliases to dependencies.py; applied to 59 route handlers across scan.py (38), workspace.py (17), and reports.py (4) — FastAPI returns 422 for non-matching input
- **Content-Security-Policy header**: Added `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'` to `SecurityHeaders.DEFAULT_HEADERS`
- **HSTS opt-in**: Added `get_headers()` classmethod that includes `Strict-Transport-Security: max-age=63072000; includeSubDomains` when `SF_HSTS_ENABLED` env var is set
- **Docker container hardening**: Added `no-new-privileges:true`, `read_only: true`, and tmpfs mounts to api, celery-worker, and celery-worker-active containers

### Fixed — Frontend Reliability (Batch 6)
- **localStorage QuotaExceededError**: Added `safeStorage.ts` with `safeSetItem()` — truncates values to 100 KB, catches quota errors with LRU eviction of report cache keys; applied to 6 report-caching writes in Workspaces.tsx and ReportTab.tsx

### Security — P1 Critical & High (Batch 5)
- **Path traversal in MinIO / Qdrant storage**: Added `_validate_safe_name()` in minio_manager.py (rejects `..`, `/`, `\`, non-alphanumeric-dot-hyphen); validated bucket names (must start with `sf-`, S3-compliant) and collection/name params in the storage router
- **SQL identifier injection in db_utils.py**: Added `_quote_ident()` helper that double-quotes SQL identifiers and rejects embedded quotes; applied to all `DROP TABLE` statements and parameterized the `information_schema.columns` WHERE clause
- **55 error detail leaks sanitized**: Replaced all `detail=str(e)` and `detail=f"...{e}"` patterns across 14 router files (data, rbac, rbac_enhanced, schedules, storage, tenants, workspace, visualization, scan, rag_correlation, keys, engines, export, correlations) with static generic messages; added server-side `log.warning`/`log.exception`

### Fixed — Reliability & Safety (Batch 5)
- **`_report_store` thread-safety**: Added `threading.Lock` to the in-memory fallback report dict in reports.py; all reads, writes, deletes, and clears wrapped in `with _report_lock:`
- **Unbounded multi-scan batch endpoints**: Added `MAX_MULTI_SCAN_IDS = 50` cap to `export-multi`, `viz-multi`, and `rerun-multi`; returns 400 when exceeded
- **Config untyped dict bodies**: Replaced 6 raw `dict = Body(...)` params with Pydantic models: `ApiKeyCreateRequest` (name/scopes/expires with bounds), `CredentialCreateRequest`, `ConfigImportRequest`, plus `extra="allow"` models for freeform option endpoints

### Improved — Accessibility (Batch 5)
- **About modal → ModalShell**: Replaced ad-hoc About dialog in Layout.tsx with the existing `ModalShell` component, gaining `role="dialog"`, `aria-modal`, `aria-labelledby`, focus trap, and Escape key handling; removed unused X icon import

### Security — P1 Critical & High (Batch 4)
- **XSS in PDF export**: `scan.name`, `scan.target` and `scanId` were interpolated raw into `document.write()` in ReportTab PDF export; added `escapeHTML()` helper and wrapped all dynamic values
- **Concurrent token refresh race**: Multiple 401s triggered independent `/api/auth/refresh` calls, invalidating single-use rotation tokens and logging users out; added shared `refreshPromise` deduplication
- **Route-level RBAC**: Added `RequirePermission` component; `/users` requires `user:read`, `/sso-settings` and `/api-keys` require `system:admin`; falls through when auth is disabled (dev mode)
- **Hardcoded credentials removed**: Removed `changeme123` MinIO fallbacks from 5 Python files; removed `changeme` PostgreSQL DSN from maintenance.py; MinIOConfig now logs CRITICAL on insecure defaults; stripped credential hints from Layout.tsx service links
- **SSRF webhook URL validation**: Added `_validate_webhook_url()` — requires http(s) scheme, blocks private/loopback/link-local/reserved IPs and known dangerous hostnames; applied to all webhook Pydantic models

### Fixed — Reliability (Batch 4)
- **GraphQL subscription DB leak**: `scan_progress` and `scan_events_live` called `_get_db()` inside polling loops, leaking ~30 connections/min per subscriber; DB handle now created once before the loop and closed in `finally`
- **scan-profiles missing auth**: `list_scan_profiles()` and `get_scan_profile()` were the only unprotected endpoints on the scan router; added `api_key_dep`
- **Error detail leaks**: Replaced 4 `detail=str(e)` / `detail=f"...{e}"` patterns in scan.py and export.py with generic messages; added `exc_info=True` server-side logging
- **Clipboard unhandled rejections**: Added `.catch()` to `navigator.clipboard.writeText()` in CopyButton, Scans Copy ID, and ApiKeys Copy Key
- **Background polling waste**: Set `refetchIntervalInBackground: false` as QueryClient default — polling pauses when tab is hidden
- **Token refresh bypasses saveTokens**: `refreshAccessToken()` now uses centralized `saveTokens()` instead of raw `localStorage.setItem`

### Security — P0 Critical (Batch 3)
- **SQL injection in db_event.py**: Replaced string-interpolated `IN` clauses in `scanElementSourcesDirect` and `scanElementChildrenDirect` with parameterized placeholders; added early-return on empty input
- **Jinja2 SSTI sandbox**: Replaced `jinja2.Environment` with `jinja2.sandbox.SandboxedEnvironment` in report_templates.py; replaced dangerous `str.format()` fallback with `string.Template.safe_substitute()`
- **SSO tokens moved from URL to hash fragment**: OAuth2 callback and SAML ACS now redirect to `/#access_token=…` instead of `/?access_token=…`; frontend reads from `window.location.hash` — tokens no longer appear in server logs or Referer headers

### Security — P1 High (Batch 3)
- **API auth on 20 unprotected routers**: Added `Depends(get_api_key)` to all remaining unprotected router groups (~170 endpoints); only health, SSO, auth, and WebSocket routers remain intentionally public
- **Stored XSS in email notifications**: Wrapped title, message, and data key/value interpolations in `_send_email` with `html.escape()` to prevent stored XSS via crafted scan names or event data
- **Content-Disposition header injection**: Added `safe_filename()` utility to sanitise download filenames (strips CR/LF, quotes, backslashes, path separators, non-ASCII); applied across all 16 Content-Disposition headers in export, scan, visualization, workspace, and reports routers

### Performance (Batch 3)
- **useEffect dependency arrays**: Fixed missing deps in App.tsx (`setTokensFromUrl`, `fetchAuthStatus`, `fetchCurrentUser`) to prevent stale closures
- **Canvas animation memory leak**: GraphTab now stores `requestAnimationFrame` ID and calls `cancelAnimationFrame` in cleanup; uses stable `nodes.length`/`edges.length` deps
- **SearchInput debounce**: Added `useDebounce<T>` hook; SearchInput accepts optional `debounceMs` prop; enabled on LogTab and BrowseTab to reduce re-renders during typing
- **React.memo on scan tabs**: Wrapped all 8 scan tab components (`SummaryTab`, `SettingsTab`, `LogTab`, `BrowseTab`, `CorrelationsTab`, `ReportTab`, `GeoMapTab`, `GraphTab`) with `React.memo` to skip unnecessary re-renders

### Security — P0 Critical (Batch 2)
- **API auth on 5 unprotected router groups**: Added `Depends(get_api_key)` to ASM, Marketplace, RBAC Enhanced, Data Retention, and Distributed Scan routers — 60+ endpoints were previously accessible without authentication
- **React ErrorBoundary**: Added top-level `ErrorBoundary` component wrapping `<App />`; catches render crashes and shows a recoverable fallback UI instead of a white screen
- **Unsafe JSON.parse in ApiKeys.tsx**: Wrapped `JSON.parse(k.allowed_modules)` in render path with try/catch to prevent runtime crash on malformed data
- **Dead file upload UI removed**: Removed non-functional drag-and-drop file upload from NewScan page (files were never sent to the API, misleading users)

### Security — P1 High
- **Shell injection in sfp_tool_gobuster**: Replaced `shell=True` with `subprocess.run(cmd_list)` (no shell) and `shutil.which()` for path resolution; also fixed calls to non-existent `self.sf.execute()` method
- **Mutation error feedback**: Added `onError` handlers to 14 React Query mutations that silently swallowed failures (ScanDetail, Scans, Modules, Workspaces, CorrelationsTab, ReportTab, BrowseTab)
- **GraphQL error logging**: Added `exc_info=True` to all 20 `_log.error()` calls in resolvers.py for proper stack traces in logs

### Accessibility
- **ModalShell a11y overhaul**: Added `role="dialog"`, `aria-modal="true"`, `aria-labelledby`, Escape key handler, focus trap (Tab/Shift+Tab cycle), auto-focus on mount, `aria-label` on close button
- **Deduplicated ModalShell**: Removed duplicate definition from SSOSettings.tsx; now uses shared component from `components/ui`

### Fixed — Bugs
- **Ethereum address detection**: Fixed `detectTargetType()` in Workspaces.tsx — Ethereum addresses (`0x...`) were incorrectly labeled as `BITCOIN_ADDRESS`; added proper `ETHEREUM_ADDRESS` type
- **Resource management**: Wrapped 3 `urllib.request.urlopen()` calls in `notifications.py` with context managers to properly close HTTP responses

### Security — P0 Critical (Batch 1)
- **JWT hardening**: Replaced hand-rolled HMAC-SHA256 JWT with PyJWT library; auto-detects insecure default secrets (`changeme`, `secret`, etc.) and generates cryptographic random secret at startup; logs CRITICAL warning for insecure configurations
- **Auth bypass lockdown**: API key dev-mode bypass now requires explicit `SF_AUTH_DISABLED=true` environment variable (previously any misconfiguration could skip auth)
- **CORS lockdown**: Default allowed origins changed from `*` to `http://localhost:3000,https://localhost`; logs WARNING when wildcard CORS is active
- **XSS prevention**: Wrapped all 7 `dangerouslySetInnerHTML` usages in `ScanDetail.tsx` and `Workspaces.tsx` with DOMPurify sanitization (strict tag/attribute allow-list)
- Removed `python-jose` dependency in favor of sole `pyjwt` JWT library

### Refactored — Frontend Architecture
- **ScanDetail.tsx split**: Decomposed 1,979-line monolith into 10 focused tab components (`SummaryTab`, `BrowseTab`, `CorrelationsTab`, `GraphTab`, `GeoMapTab`, `ReportTab`, `SettingsTab`, `LogTab`, `MiniStat`, `ExportDropdown`) + shared `geo.ts` utility; page shell reduced to ~130 lines
- **ESLint flat config**: Added `eslint.config.js` (ESLint v9) with `typescript-eslint`, `react-hooks` plugin, and `@typescript-eslint/no-explicit-any` warning rule
- **Eliminated all 18 explicit `any` types**: Created shared `getErrorMessage()` utility using `axios.isAxiosError()` for type-safe error extraction; replaced 15 `catch(err: any)` patterns, fixed 1 `onError: (err: any)`, fixed 2 untyped `.map()` callbacks
- Fixed ESLint errors: unnecessary escape characters, ternary-as-statement expressions

### Reliability — Module Stop Guards
- Added `self.checkForStop()` guards to 35 critical module loops (15 critical ≥40 body lines, 20 high-priority 24-39 body lines) enabling graceful scan cancellation
- Modules patched: `sfp_leakcheck`, `sfp_tool_tlsx`, `sfp_tool_sslyze`, `sfp_tool_testsslsh`, `sfp_keybase`, `sfp_leakix`, `sfp_greynoise`, `sfp_arbitrum`, `sfp_grep_app`, `sfp_tool_dnsx`, `sfp_builtwith`, `sfp_names`, `sfp_certspotter`, `sfp_dehashed`, `sfp_mnemonic`, `sfp_circllu`, `sfp_tool_onesixtyone`, `sfp_tool_gitleaks`, `sfp_alienvault`, `sfp_aparat`, `sfp_tool_linkfinder`, `sfp_tool_sslscan`, `sfp_apileak`, `sfp_tool_gospider`, `sfp_company`, `sfp_discord`, `sfp_wechat`, `sfp_douyin`, `sfp_rocketreach`, `sfp_xiaohongshu`, `sfp_emailcrawlr`, `sfp_tool_nikto`, `sfp_tool_dalfox`, `sfp_apple_itunes`, `sfp_hackertarget`

### Cleanup — Dead Code Removal
- Removed dead `import urllib.error` and `import urllib.request` from 30 modules (only `urllib.parse` was used)
- Fixed `sfp_zoomeye` latent `NameError` bug: was catching `urllib.error.HTTPError/URLError` without importing `urllib` — dead except blocks removed since module uses `self.fetch_url()`
- Removed 3,445 lines of dead test code: 120 never-implemented integration test stubs (`@unittest.skip("todo")` with dummy data), 4 broken unit test stubs (had `selfdepth=0` instead of `self, depth=0`)
- Fixed unconditional `skipIf(True)` in `test_sfcli_enhanced.py` → proper `os.name == 'nt'` platform guard

### Dependencies
- Removed unused `werkzeug` from requirements (never imported)
- Moved `openai` to optional comment (LLM client uses raw HTTP, never imports the package)
- Added note that `weasyprint` is optional (PDF export only)

### Fixed — Frontend Visualization Bugs
- **Modules page**: Enabled/Disabled stat cards now compute counts client-side from per-module status map; previously relied on server aggregate fields that could lag after toggling a module
- **GeoMap tab**: Fixed latitude projection using correct simplemaps SVG bounds (83.65°N – 56°S) instead of ±90° pole-to-pole; southern-hemisphere markers were shifted up to 141 px northward

### Changed
- Version bump to 5.9.2 across all files (VERSION, package.json, Layout.tsx, README badge, Homebrew formula, ARCHITECTURE.md, overview.md, sfp_aprsfi User-Agent, test fixtures)

</details>

## [5.9.1] — 2026-02-17 — Docker Compose Profile Consolidation

<details>
<summary>Full entries</summary>

### Removed — Defunct Data Sources
- Deleted 8 modules for offline/shutdown services: `sfp_crobat_api` (sonar.omnisint.io shut down 2022), `sfp_crxcavator` (CRXcavator shut down 2023), `sfp_dnsgrep` (bufferover.run shut down), `sfp_fsecure_riddler` (riddler.io discontinued 2021), `sfp_phishstats` (phishstats.info offline), `sfp_psbdmp` (psbdmp.cc offline), `sfp_punkspider` (punkspider.org shut down), `sfp_robtex` (free API deprecated)
- Deleted corresponding unit and integration tests (16 test files)

### Fixed — Module API Migrations
- **sfp_flickr**: Replaced broken `retrieveApiKey()` (scraped `YUI_config.flickr.api.site_key`) with user-provided API key; changed model from `FREE_NOAUTH_UNLIMITED` to `FREE_AUTH_UNLIMITED`
- **sfp_keybase**: Added null-safety checks and maintenance-mode note (Zoom acquisition 2020); removed unused imports
- **sfp_virustotal**: Full v2 → v3 API migration (endpoints, auth header `x-apikey`, relationships API, response parsing)
- **sfp_greynoise**: Full v2 → v3 API migration (IP lookup, GNQL queries, `cve` → `cves` field, response normalization)
- **sfp_nameapi**: Fixed HTTP → HTTPS for API endpoint
- **sfp_subdomainradar**: Fixed 3 critical API structure mismatches (auth header, response parsing, endpoint paths)

### Changed — Docker Compose Profiles
- Consolidated `docker-compose.yml` and `docker-compose-simple.yml` into a **single compose file** using Docker Compose profiles
- 5 core services (postgres, redis, api, celery-worker, frontend) always start without any profile
- 7 opt-in profiles: `scan`, `proxy`, `storage`, `monitor`, `ai`, `scheduler`, `sso`
- `full` meta-profile activates all profiles except `sso`
- Core services use `${VAR:-fallback}` env var patterns for graceful degradation without optional services (embedding/reranker default to `mock`, qdrant to `memory`, minio/tika/OTEL to empty)

### Removed
- Deleted `docker-compose-simple.yml` (replaced by core-only profile of unified compose file)
- Deleted `docker/env.simple.example` (replaced by `.env.example` profile sections)

### Changed — Documentation
- Updated README.md with profile-based Quick Start, Deployment Modes, and Services tables
- Updated `docker_deployment.md`, `quickstart.md`, `getting_started.md`, `user_guide.md`, `installation.md`, `active-scan-worker.md` with profile commands
- Restructured `.env.example` with profile-organized sections (core active, profile vars commented)

</details>

## [5.9.0] — 2026-02-16 — Platform Hardening, Scan Profiles & Light Theme

<details>
<summary>Full entries</summary>

### Added — PostgreSQL Report Storage
- **`PostgreSQLBackend`** for report storage — replaces SQLite in microservices deployments
- Auto-detection of `SF_POSTGRES_DSN` from environment — zero-config upgrade
- psycopg2-based backend with `ON CONFLICT` upsert, thread-local connections, same API as `SQLiteBackend`
- `StoreConfig` auto-selects PostgreSQL when DSN is available, falls back to SQLite otherwise
- `StorageBackend` enum expanded with `POSTGRESQL` variant
- Health dashboard now reports `"backend": "postgresql"` when running in Docker

### Added — Celery Task Queue for Scans
- **`spiderfoot.tasks.scan`** — Celery-based scan execution replacing `BackgroundTasks`/`mp.Process`
- `run_scan` task with 24h hard / 23h soft time limits, `acks_late=True`, deduplication guard
- Crash recovery via dedup guard (checks terminal states, stale `RUNNING` with progress age)
- Scan progress stored in Redis hashes (`sf:scan:progress:{scan_id}`) and published via pub/sub
- `abort_scan`, `run_batch_scans`, `update_scan_progress` supporting tasks
- **`celery_app.py`** — central Celery configuration with 6 task queues (`default`, `scan`, `report`, `export`, `agents`, `monitor`), auto-routing, JSON+msgpack serialization, beat schedule (hourly cleanup, 5-min health checks)

### Added — Scan Profiles System
- **`ScanProfile`** dataclass with module selection by flags, use cases, categories, explicit include/exclude
- **`ProfileManager`** singleton with 10 built-in profiles: `quick-recon`, `full-footprint`, `passive-only`, `vuln-assessment`, `social-media`, `dark-web`, `infrastructure`, `api-powered`, `minimal`, `tools-only`
- `ProfileCategory` enum (reconnaissance, vulnerability, social, infrastructure, dark_web, custom)
- JSON import/export, directory loading, auto-exclude deprecated modules
- API endpoints: `GET /scan-profiles`, `GET /scan-profiles/{name}`
- Frontend profile picker in New Scan page with category badges and module counts

### Added — Light Theme & Theme-Aware UI
- Full `[data-theme="light"]` CSS with reversed semantic color scale
- Theme-aware badge classes: `badge-critical`, `badge-high`, `badge-medium`, `badge-low`, `badge-info`, `badge-success`
- Status dot, risk pill, health badge, and correlation card classes with proper light-background contrast
- `StatusBadge` and `RiskPills` components with dual-theme CSS class system
- Three-way theme toggle (Light / Dark / System) in sidebar

### Added — Frontend Enhancements
- **New Scan page**: 4-tab module selection (By Use Case, By Profile, By Required Data, By Module), target type auto-detection (domain/IP/email/phone/ASN/BTC/ETH/username/name), document upload with drag-and-drop
- **Workspaces page**: multi-target workspace grouping with 6 tabs (overview, targets, scans, correlations, geomap, report)
- **Correlations tab**: first-class tab in scan detail and workspace views, on-demand correlation runs, risk breakdown summary
- **Dashboard**: health panel with `healthApi.dashboard`, stat cards from search/facets API, 15s auto-refresh
- **Scans page**: server-side search with facets, bulk stop/delete operations
- Services dropdown in sidebar: AI Agents, Grafana, Jaeger, Prometheus, Traefik, MinIO, Flower

### Changed — Tool Module Modernization
- 9 tool modules migrated to `SpiderFootModernPlugin` base class: `sfp_tool_whatweb`, `sfp_tool_trufflehog`, `sfp_tool_testsslsh`, `sfp_tool_snallygaster`, `sfp_tool_retirejs`, `sfp_tool_onesixtyone`, `sfp_tool_nbtscan`, `sfp_tool_dnstwist`, `sfp_tool_cmseek`
- All tool modules now have `from __future__ import annotations`, typed return annotations, and `toolDetails` in `meta` dict
- `setup()` signatures standardized with `super().setup(sfc, userOpts or {})`

### Changed — Vector.dev Telemetry Pipeline
- API health endpoint on port 8687 for container healthcheck
- Loki sink fixes for 400-error prevention
- Traefik access log source added
- Jaeger datasource added to Grafana provisioning
- Vector container healthcheck in docker-compose

### Changed — Infrastructure & Docker
- Docker CI workflow (`.github/workflows/docker.yml`) with two-stage build (base + 4-service matrix), GHCR push, semver tagging from `VERSION` file
- MinIO now creates 7 buckets (`sf-logs`, `sf-reports`, `sf-pg-backups`, `sf-qdrant-snapshots`, `sf-data`, `sf-loki-data`, `sf-loki-ruler`)
- `Dockerfile.active-worker` for active scan tools (external binaries)
- Flower monitoring dashboard for Celery added to compose

### Changed — Documentation
- `modules.md`: corrected to 36 external tool integrations, removed duplicate `sfp_tool_wappalyzer` table entry
- `docker_deployment.md`: corrected bucket list to 7 (was 5), fixed `sf-qdrant` → `sf-qdrant-snapshots` name
- `README.md`: version badge updated to 5.9.0

### Fixed — Bug Fixes
- **Scan restart loop**: scans no longer restart endlessly when Celery workers reconnect
- **Scan profiles API resolution**: profile-based module resolution now works correctly
- **Light theme contrast**: badges, status dots, risk pills, correlation cards now readable on white backgrounds
- **Health tab cleanup**: removed 6 broken health checks, kept 9 meaningful subsystem probes
- **Loki `expand-env` flag**: added `-config.expand-env=true` to Loki command for envvar interpolation
- **Report storage backend indicator**: health dashboard now correctly shows `postgresql` instead of `sqlite`
- **Orphaned `fetchUrl` method** removed from `spiderfoot/__init__.py` (module-level function with `self` parameter)
- **`__version__.py` fallback** corrected from nonsensical `5.245.0` to `5.9.0`
- **`PostgreSQLBackend` missing from `__all__`** in `spiderfoot/reporting/__init__.py`

</details>

## [5.3.3] — Infrastructure Integration: Nemesis-Compatible Architecture

<details>
<summary>Full entries</summary>

### Added — Monitoring Stack (Phase 1)
- **Grafana 11.4.0** dashboard service with auto-provisioned SpiderFoot Overview (12 panels)
- **Loki 3.3.2** log aggregation with MinIO S3 backend, TSDB indexing, 30-day retention
- **Prometheus 2.54.1** metrics collection with 10 scrape targets (api, scanner, agents, enrichment, vector, qdrant, minio, jaeger, litellm, self)
- Pre-built Grafana datasources: Loki, Prometheus, PostgreSQL
- Activated Vector.dev → Loki log sink with service/job/level labels
- Activated Vector.dev → Prometheus exporter on :9598 with `spiderfoot` namespace

### Added — Distributed Tracing (Phase 2)
- **Jaeger 2.4.0** all-in-one tracing service
- Vector.dev OTLP source (gRPC :4317, HTTP :4318) for trace ingestion
- Vector.dev → Jaeger OTLP sink for trace forwarding
- `spiderfoot/observability/tracing.py` — OpenTelemetry instrumentation with `get_tracer()`, `trace_span()` context manager, graceful no-op fallback

### Added — LLM Gateway (Phase 3)
- **LiteLLM v1.74.0** unified LLM proxy with OpenAI-compatible API
- Multi-provider support: OpenAI (gpt-4o, gpt-4o-mini, gpt-3.5-turbo), Anthropic (claude-sonnet, claude-haiku), Ollama (llama3, mistral, codellama)
- Embedding models: text-embedding-3-small, text-embedding-3-large
- Redis-backed response caching (db:2), Prometheus callbacks for cost tracking
- Router aliases: default→gpt-4o-mini, fast→gpt-3.5-turbo, smart→gpt-4o, local→ollama/llama3
- API service now routes LLM calls through `SF_LLM_API_BASE=http://litellm:4000`

### Added — AI Agents Service (Phase 4)
- `spiderfoot/agents/` package with 6 analysis agents:
  - **FindingValidator** — validates MALICIOUS_*/VULNERABILITY_*/LEAKED_* findings, produces verdict/confidence/remediation
  - **CredentialAnalyzer** — assesses LEAKED_CREDENTIALS/API_KEY_* exposure risk
  - **TextSummarizer** — summarizes RAW_*/TARGET_WEB_CONTENT/PASTE_* content with entity/sentiment extraction
  - **ReportGenerator** — generates executive summaries on SCAN_COMPLETE with threat assessment
  - **DocumentAnalyzer** — analyzes DOCUMENT_UPLOAD/USER_DOCUMENT for entities/IOCs, supports large document chunking
  - **ThreatIntelAnalyzer** — maps MALICIOUS_*/CVE_*/DARKNET_* to MITRE ATT&CK techniques
- `BaseAgent` ABC with concurrency semaphore, timeout handling, LLM calling (aiohttp → LiteLLM), Prometheus metrics (processed_total, errors_total, avg_processing_time_ms)
- FastAPI agents service (:8100) with /agents/process, /agents/analyze, /agents/report, /agents/status, /metrics, /health endpoints
- Redis pub/sub event listener for automatic agent dispatch with wildcard pattern matching

### Added — Document Enrichment Pipeline (Phase 5)
- `spiderfoot/enrichment/` package:
  - **DocumentConverter** — PDF (pypdf), DOCX (python-docx), XLSX (openpyxl), HTML, RTF (striprtf), text; optional Tika fallback
  - **EntityExtractor** — pre-compiled regex for IPv4/IPv6, emails, URLs, domains, MD5/SHA1/SHA256, phone numbers, CVEs, Bitcoin/Ethereum, AWS keys, credit cards; smart dedup and private IP filtering
  - **EnrichmentPipeline** — orchestrates convert → extract → store (MinIO sf-enrichment bucket) with SHA256-based document IDs
- FastAPI enrichment service (:8200) with /enrichment/upload (100MB limit), /enrichment/process-text, /enrichment/batch, /enrichment/results/{id}, /metrics, /health

### Added — User-Defined Input Service (Phase 6)
- `spiderfoot/user_input/` package:
  - POST /input/document — upload → enrichment → agent analysis chain
  - POST /input/iocs — IOC list submission with deduplication
  - POST /input/report — structured report → entity extraction → agent analysis → MinIO
  - POST /input/context — scope/exclusions/known_assets/threat_model per scan
  - POST /input/targets — batch target list for multi-scan
- Automatic forwarding to enrichment and agents services via HTTP
- Submission tracking with GET /input/submissions and /input/submissions/{id}

### Changed — Infrastructure
- Docker Compose expanded from 10 → 17 containers
- MinIO init now creates 8 buckets (added sf-loki-data, sf-loki-ruler, sf-enrichment)
- Nginx config expanded with upstream blocks and location routing for Grafana (with WebSocket), Prometheus, Jaeger, LiteLLM, agents, enrichment, user-input
- `docker/env.example` expanded with monitoring, tracing, LLM, and resource limit variables
- `config/vector.toml` — Loki sink activated, Prometheus exporter activated, OTLP trace source + Jaeger sink added
- New `infra/` directory with configs: `loki/local-config.yaml`, `grafana/provisioning/`, `grafana/dashboards/`, `prometheus/prometheus.yml`, `litellm/config.yaml`
- Docker networks: sf-frontend (bridge), sf-backend (internal) — all new services on sf-backend
- New volumes: grafana-data, prometheus-data

### Changed — Documentation
- README.md: updated Mermaid architecture diagram (17 containers), version badge (5.3.3), services table, Quick Start URLs, project structure; added Monitoring, AI Agents, Document Enrichment, User-Defined Input, LLM Gateway sections
- ARCHITECTURE.md: updated topology diagram, service table, package listing; added AI Agents, Enrichment, User Input, LLM Gateway, Observability Stack sections
- `docker/env.example`: comprehensive example with all new service configuration

</details>

[Unreleased]: https://github.com/Braedach/spiderfoot/compare/v6.3.1-bd.1-rc.1...main
[6.3.1-rc.1]: https://github.com/Braedach/spiderfoot/releases/tag/v6.3.1-bd.1-rc.1
[6.3.0]: https://github.com/Braedach/spiderfoot/releases/tag/v6.3.0-bd.1
[6.2.1]: https://github.com/Braedach/spiderfoot/tree/v6.2.1-bd.2
[6.2.0]: https://github.com/Braedach/spiderfoot/tree/v6.2.0-bd.1
