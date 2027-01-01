# Upgrading SpiderFoot

This guide explains how to adopt a new SpiderFoot release and what to expect.
For the full list of changes see [`CHANGELOG.md`](CHANGELOG.md).

---

## Version and tags

| Version | Tag | |
|---|---|---|
| 6.2.0 | `v6.2.0-bd.1` | the first public release |
| 6.2.1 | `v6.2.1-bd.2` | the release before 6.3.0 |
| **6.3.0** | `v6.3.0-bd.1` | **the newest release**, also `:latest` |
| 6.3.1 | `v6.3.1-bd.1-rc.1` | release candidate, for testing |

The [Releases page](https://github.com/Braedach/spiderfoot/releases) keeps only the newest releases and candidates;
the git tags of older ones remain.

A tag that ends in `-rc.N` is a release candidate: a test build, published as a *pre-release*. Only a release moves `:latest`.
6.3.0 was first called `v6.2.1-bd.3`, so its earlier candidates are `v6.2.1-bd.3-rc.2` to `-rc.5`.

## Upgrading to 6.3.1 (`v6.3.1-bd.1` candidates, from 6.3.0)

6.3.1 is a release candidate (`v6.3.1-bd.1-rc.1`), not a release yet. Back up the database, then change `SPIDERFOOT_TAG`
and redeploy; no new stack file is needed from 6.3.0.

- **Removed:** the Quad9 module (`sfp_quad9`). Nothing to do: no key or setting belongs to it.
- **Firewall:** if you limit outbound TCP 853, allow `94.140.14.140`, `94.140.14.141`, `1.1.1.1` and `1.0.0.1`.
  CleanBrowsing and Comodo now confirm a block with AdGuard, and Cloudflare as backup, instead of at Quad9
  (`9.9.9.10` and `149.112.112.10`).
- A DNS server you saved in Settings is not changed, a Quad9 one included.
- **Removed:** `sfp_ipapico`; use `sfp_ipapico_modern` (the same service).
- **Removed:** `sfp_skymem`. A saved scan setup that names it logs "Failed to load module" and goes on. E-mail addresses
  still come from the other modules, for example `sfp_emailformat` and `sfp_hunter`.
- **Disabled by default:** `sfp_openbugbounty`. Enable it on the Modules page if you may use the service.
- **Dalfox findings are now "Vulnerability - High"** (`VULNERABILITY_HIGH`), not "CVE High". Add it to your own filters on
  `VULNERABILITY_CVE_HIGH`.

## Upgrading to 6.3.0 (`v6.3.0-bd.1` and its candidates)

**Docker hosts, `stack-docker.yml` 2.14.0.** Take the new file and redeploy.

- The default sf-dns network is now `172.30.253.0/24`, sf-dns at `172.30.253.53`. If `SF_DNS_SUBNET` and
  `SF_DNS_ADDRESS` are already set, nothing changes. If you relied on the old default, run `docker compose down` first
  so the network is made again.
- To reach an Ollama in another stack, set `SF_LLM_NETWORK=<its network>` and `SF_LLM_NETWORK_EXTERNAL=true`. If you
  edited the file by hand for this, the new settings replace the edit.

This covers the way from `v6.2.1-bd.2` and from any `v6.2.1-bd.3` candidate. What applies only to some is marked.

### The DNS server

The default of **Settings > System > Network & Proxy > DNS Server** is now `94.140.14.140#unfiltered.adguard-dns.com`
(AdGuard's unfiltered resolver). `v6.3.0-bd.1-rc.2` used `9.9.9.10` (Quad9), and `v6.2.1-bd.2` showed `1.1.1.1`.

- **You saved a DNS server:** it is kept, `9.9.9.10` and `1.1.1.1` included. To move to the new default, enter
  `94.140.14.140#unfiltered.adguard-dns.com`.
- **You saved `94.140.14.140` alone:** it keeps working. Add `#unfiltered.adguard-dns.com` to have the certificate checked
  against that name too.
- **You never changed it, or saved it empty:** never changed means the new default applies from the update. Saved empty
  stays empty: your network's own DNS.
- Allow outbound TCP 853 to `94.140.14.140` if your firewall limits it, or scans stop at their start check. To use your
  network's DNS, clear the field and save.
- **Up to `v6.2.1-bd.2`**, an unchanged setting made sf-dns ask your own network's DNS, although Settings showed `1.1.1.1`.

### Before the update

1. **Let running scans finish.**
2. **Back up the database** ([how](docs/guide/install.md#11-back-up)). The clean-up in step 3 can be undone only from a backup.
3. **Reports of scans you deleted earlier are deleted for good.** Deleting a scan used to leave its AI report in the database.
   About two minutes after the start, and once a day after that, such reports are removed, with the notifications and search
   entries of those scans. The `sf-agents` log says how many. This lists the reports that have lost their scan:

   ```sql
   SELECT r.report_id, r.title, to_timestamp(r.created_at) FROM reports r
   WHERE NOT EXISTS (SELECT 1 FROM tbl_scan_instance s WHERE s.guid = r.scan_id OR position(s.guid IN r.metadata_json) > 0);
   ```

   A workspace report in this list may be kept: it goes only when it is certain that no scan it used is left. Nothing is removed
   when the database holds no scans at all.
4. **Look at your saved schedules** (from `v6.2.1-bd.3-rc.2` or older). Until now a schedule never started a scan. An overdue one starts within
   a minute of the update, so delete or disable any you do not want.
5. **Single sign-on with SAML is rebuilt, and off until you turn it on** (from `v6.2.1-bd.3-rc.3` or older). If you use it, make sure you can sign in another way
   first. After the update an administrator checks the provider under **Settings > Single Sign-On** and turns it on
   ([SAML sign-in](docs/guide/saml.md), under development).

### The stack file

| You run | Stack file |
|---|---|
| `v6.2.1-bd.3-rc.5`, on Podman | no change needed |
| Docker, any earlier stack file | take `deploy/stack-docker.yml` 2.14.0 or later (above) |
| anything older | **take `deploy/stack-podman.yml` (2.23.0 or later) or `deploy/stack-docker.yml` (2.13.0 or later) from the new tag and redeploy from it** |

sf-api and sf-celery-worker now run the `spiderfoot-base` image: the `spiderfoot-api` and `spiderfoot-scanner` images are no longer
published, and an older stack file would look for images the new tag does not have. If you keep a stack file of your own:

- `SF_EMBEDDING_PROVIDER` set to `sentence_transformer` or `huggingface`, and `SF_RERANKER_PROVIDER` set to `cross_encoder`, now give
  an error, because these are removed. The defaults are fine ([the choices](docs/guide/settings.md#the-search-index)).
- Optional: `SF_PUBLIC_ADDRESS` in the `environment:` of `sf-celery-worker-active`
  ([what for](#scans-of-your-own-public-address)).

### The update

Set `SPIDERFOOT_TAG` to the new tag, then `pull` and redeploy, and reload the interface. The database updates itself at the first
start, which can take a few seconds. `sf-celery-worker` can show as unhealthy for a few minutes while a long clean-up of the search
index keeps the host busy; it recovers by itself.

### After the update

**Signing in and tokens**

- **Everyone signs in again** (from `v6.2.1-bd.3-rc.2` or older). Access tokens keep working.
- **Only a signed-in administrator can make or change access tokens**, also through the API. A script that makes tokens with a
  token stops working. Existing tokens keep working.
- **AI Connections, Users, Single Sign-On and Access Tokens are tabs in Settings**, for administrators. Everyone finds their own
  tokens on the Account page. Old addresses still open the right tab. **Settings > AI & Search is gone**: nothing read its fields,
  the stack file sets those values.

**Keys and services**

- **Censys users:** the old API ID and secret are ignored. Create a Personal Access Token at platform.censys.io and enter it on
  the Modules page (paid plans also the Organization ID), then use **Test key**.
- **Site Search (was Google), PasteBin and Social Media Profile Finder search through your own SearXNG server**, see
  [below](#searxng). No Google key is needed. Without SearXNG these modules are skipped, and the scan log says so.
- **The Modules page has a Recommended filter**: the keys most worth having, with the reason and the cost.
- **Notifications** are set up on the new Notifications page. Nothing is sent until there is a destination and a rule.
  For email, an administrator first enters the mail server under **Settings > Mail Server**. Coming from
  `v6.2.1-bd.3-rc.3`, the mail server of your email destination is moved there for you; check it and send a test. If
  your email destinations used different servers, the newest one that has delivered is kept, and those that used another are
  switched off with the reason on the Destinations tab. Note the other server's password before the update if you may want it back.

**Scans**

- **Before an active scan, check the reverse proxy in front of the target.** Such a scan sends many requests, and the proxy may
  log each one. In our tests one proxy wrote 733 MB of logs in a day. Make sure it has free disk space and rotates its logs.
- **Port scans and web tools are slower by default**, because a firewall that limits new connections makes open ports look closed:
  naabu 40 probes a second (was 1,000), nmap at most 40 to a single host, ffuf 15 requests at a time (was 40). A saved setting
  equal to the old default changes with it; other values stay ([Gentle scans](docs/design/gentle-scans.md)).
- **Scans can take longer.** They ask again instead of giving up. A service that stays dead can add 3 to 5 minutes to the
  end of a scan, search engines that keep refusing about 7.5, and a site that keeps refusing the crawler up to about 15.
- **Social Media Discovery now visits the target's own website** (at most 30 pages for each host) when the target is a domain
  or host name. That is new contact with the target.
- **Web Application Test looks for server-side request forgery.** A vulnerable target then contacts a public test page
  ([details](docs/guide/searches-and-profiles.md#server-side-request-forgery)).
- **Expect different results from the same target.** Correlation rules now run as they were written, failed lookups no longer
  count as findings, leak and breach records appear as findings, and accounts are one finding for each user name. Earlier scans
  keep their results.
- **Private addresses are no longer called public without proof.** The finding for a host with a private address is now Low and
  says it was seen from the scanner's network; a new Medium finding appears when the public DNS gives the address too.
- **Comparing with a scan from before `v6.2.1-bd.3-rc.5` shows long results as changed, once.** Those scans kept only
  the first 1,024 characters of a result; new ones keep it whole. Two new scans compare as usual.
- **TLS results are missing in scans made with `v6.2.1-bd.3-rc.5`**: that candidate lacked a tool testssl.sh needs. Repeat them where
  it matters.

- **New sources, on by default in the profiles that fit:** exploited-flaw scores (CISA KEV and EPSS), RansomLook,
  PhishStats, email spoofing protection, and two US registers, SEC EDGAR and FINRA BrokerCheck. FINRA limits what its data
  may be used for: read [the terms](docs/guide/searches-and-profiles.md#us-registers-sec-and-finra) and turn the module off
  if your work does not fit. None needs a key.
- **The Custom Threat Feed now checks IPsum level 3 by default**, so a scan that includes it can report malicious IP
  addresses it did not before. To stop that, leave the module out of the scan.

#### Modules that are gone

Their sources had stopped. A saved scan setup that names one logs "Failed to load module" and goes on: add the replacement
to it.

| Removed | Use instead |
|---|---|
| `sfp_alienvaultiprep` | nothing (AlienVault OTX, `sfp_alienvault`, stays) |
| `sfp_cleantalk` | `sfp_stopforumspam` |
| `sfp_coinblocker` | `sfp_cryptominer_lists` |
| `sfp_cybercrimetracker` | `sfp_c2intelfeeds` (non-commercial use) |
| `sfp_malwarepatrol` | nothing |
| `sfp_multiproxy` | `sfp_monosans` |

The abuse.ch module no longer checks the Feodo Tracker or SSL Blacklist lists, and the Bambenek module checks only the
DGA domain feed (free for non-commercial use; for-profit use needs a licence).

**Scripts and proxies**

- `/api/v1/notifications` replaces `/api/v1/webhooks`, `/api/v1/webhook-delivery` and
  `/api/v1/notification-rules`. Schedules are at `/api/v1/schedules` only. The document upload routes (`/enrichment`,
  `/user-input`, `/agents/analyze`) are gone, as are `/api/v1/config/api-keys` and `/api/v1/config/credentials`, which no
  page used.
- Deleting a scan can answer `409` when a running scan needs longer to stop: send the request again.
- **Importing a workspace file over 1 MB** may need a higher upload limit in a proxy in front of SpiderFoot.

### Scans of your own public address

SpiderFoot marks results of a scan of the address it sits behind, because the router may answer it differently from an outsider. To
know that address it asks Cloudflare once, at the start of a scan that connects to its target. Nothing about the scan is sent. To
avoid the request, give the address yourself, or `off`, in the stack file (a line in the settings file alone does not reach the
container):

```yaml
  sf-celery-worker-active:
    environment:
      - SF_PUBLIC_ADDRESS=203.0.113.10     # several: separated by commas. off: no request and no marks
```

More: [Scanning your own address](docs/design/scanned-from-inside.md).

### SearXNG

Allow the `json` format in SearXNG's `settings.yml` (`search.formats`), then turn on **Settings > System > Web Search** and enter the
server's address.

**If a rate limit is set in front of SearXNG** (on a reverse proxy, for example), it must be **above 300 requests a second**
for each address, or intensive scans will have their web searches refused. [Why](docs/guide/settings.md).

**Consider giving it more search engines.** Its current default settings use only DuckDuckGo and Wikipedia for a general
search, and `use_default_settings` follows them. When the few engines you have refuse ("too many requests", CAPTCHA), a
scan finds little. SpiderFoot asks them again later and says what was missed, but more engines help more. Under
`engines:` in SearXNG's `settings.yml`, try `- name: bing` with `disabled: false`, and the same for `yahoo` and `google`, one at
a time. Keep those that work from your address: SearXNG shows the errors of each on `/stats`. Startpage and Mojeek now
need a costly proof of work and are switched off by SearXNG itself.

### Going back

- **To `v6.2.1-bd.3-rc.5`:** set the old tag and redeploy. It started again on a database updated with most of these changes;
  this has not been repeated with the last ones.
- **To an earlier `v6.3.0-bd.1` candidate:** set the old tag and redeploy. This has not been tried for every pair.
- **To an older build:** use the stack file of that tag. The safe way is to restore the backup made before the update, too.
- Deleted reports come back only from the backup.

## Upgrading to 6.2.1 (`v6.2.1-bd.2`, from `v6.2.1-bd.1`)

Set `SPIDERFOOT_TAG=v6.2.1-bd.2`, then `pull` and redeploy, and reload the interface. `v6.2.1-bd.2` is built from the same
commit as `v6.2.1-bd.1-rc.8`, so a stack already running that candidate needs no change at all. Coming from `v6.2.1-bd.1`,
**there is no database change and no stack-file change**, but scripts and single sign-on need attention.

- **Every route is under `/api/v1/`.** The older `/api/...` paths answer `410 Gone`. Add `v1` in scripts and integrations.
- **Single sign-on:** the callback addresses are now `/api/v1/auth/sso/callback/<provider>` and `/api/v1/auth/sso/saml/acs/<provider>`.
  **Update the redirect URI / ACS URL at your identity provider** before or at the deploy, or sign-in through it fails.
- **A reverse proxy that routes `/api/agents/` itself** (a Traefik rule) must route `/api/v1/agents/` instead. A proxy that forwards the whole host (Zoraxy) needs no change; the bundled nginx is updated.
- **Every route checks the role** (default deny). A viewer or analyst token that wrote data now gets `403` naming the permission; everyone signed in may read the audit log. Administrators are unaffected. Emergency switch: `SF_RBAC_ENFORCE=false` ([Accounts](docs/guide/accounts.md#users-and-roles)).
- **Access token limits are enforced** (endpoints, requests a minute, modules), a token never exceeds its owner's role, and a token cannot create tokens. Check existing tokens that carry such limits.
- **The AI agents service requires a sign-in**; start one AI report after the deploy to check it.
- **Workspace correlations:** the Workspaces page has **Run Correlations**; deleting a scan updates its workspaces. Old cross-scan findings stored on single scans are no longer shown; run the correlations again on a workspace.

## Upgrading to 6.2.0 (`v6.2.0-bd.1`)

- **From 6.2.0 rc.1 or rc.2:** no stack-file, database or environment change. Set `SPIDERFOOT_TAG=v6.2.0-bd.1`, then
  `pull` and `up -d`, and reload the interface. The release is built from the rc.2 commit; only the version shown
  changes.
- **From 6.2.0 rc.67:** read the rc.1 section below, then set the tag as above.
- **From a 6.1.0 build:** read every section below, newest first, starting with "from a 6.1.0 build".

## Upgrading to 6.2.0 rc.1 (from 6.2.0 rc.67)

No stack-file, database or environment change: set `SPIDERFOOT_TAG=v6.2.0-bd.1-rc.1`, then `pull` and `up -d`. Reload
the interface afterwards (the browser keeps the previous version). What changes in use:

- **Every module declares a module type**, and module selection reads it ([how modules are classified](docs/modules/classification.md)).
- **New Scan asks External or Internal.** External is the default; choose Internal for a target on your own network.
  Reruns and clones keep the choice. A scan stored before rc.1 counts as internal when its target is a private address
  or range.
- **Authorisation for invasive modules.** Any scan that would run an invasive module asks for the authorisation
  statement on New Scan, so a Domain or IP search now asks every time. A rerun asks again.
- **Profiles changed.** Full Footprint and Investigation Mode take every module less their exclusions (Full Footprint
  runs about 84 more modules than before, mostly reputation lookups); Passive Only gains nine modules that only ask
  outside services or DNS. Profiles you saved yourself are read in automatically.
- **Private data stays private.** A private address or internal name is never sent to an outside service; withheld
  deliveries are counted in the scan log.
- **Removed:** distributed scans, the module marketplace, the scan splitter, `sfp__ai_threat_intel`, the Services menu,
  and the MinIO, Elasticsearch and Vector.dev settings and health checks.
- **API:** module entries carry `type` instead of `cats`, `labels`, `group` and `flags`; `/data/module-types` lists the
  module traits in use.

## Upgrading to 6.2.0 from a 6.1.0 build (rc.66 or earlier)

The version is now **6.2.0** (release `v6.2.0-bd.1`). Set `SPIDERFOOT_TAG` to the new tag. Then read the section above
as well.

**Take the stack file from the new tag and redeploy** (`sf-agents` now runs as user `1000:1000`; without the new file it
keeps running as root and logs permission warnings for the model cache). No database change. Then:

- **Modules removed:** Bing (`sfp_bingsearch`, `sfp_bingsharedip`), `sfp_criminalip`, three that invented results
  (`sfp_wechat`, `sfp_douyin`, `sfp_xiaohongshu`) and fifteen that did nothing, Reddit among them. Of those, BNB, TRON and Mastodon
  are rebuilt from scratch and need no key. A saved key for a removed module stays in the database unused.
- **Etherscan and Arbitrum use Etherscan API V2.** One Etherscan key covers both; an old Arbiscan key no longer works.
- **Building the images yourself:** every Dockerfile is in `deploy/docker/` now. `Dockerfile.api`, `Dockerfile.scanner` and `docker-entrypoint.sh` moved there from `docker/`; use the commands in [`deploy/README.md`](deploy/README.md).
- `deploy/publish.sh` refuses a tag whose version differs from `VERSION` at that commit.
- **Two-factor sign-in** is available on the new Account page ([Accounts and sign-in](docs/guide/accounts.md)).
- **Optional:** `SF_HOMEPAGE_URL` sets the address a Homepage dashboard links to (the `homepage.href` label); it was
  a fixed address before.

**Roles are now enforced**, as the user management page always implied:

- **Administrators** keep everything. **Analysts** can read the settings but not change them. **Operators and viewers** cannot open Settings or change module options and keys.
- **Saved secrets are never shown again**, administrators included: keys and passwords appear as `********` (the Modules page and Settings say "Saved (hidden)"). To change one, type the new value. A Settings export now holds `********` in place of each secret; importing it keeps the secrets already saved. Move module keys between installs with the encrypted **Export keys** on the Modules page.
- If you depended on the old behaviour, `SF_RBAC_ENFORCE=false` in the environment file turns role checks off again. Do not do this on an install other people can sign in to.

## Upgrading to rc.64 (from rc.63): stack-file change, new service sf-dns

**rc.64 adds a service and a network to the stack file** (`deploy/stack-podman.yml` 2.20.0, `deploy/stack-docker.yml` 2.10.0). Take the stack file from the tag and redeploy: there are 10 containers (9 without the "scan" profile). No database change.

- **sf-dns** resolves every name a scan and its tools look up ([`docs/design/dns.md`](docs/design/dns.md)). The scan workers join the new network `spiderfoot-dns-net` (default `10.89.253.0/24`, sf-dns at `10.89.253.53`). If that subnet is in use on your network, set `SF_DNS_SUBNET` and `SF_DNS_ADDRESS` in the stack's environment.
- **The DNS server setting** now also takes `tls://ADDRESS#NAME` and an `https://` DNS over HTTPS address. Set it (for example `1.1.1.1`) to get encrypted DNS for the tools too; with it empty everything uses your network's DNS, as before rc.63.
- **The scope guard** also refuses, for a public target, a name the public DNS does not know but your network does (an internal name under your own domain), whatever its address, IPv6 included.
- **The fixed address is essential**: the workers find sf-dns only by `SF_DNS_ADDRESS`. If it is wrong, nothing resolves in the workers and no scan starts. System Health shows sf-dns as a core service (`sf-api` also joins `spiderfoot-dns-net` for that check). A host firewall must let containers in `SF_DNS_SUBNET` send DNS; the default `10.89.253.0/24` is inside Podman's own range.
- `sf-api` no longer applies the DNS server setting to itself, so your own services (SearXNG, Ollama) resolve with your network's DNS whatever the setting.

## Upgrading to rc.63 (from rc.62): stack-file change, DNS and scope guard

**`sf-postgres` memory goes from 256 MB to 512 MB** (`deploy/stack-podman.yml` 2.19.0, `deploy/stack-docker.yml` 2.9.0). If you manage the stack yourself, raise `mem_limit` and `memswap_limit` on `sf-postgres` to `512m`. Without it, Postgres can be killed while listing large scans. No database change.

- **Scans resolve names over encrypted DNS.** For a public target, the DNS server in Settings is asked over DNS over TLS (port 853), so a gateway that rewrites plain DNS cannot hand a scan its LAN's answers. Allow outbound TCP 853 to that server (1.1.1.1, 9.9.9.9 and 8.8.8.8 support it); if it cannot be reached the scan stops and says why. A private address or range is scanned with the network's own resolver. Leave the setting empty to use the network's resolver for every scan.
- **The scope guard enforces by default** (it only logged before, except in the active-testing profiles). A scan of a public target no longer contacts a private address, or a name that resolves to one on your network; to test your internal network, scan its address or range. Set `_scope_guard_mode` to `log` to go back to logging only.

## Upgrading to rc.62 (from rc.55 to rc.61): non-breaking

No stack-file, database, dependency or environment change: set `SPIDERFOOT_TAG` and redeploy. rc.60 was never published (its scan gate failed); rc.61 carries its contents. What changes in use:

- **Rerun** keeps the original scan's options (lists included since rc.60), and refuses a scan that was started with the "authorised to test" confirmation: start that one again from New Scan.
- **New scans store no API keys or passwords** in their record, and the Scan Settings tab masks any that older records hold. To remove the copies older scans left behind, back up the database and run `SpiderFootDb.scanConfigScrubSecrets()` once (safe to run twice).
- **Keys that checks now need to run at all:** an abuse.ch Auth-Key (free) for ThreatFox and the abuse.ch module, and a Spamhaus DQS key (free for non-commercial use) when the host's resolver forwards to a public one such as Cloudflare. Both go on the Modules page, which can now export and import all keys in one encrypted file.
- **Modules removed:** `sfp_talosintel`, `sfp_apivoid`, `sfp_emailcrawlr` and `sfp_mandiant_ti` (their sources are gone). `sfp_dehashed` and `sfp_netlas` were rewritten for their current APIs, so a saved key for either works again.
- **Profiles:** New Scan's first tab is now "By Search Type". Vulnerability Assessment asks for the "authorised to test" confirmation, Passive Only no longer runs modules that contact the target, and from rc.62 a keyed module picked by category joins a scan only once its key is saved. Quick Recon now crawls the target's own site lightly, and on a domain with many names it can run for hours.
- **Workspaces:** "Launch Scan" from a workspace is switched off (it started nothing); start scans from New Scan.

## Older release candidates

Upgrade notes for rc.31 to rc.55, and for upstream 6.0.x to 6.1.0, are in the git history of this file. Moving from one
of those builds straight to a current one: take the stack file from the new tag, check the memory limits
(`deploy/REFERENCE.md`, "Memory limits"), and read the sections above.

## General upgrade guidance

- Review [`CHANGELOG.md`](CHANGELOG.md) for the target version.
- Back up the database before every upgrade ([Install, backing up](docs/guide/install.md#11-back-up)).
- Always take the stack file from the tag you deploy: a new build can add or change services.
- Use `pull` then `up -d` to upgrade ([Install, upgrading](docs/guide/install.md#10-upgrade-to-a-newer-release)).
