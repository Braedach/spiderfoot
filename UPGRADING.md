# Upgrading SpiderFoot

This guide explains how to adopt a new SpiderFoot release and what to expect.
For the full list of changes see [`CHANGELOG.md`](CHANGELOG.md).

---

## Version and tags

The first public release was **6.2.0**, tag `v6.2.0-bd.1`. The newest release is **6.2.1**, tag `v6.2.1-bd.2`, which
also moves `:latest`. Builds in between are release candidates, tagged `v6.2.1-bd.1-rc.N`; only a release moves `:latest`.

## Upgrading to 6.3.0 (`v6.3.0-bd.1` and its candidates, from `v6.2.1-bd.2` or a `v6.2.1-bd.3` candidate)

Set `SPIDERFOOT_TAG` to the new tag, then `pull` and redeploy, and reload the interface. No stack-file change is needed.
If the build includes the image cleanup (CHANGELOG, "Image cleanup"), it is the exception: **take `deploy/stack-podman.yml`
2.23.0 or later from the new tag and redeploy from it.** sf-api and sf-celery-worker now run the `spiderfoot-base` image,
because the `spiderfoot-api` and `spiderfoot-scanner` images are no longer published. An older stack file would look for
images the new tag does not have. Old tags keep all five images, so going back to one works with its own stack file.
The database updates itself at the first start, which can take a few seconds. Let running scans finish first.

Before the update:

- **Reports of scans you deleted earlier are deleted for good.** Deleting a scan used to leave its AI report in the database.
  If the build includes "deleting a scan deletes its report" (CHANGELOG), these leftovers are removed about two minutes after
  the start, with the notifications and search entries of those scans. The sf-agents log says how many. Only a backup brings
  them back, so **back up the database first if you may want one**. To see which reports have lost their scan (a workspace
  report in this list may be kept: it goes only when it is certain that no scan it used is left):

  ```sql
  SELECT r.report_id, r.title, to_timestamp(r.created_at) FROM reports r
  WHERE NOT EXISTS (SELECT 1 FROM tbl_scan_instance s WHERE s.guid = r.scan_id OR position(s.guid IN r.metadata_json) > 0);
  ```
- **Saved scan schedules start running.** Until now a schedule never started a scan. An overdue one starts within a minute
  of the update, so delete or disable any you do not want.
- **SAML sign-in is rebuilt, and off until you turn it on.** If you use it, make sure you can sign in another way first. After
  the update an administrator checks the provider under **Settings > Single Sign-On** and turns it on ([SAML sign-in](docs/guide/saml.md),
  under development). In `v6.2.1-bd.3-rc.3` and earlier candidates it is not available at all.

After the update:

- **Only administrators can make access tokens**, also through the API. Existing tokens keep working. AI Connections and Access
  Tokens are now tabs in Settings; everyone finds their own tokens on the Account page.
- **Everyone signs in again.** API keys keep working.
- **Censys users:** the old API ID and secret are ignored. Create a Personal Access Token at platform.censys.io and enter it
  in Settings (paid plans also the Organization ID), then use **Test key**.
- **Site Search (was Google), PasteBin and Social Media Profile Finder search through your own SearXNG server.** Allow the
  `json` format in SearXNG's `settings.yml` (`search.formats`), then turn on **Settings > Web Search** and enter the server's
  address. No Google key is needed. Without SearXNG these modules are skipped, and the scan log says so.
- **Consider giving SearXNG more search engines.** Its current default settings use only DuckDuckGo and Wikipedia for a general
  search, and `use_default_settings` follows them. When the few engines you have refuse ("too many requests", CAPTCHA), a
  scan finds little. SpiderFoot now asks them again later and says what was missed, but more engines help more. Under
  `engines:` in SearXNG's `settings.yml`, try `- name: bing` with `disabled: false`, and the same for `yahoo` and `google`, one at
  a time. Keep those that work from your address: SearXNG shows the errors of each on `/stats`. Startpage and Mojeek now
  need a costly proof of work and are switched off by SearXNG itself.
- **Private addresses are no longer called public without proof.** The finding for a host with a private address is now Low and
  says it was seen from the scanner's network; a new Medium finding appears when the public DNS gives the address too.
- **Notifications** are set up on the new Notifications page. Nothing is sent until there is a destination and a rule.
  For email, an administrator first enters the mail server under **Settings > Mail Server**. Coming from
  `v6.2.1-bd.3-rc.3`, the mail server of your email destination is moved there for you; check it and send a test. If
  your email destinations used different servers, the newest one that has delivered is kept, and those that used another are
  switched off with the reason on the Destinations tab. Note the other server's password first if you may want it back.
- **Expect different results from the same target.** Correlation rules now run as they were written, and failed lookups no
  longer count as findings. Earlier scans keep their results.
- **Comparing with a scan from `v6.2.1-bd.3-rc.4` or earlier shows long results as changed, once.** Those scans kept only
  the first 1,024 characters of a result; new ones keep it whole. Two new scans compare as usual.
- **Scripts:** `/api/v1/notifications` replaces `/api/v1/webhooks`, `/api/v1/webhook-delivery` and
  `/api/v1/notification-rules`. Schedules are at `/api/v1/schedules` only. The document upload routes (`/enrichment`,
  `/user-input`, `/agents/analyze`) are gone.
- **Importing a workspace file over 1 MB** may need a higher upload limit in a proxy in front of SpiderFoot.

## Upgrading to 6.2.1 (`v6.2.1-bd.2`, from `v6.2.1-bd.1`)

Set `SPIDERFOOT_TAG=v6.2.1-bd.2`, then `pull` and redeploy, and reload the interface. `v6.2.1-bd.2` is built from the same
commit as `v6.2.1-bd.1-rc.8`, so a stack already running that candidate needs no change at all. Coming from `v6.2.1-bd.1`,
**there is no database change and no stack-file change**, but scripts and single sign-on need attention. Security changes; **there is no database change**, but scripts and single sign-on need attention.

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
