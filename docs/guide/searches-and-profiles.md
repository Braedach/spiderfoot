# Searches and profiles

A scan starts from one **target** and a set of modules chosen by a **profile**. New Scan offers several ways to choose.

## New Scan tabs

| Tab | What runs |
|---|---|
| **By Search Type** | you pick what kind of thing you are looking up; its profile runs (below) |
| **By Search Type, All Modules** | every module for that target except unreliable ones |
| **By Profile** | the profile you choose, with its modules, thread limit and options |
| **By Required Data** | the modules that produce the kinds of data you tick, plus the modules that feed them |
| **By Module** | exactly the modules you tick |

Modules that need an API key are left out of a scan until their key is saved on the Modules page. The profiles that
mention "join once their key is saved" pick them up automatically.

Above the tabs, New Scan asks **where the target is**:

- **External** (the default): a target on the internet. Names are resolved by the DNS server in Settings, encrypted, and
  modules that only make sense inside a network are left out.
- **Internal**: a target on your own network. The online check under the target box asks your network's DNS, and
  modules that only ask public services (which know nothing about private addresses) are left out.

New Scan lists the modules it left out for the scope. The choice is stored with the scan, shown in Scan Settings, and
kept by a rerun or a clone, so a rerun cannot change the scope. Whatever the scope, **a private address or an internal
name is never sent to an outside service**: those deliveries are withheld and counted in the scan log.

**Authorisation.** When the modules about to run include an invasive one (port scanners, web vulnerability tests, SQL
injection detection), New Scan shows an "I am authorised to test this target" box, on every tab. The scan does not
start until it is ticked; the server checks this too, and a rerun asks again. The box clears when the target changes.
For an Internal scan it also says that the private addresses the target's names lead to are tested too, and that other
sites may share those addresses, for example behind a reverse proxy.

## Search types

| Search | Example | Profile it runs | Accepts |
|---|---|---|---|
| Domain | `example.com` | Full Footprint | a domain or host name |
| IP address | `203.0.113.10` | IP Address Intelligence | an IPv4 or IPv6 address, or a range you own (`203.0.113.0/24`) |
| Email address | `name@example.com` | Email Address Intelligence | an email address |
| Phone number | `+61 412 345 678` | Phone Number Intelligence | a number in international format: + and the country code; spaces, dashes and brackets are fine |
| Person name | `Pat Example` | Person Name Intelligence | a full name (or a username) |
| ASN | `AS64496` | ASN Intelligence | an autonomous system number, with or without AS in front |

**How to enter a target.** New Scan lists examples for every kind of target under the target box, and the badge in
the box names the kind the scan will run with. The scanner accepts these forms:

| Kind | Examples | Notes |
|---|---|---|
| IP address | `203.0.113.10`, `2001:db8::10` | IPv4 or IPv6 |
| Network range | `203.0.113.0/24`, `2001:db8::/48` | CIDR form; only a range you own or may test |
| Email address | `name@example.com` | |
| Phone number | `+61 412 345 678`, `+61 8 9321 1234`, `+1 (415) 555-2671`, `+44 20 7946 0958` | 7 to 15 digits. Start with + and the country code and drop the leading 0; without the +, lookups cannot tell the country |
| Person name | `"Pat Example"`, `Pat Example`, `Seán O'Brien`, `Mary-Jane J. Example` | two or more words of letters in any alphabet; apostrophes, hyphens and initials are fine, digits are not |
| Bitcoin address | `1BoatSLRHtKNngkdXEeobR76b53LETtpyT` | legacy or bc1 |
| ASN | `AS64496`, `64496`, `AS4200000000` | the scan uses the number alone. A number of 7 or more digits needs AS in front, or it is read as a phone number |
| Username | `"patexample"`, `@patexample` | in quotes or with @; a single bare word is read as a host name |
| Domain or host name | `example.com`, `www.example.com` | no `http://`, path or port |

Anything else is refused ("Invalid target"), and the badge shows **Not recognised**.

**A private address or range** (for example `10.20.30.0/24`): choose **Internal**. nmap finds the live hosts in the
range and the other tools follow on each one.
[Internal and external testing](../design/internal-network-plan.md).

## Profiles

"Usual time" is how many minutes the profile usually takes (none: not stated). It is not a limit: a scan that takes
longer says so in its log and on the scan page, and goes on until every module is done, so that no results are lost. Profiles marked **authorised** always ask
for the authorisation statement; any other profile asks when it would run an invasive module (above). Profiles choose
modules by what their module type says (passive, keyed, slow, Tor, invasive and so on), so a new module joins the right
profiles without a list being edited.

| Profile | What it does | Usual time |
|---|---|---|
| **Quick Reconnaissance** | Fast: modules that need no key and are not slow or invasive, plus one light crawl of the target's own site (at most 30 pages, 2 levels). That crawl is the only contact with the target. Can still take hours on a large domain, because account lookups are kept. | 60 |
| **Passive Only** | Only modules that make no contact with the target, and no external tools. | none |
| **Full Footprint** | Every module except Tor and unreliable ones, active ones included; sqlmap and dalfox are left out. The Domain search. Asks for authorisation, because it runs invasive modules. | none |
| **IP Address Intelligence** | Ownership, network, reputation, open ports and services, TLS and web fingerprints and known weaknesses for one address or a range you own. Neighbouring ranges are not followed. | 60 |
| **Email Address Intelligence** | Validity, pattern, breach, leaked-credential and account lookups, and the usernames and profiles they lead to. | 20 |
| **Phone Number Intelligence** | Carrier, region, country and infostealer-breach lookups. | 15 |
| **Person Name Intelligence** | Account, registry and leak-mention lookups; the usernames found are checked across 500+ sites and followed. | 15 |
| **ASN Intelligence** | Who operates an autonomous system, what it announces, and whether its netblocks appear on reputation feeds. No contact with any address unless you allow it for that ASN, and then only up to a hard cap. | 30 |
| **Social Media Discovery** | Social media profiles, usernames and public presence. For a domain it also crawls the target's own site lightly (at most 30 pages for each host, 2 levels) for links to its profiles. That crawl is the only contact with the target; a scan of a name, email address or phone number has none. | none |
| **Dark Web Scan** | Mentions on Tor hidden services, through sf-tor (Settings > System > Tor). | none |
| **Infrastructure Analysis** | The DNS and passive DNS modules. | none |
| **Investigation Mode** | Every module except unreliable ones, Tor and invasive modules included. Asks for authorisation. | none |
| **API-Powered Scan** | Modules that need an API key, and Have I Been Pwned once its key is saved. | none |
| **External Tools Only** | Every external tool (nmap, nuclei, testssl.sh, whatweb, httpx, subfinder, naabu, katana, nikto and more). | 240 |
| **Minimal Scan** | DNS resolution and basic web checks: a quick check that scanning works. | 10 |
| **Web Application Test** (authorised) | Crawls one web application, finds its parameters and hidden paths, and tests them for cross-site scripting, SQL injection (detection only), server-side request forgery (only where the answer shows it, see [below](#server-side-request-forgery)), known vulnerabilities, misconfigurations and weak TLS. | 240 |
| **Network Service Test** (authorised) | Read-only checks of the network services on one host: versions, and what SSH, FTP, SMB, mail, remote access, database, LDAP, DNS, HTTP and SNMP reveal (weak algorithms, anonymous access, missing signing, open resolvers). Never tries logins, exploits, fuzzing or denial of service. | 240 |
| **Vulnerability Assessment** (authorised) | The crawling, scanning and reputation modules: vulnerabilities, exposed services and security issues. | none |

### How deep sqlmap tests

SQL injection testing runs at level 1, risk 1 unless you change it. To change it, open the **Modules** page, expand
`Tool - sqlmap`, edit the setting and choose **Save changes**. It applies to new scans and needs no rebuild. The setting
stays until you change it back, and applies to every later scan that runs sqlmap.

> **Warning: `risk` 3 can change or delete data on the site being tested.** Its OR-based tests match every row. If a
> parameter feeds an UPDATE or DELETE, every row can be changed or removed. It can also get logged in through a login
> form. Use it only on a test system you are allowed to damage and can restore, and set it back to 1 afterwards.

| Setting | Value | What it does |
|---------|-------|--------------|
| `level` | 1 (default) | Tests address and form parameters |
| `level` | 2 | Also cookies, and more payloads: about 5 times the requests |
| `level` | 3 | Also headers such as User-Agent and Referer: about 30 times the requests |
| `risk` | 1 (default) | The least intrusive tests. Can miss a login bypass |
| `risk` | 2 | Adds heavy time-based tests, which load and slow the database |
| `risk` | 3 | Adds OR-based tests, which find login bypasses. **Can change or delete data** |
| `timeout` | 300 (default) | Seconds for one target. Raise it (for example to 1800) with `level` or `risk` |

- Keep the defaults for a live site.
- For a test system you can restore, `risk` 3 with `level` 1 is the cheapest way to confirm a login bypass.

## Server-side request forgery

A web application with this flaw (SSRF) can be made to fetch an address the attacker chooses, such as a cloud provider's
metadata service. The Web Application Test looks for it with nuclei's templates for known products. nuclei runs without
a callback server, so it finds only flaws where the application's own answer shows the fetched content. A "blind" flaw,
where the application fetches the address but shows nothing, is not tested: no finding does not mean the application has
none. Some of the tests ask the application to fetch a public test page (`oast.me`, `interact.sh` and similar, run by
the makers of nuclei), so a vulnerable application contacts that page.

## Exposed AI and LLM services

Self-hosted AI tools are often put on the internet without a login. Anyone who reaches one can run its models on the
owner's hardware or account, read its chats, keys and data, and with several of them run code on the server. Two
modules look for them: Ollama, OpenAI-compatible model servers (vLLM, LM Studio, LocalAI, llama.cpp), Open WebUI,
ComfyUI, Langflow, Flowise, LiteLLM, Ray, MLflow, n8n and MCP servers.

- **AI and LLM Exposure** (passive) reads what Shodan, Censys and Netlas saw on the target's addresses, one service
  (port) at a time, and the products, banners, headers and web technologies other modules report. Turn on SHODAN,
  Censys or Netlas in the same scan to give it something to read. It does not search page bodies or host names, so a
  site that writes about these tools, or a host called `n8n.example.com`, is not reported. Each service gets one
  finding: what and where it is, why it matters, and the flaws CISA's
  [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalogue lists for
  it, newest first (Langflow, LiteLLM, Ray, MLflow and n8n have entries). A version seen is passed to **CVEs by
  Software Version**. An open port 11434, Ollama's default, is reported as a possible Ollama server until something
  confirms it; the "report_default_ports" setting turns that off. It needs no key and contacts no target.
- **AI Endpoint Probe** (invasive) asks each open port on its list what it is, with GET requests only. It asks for the
  root page (Ollama answers "Ollama is running"; the others are known by their page title), then `/v1/models` (an
  OpenAI-compatible API that lists its models without a key), then `/mcp` (an MCP server answers a plain GET with a
  JSON-RPC error, or with 401 and an OAuth hint when it needs a login). On a match it reads what the product shows to
  anyone: Ollama's model list (`/api/tags`) and version, Open WebUI's public settings (`/api/config`: is a login
  required, is sign-up open), ComfyUI's `/system_stats`, Ray's `/api/version`, MLflow's experiment list, and the
  version of Langflow, Flowise, LiteLLM and n8n. A service that shows its models, settings or data with no login is
  reported as a vulnerability. It never sends a POST, runs a model or logs in. Ports: HTTP 80, 1234, 3000, 4000, 5000,
  5678, 7860, 8000, 8080, 8188, 8265, 11434 and HTTPS 443, 8443. Being invasive, any scan that includes it asks for the
  authorisation statement. It is in Vulnerability Assessment, Full Footprint and Investigation Mode.

The probe finds MCP servers that use the Streamable HTTP transport at the path in its "mcp_path" setting (`/mcp` by
default). Servers on the older SSE transport keep the connection open, so a plain GET cannot tell them apart safely;
they are found only when Shodan, Censys or Netlas name them.

## Edge gateways

FortiGate firewalls, Cisco ASA and Firepower Threat Defense, Cisco IOS XE, MikroTik RouterOS, Ivanti Connect Secure
(formerly Pulse Secure) and Endpoint Manager Mobile (formerly MobileIron), Palo Alto PAN-OS / GlobalProtect, Citrix
NetScaler ADC / Gateway, SonicWall SMA / SonicOS, Barracuda (Email Security Gateway, CloudGen Firewall, WAF, SSL VPN),
Check Point Quantum Security Gateways, Juniper SRX / Junos OS (J-Web) and ScreenOS, Sophos Firewall (XG / SFOS) and SG
UTM, WatchGuard Firebox, F5 BIG-IP, Zyxel firewalls (ZyWALL / USG FLEX / ATP), Array Networks AG and Ubiquiti (UniFi OS
gateways and consoles, EdgeRouter / EdgeOS, airOS) are among the devices attackers break into most. Two modules look
for them.

- **Edge Gateway Exposure** (passive) reads what the other modules found: Censys and Shodan products, banners, HTTP
  headers and cookies, default certificates, login paths in crawled links (`/remote/login`, `/+CSCOE+/`, `/webfig/`,
  `/dana-na/`, `/mifs/`, `/global-protect/`, `/logon/LogonPoint/`, `/cgi-bin/welcome`, `/manage/account/login`,
  `/cgi-mod/`, `/sslvpn/Login/`, `/jsdm/`, `/webconsole/webpages/`, `/sslvpn_logon.shtml`, `/tmui/`, `/my.policy`,
  `/ztp/cgi-bin/`, `/prx/000/`), an open Winbox port (TCP 8291), an open Ubiquiti discovery port (UDP 10001, abused
  for denial-of-service floods) and the management ports only one vendor uses (Check Point TCP 264 and 18264,
  WatchGuard TCP 4117, Barracuda CloudGen TCP 807). A BIG-IP load balancer is also recognised by the `BIGipServer`
  cookie it sets on the sites behind it. Each device's list holds only that product line's flaws (Check Point's
  gateways, not its management servers; Zyxel's firewalls, not its NAS boxes).
  For each device it reports the device type and one finding listing the flaws CISA's
  [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalogue records
  for that product, newest first, with the ones ransomware groups use marked. The catalogue is downloaded from cisa.gov
  (or CISA's copy on GitHub) once a day. It needs no key and contacts no target, so it runs in Passive Only, Quick
  Reconnaissance, IP Address Intelligence, Vulnerability Assessment and Full Footprint.
- **Edge Gateway Probe** (invasive) asks each open web port on its list (HTTPS 443, 4433, 4443, 4444, 8443, 9443,
  10443, 11443; HTTP 80, 8000, 8080) for each device's login page, once. Juniper J-Web, Zyxel, Array Networks and
  Ubiquiti answer at the root, which is fetched once and recognised by the login page's title or files, not by a
  mention of the brand. A match is reported as a web technology, which Edge Gateway
  Exposure turns into the finding above. It then runs nuclei on that port with only that vendor's templates; templates
  tagged dos, fuzz, intrusive, default-login or bruteforce never run, so it does not attack or try passwords. Being
  invasive, any scan that includes it asks for the authorisation statement. It is in Vulnerability Assessment, Full
  Footprint, Investigation Mode and External Tools Only. Its "Run Nuclei" setting turns the nuclei pass off.

The version of these devices is often hidden from outside. When one is seen (a Censys or Shodan product, an FTP banner,
an IOS XE banner), it is reported as software in NVD's names, and **CVEs by Software Version** matches it against
NVD. That module fetches all of a product's NVD records once a day and checks the version against each record's
ranges and listed releases, including the two-part versions NVD uses for PAN-OS hotfixes (`10.2.4` plus `h4`) and
Ivanti releases (`22.7` plus `r2.3`), and the per-model names NVD gives UniFi OS consoles (a UniFi OS version is
checked against the Dream Machine, Cloud Gateway, Cloud Key and NVR firmware records, not against UniFi switches or
access points, which have their own version numbers). The same goes for the other per-model names: a Barracuda Email
Security Gateway version is checked against every ESG model's firmware, a Check Point version (`R81.20`) against Gaia
OS, Gaia Embedded and the Quantum gateway firmware, a BIG-IP version against every BIG-IP module, and a Zyxel ZLD
version against ZLD and the ZyWALL / USG FLEX / ATP / VPN firmware, not the NAS or switch firmware. Junos releases
(`22.4R2-S2`) are compared the way NVD splits them (`22.4` plus `r2-s2`). To check a device whose version you know, declare it there (for example
`vpn.example.com | fortios | 7.2.4 | fortinet`, `gp.example.com | pan-os | 10.2.4-h4 | paloaltonetworks` or
`vpn.example.com | gaia_os | R81.20 | checkpoint`).

## Package typosquats (npm and PyPI)

A package named after a company, or one letter away from it, is how dependency-confusion and typosquatting attacks
start: a developer, or a build that looks in the public registry before the private one, installs the attacker's
package instead of the real one. **Package Typosquats** (passive, no key) looks for them for a domain search.

- **The brand** is the keyword of each of the target's domains (`example.com.au` gives `example`), plus any names in
  its "Brands" setting (product names, for example). Brands shorter than four letters are skipped, and misspellings
  are only tried for brands of five letters or more, because short names match too many unrelated packages.
- **Lookalike names**: npm's public search for the brand, and a fixed list asked directly of npm and PyPI: the brand
  itself, the brand with common suffixes and prefixes (`-sdk`, `-api`, `-client`, `-utils`, `-internal`, `py-`,
  `node-` and others) and one-letter misspellings (a letter left out, doubled, swapped, replaced by the key beside it
  or by a look-alike character, or a hyphen put in). At most 80 names a registry for each brand ("Most names").
- **Each package found** is reported as a similar external account, with its maintainers, first publication date and
  links. A package whose links point at one of the target's domains, or whose maintainer is in "Own accounts", is taken
  as the target's own and left out. Everything else may still be the target's own: check the maintainers. At most 50
  are reported for each brand ("Most packages reported"): known-malicious ones first, then misspellings, the bare
  brand, the brand's npm scope and the brand with a suffix or prefix; packages that only have the brand somewhere in
  their name come last. A well-known brand has many legitimate third-party integrations, so set "Own accounts" and
  "Brands" for the target.
- **Known malware**: every lookalike name, registered or not, is checked in one [OSV](https://osv.dev/) query. OSV
  imports OpenSSF's [malicious-packages](https://github.com/ossf/malicious-packages) list as `MAL-` records, so a match
  means the name has been used to ship malware, even if the registry has since taken it down. That is reported as a
  vulnerability, with the OSV record. A package npm has replaced with its `0.0.1-security` holding package is reported
  the same way. When OSV does not answer, the scan log says the check was not done.

It contacts only npm, PyPI and OSV, never the target, so it runs in Passive Only, Quick Reconnaissance, Full Footprint
and Investigation Mode. It installs and downloads nothing beyond the registries' JSON metadata.

## Ransomware leak sites

**Ransomware.live** (passive, free key) reports when the target, or a supplier you name, has been listed on a
ransomware or extortion group's leak site. It looks up the scan's own domain and the organisation names the scan finds
in [Ransomware.live](https://www.ransomware.live/), which records the listings of hundreds of groups. Each listing is
reported as a dark-web mention with the group, the date the listing was seen, the attack date when the group gave one,
and the victim's website, country and sector, with a link to Ransomware.live.

- **Suppliers**: list the domains or names of suppliers and partners in the module's "Suppliers" setting, separated by
  commas (`supplier.com, Widget Logistics Pty Ltd`). They are checked once per scan, whatever the target.
- Only listings about the name itself are reported: a domain matches the victim's website or a subdomain of it
  (`example.com` does not match `notexample.com` or `example.com.au`), and an organisation name matches when it is the
  same apart from case, punctuation and legal-form words (`ACME Pty. Ltd` is `Acme`).
- Affiliate domains and names are checked only when "Check affiliates" is on. A maximum age in days leaves out older
  listings (0, the default, reports all).
- It needs a free API PRO key from [my.ransomware.live](https://my.ransomware.live) (500,000 calls a month, fair use).
  Ransomware.live's [terms](https://www.ransomware.live/t&c) allow non-commercial use; commercial use needs its written
  approval first. It joins Full Footprint, Passive Only, API-Powered Scan and Investigation Mode once the key is saved.

## Cloudflare Radar

**Cloudflare Radar** (passive, free Cloudflare API token) looks the target up in what Cloudflare sees of the Internet:

- **Domains**: the domain's popularity rank (the exact rank for the top 100, otherwise the bucket it falls in, such as
  "top 2,000"), the countries where it ranks highest, and its content categories when Radar gives them, with a link to
  the domain's Radar page.
- **Addresses**: the network (AS) the address belongs to, reported as an AS member, and the hosting provider when
  Radar classes the network as hosting, cloud or content delivery.
- **URL Scanner** (needs the account ID and the URL Scanner Read permission): the recent public scans that people ran
  on the domain with Cloudflare's URL Scanner. A domain is reported as malicious when one of those scans, of the domain
  itself, was judged malicious, with a link to each scan. Host names are looked up as well only when "Check hosts" is
  on. The module only reads existing scans; it never starts one.

If the token lacks the URL Scanner permission, URL Scanner results are skipped and the rest goes on. It joins Full
Footprint, Passive Only, API-Powered Scan and Investigation Mode once the token is saved.

## Cloudflare Threat Intelligence

**Cloudflare Threat Intelligence** (passive, free Cloudflare API token and account ID) asks Cloudflare's Intel API what
it knows of the target from the traffic it handles and its resolvers:

- **Domains**: the content categories Cloudflare gives the domain, its security categories, and the addresses it
  resolved to recently, as a description. A domain in a threat category (malware, phishing, command and control,
  cryptomining, spam and so on) is reported as malicious; new, newly seen and parked domains are only described. The
  WHOIS record and registrar are reported for each domain. Host names are looked up as well only when "Check hosts"
  is on.
- **Addresses**: the network (AS) the address belongs to and the hosting provider when Cloudflare classes it as one.
  Addresses on Cloudflare's lists are reported as Tor exit nodes, VPN or proxy hosts, or as malicious for its malware
  and botnet command lists. Affiliate addresses are checked, for threats only, when "Check affiliates" is on.
- **Passive DNS** (IPv4): the host names seen on each of the target's addresses in the last 7 days. Those in the
  target are reported as host names, the rest as co-hosted sites, unless more than "maxcohost" (100) share the address,
  which means shared hosting or a CDN.
- **AS networks**: the networks an AS the target owns announces, unless it announces more than "max_netblocks" (500).

A free account gets 100 Intel lookups a month, and a domain or address takes two. When they are used up, the scan shows
"Quota used up" for this module and asks only for WHOIS records until those are refused too.

It joins Full Footprint, Passive Only, API-Powered Scan, Investigation Mode and Vulnerability Assessment once the token
and account ID are saved.

## Staying in scope

Every active module (port scanners, crawlers, web and TLS probes) is checked against the target before it runs and on
every request it makes. For a public target, a name that resolves to a private address, or that only your network
knows, is refused. Refusals are counted in the scan log. [How the scope guard works](../design/scope-guard.md).

## How long a scan takes

Phone, email and name searches usually finish in minutes. A domain can take hours: Full Footprint and Quick
Reconnaissance check account names across hundreds of sites, and the active tools work through every host found.
The scan page shows which modules are still working, and a scan whose worker dies is marked failed rather than left
running. Two scans run at a time; others wait as *Queued*. Two scans at once find what each finds alone, but take longer
where they share an API key's rate limit or your SearXNG server, because their requests take turns.
[What simultaneous scans share](../design/simultaneous-scans.md).

Scans are slower on purpose since 6.3.0. Port scans send at most 40 probes a second to one host, because many firewalls drop
what comes faster and an open port then looks closed ([Gentle scans](../design/gentle-scans.md)). Sources that did not answer are
asked again instead of being skipped, which can add minutes at the end: 3 to 5 for a service that stays dead, about 7.5 for
search engines that keep refusing, and up to about 15 for a site that keeps refusing the crawler
([Second chances](../design/second-chances.md)).

There is no speed limit over all tools together, so several at once can still be much for a small server or firewall. Before an
active scan, check that a reverse proxy in front of the target has free disk space and rotates its logs.

## Lists that are downloaded and compared on your server

Some checks do not ask a service about each name. They download the whole list when a scan first needs it, keep it, and
compare on your own server.

| Module | Checks | Fetched again after |
| --- | --- | --- |
| C2IntelFeeds | Addresses, netblocks and hostnames against command and control servers seen in the last 30 days | 24 hours |
| StopForumSpam | Addresses and netblocks against spammers seen in the last seven days | 24 hours |
| abuse.ch | Addresses, netblocks and hostnames against URLhaus's last 30 days (needs the abuse.ch Auth-Key) | 24 hours |
| botvrij.eu | Hostnames against its current indicator lists | 24 hours |
| Subdomain Takeover Checker | Hostnames against the subjack and can-i-take-over-xyz fingerprints | 24 hours |
| Cryptomining domain lists | Hostnames against the University of Toulouse and NoCoin cryptomining lists | 24 hours |
| ThreatFox | Hostnames against ThreatFox's malware domains of the last six months (needs the abuse.ch Auth-Key) | 24 hours |
| RansomLook | The target's domain, organisation name and your suppliers against every leak-site listing RansomLook holds | 6 hours |
| CVE exploitation (CISA KEV and EPSS) | CVEs found against CISA's catalogue of exploited flaws | 24 hours |

Change the hours in each module's `cacheperiod` setting. If a download fails, a copy up to seven days old is used and the
scan lists it under **Sources not fully checked**. A restart of the containers clears the copies.

For the URLhaus list, abuse.ch's `holdperiod` setting changes those seven days. It is in hours (default 168), counted from
when the copy was downloaded. Set it to `cacheperiod` or lower, or to 0, and an old copy is never used: if the download
fails, nothing is compared and the scan says so.

## Exploited flaws, phishing and email spoofing

| Module | What it reports | In these profiles |
| --- | --- | --- |
| CVE exploitation (CISA KEV and EPSS) | For each CVE found: whether attackers are known to use it, and FIRST's estimate that it is exploited in the next 30 days | Full Footprint, Investigation, Quick Reconnaissance, Passive Only, Vulnerability Assessment, Web Application Test, Network Service Test, IP Address Intelligence, External Tools Only |
| RansomLook | The target or a supplier named on a ransomware group's leak site | Full Footprint, Investigation, Quick Reconnaissance, Passive Only |
| PhishStats | Phishing pages on the target's addresses and domains, and pages that imitate them | Full Footprint, Investigation, Passive Only, Vulnerability Assessment, IP Address Intelligence |
| Email spoofing protection (SPF, DMARC, DKIM) | A missing or weak SPF or DMARC record | Full Footprint, Investigation, Quick Reconnaissance, Passive Only, Infrastructure Analysis, Vulnerability Assessment |

- **CVE numbers** are sent to FIRST (api.first.org) for the scores; nothing about the target is. A CVE that CISA lists,
  or that scores 50% or more (`epss_threshold`), is reported as a vulnerability. Others are kept as raw data.
- **PhishStats** is asked about your domains and addresses. Without a key it allows 50 lookups a day, with a free key
  150, so a large scan may reach the limit; the scan then lists it under **Sources not fully checked**. Its terms allow
  security research and do not allow passing its raw data on.
- **RansomLook** data is licensed CC BY 4.0: credit RansomLook when you pass its listings on.
- **DKIM** keys are published under names the sender chooses. Only common names are tried, so "none found" does not mean
  the domain has no DKIM.

## US registers: SEC and FINRA

Both are United States sources and need no key. A name that is not there says nothing about people or companies outside
those registers.

| Module | What it reports | In these profiles |
| --- | --- | --- |
| SEC EDGAR (US) | Filers of exactly the name searched: former names, business address, tickers, latest filings | Full Footprint, Investigation, Quick Reconnaissance, Passive Only, Person Name Intelligence |
| FINRA BrokerCheck (US) | Brokers, firms and advisers of exactly the name: registration status, employer or office, whether disclosures are on file | Full Footprint, Investigation, Quick Reconnaissance, Passive Only, Person Name Intelligence |

- **Names** of companies and people the scan finds are sent to these services. Affiliate company names are sent only if
  you turn on `check_affiliates`.
- **A common name** matches several people. SpiderFoot reports them all, up to 5 SEC filers and 10 BrokerCheck records,
  and lists the scan under **Sources not fully checked** when there were more.
- **The SEC** asks automated callers to give a contact email. `contact_email` is blank by default; set it if the SEC
  turns requests away.
- **FINRA's [terms](https://www.finra.org/investors/investing/working-with-investment-professional/about-brokercheck/permitted-uses)**
  permit BrokerCheck only for investor protection, academic, compliance, regulatory, personal and professional
  purposes. They forbid unsolicited marketing and set conditions on passing the data on. Turn the module off for work
  that does not fit.
