# API keys

Most modules work without a key; keys add a lot of intelligence. Keys are entered in the web interface, never in the
environment file.

## Adding a key

1. Open the **Modules** page and the module you want. The tiles at the top show how many modules need a key and how
   many have one.
2. Paste the key and save.
3. Press **Test key**. It asks the service whether it accepts the key, without running a scan, and says one of: the key
   works, the key was refused, the key's quota or rate limit is used up, no key is entered, or the service did not
   answer. Every keyed module has a test except Telegram (its login is not a plain API key) and TikTok. A few services
   count the test against your quota; the result says so where that is known.

A saved key is never shown again: the field reads **Saved (hidden)**, and typing a new value replaces it. Only
administrators can save or test keys, or turn modules on and off.

**A module that needs a key is left out of every scan until its key is saved.** Once it is saved, the profiles that use
keyed modules pick it up without any change. A key that stops working (refused, quota used up, plan expired) is reported
in the scan's **Log** tab and under **Sources not fully checked** on its Summary tab; the module does not quietly return
nothing. How that works: [Quota guard](../design/quota-guard.md).

Logs show `***` in place of a key or password, also when a service takes its key in the web address.

Some services need a while before a new key works (Spamhaus DQS can take up to a day). If **Test key** refuses a key
you have just created, try again later before assuming it is wrong.

**Censys** now uses the Censys Platform API (version 3). Create a Personal Access Token in your Censys account and paste
it as the API key. If your plan has an organization, enter its ID in the organization field. The old API ID and secret no
longer work. **Test key** reads your credit balance and costs no credit. **Google Maps** uses the Geocoding API (version
4) and the same Google Cloud key as before; the Geocoding API must be enabled for that key's project, and the project
must have Google Cloud billing set up. Google lists it as an Essentials service: 10,000 free requests a month, then US$5
per 1,000 ([Google's price list](https://developers.google.com/maps/billing-and-pricing/pricing), December 2026).

**GitHub** works without a key, at 60 requests an hour. A key raises that: create a fine-grained personal access token
in your GitHub settings with read-only access to public repositories and nothing else.

**PhishStats** works without a key, at 50 lookups a day; a free key raises that to 150.

**ipapi.co (Modern)** works without a key on ipapi.co's anonymous allowance. A key comes with a plan from
[ipapi.co's pricing page](https://ipapi.co/pricing/), where a trial can also be asked for; copy it from your
[account page](https://ipapi.co/account/). ipapi.co may answer a server with a Cloudflare bot check (HTTP 403). The
module then stops and says so, and it is not proven that a key gets past that check.

**Maltiverse** works without a key, at about 20 lookups a day. A free account allows 25
([Maltiverse plans](https://docs.lumu.io/portal/en/kb/articles/maltiverse-plans), January 2027), so a key adds little,
and it is not on the **Recommended** list. To get one: create an account at [maltiverse.com](https://maltiverse.com),
activate it from the email, sign in, copy the API key from your account and paste it into the module's API key setting.
**Test key** uses one lookup.

**Have I Been Pwned** needs a key for anything beyond breaches of the target's own website. Core plans check e-mail
addresses and, for domains verified on your HIBP dashboard, list every breached address on the domain. A Pro plan (Pro
1 or higher) adds stealer logs: the addresses on a verified domain whose logins were captured by infostealer malware,
and the websites they were captured for. The module checks your plan once per scan and skips stealer logs on a Core
plan. The option **stealer_website_logins** (off by default) also lists every address whose login to the target's own
website was captured, customers included; turn it on only when that is in scope.

**Cloudflare Radar** and **Cloudflare Threat Intelligence** can share one Cloudflare API token (a free account is
enough):

1. Open [API Tokens](https://dash.cloudflare.com/profile/api-tokens) in Cloudflare.
2. Press Create Token, then choose Custom token.
3. Name it `spiderfoot`.
4. Add these three permissions, all set to Read:
   - Account > Radar
   - Account > URL Scanner
   - Account > Intel
5. Under account resources, choose your own account only.
6. Create the token (Cloudflare shows it only once) and enter it in both modules, with your account ID, which is on the
   dashboard's account home page.

**Cloudflare Radar** needs the URL Scanner permission and the account ID only for URL Scanner results; without them it
still gives rank and network details.
**Test key** makes one Radar rank lookup.

**Cloudflare Threat Intelligence** needs the Intel permission and the account ID. Passive DNS goes back at most 7 days; Cloudflare refuses an older start.
**Test key** reads one ASN overview.
A free account gets 100 Intel lookups a month, counted for the whole account. When they are used up, Test key says so
and the token is still good; a scan asks only for WHOIS records until those are refused too.

## Disabled modules

A disabled module is left out of every scan, however the scan is started. Open a module on the **Modules** page and press
**Enable** or **Disable** (administrators); the **Disabled** filter lists the ones that are off. A module ships disabled
when not everyone may use its service, and says who may on its entry. **Open Bug Bounty** is one: check that you may use
it before you enable it.

## Keys worth adding

On the **Modules** page, the **Recommended** filter lists the modules worth getting a key for, each with the reason and
what the key costs. New Scan has the same filter on its By Module tab. It only filters the list: it turns no module on
or off and changes no profile. Each entry says what it rests on: **proved useful in test scans** (the module gave results
there that other modules did not), or **recommended for what the source offers**. The second kind includes the threat
lists, which found nothing in test scans because the targets were clean, and services not yet tried with a key. A
service is left out when it adds little to a recommended one, or when its free plan is too small for a scan.

The table below goes further, by search type. Free plans change; check a plan's current limits before relying on it
(last checked in December 2026). Free first, then one or two paid options per
search type:

| Search type | Free keys, best first | Worth paying for |
|---|---|---|
| **Email address** | Have I Been Pwned (its own small fee), YouTube (for the usernames found), IntelligenceX, EmailRep, LeakIX; Hudson Rock needs no key | DeHashed (breach records, pay by credit) |
| **Phone number** | NumVerify (line type and original carrier; the free plan is HTTP only), Abstract, Neutrino (line type and original network), IPQualityScore (carrier, line type, prepaid/VoIP/leaked flags and, on some plans, the owner's name and linked email addresses), IntelligenceX | Twilio Lookup (pay per lookup: the carrier a number is on now, after porting, and its line type, worldwide; caller name for US numbers; line status when turned on) |
| **Domain** | Google Safe Browsing (non-commercial use only), VirusTotal, AlienVault OTX, Censys, Shodan, LeakIX, Ransomware.live (is the organisation or a supplier named on a ransomware leak site; non-commercial use), Cloudflare Radar (popularity rank, categories, URL Scanner verdicts; free Cloudflare account), Cloudflare Threat Intelligence (categories, threats, WHOIS; free Cloudflare account) | Shodan membership (US$49 once); SecurityTrails (DNS history, subdomains; from US$500 a month, and in December 2026 sources disagreed on whether a free plan still exists); Google Web Risk (Safe Browsing for commercial use, needs Google Cloud billing); Have I Been Pwned Pro (stealer logs for your own verified domains; costly) |
| **IP address** | AbuseIPDB, GreyNoise (the key needs a business e-mail address; 50 lookups a week), IPinfo, Shodan, VirusTotal, Censys, AlienVault OTX, Pulsedive, Scamalytics (fraud score, ISP risk, VPN/Tor/proxy; 5,000 lookups a month), Cloudflare Radar (the address's network and hosting provider), Cloudflare Threat Intelligence (Tor, VPN, proxy, malware and botnet lists; a week of passive DNS) | Shodan membership or Censys paid |
| **Person name** | IntelligenceX, YouTube; the web searches need no key, only your SearXNG server (Settings > Web Search) | Social Links (broad account discovery; commercial and costly) |
| **ASN / netblock** | Censys, Shodan, VirusTotal, IPinfo, Cloudflare Threat Intelligence (the networks an AS announces) | none needed |

Also free and useful for any search: abuse.ch (one Auth-Key covers the abuse.ch and ThreatFox modules), Netlas and
Spamhaus DQS. One Etherscan key covers both the Ethereum and the Arbitrum modules (Etherscan API V2; old Arbiscan keys
no longer work). BNB Smart Chain, TRON and Mastodon need no key. Spamhaus refuses lookups that arrive through a public DNS server, so with a DNS server set in Settings
(recommended, see [Install](install.md#7-set-the-dns-server)) it needs a DQS key.

Best value overall: Shodan membership for domains and addresses, IntelligenceX and DeHashed for people. Shodan, VirusTotal, Censys and
IntelligenceX each help more than one search type.

## Moving keys to another install

On the Modules page, **Export keys** writes every saved module key into one file, encrypted with a passphrase you choose
(scrypt and AES-256-GCM). **Import keys** on the other install reads it back: it first shows what it would change, and
replaces keys that are already set only if you ask it to. Both need an administrator account. A wrong passphrase or a
damaged file is refused before anything is changed.

## How keys are stored

- **Module API keys are stored in the database in plain text.** Anyone who can read the database, or a backup of it,
  can read them. Treat database dumps as secrets ([Install, backing up](install.md#11-back-up)).
- **AI provider keys** (**Settings > AI Connections**) are encrypted in the database with `SF_JWT_SECRET_KEY` from the settings
  file. Changing that secret makes them unreadable: enter them again.
- Keys are never written into scan records, and the scan settings view masks any that older builds stored there.
- Every page and API answer shows a saved key as `********`; sending that mask back keeps the saved value.
