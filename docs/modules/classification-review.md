# Module type review (step 3)

The proposed `ModuleType` for every module, for the owner to approve before step 3 applies it
([classification.md](classification.md), sections 4 and 5). **Approved by the owner on 5 December 2026, with every
recommendation, and applied in step 3.** The modules' own declarations are now the source; this page is the record of
the review.

How it was drafted: each module's current `meta` (categories, flags, data source, tool) gave a first answer; then the
code was searched for what it actually contacts (`fetch_url`, direct `requests` calls, DNS lookups, programs run), and
every module where the two disagreed, or where nothing said, was read by hand. The active modules list (11) is the
check: every module on it comes out with `contacts` including `target`.

## Results

| | |
|---|---|
| Modules | 267: 263 scan modules, 3 storage, `sfp__ai_threat_intel` (`sfp_example` is a test fixture, not reviewed) |
| `contacts` | third party 161; third party and dns 37; target 27; none 26; dns and target 10; dns 5; target and third party 1 |
| `reach` | public 200; any 65; internal 2 |
| `key` | none 162; required 99; optional 6 |
| `service.cost` | free 97; free with a key 88; paid 14; no service 68 |
| `results` | general 255; person record 6; identifier check 6 |
| Need a decision | 44 modules, in 10 groups (A to J below); the rest follow mechanically from today's metadata |

## Decisions

Each has a recommendation. Approving the table approves the recommendations unless a decision says otherwise.

**A. A fourth `contacts` value, `dns`: "asks the scan's DNS server".** Today's three values cannot describe a lookup.
The scan's DNS server is not the target and not an outside service that is told what the scan is about: public names go
to the encrypted server, internal names and private addresses to the network's own resolver. Without `dns`, either
every DNS module is "target" (and the scope guard would start gating plain lookups) or "none" (false). 52 modules
resolve names: 5 only do that (`sfp_dnsresolve`, `sfp_dnsraw`, `sfp_similar`, `sfp_tldsearch`, `sfp_tool_dnstwist`),
the rest as well as something else. **Recommended: add it.** It is a small change to `module_type.py`.

**B. Four tools ask outside sites, not the target.** `sfp_subfinder` and `sfp_tool_gau` query passive sources (many
sites); `sfp_tool_gitleaks` and `sfp_tool_trufflehog` clone public code repositories from code hosts. **Recommended:
`third_party`, reach public.**

**C. `sfp_tool_nbtscan` and `sfp_tool_onesixtyone`** (NetBIOS and SNMP) are almost never answered from the Internet.
**Recommended: reach internal** (left out of domain, email, phone, name and ASN scans; kept for address scans).

**D. Two modules fetch from the target but are not on the active modules list:** `sfp_binstring` (downloads files it
found) and `sfp_crossref` (fetches the pages of affiliated sites). **Recommended: `target`.** In step 4, when the
active list becomes a query, the scope guard starts gating them like the other active modules.

**E. Lists and the owner's own services.** **Recommended:** downloading a public list counts as `third_party`
(`sfp_hosting`, and `sfp_subdomain_takeover`'s fingerprint list); the owner's own services are not third parties
(`sfp_document_analyzer` sends uploads to the local Tika; `sfp_customfeed` reads a feed the owner configures), so those
two are `none`. `sfp_cloudfront` checks the target's own CNAME and headers: `target` and `dns`, no service (its AWS
documentation link is not a data source).

**F. Six modules flagged "needs a key" work without one** at lower limits: `sfp_botscout`, `sfp_cve_by_version`,
`sfp_netlas`, `sfp_spamhaus`, `sfp_stackoverflow`, `sfp_tiktok_osint`. **Recommended: key optional.** Five more had
options that only look like keys (database login, cookies, remote SSH for `sfp_tool_gobuster`): key none.

**G. Identifier checks and person records.** The two report lists disagree: `sfp_gravatar`, `sfp_keybase`, `sfp_venmo`,
`sfp_tool_user_scanner` and `sfp_tool_phonsint` are on both. **Recommended: `identifier_check`** for these and
`sfp_myspace`, meaning "asks a site about the exact identifier, and its answer is a record about that person". The
report then treats `sfp_myspace` as a record module as well; it is the only change.

**H. `sfp__ai_threat_intel` cannot run.** Its machine-learning libraries (scikit-learn, pandas) are not in the image,
so it stops at setup; it has never produced a result on the server. **Recommended: delete it** (in step 3). If kept:
Content Analysis, contacts none.

**I. "Passive" becomes "does not contact the target".** Profiles that select the Passive use case would then also
include 14 modules that are not marked Passive today, although they contact only outside services or the DNS server:
`sfp_advanced_correlation`, `sfp_ahmia`, `sfp_blockchain_analytics`, `sfp_hackertarget`, `sfp_onionsearch`,
`sfp_searxng`, `sfp_similar`, `sfp_tldsearch`, `sfp_tool_dnstwist`, `sfp_tool_trufflehog`, `sfp_torch`, and the
identity tools `sfp_tool_maigret`, `sfp_tool_user_scanner`, `sfp_tool_phonsint`. DNS guessing under the target's own
domain (`sfp_dnsbrute`, `sfp_dnscommonsrv`, `sfp_dnsneighbor`, `sfp_tool_dnsx`, `sfp_tool_massdns`) floods the target's
name servers, so it is `dns` and `target` and stays Active. **Recommended: accept the 14**, and step 3's proof lists them
as the only approved profile differences. The identity tools stay bounded by their own options (person targets only).

**J. Two fake data sources.** `sfp_advanced_correlation` declares website "N/A" but contacts nothing: `none`.
`sfp_blockchain_analytics` declares a made-up domain; it asks Blockchair, BlockCypher, Etherscan and Blockchain.com:
`third_party`.

## Found on the way (not type decisions)

- **19 modules call the web with `requests` (or `urllib`) directly**, bypassing SpiderFoot's fetch and with it the
  proxy, Tor and fetch settings: `sfp_4chan`, `sfp_adsbexchange`, `sfp_apileak`, `sfp_aprsfi`, `sfp_arbitrum`,
  `sfp_archiveorg`, `sfp_aviationstack`, `sfp_blockchain_analytics`, `sfp_bluesky`, `sfp_datalastic`, `sfp_dehashed`,
  `sfp_discord`, `sfp_document_analyzer` (to the local Tika, fine), `sfp_fullhunt`, `sfp_rocketreach`,
  `sfp_tool_katana`, `sfp_tool_phonsint`, `sfp_virustotal`, `sfp_zoomeye`. Some of these are only the key check.
- **`sfp_cloudfront` and `sfp_dnszonexfer` use dnspython's default resolver**, not the scan's: plain DNS that a gateway
  can rewrite (the rc.63 problem). The zone transfer itself must go to the target's name servers; the lookups before
  it should not.
- **`sfp_example` is a test fixture** in `modules/` (category "test"). It belongs with the tests.

These are separate fixes, after 6.2.0.

## The table

Contacts: `dns` is decision A. Key: the option(s) that hold it. Other: invasive, the program run, Tor, unreliable, and
`results` when not general. Service: host, cost, and "many sites" for `reach_out: many`. Network is direct and
reliability normal unless Other says otherwise. Decision: the group above that changed the module's row.

### Content Analysis (30)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp__ai_threat_intel` | none | any | none | normal | unreliable |  | H |
| `sfp_advanced_correlation` | none | any | none | normal |  |  | I, J |
| `sfp_base64` | none | any | none | normal |  |  |  |
| `sfp_binstring` | target | any | none | normal | unreliable |  | D |
| `sfp_bitcoin` | none | any | none | normal |  |  |  |
| `sfp_company` | none | any | none | normal |  |  |  |
| `sfp_cookie` | none | any | none | normal |  |  |  |
| `sfp_countryname` | none | any | none | normal |  |  |  |
| `sfp_creditcard` | none | any | none | normal | unreliable |  |  |
| `sfp_document_analyzer` | none | any | none | slow |  |  | E |
| `sfp_email` | none | any | none | normal |  |  |  |
| `sfp_errors` | none | any | none | normal |  |  |  |
| `sfp_ethereum` | none | any | none | normal |  |  |  |
| `sfp_filemeta` | target | any | none | normal |  |  |  |
| `sfp_hashes` | none | any | none | normal |  |  |  |
| `sfp_hosting` | third party | public | none | normal |  | github.com/client9/ipcat, free | E |
| `sfp_httpx` | target | any | none | slow | tool httpx |  |  |
| `sfp_iban` | none | any | none | normal | unreliable |  |  |
| `sfp_names` | none | any | none | normal | unreliable |  |  |
| `sfp_pageinfo` | none | any | none | normal |  |  |  |
| `sfp_phone` | none | any | none | normal | person record |  |  |
| `sfp_stackoverflow` | third party | public | optional (`api_key`) | normal | unreliable | www.stackexchange.com, free | F |
| `sfp_strangeheaders` | none | any | none | normal |  |  |  |
| `sfp_tool_gowitness` | target | any | none | slow | tool gowitness |  |  |
| `sfp_tool_whatweb` | target | any | none | normal | tool WhatWeb |  |  |
| `sfp_tron` | third party | public | none | normal |  | www.trongrid.io, free |  |
| `sfp_webanalytics` | none | any | none | normal |  |  |  |
| `sfp_webframework` | none | any | none | normal |  |  |  |
| `sfp_webserver` | none | any | none | normal |  |  |  |
| `sfp_whatcms` | third party | public | required (`api_key`) | slow |  | whatcms.org, free with key |  |

### Crawling and Scanning (33)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_azureblobstorage` | third party | public | none | normal |  | azure.microsoft.com/en-in/services/storage/blobs, free |  |
| `sfp_certspotter` | dns, third party | public | required (`api_key`) | normal |  | sslmate.com/certspotter, free with key |  |
| `sfp_crossref` | dns, target | any | none | normal |  |  | D |
| `sfp_digitaloceanspace` | third party | public | none | normal |  | www.digitalocean.com/products/spaces, free |  |
| `sfp_googleobjectstorage` | third party | public | none | normal |  | cloud.google.com/storage, free |  |
| `sfp_intfiles` | target | any | none | normal |  |  |  |
| `sfp_junkfiles` | target | any | none | slow | invasive, unreliable |  |  |
| `sfp_nmap` | dns, target | any | none | slow | invasive, tool Nmap |  |  |
| `sfp_nuclei` | target | any | none | slow | invasive, tool Nuclei |  |  |
| `sfp_portscan_tcp` | target | any | none | slow | invasive |  |  |
| `sfp_s3bucket` | third party | public | none | normal |  | aws.amazon.com/s3, free |  |
| `sfp_spider` | target | any | none | slow |  |  |  |
| `sfp_sslcert` | dns, target | any | none | fast |  |  |  |
| `sfp_subdomain_takeover` | target, third party | public | none | normal |  | github.com/EdOverflow/can-i-take-over-xyz, free | E |
| `sfp_tool_arjun` | target | any | none | slow | invasive, tool arjun |  |  |
| `sfp_tool_dalfox` | target | any | none | slow | invasive, tool dalfox |  |  |
| `sfp_tool_ffuf` | target | any | none | slow | invasive, tool ffuf |  |  |
| `sfp_tool_gitleaks` | third party | public | none | slow | tool gitleaks | github.com/gitleaks/gitleaks, free | B |
| `sfp_tool_gobuster` | target | any | none | slow | invasive, tool Gobuster |  |  |
| `sfp_tool_katana` | target | any | none | slow | invasive, tool katana |  |  |
| `sfp_tool_masscan` | target | any | none | slow | invasive, tool masscan |  |  |
| `sfp_tool_naabu` | target | any | none | normal | invasive, tool naabu |  |  |
| `sfp_tool_nbtscan` | target | internal | none | slow | tool nbtscan |  | C |
| `sfp_tool_nikto` | target | any | none | slow | invasive, tool nikto |  |  |
| `sfp_tool_onesixtyone` | target | internal | none | normal | tool onesixtyone |  | C |
| `sfp_tool_snallygaster` | target | any | none | normal | tool snallygaster |  |  |
| `sfp_tool_sqlmap` | target | any | none | slow | invasive, tool sqlmap.py |  |  |
| `sfp_tool_sslscan` | target | any | none | normal | tool sslscan |  |  |
| `sfp_tool_sslyze` | target | any | none | slow | tool sslyze |  |  |
| `sfp_tool_testsslsh` | target | any | none | normal | tool testssl.sh |  |  |
| `sfp_tool_tlsx` | target | any | none | normal | tool tlsx |  |  |
| `sfp_tool_trufflehog` | third party | public | none | slow | tool TruffleHog | github.com/trufflesecurity/trufflehog, free | B, I |
| `sfp_tool_wafw00f` | target | any | none | normal | tool WAFW00F |  |  |

### DNS (12)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_dnsbrute` | dns, target | any | none | normal |  |  | A |
| `sfp_dnscommonsrv` | dns, target | any | none | slow |  |  | A |
| `sfp_dnsneighbor` | dns, target | any | none | normal |  |  | A |
| `sfp_dnsraw` | dns | any | none | normal |  |  | A |
| `sfp_dnsresolve` | dns | any | none | fast |  |  | A |
| `sfp_dnszonexfer` | dns, target | any | none | fast |  |  |  |
| `sfp_opennic` | dns, third party | public | none | normal |  | www.opennic.org, free |  |
| `sfp_similar` | dns | any | none | normal |  |  | A, I |
| `sfp_tldsearch` | dns | any | none | slow |  |  | A, I |
| `sfp_tool_dnstwist` | dns | any | none | normal | tool DNSTwist |  | A, I |
| `sfp_tool_dnsx` | dns, target | any | none | normal | tool dnsx |  | A |
| `sfp_tool_massdns` | dns, target | any | none | slow | tool massdns |  | A |

### Leaks, Dumps and Breaches (12)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_apileak` | third party | public | required (`github_token`) | normal |  | github.com, free with key |  |
| `sfp_citadel` | third party | public | required (`api_key`) | normal |  | leak-lookup.com, free with key |  |
| `sfp_dehashed` | third party | public | required (`api_key`) | normal |  | www.dehashed.com, paid |  |
| `sfp_h1nobbdde` | third party | public | none | normal |  | www.nobbd.de, free |  |
| `sfp_haveibeenpwned` | third party | public | required (`api_key`) | fast |  | haveibeenpwned.com, paid |  |
| `sfp_hudsonrock` | third party | public | none | normal | person record | www.hudsonrock.com, free |  |
| `sfp_leakcheck` | third party | public | required (`api_key`) | normal |  | leakcheck.io, paid |  |
| `sfp_leakix` | dns, third party | public | required (`api_key`) | fast |  | leakix.net, free with key |  |
| `sfp_openbugbounty` | third party | public | none | normal |  | www.openbugbounty.org, free |  |
| `sfp_pastebin` | third party | public | required (`api_key`) | normal |  | pastebin.com, free with key |  |
| `sfp_wikileaks` | third party | public | none | normal |  | wikileaks.org, free |  |
| `sfp_zoneh` | third party | public | none | normal |  | zone-h.org, free |  |

### Passive DNS (13)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_bevigil` | third party | public | required (`api_key`) | normal |  | bevigil.com/osint-api, free with key |  |
| `sfp_dnsdumpster` | dns, third party | public | required (`api_key`) | normal |  | dnsdumpster.com, free with key |  |
| `sfp_google_tag_manager` | dns, third party | public | none | normal |  | tagmanager.google.com, free |  |
| `sfp_hackertarget` | dns, third party | public | none | normal |  | hackertarget.com, free | I |
| `sfp_hostio` | third party | public | required (`api_key`) | normal |  | host.io, free with key |  |
| `sfp_mnemonic` | dns, third party | public | none | normal |  | www.mnemonic.no, free |  |
| `sfp_networksdb` | third party | public | required (`api_key`) | normal |  | networksdb.io, free with key |  |
| `sfp_projectdiscovery` | dns, third party | public | required (`api_key`) | normal |  | chaos.projectdiscovery.io, free with key |  |
| `sfp_rapiddns` | third party | public | none | normal |  | rapiddns.io, free |  |
| `sfp_subdomainradar` | third party | public | required (`api_key`) | normal |  | subdomainradar.io, free with key |  |
| `sfp_subfinder` | third party | public | none | fast | tool subfinder | github.com/projectdiscovery/subfinder, free, many sites | B |
| `sfp_validin` | third party | public | required (`api_key`) | normal |  | validin.com, free with key |  |
| `sfp_zetalytics` | dns, third party | public | required (`api_key`) | normal |  | zetalytics.com, free with key |  |

### Public Registries (9)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_arin` | third party | public | none | normal |  | www.arin.net, free |  |
| `sfp_blockchain` | third party | public | none | fast |  | www.blockchain.com, free |  |
| `sfp_bnb` | third party | public | none | normal |  | www.bnbchain.org, free |  |
| `sfp_bugbounty` | third party | public | required (`bugcrowd_api_token`, `hackerone_api_token`, `intigriti_api_token`) | fast |  | www.hackerone.com, free with key |  |
| `sfp_etherscan` | third party | public | required (`api_key`) | normal |  | etherscan.io, free with key |  |
| `sfp_keybase` | third party | public | none | normal | identifier check | keybase.io, free | G |
| `sfp_pgp` | third party | public | none | normal |  | keys.openpgp.org, free |  |
| `sfp_ripe` | third party | public | none | normal |  | www.ripe.net, free |  |
| `sfp_whois` | third party | public | none | fast |  | www.iana.org/whois, free |  |

### Real World (11)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_googlemaps` | third party | public | required (`api_key`) | normal |  | cloud.google.com/maps-platform, free with key |  |
| `sfp_ipapico` | third party | public | none | normal |  | ipapi.co, free with key |  |
| `sfp_ipapico_modern` | third party | public | none | normal |  | ipapi.co, free with key |  |
| `sfp_ipapicom` | third party | public | required (`api_key`) | normal |  | ipapi.com, free with key |  |
| `sfp_ipinfo` | third party | public | required (`api_key`) | normal |  | ipinfo.io, free with key |  |
| `sfp_ipinfo_modern` | third party | public | required (`api_key`) | normal |  | ipinfo.io, free with key |  |
| `sfp_ipstack` | third party | public | required (`api_key`) | normal |  | ipstack.com, free with key |  |
| `sfp_numverify` | third party | public | required (`api_key`) | normal |  | numverify.com, free with key |  |
| `sfp_openstreetmap` | third party | public | none | normal |  | www.openstreetmap.org, free |  |
| `sfp_seon` | third party | public | required (`api_key`) | normal |  | seon.io, paid |  |
| `sfp_sociallinks` | third party | public | required (`api_key`) | normal |  | sociallinks.io, paid |  |

### Reputation Systems (65)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_abusech` | third party | public | required (`api_key`) | normal |  | www.abuse.ch, free with key |  |
| `sfp_abuseipdb` | third party | public | required (`api_key`) | normal |  | www.abuseipdb.com, free with key |  |
| `sfp_adblock` | third party | public | none | normal |  | adblockplus.org, free with key |  |
| `sfp_adguard_dns` | dns, third party | public | none | normal |  | adguard.com, free |  |
| `sfp_alienvault` | dns, third party | public | required (`api_key`) | normal |  | otx.alienvault.com, free with key |  |
| `sfp_alienvaultiprep` | third party | public | none | normal |  | cybersecurity.att.com, free |  |
| `sfp_arbitrum` | third party | public | required (`api_key`) | normal |  | arbiscan.io, free with key |  |
| `sfp_bambenek` | third party | public | none | slow |  | www.bambenekconsulting.com, free |  |
| `sfp_bitcoinwhoswho` | third party | public | required (`api_key`) | normal |  | bitcoinwhoswho.com, free with key |  |
| `sfp_blocklistde` | third party | public | none | normal |  | www.blocklist.de/en/index.html, free |  |
| `sfp_botscout` | third party | public | optional (`api_key`) | normal |  | botscout.com, free | F |
| `sfp_botvrij` | third party | public | none | normal |  | botvrij.eu, free |  |
| `sfp_cinsscore` | third party | public | none | normal |  | cinsscore.com, free |  |
| `sfp_circllu` | third party | public | required (`api_key_login`, `api_key_password`) | normal |  | www.circl.lu, free with key |  |
| `sfp_cleanbrowsing` | dns, third party | public | none | normal |  | cleanbrowsing.org, free |  |
| `sfp_cleantalk` | third party | public | none | normal |  | cleantalk.org, free |  |
| `sfp_cloudflaredns` | dns, third party | public | none | normal |  | www.cloudflare.com, free |  |
| `sfp_cloudfront` | dns, target | public | none | normal |  |  | E |
| `sfp_coinblocker` | third party | public | none | normal |  | zerodot1.gitlab.io/CoinBlockerListsWeb, free |  |
| `sfp_comodo` | dns, third party | public | none | normal |  | www.comodo.com/secure-dns, free |  |
| `sfp_customfeed` | none | any | none | normal |  |  | E |
| `sfp_cve_by_version` | third party | public | optional (`github_token`, `nvd_api_key`) | slow |  | nvd.nist.gov, free | F |
| `sfp_cybercrimetracker` | third party | public | none | normal |  | cybercrime-tracker.net, free |  |
| `sfp_debounce` | third party | public | none | normal | person record | debounce.io, free |  |
| `sfp_dns_for_family` | dns, third party | public | none | normal |  | dnsforfamily.com, free |  |
| `sfp_dronebl` | dns, third party | public | none | normal |  | dronebl.org, free |  |
| `sfp_emergingthreats` | third party | public | none | normal |  | rules.emergingthreats.net, free |  |
| `sfp_fortinet` | third party | public | none | normal |  | www.fortiguard.com, free |  |
| `sfp_fraudguard` | third party | public | required (`fraudguard_api_key_account`, `fraudguard_api_key_password`) | normal |  | fraudguard.io, free with key |  |
| `sfp_googlesafebrowsing` | third party | public | required (`api_key`) | slow |  | developers.google.com/safe-browsing/v4/lookup-api, free with key |  |
| `sfp_grayhatwarfare` | third party | public | required (`api_key`) | normal |  | buckets.grayhatwarfare.com, free with key |  |
| `sfp_greensnow` | third party | public | none | normal |  | greensnow.co, free |  |
| `sfp_greynoise` | third party | public | required (`api_key`) | normal |  | greynoise.io, free with key |  |
| `sfp_greynoise_community` | third party | public | required (`api_key`) | normal |  | greynoise.io, free with key |  |
| `sfp_honeypot` | dns, third party | public | required (`api_key`) | normal |  | www.projecthoneypot.org, free with key |  |
| `sfp_hybrid_analysis` | dns, third party | public | required (`api_key`) | normal |  | www.hybrid-analysis.com, free with key |  |
| `sfp_ipqualityscore` | third party | public | required (`api_key`) | normal |  | www.ipqualityscore.com, free with key |  |
| `sfp_ipregistry` | third party | public | required (`api_key`) | normal |  | ipregistry.co, free with key |  |
| `sfp_isc` | third party | public | none | normal |  | isc.sans.edu, free |  |
| `sfp_luminar` | third party | public | required (`api_key`) | normal |  | www.luminar.com, paid |  |
| `sfp_maltiverse` | third party | public | none | normal |  | maltiverse.com, free |  |
| `sfp_malwarepatrol` | third party | public | required (`api_key`) | normal |  | www.malwarepatrol.net, free with key |  |
| `sfp_metadefender` | third party | public | required (`api_key`) | normal |  | metadefender.opswat.com, free with key |  |
| `sfp_nameapi` | third party | public | required (`api_key`) | normal |  | www.nameapi.org, free with key |  |
| `sfp_neutrinoapi` | third party | public | required (`api_key`) | normal |  | www.neutrinoapi.com, free with key |  |
| `sfp_onyphe` | dns, third party | public | required (`api_key`) | normal |  | www.onyphe.io, free with key |  |
| `sfp_opendns` | dns, third party | public | none | normal |  | www.opendns.com, free |  |
| `sfp_openphish` | third party | public | none | normal |  | openphish.com, free |  |
| `sfp_phishtank` | third party | public | none | normal |  | phishtank.com, free |  |
| `sfp_pulsedive` | third party | public | required (`api_key`) | normal |  | pulsedive.com, free with key |  |
| `sfp_quad9` | dns, third party | public | none | normal |  | quad9.net, free |  |
| `sfp_recordedfuture` | third party | public | required (`api_key`) | normal |  | www.recordedfuture.com, paid |  |
| `sfp_spamcop` | dns, third party | public | none | normal |  | www.spamcop.net, free |  |
| `sfp_spamhaus` | dns, third party | public | optional (`dqs_key`) | normal |  | www.spamhaus.org, free | F |
| `sfp_spur` | third party | public | required (`api_key`) | normal |  | spur.us, paid |  |
| `sfp_stevenblack_hosts` | third party | public | none | normal |  | github.com/StevenBlack/hosts, free |  |
| `sfp_surbl` | dns, third party | public | none | normal |  | www.surbl.org, free |  |
| `sfp_threatfox` | third party | public | required (`api_key`) | normal |  | threatfox.abuse.ch, free with key |  |
| `sfp_uceprotect` | dns, third party | public | none | normal |  | www.uceprotect.net, free |  |
| `sfp_virustotal` | dns, third party | public | required (`api_key`) | fast |  | www.virustotal.com, free with key |  |
| `sfp_voipbl` | third party | public | none | normal |  | voipbl.org, free |  |
| `sfp_vxvault` | third party | public | none | normal |  | vxvault.net, free |  |
| `sfp_wpscan` | third party | public | required (`api_key`) | normal |  | wpscan.com, free with key |  |
| `sfp_xforce` | dns, third party | public | required (`xforce_api_key`, `xforce_api_key_password`) | normal |  | exchange.xforce.ibmcloud.com, free with key |  |
| `sfp_yandexdns` | dns, third party | public | none | normal |  | yandex.com, free |  |

### Search Engines (53)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_abstractapi` | third party | public | required (`companyenrichment_api_key`, `ipgeolocation_api_key`, `phonevalidation_api_key`) | normal |  | app.abstractapi.com, free with key |  |
| `sfp_adsbexchange` | third party | public | required (`api_key`) | normal |  | www.adsbexchange.com, paid |  |
| `sfp_ahmia` | third party | public | none | normal | tor | ahmia.fi, free | I |
| `sfp_apple_itunes` | third party | public | none | normal |  | itunes.apple.com, free with key |  |
| `sfp_aprsfi` | third party | public | required (`api_key`) | normal |  | aprs.fi, free with key |  |
| `sfp_archiveorg` | third party | public | none | slow |  | archive.org, free |  |
| `sfp_aviationstack` | third party | public | required (`api_key`) | normal |  | aviationstack.com, free with key |  |
| `sfp_binaryedge` | dns, third party | public | required (`binaryedge_api_key`) | fast |  | www.binaryedge.io, free with key |  |
| `sfp_builtwith` | third party | public | required (`api_key`) | normal |  | builtwith.com, free with key |  |
| `sfp_c99` | dns, third party | public | required (`api_key`) | normal |  | api.c99.nl, paid |  |
| `sfp_censys` | third party | public | required (`censys_api_key_secret`, `censys_api_key_uid`) | fast |  | censys.io, free with key |  |
| `sfp_cisco_umbrella` | third party | public | required (`api_key`) | normal |  | umbrella.cisco.com/products/investigate, free with key |  |
| `sfp_commoncrawl` | third party | public | none | normal |  | commoncrawl.org, free |  |
| `sfp_crt` | dns, third party | public | none | fast |  | crt.sh, free |  |
| `sfp_datalastic` | third party | public | required (`api_key`) | normal |  | datalastic.com, paid |  |
| `sfp_deepinfo` | dns, third party | public | required (`api_key`) | normal |  | deepinfo.com, paid |  |
| `sfp_emailformat` | third party | public | none | fast | person record | www.email-format.com, free |  |
| `sfp_emailrep` | third party | public | required (`api_key`) | normal |  | emailrep.io, free with key |  |
| `sfp_focsec` | third party | public | required (`api_key`) | normal |  | focsec.com, free with key |  |
| `sfp_fofa` | third party | public | required (`api_key`) | normal |  | fofa.info, free with key |  |
| `sfp_fullcontact` | third party | public | required (`api_key`) | normal |  | www.fullcontact.com, free with key |  |
| `sfp_fullhunt` | dns, third party | public | required (`api_key`) | normal |  | fullhunt.io, free with key |  |
| `sfp_gleif` | third party | public | none | normal |  | search.gleif.org, free |  |
| `sfp_googlesearch` | third party | public | required (`api_key`) | normal |  | developers.google.com/custom-search, free with key |  |
| `sfp_grep_app` | dns, third party | public | none | normal |  | grep.app, free |  |
| `sfp_hunter` | third party | public | required (`api_key`) | fast |  | hunter.io, free with key |  |
| `sfp_hunterhow` | third party | public | required (`api_key`) | normal |  | hunter.how, free with key |  |
| `sfp_intelx` | third party | public | required (`api_key`) | normal |  | intelx.io, free with key |  |
| `sfp_internetdb` | third party | public | none | normal |  | internetdb.shodan.io, free |  |
| `sfp_jsonwhoiscom` | third party | public | required (`api_key`) | normal |  | jsonwhois.com, free with key |  |
| `sfp_koodous` | third party | public | required (`api_key`) | normal |  | koodous.com/apks, free with key |  |
| `sfp_netlas` | third party | public | optional (`api_key`) | normal |  | netlas.io, free | F |
| `sfp_onionsearch` | third party | public | none | slow | tor | github.com/apurvsinghgautam/robin, free | I |
| `sfp_opencorporates` | third party | public | required (`api_key`) | normal |  | opencorporates.com, free with key |  |
| `sfp_publicwww` | third party | public | required (`api_key`) | normal |  | publicwww.com, free with key |  |
| `sfp_reversewhois` | third party | public | none | normal |  | www.reversewhois.io, free |  |
| `sfp_rocketreach` | third party | public | required (`api_key`) | normal |  | rocketreach.co, free with key |  |
| `sfp_searxng` | third party | public | none | slow |  | docs.searxng.org, free | I |
| `sfp_securitytrails` | third party | public | required (`api_key`) | normal |  | securitytrails.com, free with key |  |
| `sfp_shodan` | third party | public | required (`api_key`) | fast |  | www.shodan.io, free with key |  |
| `sfp_skymem` | third party | public | none | normal |  | www.skymem.info, free |  |
| `sfp_snov` | third party | public | required (`api_key_client_id`, `api_key_client_secret`) | normal |  | snov.io, free with key |  |
| `sfp_textmagic` | third party | public | required (`api_key`, `api_key_username`) | normal |  | www.textmagic.com, free with key |  |
| `sfp_tool_gau` | third party | public | none | normal | tool gau | github.com/lc/gau, free, many sites | B |
| `sfp_torch` | third party | public | none | normal | tor | torchsearch.wordpress.com, free | I |
| `sfp_twilio` | third party | public | required (`api_key_account_sid`, `api_key_auth_token`) | normal |  | www.twilio.com, free with key |  |
| `sfp_urlscan` | dns, third party | public | none | normal |  | urlscan.io, free |  |
| `sfp_viewdns` | third party | public | required (`api_key`) | normal |  | viewdns.info, free with key |  |
| `sfp_whoisfreaks` | third party | public | required (`api_key`) | slow |  | whoisfreaks.com, free with key |  |
| `sfp_whoisology` | third party | public | required (`api_key`) | normal |  | whoisology.com, paid |  |
| `sfp_whoisxmlapi` | dns, third party | public | required (`api_key`) | normal |  | www.whoisxmlapi.com, free with key |  |
| `sfp_whoxy` | third party | public | required (`api_key`) | normal |  | www.whoxy.com, paid |  |
| `sfp_zoomeye` | third party | public | required (`api_key`) | normal |  | www.zoomeye.org, free with key |  |

### Secondary Networks (6)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_blockchain_analytics` | third party | public | required (`blockchair_api_key`, `blockcypher_api_key`, `etherscan_api_key`) | normal |  | blockchair.com, free | I, J |
| `sfp_iknowwhatyoudownload` | third party | public | required (`api_key`) | normal |  | iknowwhatyoudownload.com/en/peer, free with key |  |
| `sfp_multiproxy` | third party | public | none | normal |  | multiproxy.org, free |  |
| `sfp_torexits` | third party | public | none | normal |  | metrics.torproject.org, free |  |
| `sfp_wigle` | third party | public | required (`api_key_encoded`) | normal |  | wigle.net, free with key |  |
| `sfp_wikipediaedits` | third party | public | none | normal |  | www.wikipedia.org, free |  |

### Social Media (20)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp_4chan` | third party | public | none | normal |  | www.4chan.org, free |  |
| `sfp_accounts` | third party | public | none | normal |  | github.com/WebBreacher/WhatsMyName, free, many sites |  |
| `sfp_aparat` | third party | public | none | normal |  | www.aparat.com, free |  |
| `sfp_bluesky` | third party | public | required (`access_token`, `username`) | normal |  | bsky.app, free with key |  |
| `sfp_dideo` | third party | public | none | normal |  | www.dideo.ir, free |  |
| `sfp_discord` | third party | public | required (`bot_token`) | normal |  | discord.com, free with key |  |
| `sfp_flickr` | dns, third party | public | required (`api_key`) | normal |  | www.flickr.com, free with key |  |
| `sfp_github` | third party | public | none | normal | person record | github.com, free |  |
| `sfp_gravatar` | third party | public | none | normal | identifier check | secure.gravatar.com, free | G |
| `sfp_mastodon` | third party | public | none | normal |  | joinmastodon.org, free |  |
| `sfp_myspace` | third party | public | none | normal | identifier check | myspace.com, free | G |
| `sfp_slideshare` | third party | public | none | normal |  | www.slideshare.net, free |  |
| `sfp_social` | none | any | none | normal |  |  |  |
| `sfp_socialprofiles` | third party | public | required (`google_api_key`) | slow |  | developers.google.com/custom-search, free with key |  |
| `sfp_telegram` | third party | public | required (`api_hash`, `api_id`) | normal |  | telegram.org, free with key |  |
| `sfp_tiktok_osint` | third party | public | optional (`api_key`, `api_secret`) | normal |  | www.tiktok.com, free | F |
| `sfp_tool_maigret` | third party | public | none | slow | tool Maigret, person record | github.com/soxoj/maigret, free, many sites | I |
| `sfp_tool_phonsint` | third party | public | none | slow | tool phonsint, identifier check | github.com/kaifcodec/phonsint, free, many sites | G, I |
| `sfp_tool_user_scanner` | third party | public | none | slow | tool user-scanner, identifier check | github.com/kaifcodec/user-scanner, free, many sites | G, I |
| `sfp_venmo` | third party | public | none | normal | identifier check | venmo.com, free | G |

### Storage (3)

| Module | Contacts | Reach | Key | Speed | Other | Service | Decision |
|---|---|---|---|---|---|---|---|
| `sfp__stor_db` | none | any | none | slow |  |  |  |
| `sfp__stor_jsonl` | none | any | none | normal |  |  |  |
| `sfp__stor_stdout` | none | any | none | normal |  |  |  |
