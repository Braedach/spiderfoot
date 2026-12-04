# Searches and profiles

A scan starts from one **target** and a set of modules chosen by a **profile**. New Scan offers several ways to choose.

## New Scan tabs

| Tab | What runs |
|---|---|
| **By Search Type** | you pick what kind of thing you are looking up; its profile runs (below) |
| **By Search Type, All Modules** | every reliable module for that target (error-prone and retired ones left out) |
| **By Profile** | the profile you choose, with its modules, thread limit and options |
| **By Required Data** | the modules that produce the kinds of data you tick, plus the modules that feed them |
| **By Module** | exactly the modules you tick |

Modules that need an API key are left out of a scan until their key is saved on the Modules page. The profiles that
mention "join once their key is saved" pick them up automatically.

## Search types

| Search | Example | Profile it runs | Accepts |
|---|---|---|---|
| Domain | `example.com` | Full Footprint | a domain or host name |
| IP address | `203.0.113.10` | IP Address Intelligence | an IPv4 or IPv6 address, or a range you own (`203.0.113.0/24`) |
| Email address | `name@example.com` | Email Address Intelligence | an email address |
| Phone number | `+61400000000` | Phone Number Intelligence | a number in international format |
| Person name | `Pat Example` | Person Name Intelligence | a full name (or a username) |
| ASN | `AS64496` | ASN Intelligence | an autonomous system number |

**A private address or range** (for example `10.20.30.0/24`) is an *internal* scan: it uses your network's own DNS
for local names, and nmap finds the live hosts in the range. [Internal and external testing](../design/internal-network-plan.md).

## Profiles

"Time limit" is the profile's run limit in minutes (none: runs until done). Profiles marked **authorised** will not
start until you confirm you are authorised to test the target, and a rerun asks again.

| Profile | What it does | Time limit |
|---|---|---|
| **Quick Reconnaissance** | Fast: modules that need no key and are not slow or invasive, plus one light crawl of the target's own site (at most 30 pages, 2 levels). That crawl is the only contact with the target. Can still take hours on a large domain, because account lookups are kept. | 30 |
| **Passive Only** | No module that contacts the target. | none |
| **Full Footprint** | Everything except Tor modules, including active ones. The Domain search. | none |
| **IP Address Intelligence** | Ownership, network, reputation, open ports and services, TLS and web fingerprints and known weaknesses for one address or a range you own. Neighbouring ranges are not followed. | 60 |
| **Email Address Intelligence** | Validity, pattern, breach, leaked-credential and account lookups, and the usernames and profiles they lead to. | 20 |
| **Phone Number Intelligence** | Carrier, region, country and infostealer-breach lookups. | 15 |
| **Person Name Intelligence** | Account, registry and leak-mention lookups; the usernames found are checked across 500+ sites and followed. | 15 |
| **ASN Intelligence** | Who operates an autonomous system, what it announces, and whether its netblocks appear on reputation feeds. No contact with any address unless you allow it for that ASN, and then only up to a hard cap. | 30 |
| **Social Media Discovery** | Social media profiles, usernames and public presence. | none |
| **Dark Web Scan** | Mentions on Tor hidden services, through sf-tor (Settings > System > Tor). | none |
| **Infrastructure Analysis** | DNS, ports, hosting, certificates and network mapping. | none |
| **Investigation Mode** | All modules tagged for deep investigation of a specific entity. | none |
| **API-Powered Scan** | Only modules that need an API key. | none |
| **External Tools Only** | Every external tool (nmap, nuclei, testssl.sh, whatweb, httpx, subfinder, naabu, katana, nikto and more). | 240 |
| **Minimal Scan** | DNS resolution and basic web checks: a quick check that scanning works. | 10 |
| **Web Application Test** (authorised) | Crawls one web application, finds its parameters and hidden paths, and tests them for cross-site scripting, SQL injection (detection only), known vulnerabilities, misconfigurations and weak TLS. | 240 |
| **Network Service Test** (authorised) | Read-only checks of the network services on one host: versions, and what SSH, FTP, SMB, mail, remote access, database, LDAP, DNS, HTTP and SNMP reveal (weak algorithms, anonymous access, missing signing, open resolvers). Never tries logins, exploits, fuzzing or denial of service. | 240 |
| **Vulnerability Assessment** (authorised) | Vulnerabilities, exposed services and security issues. | none |

## Staying in scope

Every active module (port scanners, crawlers, web and TLS probes) is checked against the target before it runs and on
every request it makes. For a public target, a name that resolves to a private address, or that only your network
knows, is refused. Refusals are counted in the scan log. [How the scope guard works](../design/scope-guard.md).

## How long a scan takes

Phone, email and name searches usually finish in minutes. A domain can take hours: Full Footprint and Quick
Reconnaissance check account names across hundreds of sites, and the active tools work through every host found.
The scan page shows which modules are still working, and a scan whose worker dies is marked failed rather than left
running. Two scans run at a time; others wait as *Queued*.
