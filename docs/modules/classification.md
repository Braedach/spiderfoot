# How modules are classified

Every module declares what it is in a `meta` block. Scans, profiles, the scope guard, key handling and the
Documentation page all choose and describe modules from it. This page says what the fields are today, what is wrong
with them, the classification we are moving to, and the plan to get there.

Status: **today's fields (sections 1-2) are current. The new fields (section 3) are a plan, not built yet.**

## 1. The fields today

Counts are for the 265 scan modules plus the 3 storage modules (`sfp__stor_*`), on 4 December 2026.

| Field | Values | Set by | Read by |
|---|---|---|---|
| `categories` | 11 categories (Reputation Systems 65, Search Engines 52, Crawling and Scanning 33, Content Analysis 28, Social Media 20, Passive DNS 13, Leaks/Dumps/Breaches 12, DNS 12, Real World 11, Public Registries 9, Secondary Networks 6) | the module | Modules page grouping; profiles (`include_categories`) |
| `useCases` | `Passive` (210), `Investigate` (237), `Footprint` (175); a module lists one or more | the module | profiles (`use_cases`); the Documentation page's Passive/Active marking |
| `flags` | `apikey` 102, `slow` 36, `tool` 30, `invasive` 13, `errorprone` 6, `tor` 3, `interactive` 1 | the module | profiles (`exclude_flags`); key handling (`apikey`); the scanner's invasive gate (`invasive`) |
| `dataSource` | the outside service: website, pricing model, references | the module (228 have one) | the Documentation page (source link) |
| `toolDetails` | the program an external-tool module runs | the module (32) | the Documentation page |

**Worked out, not declared:**

- **Kind** (Documentation page, since rc.1): `Invasive` if flagged `invasive`; `Passive` if its use cases include
  `Passive`; otherwise `Active`; `Storage` for the storage modules.
- **Key status** (Modules page): needs a key, key exists, key missing.

What upstream meant by the use cases: **Passive** never touches the target; **Footprint** maps the target's perimeter;
**Investigate** is for a target suspected of being malicious. In practice Footprint and Investigate are on almost every
module and select very little.

## 2. What is wrong with it

1. **Nothing says whether a module suits a public or a private target.** An internal scan (rc.67, a `/24` range) sent
   every private address to outside services: Shodan answered "Invalid IP" 255 times, RapidDNS returned 1,847
   "co-hosted sites" (public domains whose DNS points at a private address), and WHOIS, InternetDB and the country
   lookup were asked too. That is wasted quota, noise in the results, and the internal layout handed to third parties.
   85 modules that ask an outside service accept IP addresses.
2. **"Passive" mixes two different things:** modules that ask a third party, and modules that only analyse what the scan
   already found (extractors such as `sfp_email`, `sfp_phone`, `sfp_hashes`, `sfp_iban`) and contact nothing. The
   second kind is safe in any scan; the first is not safe with private data.
3. **Some declarations are wrong or missing.** 2 modules' `meta` cannot be read without running them
   (`sfp_datalastic`, `sfp_filemeta`); 5 use `group` instead of `useCases`; 6 have no `flags`; 1 uses `labels`;
   `sfp_example` has the category `test`; stray flags (`enterprise`, `ai`, `ml`, `security`) mean nothing to any reader.
   `spiderfoot/plugins/module_audit.py` knows the allowed values but nothing makes a module pass it.
4. **A second, separate table.** The AI scan planner (`spiderfoot/ai/scan_config.py`) keeps its own hand-written
   description of 32 modules (passive or not, target types, speed). Three of its entries are for modules that no longer
   exist (`sfp_darkweb`, `sfp_httpheaders`, `sfp_tlsscan`).
5. **Profiles are hand-kept lists.** 11 profiles name their modules one by one, because the fields above are
   too vague to select by. Each new or removed module means editing those lists.
6. **Nothing documented any of this** for someone writing a module.

## 3. The classification we are moving to

Each module answers three questions, plus the flags it already has:

| Field | Question | Values |
|---|---|---|
| `contacts` | Whom does it send data to? | `none`: analyses what the scan already found. `target`: connects to the target itself (DNS to its servers, its web pages, its ports). `third_party`: asks an outside service about the target. A module that does both lists both. |
| `reach` | Which targets is it useful for? | `public`: internet targets only. `internal`: private networks only. `any`. |
| `categories` | What kind of information? | unchanged |
| `flags` | Anything else to know? | `apikey`, `tool`, `slow`, `invasive`, `tor`, `errorprone`, `interactive` only |

**Kind** on the Documentation page then comes from `contacts` and the `invasive` flag: `none` and `third_party` are
Passive, `target` is Active, `invasive` is Invasive. `useCases` is kept until the profiles no longer read it, then
retired.

**Rules that use the new fields:**

1. **No private data to outside services.** A module whose `contacts` include `third_party` is not given a private or
   reserved address, an internal network range, or an internal host name, in any scan. The check runs when the event is
   delivered to the module, so it also covers a public scan that finds a private address (a DNS record pointing at
   `10.20.30.40`). The scan log counts what was not sent and why. "Internal" uses the same definition as the scope
   guard ([scope-guard.md](../design/scope-guard.md)).
2. **Module choice follows the target.** An internal scan leaves out `reach: public` modules; a domain, email, phone,
   name or ASN scan leaves out `reach: internal` ones. New Scan says how many were left out and why.
3. **Profiles select by field** (for example "internal network": `reach` internal or any, no `invasive` unless
   authorised) instead of hand-kept lists, wherever a field says it.
4. **Every module must declare** `contacts`, `reach`, `categories` and `flags` with allowed values. A unit test runs the
   module audit over all modules and fails otherwise.

### First pass, worked out from today's metadata

| Rule | Modules | Then |
|---|---|---|
| Has a `dataSource` website and is not a tool | 178 | `contacts: third_party`, `reach: public` (spot-checked) |
| External tool | 32 | `contacts: target`, `reach: any`, except network-local tools (`sfp_tool_nbtscan`, `sfp_tool_onesixtyone`): `reach: internal` or `any`, by review |
| Category DNS or Crawling and Scanning, no tool flag | 21 | reviewed one by one: mostly `target` (DNS lookups, spider, port scan, certificates); cloud-bucket checks (`sfp_s3bucket` and others) are `third_party`; `sfp_certspotter` is `third_party` |
| No data source, not a tool | 34 | reviewed: most are extractors (`contacts: none`, `reach: any`); others ask outside sites or services without a `dataSource` (for example `sfp_accounts`, which checks hundreds of sites for a username, and the blockchain and social modules) |
| Storage | 3 | `contacts: none`, `reach: any` |

About 55 modules need a human decision; the rest follow from what they already declare.

## 4. The plan

| Step | What | Size | When |
|---|---|---|---|
| 1 | This page | docs only | now |
| 2 | Fix the declarations in section 2.3; run the module audit as a unit test over every module | small | before or with rc.2 |
| 3 | Add `contacts` and `reach` to every module (first pass above, then the ~55 reviewed); the audit requires them; the Documentation page shows Reach and works Kind out from `contacts` | medium, mostly review | rc.2 |
| 4 | Rule 1, the private-data check for third-party modules, next to the scope guard, with tests | small to medium | rc.2 |
| 5 | Rules 2 and 3: New Scan and the profiles select by `reach` and the other fields; hand-kept lists shrink to what no field expresses | medium | after rc.2 |
| 6 | Retire `useCases`, and build the AI planner's table from the module metadata instead of its own list | small | after step 5 |

Step 4 needs only `contacts`, so the leak can be stopped before the profiles change. Each step is its own pull request
and is verified with the internal and public reference scans (the event counts per module before and after).

## 5. Declaring a new module

In the module's `meta`:

- `name`, `summary`: what it does, in one line.
- `categories`: one or more from the list in section 1.
- `flags`: only the values in section 3; `apikey` if it needs a key, `tool` if it runs a program, `invasive` if it
  probes like an attacker.
- `contacts` and `reach` (once step 3 lands): whom it sends data to, and which targets it suits.
- `dataSource` for an outside service (website and pricing model); `toolDetails` for an external program.

Keep `meta` a plain literal (no function calls or variables), so the audit and the Documentation page can read it
without running the module.
