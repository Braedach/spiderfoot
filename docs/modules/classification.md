# How modules are classified

Scans, profiles, the scope guard, the AI scan planner, the AI report and the Documentation page all decide things
about modules: which to run, which may touch the target, how to weigh their results. Today they do it from many
separate classifications that overlap and drift apart. This page lists every one of them (section 1), what is wrong
(section 2), the **module type** that replaces them (section 3) and the plan (section 5).

This is rather chaotic and not helpful

Status (5 December 2026): **sections 1 and 2 describe the code on 4 December. Sections 3 to 5 are the agreed plan;
section 6 records the owner's decisions.** Steps 2 and 3 are done: the type is defined in `spiderfoot/module_type.py`, the
unused code and dead names are gone, and every module declares its type (approved by the owner on 5 December with all
the recommendations of [classification-review.md](classification-review.md)). Step 4 is done: the code reads the types,
not hand-kept lists. Step 5 is done: modules that ask outside services are never given private data. Step 6 remains. None of this goes into a 6.2.0 build.

## Summary

- Each module declares **6 kinds of information** in a loose `meta` dictionary of strings, some of it inconsistently.
- **4 more** classifications are worked out from that at run time, one of them by guessing from option names.
- **14 hand-kept lists** in the code classify modules again, each in its own way. Only one is checked by a test. Nine
  of them name **39 modules that do not exist**; three are never used.
- **Nothing says whether a module suits a public or a private target**, so an internal scan sent every private address
  to outside services.

The lists exist because `meta` cannot say what the code needs to know, so whoever needed "these modules are X" wrote a
list somewhere else. The fix is a **module type**: one defined structure, with fixed fields and fixed values, that every
module fills in and that is checked when the module loads. Every list is then a query over that type, or deleted.

## 1. Inventory

Counts are for the 265 scan modules and the 3 storage modules (`sfp__stor_*`).

### 1.1 Declared by each module (`meta`)

| # | Field | Values | Read by | Problems |
|---|---|---|---|---|
| 1 | `categories` | 11 categories: Reputation Systems 65, Search Engines 52, Crawling and Scanning 33, Content Analysis 28, Social Media 20, Passive DNS 13, Leaks/Dumps/Breaches 12, DNS 12, Real World 11, Public Registries 9, Secondary Networks 6 | Modules page grouping; profiles (`include_categories`) | `sfp_example` uses `test`; 4 modules have none (the AI module and the 3 storage modules) |
| 2 | `useCases` | Passive 210, Investigate 237, Footprint 175 (one or more each) | profiles (`use_cases`); Kind (item 8) | 5 modules write `group` instead; Footprint and Investigate are on almost every module and select almost nothing |
| 3 | `flags` | apikey 102, slow 36, tool 30, invasive 13, errorprone 6, tor 3, interactive 1 | profiles (`exclude_flags`); key handling; the scanner's invasive gate | 6 modules have none; 1 writes `labels`; 4 meaningless values (`enterprise`, `ai`, `ml`, `security`) |
| 4 | `dataSource` | the outside service: website (228 modules) and pricing model (free unlimited 112, free with key and limits 76, free limited 14, free with key 12, commercial only 13, private only 1, not stated 38) | Documentation page (website only) | the pricing model is used nowhere |
| 5 | `toolDetails` | the program an external-tool module runs (32) | Documentation page | |
| 6 | consumed and produced event types (`watchedEvents`, `producedEvents`) | what a module takes in and puts out | the scan's chain of modules; New Scan "By Required Data"; module load order | |

Also: `targetType` (1 module) and `title` (1) are leftovers. Two modules (`sfp_datalastic`, `sfp_filemeta`) build
`meta` with code, so it cannot be read without running them.

### 1.2 Worked out, not declared

| # | What | Values | Where |
|---|---|---|---|
| 7 | **From the type since step 4.** Key status | needs a key, key exists, key missing | Modules page, from option names that look like credentials |
| 8 | **From the type since step 4.** Kind | Passive, Active, Invasive, Storage | Documentation page: invasive flag, else Passive use case, else Active |
| 9 | Storage | the name starts with `sfp__stor` | Modules page count; scan activity |
| 10 | Modern or legacy | which plugin base class the module's code uses (264 `SpiderFootAsyncPlugin`, 3 `SpiderFootModernPlugin`, 1 `SpiderFootPlugin`) | API field `modern`; shown nowhere |

### 1.3 Hand-kept lists in the code

| # | List (file) | Size | Classifies | In use | Names that do not exist |
|---|---|---|---|---|---|
| 11 | **A query since step 4.** Active modules (`scan/scope_policy.py`) | 31 | contacts the target; must include every invasive module (tested) | every scan | 0 |
| 12 | **Deleted in step 4** (nothing read it). Identity modules (`scan/scope_policy.py`) | 4 | send a person's identifiers to many sites | every scan | 0 |
| 13 | **Select by type since step 6.** Scan profiles (`scan/scan_profile.py`) | 18 profiles, 141 names | use cases + flags + categories, plus include and exclude lists (11 profiles list modules by name) | every scan | 0 |
| 14 | **Built from the type since step 6** (no value scores). AI scan planner catalogue (`ai/scan_config.py`) | 32 (29 after step 2 removed the 3 that do not exist) | its own categories, passive yes or no, target types, speed, three 0-100 "value" scores, needs a key | New Scan, AI recommendation | 3 |
| 15 | **A query since step 4.** Record modules (`agents/report_digest.py`) | 13 | results that are records about the person searched | AI report | 0 |
| 16 | **Queries since step 4.** Hit scoring (`agents/hit_scoring.py`) | 5 + 1 + 3 | identifier checks, phone checks, record modules (confidence of a match) | AI report | 0 |
| 17 | **Deleted in step 2.** "Problematic modules" (`helpers.py`) | 14 | modules patched for the tests each time `helpers` is imported, in production too | always | 1 |
| 18 | **Deleted in step 6** (with its API). Distributed scan groups (`scan/distributed.py`) | 34 | dns, web, osint, email, vuln, social | API route only; no page uses it | 10 |
| 19 | **Deleted in step 6** (the scan splitter; the scheduler stays). Concurrency categories (`scan/concurrency.py`) | 23 | passive_dns, active_scan, osint, threat_intel, identity | loaded by the service registry | 5 |
| 20 | **Deleted in step 6** (with its API). Plugin marketplace (`plugins/marketplace.py`) | 10 | marketplace entries | API route only; no page uses it | 5 |
| 21 | **Deleted in step 2.** Scan templates (`scan/scan_templates.py`) | 20 | template categories | never used | 2 |
| 22 | **Deleted in step 2.** Research planning and risk scoring (`research/`) | 8 + 8 | objectives; entity to module | never used | 5 + 5 |
| 23 | **Deleted in step 2.** Stealth profiles (`recon/stealth_scan_engine.py`) | 12 | per-module stealth settings | never used | 1 |
| 24 | Module dependencies (`plugins/module_deps.py`) | 3 | load order | exported only | 2 |

### 1.4 Related: classifications of findings, not modules

These stay as they are; they are listed so they are not mistaken for module classifications.

| # | What | Values |
|---|---|---|
| 25 | Event type class | DESCRIPTOR 126, ENTITY 74, DATA 46, SUBENTITY 5, INTERNAL 1, and a "raw data" marker |
| 26 | Correlation rule risk (95 rules) | HIGH 23, MEDIUM 25, LOW 6, INFO 41 |
| 27 | Search types (6) | which profile each kind of target runs |

## 2. What is wrong

1. **`meta` is a dictionary of free strings.** Nothing defines its fields or their values, so a misspelt field
   (`group` for `useCases`, `labels` for `flags`), an unknown value (`enterprise`, `test`) or a missing field is accepted
   silently. That is why everything below could happen.
2. **`useCases` doubles up.** "Passive" is half of what "whom does it contact" should say; Footprint and Investigate are
   on almost every module and select almost nothing.
3. **`flags` is a grab-bag:** seven unrelated yes-or-no strings in one list (a key, a program, speed, harm, Tor,
   reliability, interaction) plus four that mean nothing.
4. **`dataSource` is untidy:** 38 modules leave it out, its pricing model is used nowhere, and it cannot describe a
   module that asks hundreds of sites (`sfp_accounts`).
5. **Key status is guessed** from option names that look like credentials (`api_key`, `token`, `password` and so on).
   A guess can be wrong: Archive.org's "password pages" switch was once counted as a key.
6. **"Modern or legacy" is not a classification.** It is which internal base class a module's code is built on (264
   modules use `SpiderFootAsyncPlugin`, 3 `SpiderFootModernPlugin`, 1 the old `SpiderFootPlugin`). It changes nothing a
   person or a scan needs to know, yet the API reports it.
7. **The same question is answered in several places, differently.**

   | Question | Answered by |
   |---|---|
   | Does it contact the target? | `invasive` flag (3), active modules list (11), the planner's `passive` (14), Kind (8) |
   | Is it passive? | Passive use case (2), the planner's `passive` (14), Kind (8) |
   | What kind of information? | `categories` (1), and four other category vocabularies (14, 18, 19, 21) |
   | Does it need a key? | `apikey` flag (3), key status (7), the planner's `api_key` (14) |
   | Is it slow? | `slow` flag (3), the planner's `speed` (14) |
   | What targets does it take? | consumed event types (6), the planner's `targets` (14) |
   | Does it return records about a person? | lists 15 and 16, which already disagree (13 against 3 modules) |

8. **Only one list is checked.** The active modules list (11) has a test tying it to the `invasive` flag. Nothing
   checks the rest, so 39 names in nine lists are for modules that were removed or never existed.
9. **Nothing says whether a module suits a public or a private target.** An internal scan of a `/24` sent every private
   address to outside services: Shodan answered "Invalid IP" 255 times, RapidDNS returned 1,847 "co-hosted sites"
   (public domains whose DNS points at a private address), and WHOIS, InternetDB and the country lookup were asked too.
   That is wasted quota, noise, and the internal layout handed to third parties. 85 modules that ask an outside
   service accept IP addresses.
10. **"Passive" mixes two things:** asking a third party, and only analysing what the scan already found (extractors
    such as `sfp_email`, `sfp_phone`, `sfp_hashes`, `sfp_iban`, which contact nothing). Only the first is unsafe with
    private data.
11. **Unused code carries its own lists** (18 to 24), and **production code patches modules for the tests** (17)
    every time `helpers` is imported.

## 3. The module type

Every module declares one `ModuleType`: a Python class with fixed fields, each with a fixed set of allowed values
(enumerations). A module that misses a field, misspells one or uses a value that does not exist fails when it loads,
and fails the tests. Nothing else in the code classifies modules.

| Field | Question | Values | Replaces |
|---|---|---|---|
| `category` | What kind of information? | exactly one of the 11 categories, plus Storage | `categories` (1); the other category vocabularies (14, 18, 19, 21) |
| `contacts` | Whom does it send data to? | one or more of: `none` (only analyses what the scan found), `target` (connects to the target: its DNS servers, web pages, ports), `third_party` (asks an outside service or site), `dns` (asks the scan's DNS server; added in step 3, decision A of the review) | the Passive use case (2); the active modules list (11); the planner's `passive` (14) |
| `reach` | Which targets is it useful for? | `public`, `internal`, `any` | new |
| `invasive` | Does it probe like an attacker? | yes or no | the `invasive` flag |
| `key` | Does it need an API key, and where is it? | `none`; `optional` or `required`, with the names of the option(s) that hold it | the `apikey` flag; key status guessed from option names (7); the planner's `api_key` |
| `tool` | Does it run a program? | the program's name, or none | the `tool` flag; `toolDetails` (5) |
| `speed` | How long can it take? | `fast`, `normal`, `slow` | the `slow` flag; the planner's `speed` |
| `network` | How does it connect? | `direct`, `tor` | the `tor` flag |
| `reliability` | Can its results be trusted to be complete? | `normal`, `unreliable` | the `errorprone` flag |
| `service` | Which outside service? (required when `contacts` includes `third_party`) | name; website; `reach_out`: `one` service or `many` sites; cost: `free`, `free_with_key`, `paid` | `dataSource` (4); the identity modules list (12) is `reach_out: many` |
| `results` | What are its results, for the AI report? | `general`, `identifier_check` (asks a site about the exact identifier searched), `person_record` (returns a record about that person) | the record and hit-scoring lists (15, 16) |
| event types | What does it take and give? | `watchedEvents`, `producedEvents` | unchanged (6); the planner's `targets` |

Gone, not replaced: `useCases` (2), the `flags` list (3), `dataSource` (4), the `interactive` flag (on `sfp_document_analyzer`, whose
code never asks for input), "modern or legacy" (10).

**Worked out from the type, never kept by hand:**

| Worked out | From |
|---|---|
| Kind (8) | `invasive` is Invasive; else `contacts` including `target` is Active; else Passive. Storage modules have their own category. |
| Key status (7) | `key` plus whether that option has a saved value: not needed, saved, missing. No guessing. |
| Active modules (11) | `contacts` includes `target` |
| Identity modules (12) | `service.reach_out` is `many` |
| Record and hit-scoring lists (15, 16) | `results` |
| The planner's catalogue (14) | `category`, `contacts`, `speed`, `key`, the event types |
| Profiles (13) | queries over the fields; a name list only where no field says it |

**Since step 6c** every reader uses the type. `meta` no longer carries `flags`, `useCases`, `categories`, `group` or
`labels`; the type only fills in `dataSource` (website and cost) when a module leaves them out.

### Rules built on the type

1. **No private data to outside services** (built in step 5). A module whose `contacts` include `third_party` is not
   given a private or reserved address, a range that includes one, an internal host name (no dot, or ending `.lan`,
   `.local`, `.internal` and the like) or one of this network's own service hosts, in any scan. The check runs when the event is
   delivered, so it also covers a public scan that finds a private address (a DNS record pointing at `10.20.30.40`).
   The scan log counts what was not sent.
2. **Module choice follows the scope.** The person chooses External (the default) or Internal on New Scan
   ([scope-guard.md](../design/scope-guard.md)). An internal scan leaves out `reach: public`; an external scan leaves
   out `reach: internal`. New Scan says how many were left out and why.
3. **Profiles select by field** (for example "internal network": `reach` internal or any, not `invasive` unless
   authorised).
4. **Tests keep it single-sourced:** every module declares a valid type; every module name written anywhere in
   `spiderfoot/` is a module that exists; and, while hand-kept lists remain, each equals the query that will replace it.

## 4. First pass

The step 3 review ([classification-review.md](classification-review.md)) replaces this estimate with a proposed type for
every module: 44 modules needed a decision, grouped there as A to J, each with a recommendation. The estimate below is
kept for the record.

Worked out from today's metadata, then reviewed by reading each module's code (where it actually sends requests):

| Today | Modules | Proposed type |
|---|---|---|
| Has a `dataSource` website, not a tool | 178 | `contacts: third_party`, `reach: public`, `service` from `dataSource` (spot-checked) |
| External tool | 32 | `contacts: target`, `reach: any`, `tool` from `toolDetails`; network-local tools (`sfp_tool_nbtscan`, `sfp_tool_onesixtyone`) reviewed for `internal` |
| Category DNS or Crawling and Scanning, not a tool | 21 | one by one: mostly `target` (DNS lookups, spider, port scan, certificates); cloud-bucket checks (`sfp_s3bucket` and others) and `sfp_certspotter` are `third_party` |
| No data source, not a tool | 34 | one by one: most are extractors (`contacts: none`, `reach: any`); others ask outside sites without a `dataSource` (for example `sfp_accounts`, `service.reach_out: many`) |
| Storage | 3 | `contacts: none`, `reach: any`, their own category |

`key`, `speed`, `network`, `reliability` and `invasive` come straight from today's flags; `key` also names the
option(s) holding the key, checked against each module's options. About 55 modules need a human decision. The active
modules list (11) is the check: every module on it must come out with `contacts` including `target`.

## 5. Proposed Solution

So the classification becomes a module type, roughly:

| Field | Values |
|---|---|
| category | one of the 11 |
| contacts | none, target, third party (one or more) |
| reach | public, internal, any |
| invasive | yes or no |
| key | none, optional or required, plus the option holding it |
| tool | program name or none |
| speed | fast, normal, slow |
| network | direct, tor |
| reliability | normal, unreliable |
| service | name, website, cost (when contacts includes third party) |
| results | what kind of results, for the AI report: records about the person, identifier checks, or general |

## 6. The plan

Each step is its own pull request, tested, and checked against the reference scans (event counts per module before
and after). Nothing changes what a scan does until step 4.

| Step | What | Changes scans? |
|---|---|---|
| 1 | This page. **Done.** | no |
| 2 | **The type and its guard rails.** Define `ModuleType` and its enumerations, with the bridge that produces today's `meta` from it. Tests: the type rejects bad fields and values; every module name in `spiderfoot/` exists. Clean up: delete the unused code and lists (21, 22, 23) and the dead names (24); move the test patching (17) into the tests; stop reporting "modern or legacy" in the API. **Done (5 December).** | no |
| 3 | **Every module declares its type** (section 4; the review table, [classification-review.md](classification-review.md), is approved by the owner before it is applied). Its `meta` is then produced from the type. Proof: every profile resolves to exactly the same modules as before, and the active, identity and report lists equal their queries. **Done (5 December)**, with the approved differences below. | profiles only, as approved |
| 4 | **Readers move to the type** and the hand-kept lists (11, 12, 15, 16) are deleted; key status and Kind come from the type; the Documentation page shows Reach. **Done (5 December)**: the scope guard, the AI report and the key status read the declared types (`module_type.declared_types()`, read from the module sources once per process); the Modules and Documentation pages show Kind, Reach, service and cost from the type. | only the scope guard now also covers the 7 modules added in the review (decisions D and I) |
| 5 | **Rule 1**, no private data to outside services, next to the scope guard. **Done (5 December):** checked at every delivery (`scope_policy.private_data`, called from the scanner's dispatch gate) in every scan, whatever the scope guard's settings; the scan log counts what was withheld per module and reason. Replayed on the rc.67 reference scans: the internal `/24` scan withholds 8,182 deliveries to 8 outside services (and with them the 7,388 "co-hosted sites" RapidDNS returned for private addresses); the domain, email, phone and name scans withhold none. | yes: fewer third-party lookups in scans that meet private data |
| 6 | **Rules 2 and 3**: New Scan and the profiles select by field; the planner catalogue (14) is built from the type; then the `meta` bridge, `useCases` and `flags` are removed, and lists 18 to 20 are settled (section 6). **6a done (5 December):** lists 18 to 20 deleted. **6b (5 December):** profiles select on traits worked out from the type (`module_type.traits`: passive, active, storage, invasive, keyed, key_optional, tool, slow, tor, unreliable, third_party, dns, many_sites, paid) and categories; saved profiles with the old flags and use cases are read as traits; rule 2 applies at scan start to every automatic selection (not to a hand-picked module list) and New Scan shows what it left out; the scanner's invasive gate and the "unreliable" auto-exclusion read the type; the planner catalogue is every typed module except storage and unreliable ones, its targets from the events each module watches. Any scan that would run an invasive module needs the authorisation confirmation on New Scan (every tab; the server checks the module types; a rerun asks again). Footprint and Investigate have no field in the type: Full Footprint and Investigation Mode now take every module (less their exclusions), see the PR. **6c (5 December):** the `meta` bridge is gone: no module writes `useCases`, and the module list, registry, graph, audit, scaffold, API and web pages read the category and traits from the type (`/data/module-types` lists the traits in use). | yes: module selection |

**Step 3's approved differences.** The active, identity and report lists equal their queries except for the
approved additions (decisions D and G), which take effect when step 4 moves the readers to the type. Profiles change
only as follows:

- Passive Only gains the modules that ask only outside services or the DNS server (decision I):
  `sfp_advanced_correlation`, `sfp_ahmia`, `sfp_blockchain_analytics` (once its key is saved), `sfp_hackertarget`,
  `sfp_onionsearch`, `sfp_searxng`, `sfp_similar`, `sfp_tldsearch`, `sfp_torch`. Quick Reconnaissance gains three of them:
  `sfp_advanced_correlation`, `sfp_hackertarget`, `sfp_similar`. The identity and other tools named in
  decision I stay out of these profiles because they run a program.
- A module whose key is optional is no longer flagged as needing one (decision F), so `sfp_botscout`,
  `sfp_stackoverflow` and `sfp_tiktok_osint` join Quick Reconnaissance and `sfp_botscout`, `sfp_cve_by_version` and
  `sfp_tiktok_osint` leave API-Powered Scan.
- `sfp_nmap` and `sfp_nuclei` were missing the `tool` flag; the type sets it, so External Tools Only gains `sfp_nmap`.
- The `interactive` and `security` flags are gone; the five modules that wrote `group` now have use cases.
- `sfp__ai_threat_intel` is deleted (decision H): it could not run and its analysis was placeholder code.

**Timing: after 6.2.0.** This was found late in the 6.2.0 release candidates, and those builds are proving out well.
None of this goes into them. Steps 2 to 4 change no scan behaviour and can share one release candidate; step 5 follows
in the next, step 6 after that.

No stopgap for the internal-scan leak goes into 6.2.0 (section 6).

## 7. Decisions

Decided by the owner on 4 December 2026:

1. **Distributed scan groups (18), concurrency categories (19), plugin marketplace (20): removed** (step 6).
2. **The AI planner's "value" scores: dropped.** The planner catalogue (14) is built from the type (step 6).
3. **Cost is shown:** `service.cost` (free, free with a key, paid) on the Modules and Documentation pages (step 4),
   since some modules cost money.
4. **One category per module.** The 3 storage modules get the new Storage category; the AI threat-intelligence module
   (`sfp__ai_threat_intel`) gets one chosen in the review table (step 3). The review found it cannot run and recommends
   deleting it (decision H).
5. **Timing: after 6.2.0** (section 5), with **no stopgap for the internal-scan leak in 6.2.0**: the private-data rule
   (step 5) handles it. The 6.2.0 AI report already treats an internal scan as an internal network assessment and
   calls outside services' answers about private addresses noise.

## 8. Declaring a new module

Fill in the module's `module_type` (a `ModuleType` from `spiderfoot/module_type.py`) above its `meta`. `meta` keeps
only the descriptive fields (name, summary, `dataSource`, `toolDetails`); the category and the traits come from the
type, and `flags`, `useCases` and `categories` in `meta` are dropped when the class is defined. Every field in section 3 is required,
except `service` when the module contacts no third party and `tool` when it runs no program. The tests tell you what is
missing or wrong.

Do not add the module to a list anywhere else in the code: if a list needs it, it should be a query over the type. If
no field fits, propose one here first.
