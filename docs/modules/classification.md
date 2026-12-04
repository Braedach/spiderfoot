# How modules are classified

Scans, profiles, the scope guard, the AI scan planner, the AI report and the Documentation page all decide things
about modules: which to run, which may touch the target, how to weigh their results. Today they do it from many
separate classifications that overlap and drift apart. This page lists every one of them (section 1), what is wrong
(section 2), the single classification we are moving to (section 3) and the plan (section 5).

What a blasted mess this is.  

Status: **sections 1 and 2 describe the code on 4 December 2026. Sections 3 to 5 are a plan, not built yet.**

## Summary

- Each module declares **6 kinds of information** in its own `meta` block, some of it inconsistently.
- **4 more** classifications are worked out from that at run time.
- **14 hand-kept lists** in the code classify modules again, each in its own way. Only one of them is checked by a
  test. Nine of them name **39 modules that do not exist**; three are never used.
- **Nothing says whether a module suits a public or a private target**, so an internal scan sent every private address
  to outside services.

The goal: **the module's own `meta` is the only place a module is classified.** Every list in the code is either
worked out from it or deleted, and tests keep it that way.

## 1. Inventory

Counts are for the 265 scan modules and the 3 storage modules (`sfp__stor_*`).

### 1.1 Declared by each module (`meta`)

| # | Field | Values | Read by | Problems |
|---|---|---|---|---|
| 1 | `categories` | 11 categories: Reputation Systems 65, Search Engines 52, Crawling and Scanning 33, Content Analysis 28, Social Media 20, Passive DNS 13, Leaks/Dumps/Breaches 12, DNS 12, Real World 11, Public Registries 9, Secondary Networks 6 | Modules page grouping; profiles (`include_categories`) | `sfp_example` uses `test` |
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
| 7 | Key status | needs a key, key exists, key missing | Modules page, from option names that look like credentials |
| 8 | Kind | Passive, Active, Invasive, Storage | Documentation page: invasive flag, else Passive use case, else Active |
| 9 | Storage | the name starts with `sfp__stor` | Modules page count; scan activity |
| 10 | Modern or legacy | which plugin base class the module uses | API field `modern`; shown nowhere |

### 1.3 Hand-kept lists in the code

| # | List (file) | Size | Classifies | In use | Names that do not exist |
|---|---|---|---|---|---|
| 11 | Active modules (`scan/scope_policy.py`) | 31 | contacts the target; must include every invasive module (tested) | every scan | 0 |
| 12 | Identity modules (`scan/scope_policy.py`) | 4 | send a person's identifiers to many sites | every scan | 0 |
| 13 | Scan profiles (`scan/scan_profile.py`) | 18 profiles, 141 names | use cases + flags + categories, plus include and exclude lists (11 profiles list modules by name) | every scan | 0 |
| 14 | AI scan planner catalogue (`ai/scan_config.py`) | 32 | its own categories, passive yes or no, target types, speed, three 0-100 "value" scores, needs a key | New Scan, AI recommendation | 3 |
| 15 | Record modules (`agents/report_digest.py`) | 13 | results that are records about the person searched | AI report | 0 |
| 16 | Hit scoring (`agents/hit_scoring.py`) | 5 + 1 + 3 | identifier checks, phone checks, record modules (confidence of a match) | AI report | 0 |
| 17 | "Problematic modules" (`helpers.py`) | 14 | modules patched for the tests each time `helpers` is imported, in production too | always | 1 |
| 18 | Distributed scan groups (`scan/distributed.py`) | 34 | dns, web, osint, email, vuln, social | API route only; no page uses it | 10 |
| 19 | Concurrency categories (`scan/concurrency.py`) | 23 | passive_dns, active_scan, osint, threat_intel, identity | loaded by the service registry | 5 |
| 20 | Plugin marketplace (`plugins/marketplace.py`) | 10 | marketplace entries | API route only; no page uses it | 5 |
| 21 | Scan templates (`scan/scan_templates.py`) | 20 | template categories | never used | 2 |
| 22 | Research planning and risk scoring (`research/`) | 8 + 8 | objectives; entity to module | never used | 5 + 5 |
| 23 | Stealth profiles (`recon/stealth_scan_engine.py`) | 12 | per-module stealth settings | never used | 1 |
| 24 | Module dependencies (`plugins/module_deps.py`) | 3 | load order | exported only | 2 |

### 1.4 Related: classifications of findings, not modules

These stay as they are; they are listed so they are not mistaken for module classifications.

| # | What | Values |
|---|---|---|
| 25 | Event type class | DESCRIPTOR 126, ENTITY 74, DATA 46, SUBENTITY 5, INTERNAL 1, and a "raw data" marker |
| 26 | Correlation rule risk (95 rules) | HIGH 23, MEDIUM 25, LOW 6, INFO 41 |
| 27 | Search types (6) | which profile each kind of target runs |

## 2. What is wrong

1. **The same question is answered in several places, differently.**

   | Question | Answered by |
   |---|---|
   | Does it contact the target? | `invasive` flag (3), active modules list (11), the planner's `passive` (14), Kind (8) |
   | Is it passive? | Passive use case (2), the planner's `passive` (14), Kind (8) |
   | What kind of information? | `categories` (1), and four other category vocabularies (14, 18, 19, 21) |
   | Does it need a key? | `apikey` flag (3), key status (7), the planner's `api_key` (14) |
   | Is it slow? | `slow` flag (3), the planner's `speed` (14) |
   | What targets does it take? | consumed event types (6), the planner's `targets` (14) |
   | Does it return records about a person? | lists 15 and 16, which already disagree (13 against 3 modules) |

2. **Only one list is checked.** The active modules list (11) has a test tying it to the `invasive` flag. Nothing checks
   the rest, so they drift: 39 names in nine lists are for modules that were removed or never existed.
3. **Nothing says whether a module suits a public or a private target.** An internal scan of a `/24` sent every private
   address to outside services: Shodan answered "Invalid IP" 255 times, RapidDNS returned 1,847 "co-hosted sites"
   (public domains whose DNS points at a private address), and WHOIS, InternetDB and the country lookup were asked too.
   That is wasted quota, noise, and the internal layout handed to third parties. 85 modules that ask an outside
   service accept IP addresses.
4. **"Passive" mixes two things:** asking a third party, and only analysing what the scan already found (extractors
   such as `sfp_email`, `sfp_phone`, `sfp_hashes`, `sfp_iban`, which contact nothing). Only the first is unsafe with
   private data.
5. **Unused code carries its own lists** (18 to 24): features with no page, or never called, each with a vocabulary of
   its own.
6. **Production code patches modules for the tests** (17) every time `helpers` is imported.
7. **The declarations are inconsistent** (section 1.1, Problems column) and nothing makes a module pass the existing
   module audit (`plugins/module_audit.py`).

## 3. The classification we are moving to

Every module declares, in a plain-literal `meta`:

| Field | Question | Values | Replaces |
|---|---|---|---|
| `categories` | What kind of information? | the 11 categories | 1; the category vocabularies of 14, 18, 19, 21 |
| `contacts` | Whom does it send data to? | one or more of `none` (only analyses what the scan found), `target` (connects to the target: its DNS servers, web pages, ports), `third_party` (asks an outside service) | the Passive use case (2); active modules list (11); the planner's `passive` (14) |
| `reach` | Which targets is it useful for? | `public`, `internal` or `any` | new |
| `flags` | Anything else? | `apikey`, `tool`, `slow`, `invasive`, `tor`, `errorprone`, `interactive`, and two new ones: `identity` (sends a person's identifiers to many sites) and `person_record` (its results are records about the exact person searched) | 3; identity list (12); record lists (15, 16) |
| `dataSource` | Which outside service? | website, pricing model | unchanged (4) |
| `toolDetails` | Which program? | name, website | unchanged (5) |
| event types | What does it take and give? | `watchedEvents`, `producedEvents` | unchanged (6); the planner's `targets` (14) |

Everything else is **worked out** from these, never kept by hand:

| Worked out | From |
|---|---|
| Kind (8) | `contacts` and `invasive`: `none` or `third_party` only is Passive; `target` is Active; `invasive` is Invasive |
| Active modules (11) | `contacts` includes `target` |
| Key status (7), the planner's `api_key` | `apikey` |
| The planner's speed and targets (14) | `slow`; consumed event types |
| Profiles (13) | fields first; a name list only where no field says it |

`useCases` is kept until the profiles no longer read it, then removed. The planner's three "value" scores have no
source and are a decision (section 6).

### Rules built on the fields

1. **No private data to outside services.** A module whose `contacts` include `third_party` is not given a private or
   reserved address, an internal range, or an internal host name, in any scan. The check runs when the event is
   delivered, so it also covers a public scan that finds a private address (a DNS record pointing at `10.20.30.40`).
   The scan log counts what was not sent. "Internal" uses the scope guard's definition
   ([scope-guard.md](../design/scope-guard.md)).
2. **Module choice follows the target.** An internal scan leaves out `reach: public`; a domain, email, phone, name or
   ASN scan leaves out `reach: internal`. New Scan says how many were left out and why.
3. **Profiles select by field** (for example "internal network": reach internal or any, nothing invasive unless
   authorised).
4. **Tests keep it single-sourced:**
   - every module's `meta` is a plain literal with the required fields and only allowed values (the module audit, run
     as a unit test);
   - every module name written anywhere in `spiderfoot/` is a module that exists;
   - the worked-out lists equal what the fields say (as the active modules test does today).

## 4. First pass of `contacts` and `reach`

Worked out from today's metadata, then reviewed:

| Rule | Modules | Then |
|---|---|---|
| Has a `dataSource` website and is not a tool | 178 | `third_party`, `public` (spot-checked) |
| External tool | 32 | `target`, `any`; network-local tools (`sfp_tool_nbtscan`, `sfp_tool_onesixtyone`) reviewed for `internal` |
| Category DNS or Crawling and Scanning, not a tool | 21 | one by one: mostly `target` (DNS lookups, spider, port scan, certificates); cloud-bucket checks (`sfp_s3bucket` and others) and `sfp_certspotter` are `third_party` |
| No data source, not a tool | 34 | one by one: most are extractors (`none`, `any`); others ask outside sites without a `dataSource` (for example `sfp_accounts`, and the blockchain and social modules) |
| Storage | 3 | `none`, `any` |

About 55 modules need a decision; the rest follow from what they declare. The active modules list (11) is the check:
every module on it must come out with `contacts` including `target`.

## 5. The plan

Each step is its own pull request, tested, and checked against the reference scans (event counts per module before
and after). No step changes what a scan does until step 4.

| Step | What | Changes scans? |
|---|---|---|
| 1 | This page | no |
| 2 | **Guard rails and clean-up.** Fix the declarations in 1.1 (readable `meta`, `useCases` spelling, missing and meaningless flags, `test` category). Run the module audit as a unit test. Add the "every module name exists" test. Delete the unused code and lists (21, 22, 23) and the dead names in 24; move the test patching (17) into the tests. | no |
| 3 | **Declare `contacts`, `reach`, `identity`, `person_record`** on every module (section 4). Work the active modules list (11), the identity list (12), Kind (8) and the report lists (15, 16) out from them, with tests that the result equals today's lists before the hand-kept ones are deleted. Documentation page shows Reach. | no (same lists, now worked out) |
| 4 | **Rule 1**, no private data to outside services, next to the scope guard. | yes: fewer third-party lookups in scans that meet private data |
| 5 | **Rules 2 and 3**: New Scan and the profiles select by field; the AI planner catalogue (14) is built from `meta`; name lists shrink to what no field says. | yes: module selection |
| 6 | Remove `useCases`; settle 18, 19 and 20 (section 6). | no |

**Timing: after 6.2.0.** This was found late in the 6.2.0 release candidates, and those builds are proving out well.
None of this goes into them: 6.2.0 ships with today's classification, and this work starts as the next development
line once 6.2.0 is released. Steps 2 and 3 change no scan behaviour and can go first; step 4 follows once step 3's
worked-out lists match today's.

Until then, two stopgaps are possible if the internal-scan leak matters before this lands: leave the worst offenders
(`sfp_shodan`, `sfp_rapiddns`, `sfp_internetdb`, `sfp_whois`) out of internal-scan profiles by name, or say in the
documentation that an internal scan sends private addresses to outside services.

## 6. Decisions for the owner

1. **Distributed scan groups (18), concurrency categories (19), plugin marketplace (20):** features with an API but no
   page, built for upstream's design and naming removed modules. Remove them, or keep them and build their groups from
   `categories`.
2. **The AI planner's "value" scores** (recon, vulnerability, OSINT, 0-100) for 32 modules: hand-guessed numbers with
   no source. Drop them, or keep them as declared fields on every module.
3. **`dataSource` pricing model:** unused. Show it (for example "free", "needs a paid plan") on the Modules and
   Documentation pages, or leave it.
4. **Timing:** proposed after 6.2.0 is released (section 5). Whether either stopgap goes into 6.2.0.

## 7. Declaring a new module

In the module's `meta`, as a plain literal (no function calls or variables):

- `name`, `summary`: what it does, in one line.
- `categories`: one or more from section 1.1.
- `contacts` and `reach` (from step 3): whom it sends data to; which targets it suits.
- `flags`: only the values in section 3.
- `dataSource` for an outside service (website, pricing model); `toolDetails` for an external program.

Do not add the module to a list anywhere else in the code: if a list needs it, the list should be worked out from a
field. If no field fits, propose one here first.
