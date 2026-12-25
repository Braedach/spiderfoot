# How modules are classified

Every module declares one **module type**: a fixed structure, with fixed values, that says what the module is and what
it does. Module selection, the profiles, the scope rules, the authorisation check, the AI scan planner, the AI report,
the API and the Modules and Documentation pages all read it. Nothing else in the code classifies modules: there are no
hand-kept lists of module names.

This page describes the module type as it is in 6.3.0 and how to write a module that meets it.
**Writing a module: section 7.**

## 1. What reads the module type

| Reader | What it uses |
|---|---|
| New Scan and the profiles | category and traits (section 4) select the modules; rule 2 (section 5) leaves out those that do not fit the scope |
| Authorisation | a scan that would run an `invasive` module needs the authorisation statement; the server checks it |
| Scope guard | a module whose `contacts` include `target` is checked against the target before it connects |
| Private-data rule | a module whose `contacts` include `third_party` is never given private data (rule 1, section 5) |
| Key handling | `key` says whether a key is needed and which option holds it; the Modules page shows needed, saved or missing |
| AI scan planner | category, contacts, speed, key and the event types; storage and unreliable modules are left out |
| AI report | `results` marks identifier checks and records about the person searched |
| Modules and Documentation pages, API | kind, category, reach, service and cost; `/data/module-types` lists the traits in use |

## 2. The modules in 6.3.0

276 modules: 273 scan modules and 3 storage modules (`sfp__stor_*`). Two of the scan modules no longer start, because their
service has closed: BinaryEdge and Coin Blocker Lists ([When a service shuts down](#when-a-service-shuts-down)). 27 modules carry a
`keyRecommendation` (section 7).

| Field | Count |
|---|---|
| Kind | Passive 233, Active 25, Invasive 15, Storage 3 |
| Contacts (a module may have more than one) | third party 208, DNS 52, target 40, none 24 |
| Reach | public 207, any 67, internal 2 |
| Key | none 167, required 101, optional 8 |
| Runs an external tool | 33 |
| Speed | normal 224, slow 37, fast 15 |
| Network | direct 273, Tor 3 |
| Reliability | normal 270, unreliable 6 |
| Results | general 262, identifier check 8, person record 6 |
| Service cost (third-party modules) | free 103, free with a key 89, paid 16; 6 ask many sites |

Categories: Reputation Systems 70, Search Engines 54, Crawling and Scanning 35, Content Analysis 28, Social Media 21,
Leaks, Dumps and Breaches 13, Passive DNS 13, DNS 12, Real World 11, Public Registries 10, Secondary Networks 6,
Storage 3.

## 3. The module type

`ModuleType` is defined in `spiderfoot/module_type.py`. Every field has a fixed set of values (enumerations). A module
that misses a field, misspells one or uses a value that does not exist fails when it loads, and fails the tests.

| Field | Question | Values |
|---|---|---|
| `category` | What kind of information? | exactly one `Category`: the 11 above, or `STORAGE` for a storage module |
| `contacts` | Whom does it send data to? | one or more `Contact`: `NONE` (only analyses what the scan found), `TARGET` (connects to the target: its name servers, web pages, ports), `THIRD_PARTY` (asks an outside service or site), `DNS` (asks the scan's DNS server) |
| `reach` | Which targets is it useful for? | `Reach.PUBLIC`, `INTERNAL` or `ANY` |
| `invasive` | Does it probe like an attacker (port scans, vulnerability tests)? | `True` or `False` |
| `key` | Does it need an API key, and which option holds it? | `Key(KeyNeed.NONE)`, or `Key(KeyNeed.OPTIONAL` or `REQUIRED, ('option_name',))` |
| `speed` | How long can it take? | `Speed.FAST`, `NORMAL`, `SLOW` |
| `network` | How does it connect? | `Network.DIRECT`, `TOR` |
| `reliability` | Can its results be trusted to be complete? | `Reliability.NORMAL`, `UNRELIABLE` |
| `results` | What are its results, for the AI report? | `Results.GENERAL`, `IDENTIFIER_CHECK` (asks a site about the exact identifier searched), `PERSON_RECORD` (returns a record about that person) |
| `service` | Which outside service? | `Service(name, website, reach_out, cost)`: `reach_out` is `ReachOut.ONE` service or `MANY` sites; `cost` is `Cost.FREE`, `FREE_WITH_KEY` or `PAID` |
| `tool` | Does it run a program? | the program's name, or `None` |

Consistency checks, enforced when the type is built:

- `contacts` names at least one value, and `NONE` cannot be combined with another;
- an `invasive` module has `TARGET` in `contacts`;
- `service` is required when `contacts` include `THIRD_PARTY`, and not allowed otherwise; its website is an
  `http(s)` address;
- `key.options` are named when the key is optional or required, and not given when it is `NONE`;
- a `STORAGE` module contacts nothing (`contacts={Contact.NONE}`).

What a module takes in and gives out stays in `watchedEvents()` and `producedEvents()`, using event types from the
catalogue.

## 4. Worked out from the type

These are never written by hand.

| Worked out | From |
|---|---|
| Kind | `STORAGE` category is Storage; else `invasive` is Invasive; else `contacts` including `TARGET` is Active; else Passive |
| Key status | `key`, plus whether that option has a saved value: not needed, saved, missing |
| Traits (`module_type.traits`) | `passive`, `active`, `storage`, `invasive`, `keyed` (required key), `key_optional`, `tool`, `slow`, `tor`, `unreliable`, `third_party`, `dns`, `many_sites`, `paid` |
| `meta` | `meta` keeps only the descriptive fields; the type fills in `dataSource` (website and cost) when a module leaves them out |

Profiles select on traits and categories, with an include or exclude list of names only where no field says it
([Searches and profiles](../guide/searches-and-profiles.md)).

## 5. Rules built on the type

1. **No private data to outside services.** A module whose `contacts` include `THIRD_PARTY` is not given a private or
   reserved address, a range that includes one, an internal host name (no dot, or ending `.lan`, `.local`,
   `.internal` and the like) or one of this network's own service hosts, in any scan. The check runs when the event is
   delivered, so it also covers an external scan that finds a private address (a DNS record pointing at
   `10.20.30.40`). The scan log counts what was withheld.
2. **Module choice follows the scope.** The person chooses External (the default) or Internal on New Scan
   ([Scope guard](../design/scope-guard.md)). At scan start, an internal scan leaves out `reach: PUBLIC` modules and an
   external scan leaves out `reach: INTERNAL` ones. New Scan says how many were left out and why. A list of modules
   picked by hand runs as picked.
3. **Authorisation for invasive modules.** Any scan that would run an `invasive` module needs the authorisation
   statement on New Scan; the server checks the module types, and a rerun asks again.
4. **The scope guard covers active modules.** A module whose `contacts` include `TARGET` is checked against the target
   before it runs and on every request.
5. **Unreliable modules are opt-in.** All Modules, By Required Data and the built-in profiles leave out `unreliable`
   modules; a hand-picked module list can still name them.

## 6. Tests that keep it single-sourced

- every module declares a valid type (`test/unit/test_module_type.py`);
- the type rejects missing fields, unknown values and the inconsistent combinations in section 3;
- every module name written anywhere in `spiderfoot/` is a module that exists;
- the readers (the scope guard, the AI report, the profiles) return what their queries over the type say
  (`test/unit/test_module_type_applied.py`).

## 7. Writing a module

1. **Start from a small recent module**, such as `modules/sfp_mastodon.py`, subclassing `SpiderFootAsyncPlugin`.
2. **Declare the type above `meta`:**

   ```python
   from spiderfoot.module_type import (
       Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
       Speed,
   )

   class sfp_example(SpiderFootAsyncPlugin):

       module_type = ModuleType(
           category=Category.SEARCH_ENGINES,
           contacts={Contact.THIRD_PARTY},
           reach=Reach.PUBLIC,
           invasive=False,
           key=Key(KeyNeed.REQUIRED, ('api_key',)),
           speed=Speed.NORMAL,
           network=Network.DIRECT,
           reliability=Reliability.NORMAL,
           results=Results.GENERAL,
           service=Service('Example', 'https://www.example.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
       )

       meta = {
           'name': "Example",
           'summary': "Look up identified domains in the Example service.",
       }
   ```

3. **Choose the values from what the code does**, not what the service advertises:
   - `contacts`: every place the module sends a request. A module that asks an outside service *and* fetches the
     target's pages has both `THIRD_PARTY` and `TARGET`. Only DNS lookups through the scan's resolver is `DNS`.
     Parsing what the scan already found is `NONE`.
   - `reach`: `PUBLIC` when only public data makes sense (an outside service cannot know a private address);
     `INTERNAL` when it only works on a local network (NetBIOS, SNMP); `ANY` otherwise.
   - `invasive`: `True` for anything that tests for weaknesses or scans ports; it makes every scan with the module ask
     for authorisation.
   - `key`: `REQUIRED` only when the module cannot work without one; `OPTIONAL` when a key only raises limits. Name the
     option(s) that hold it.
   - `speed`: `SLOW` when a run can take many minutes (crawlers, brute-force lists, rate-limited services).
   - `reliability`: `UNRELIABLE` only for a module whose results are known to be incomplete or wrong; it is then left
     out of automatic selections (section 5).
   - `results`: `IDENTIFIER_CHECK` or `PERSON_RECORD` only when the results are about the exact person or identifier
     searched.
   - `tool`: the program's name for a module that runs one (and its `toolDetails` in `meta`).
4. **Keep `meta` descriptive:** name, summary, `dataSource` and `toolDetails`. Do not write `flags`, `useCases`,
   `categories`, `group` or `labels`: they are not read, and are removed when the class is defined.
   A module whose key is clearly worth getting may add `keyRecommendation` to its `dataSource`; the **Recommended**
   filter on the Modules page and New Scan lists it, and nothing else reads it:

   ```python
   'keyRecommendation': {
       'basis': 'source',      # 'scans' once it gave results in test scans that other modules did not
       'reason': "What the key adds to a scan, in a sentence.",
       'plan': "Free: 100 requests a day.",
   },
   ```

   Check the price on the provider's site, and leave it out for a service that adds little to one already recommended.
   Only a module that can use a key may carry it (`test/unit/test_key_recommendation.py`).
5. **Do not add the module to a list anywhere else.** If a list seems to need it, that list should be a query over
   the type. If no field fits what the module does, propose a new field first (section 8).
6. **Meet the rest of the standard** in [CONTRIBUTING.md](../../CONTRIBUTING.md#writing-a-module): event types from the
   catalogue, a key test (`testApiKey`) for a keyed module, "not checked" reported in the scan log and never shown as
   "nothing found", and unit tests with the service's answers mocked.
7. **Run the tests.** `test/unit/test_module_type.py` and `test/unit/test_module_type_applied.py` say what is missing
   or wrong; then run the module's own tests and the profile tests.

## 8. Changing the type

A new field or value changes what every reader may do, so it is a change of its own: add it to
`spiderfoot/module_type.py` with its check, update this page and the readers that need it, and give every module a
value where the field is required. Never add a free-text field: every value comes from an enumeration.

### Reading a service's reply

- Read JSON with `json_object` or `json_records` from `spiderfoot/plugins/json_reply.py`, not `json.loads`. They raise
  a `JSONDecodeError` when the reply is JSON of another shape (a list, a string, `null` where records should be), so
  the code after them can rely on the type. A module that raises on a reply is switched off for the rest of the scan
  after a few of them.
- Any field may be missing or `null`: use `reply.get('items') or []`.
- Add the module to `test/unit/modules/test_module_replies.py`, which gives it empty, broken and unexpected replies.

### When a service shuts down

Set `service_closed` on the class to a sentence with the date, and start the summary with "No longer available.". The
scanner then leaves the module out and logs the sentence, and the module stays in the list so that people can see why.
