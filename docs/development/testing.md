# Testing plan

Written 2026-12-02 after the verification work on the 6.2.0 candidates rc.55 to rc.58. The plan is only partly carried out; this is where
it stands at 6.3.0.

## Where it stands at 6.3.0

**Running the tests** (`scripts/run-tests.sh test/unit`, and `npm test` in `frontend/`): on the code of `v6.3.0-bd.1-rc.1` 11,259 server tests
pass and 1 fails, `test_custom_useragent_and_dns`, because it needs real DNS. All 659 interface tests pass. The tests that need a database run
with `SF_TEST_POSTGRES=1 scripts/run-tests.sh test/unit/<files>`.

Since then the tests that had failed whenever a database was present have been repaired. Two still fail on purpose, on a real fault: the
admin-only `/api/v1/config/api-keys` and `/api/v1/config/credentials` cannot read back what they save. One pass over the **whole** suite with a
database still fails a few dozen tests that pass on their own, because tests leave shared state behind. Run files or folders with a database,
and the whole suite without one.

| Part of the plan | Now |
|---|---|
| `main` green (build order 1) | done, apart from the test that needs real DNS |
| Honest-failure tests (L7, 3) | modules that read a service's reply are given empty, broken and unexpected ones (`test/unit/modules/test_module_replies.py`), and every module that asks one service gets refusals sent as HTTP 200 (`test/unit/test_refusals.py`) |
| Rerun parity (4) | done: `test/unit/test_rerun_keeps_options.py` |
| Scope guard enforced (9) | done since 6.2.0: it is the default ([Scope guard](../design/scope-guard.md)) |
| Front-end calls match the routes (L7b) | done |
| Verification scans (L3) | nearly every profile was run on `v6.2.1-bd.3-rc.5`, which found most of the faults 6.3.0 fixes. The fixes have not been proven by a scan on `v6.3.0-bd.1-rc.1` yet |
| Log-review script, source canary, smoke script, browser smoke (2, 5, 6, 8) | not built. These checks are done by hand |

The rest of this page is the plan as it was written. Its table of faults and its known gaps describe the builds of that time.

## Why we need it

Every serious fault of the last weeks passed a green test run and was found later by reading a log, a database or a screen.

| What went wrong | How it was found | Why the tests did not catch it |
|---|---|---|
| ThreatFox (HTTP 401), URLhaus (410), Talos (a terms page served as HTTP 200) and Spamhaus (127.255.255.254) all stopped working and reported every IP as **not listed** | a verification scan's error list; one by hand | unit tests mock the service; nothing asked the real service; "no result" and "could not ask" looked the same |
| The Rerun button dropped every scan option; a rerun of one IP scanned a provider's /11 network (956 netblocks, about 115 other hosts) | the owner saw 16,800 events against 257 | no test compared a rerun with its original; no scan of the real stack after the change |
| The scope guard has been log-only since 2026-11-16 and was never switched on | the same scan | the plan's "enforce for the IP case, rerun, compare" step had no owner and no date |
| A module never loaded (`sfp__ai_threat_intel`), 260 contract warnings per scan, 190 failing SQL statements per scan | counting log lines after the fact | nobody read the logs after a deploy; the counts were never compared with a baseline |
| A frontend dependency advisory failed the release **gate** | the build, after the merge | no audit before the tag |
| API keys and passwords copied into every scan's stored configuration | a diagnostic query | no test looked at what is stored |
| The interface was never looked at after a deploy | not at all | the browser pane was hidden; no automated smoke |

Also: about 9,500 unit tests, one failing on `main` (`test_web_app_test_profile_widens_nuclei_but_stays_detection_only`) and one
file that does not collect (`test_anthropic_chat.py`) for weeks. A suite that is not green is not trusted, so nobody reads it.

## Principles

1. **"Clean" must differ from "not checked".** A source that could not be asked says so in the scan log and is not counted
   as a clean result. This is the rule behind most of the faults above.
2. **Evidence, not assertion.** A change is "verified" only when something real was observed: a live response, a stored row, a
   screen, a log count. Say which, and say what was not observed.
3. **Read the logs after every deploy,** against a written baseline of what is normal.
4. **Compare with a baseline,** not with "no errors": event counts per module, errors per pattern, hosts touched.
5. **The scan gate and the dependency audit run before the tag,** not at the build.
6. **No red on `main`.** A failing test is fixed, or quarantined with an owner and a date, the day it is found.
7. **Safety is tested before features:** scope, authorisation, stealth, secrets.

## The levels

### L0. Before merge (every PR)
- Unit, module, contract and profile tests, plus `tsc`, `vitest`, `eslint` (0 errors) and `npm run build` for the frontend.
- **Baseline must be green.** The known failure and the non-collecting file are fixed or quarantined first (first task).
- Each fix for a fault found in the field carries a **regression test of the fault itself**, not of the line changed.
- PR text states what was and was not verified.

### L1. Before the tag (new, cheap)
- `npm audit --omit=dev` and the image scans run against `main` **before** tagging, so the gate does not fail at the build.
- Version, CHANGELOG heading and stack-file versions agree.

### L2. Smoke test straight after deploy (minutes)
- All containers healthy, 0 restarts, no OOM kills; memory against the limits.
- Module discovery: **0 failed, 0 contract warnings.** The log line "Module discovery complete: N loaded, M failed" is checked.
- Migrations applied; the correlation executor logs no SQL errors.
- Every new setting appears on its page (for example a new key box on Modules).

### L3. Verification scans (a fixed matrix)
Run **once per target type, started from the New Scan page** (never Rerun, never a duplicate), on targets the owner has authorised.

| Search | Target | Must show |
|---|---|---|
| IP address | the owner's own address | about 250 events, scope guard summary line, 0 foreign hosts, `ip-address` options in the stored config |
| Domain | an owned domain and one deliberately vulnerable public test site | expected modules produced output; no module logged a source error |
| Email | an owned address | breach and account modules answered; none skipped silently |
| Phone | an owned number | registrations scored Confirmed; no unexpected contact |
| Rerun | any finished scan | stored configuration of the rerun **equals** the original's (options, threads, guard mode); an authorised scan is refused |

Each run is recorded (scan id, event counts per module, errors per pattern) in a baseline file (not made yet); the next
run is compared with it, and a module that produced output before and produces none now is a bug until shown otherwise.

### L4. Log review (scripted, then read by a person)
- A script counts, per container and per scan, errors and warnings grouped by normalised pattern and compares them with the
  baseline: **a new pattern, or a count more than doubled, fails the check.**
- Scan-log errors are listed by module; "enabled but no key" is separated from "the service refused us".
- Output never prints option values (a diagnostic query printed secret values once; queries list names and lengths only).

### L5. Interface
- A written page checklist: Dashboard, New Scan (hint, stealth note, profile options), Scans, scan detail (events, graph, log,
  report), Modules (every key box), Settings (with AI Connections, Users, Single Sign-On and Access Tokens), Schedules, login and logout. Per page: renders,
  **no console errors, no failed requests**, the main action works.
- Automated browser smoke (Playwright) against a **test instance** with a seeded test account, so no real credentials are used.
  Until then the checklist is run by hand in a signed-in browser pane after every deploy.

### L6. External-source canary (new; would have caught four faults)
A scheduled job (daily) asks every external feed and API the modules depend on, key-free ones with no credentials and keyed
ones with the stored key (never printed), and records status code, content type, size and a shape check (for example "the
reply is a list of addresses, not HTML"). Any change opens a report naming the module. It covers: abuse.ch (Feodo, URLhaus,
ThreatFox), Spamhaus, blocklist.de, CINS, Emerging Threats, GreenSnow, AlienVault, ISC, VXVault, OpenPhish, crt.sh, Team
Cymru, NumVerify, Have I Been Pwned and the rest of the list in the modules' `dataSource` metadata.

### L7. Honest-failure contract tests
For every module with an external source, a generic test feeds it the failure modes seen in the field: HTTP 401, 403, 410, 429,
200 with an HTML page, 200 with an empty body, a timeout. **Pass = the module logs one clear error or status and produces no
"not listed" result.** A new reputation module without this test does not merge.

### L7b. Front-end calls match the API routes
`test/unit/test_frontend_urls_resolve.py` reads every call in `frontend/src/lib/api.ts` and checks that the address exists
and that the method (GET, POST, PUT, PATCH, DELETE) is one the route accepts. A call with the wrong method fails the test
instead of failing for a user.

### L8. Safety and security
- **Scope guard:** replay the stored hosts of the large scan through the policy; enforce mode for IP and netblock scans is
  switched on after a clean replay, then verified live (hosts touched must be the address and its verified names only).
- **Authorisation, stealth, rerun:** an active profile cannot start or rerun without confirmation; stealth survives a rerun.
- **Secrets:** no key or password in logs, scan records, results or the report; a scan of the database for the stored keys'
  values (counts only) must return 0. Enforced by tests on the write path and by an L2 check after deploy.

## Release candidate: definition of done
1. L0 green on `main`; L1 clean.
2. Built, scan gate passed, deployed with **no scan running**.
3. L2 smoke clean.
4. L3 matrix run and compared with the baseline; every difference explained.
5. L4 log review: no new pattern.
6. L5 page checklist done.
7. Release notes carry the diagnostics, **including what was not verified**, and no real identifiers.
8. Only then is the next candidate or the public build considered.

## Working rules (from the mistakes of this period)
- No duplicate scan, and no rerun in place of a New Scan, while verifying. Name every run and record its id.
- Never deploy while a scan is running; never abort another run without the owner.
- A fix goes into the **next** candidate; a published tag is never moved.
- Credentials are entered by the owner on the Modules page, never in chat; I do not enter passwords.

## Build order

| # | Item | Size | Catches |
|---|---|---|---|
| 1 | Make `main` green: fix or quarantine the failing test and the non-collecting file | small | everything the suite is hiding |
| 2 | L4 log-review script plus the first baseline | small | log noise, silent failures |
| 3 | L7 honest-failure harness for reputation modules | medium | the ThreatFox / URLhaus / Talos / Spamhaus class |
| 4 | Rerun parity test (stored configuration of a rerun equals the original) | small | the rerun fault |
| 5 | L6 external-source canary | medium | source changes before a scan finds them |
| 6 | L2 smoke script (health, discovery, migrations, key boxes) | small | bad deploys |
| 7 | L1 pre-tag audit | small | gate failures at the build |
| 8 | Test instance and Playwright smoke for L5 | large | interface faults |
| 9 | Enforce the scope guard for IP and netblock scans, with the L8 replay | medium | foreign-host probing |

## Known gaps at the time of writing
- Facebook's masked-email step in `sfp_tool_phonsint` has never run on a registered account.
- No stored scan has used stealth, so its restore on rerun is read from the code and not seen on data.
- Real DQS (Spamhaus) and abuse.ch responses for a **listed** address were not observed.
- The interface has not been verified on rc.57 or rc.58.
