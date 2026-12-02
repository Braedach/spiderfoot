# Phone number intelligence: plan for two new modules

Status: `sfp_tool_phonsint` is built (rc.54, PR 137). `sfp_osint_industries` is **scrapped** (owner, 2026-12-02): API access needs the vendor's Intermediate plan at about 49 pounds a month.

## Where we are

The Phone Number Intelligence profile (`phone-number`) already runs: `sfp_phone` (local number analysis: validity, carrier,
region, time zone), `sfp_countryname`, `sfp_hudsonrock` (infostealer intelligence), `sfp_onionsearch`, `sfp_searxng` (web
search for the number), and, when a key is saved, `sfp_numverify`, `sfp_abstractapi`, `sfp_neutrinoapi`, `sfp_twilio`,
`sfp_textmagic` (line type and carrier), `sfp_criminalip`, `sfp_ipqualityscore`, `sfp_seon` (reputation), `sfp_intelx`,
`sfp_haveibeenpwned`, `sfp_leakcheck` (leaks) and `sfp_sociallinks`, `sfp_tiktok_osint`, `sfp_c99` (accounts). Keyed
modules are added only when their key is saved.

What is missing is the question "which services is this number registered on?" which the email side answers with
`sfp_tool_user_scanner` and `sfp_tool_maigret`. The two modules below aim at that.

**Rejected, with reasons:** PhoneInfoga (its local checks duplicate `sfp_phone`, its NumVerify scanner duplicates ours, its
search dorks duplicate `sfp_searxng`); Truecaller (no public lookup API; the unofficial routes breach its terms, and its data
is other people's address books, shared without consent). Epieos is parked until its terms are read; it has no public API as
far as we know.

## Module 1: `sfp_tool_phonsint` (built, rc.54)

Decision (owner, 2026-11-30): build it. The browser-impersonation point is accepted by the owner. What follows is from
reading its source (v0.1.0, 2026-09-30). Built in PR 137 and checked once from a container against the owner's own number
(Amazon and Microsoft registered, both the owner's; Instagram and Zoho not); not yet run inside the stack.

**What it is.** MIT licence, one author (the author of `user-scanner`), published 2026-09-30, last push the next day, 0 open
issues, a small test suite. Dependencies: `phonenumbers`, `httpx[http2]`, `curl_cffi` (native code, browser TLS impersonation),
`rich`, `colorama`. Five modules: Microsoft, Amazon, Facebook, Instagram, Zoho. Output to JSON or CSV.

**What each module does.**

| Module | How it checks | Can it alert the number's owner? |
|---|---|---|
| Microsoft | `GetCredentialType` lookup | Not as written (a lookup) |
| Zoho | sign-in lookup | Not as written (a lookup) |
| Amazon | sign-in form post | Not as written; a CAPTCHA is reported as an error, not "not registered" |
| Instagram | the account-recovery *search* (a proof-of-work challenge, then a search query) | Not as written (search only, no "send code" step) |
| Facebook | recovery search, then **selects the account and loads the recovery "initiate" page** to read masked emails | **Possibly.** It walks the recovery flow past the search. Whether that page sends a code or logs a recovery attempt the owner sees is unknown |

**Findings that change the design:**

1. **The "silent by default" guard is empty.** `LOUD_MODULES` in `phonsint/core/helpers.py` is an empty list, so the
   `--allow-loud` skip never fires for any module. The README's claim rests entirely on each module's behaviour, which is why
   Facebook's extra step matters.
2. **Facebook's masked-email step is switched off in our module until proven.** The wrapper runs the other four modules by
   default (the tool supports `-m` to choose modules) and adds Facebook only behind an option that stays off, until a
   throwaway-number test on an account we control shows it neither sends a code nor produces a notification.
3. **Fragile by nature.** Instagram and Facebook use hard-coded GraphQL document ids and internal request names that the sites
   change without notice; a change makes a check return an error (the tool reports errors as errors, which is the right behaviour). The module treats an error as "not checked" and says so in the scan log, never
   as "not registered".
4. **Self-test.** The release-candidate scan includes a number we control that is registered on each checked site, and one
   that is not, so a silently broken check is found by test, not in a report.
5. **Newness.** v0.1.0, two months without a commit, single author: pinned exactly, hash-locked, newest version at least 14
   days old (v0.1.0 qualifies), `curl_cffi` pinned the same way, and the code reviewed once more at the pinned commit before the
   image is built.

**Design.**

- Event in: `PHONE_NUMBER`. Events out: `ACCOUNT_EXTERNAL_OWNED` per site where the number is registered; the owner's display name
  and masked email as clearly labelled details of that account (third-party personal details, the same labelling the report
  uses for other people's information); `RAW_RIR_DATA` for the raw record. Profile photo links are **not** stored or fetched.
- The number is validated before it reaches a command line (a `+` and 6 to 15 digits; never a leading hyphen), as
  `sfp_tool_user_scanner` does for email.
- Run as a subprocess with the scan's proxy setting, a hard timeout per site, results read from its JSON output file.
- Optional module in the `phone-number` profile (the only profile that supplies phone numbers).
- Strict labelling: the report treats a registration as "this number is registered on that site" and a name or masked email as
  what the site disclosed, never as proof of who the target is.

## Module 2: `sfp_osint_industries`: scrapped

Decided by the owner on 2026-12-02. The vendor's API documentation (docs.osint.industries, read 2026-12-02) answered the open
questions: `POST https://api.osint.industries/v2/request` with an `api-key` header, types email, phone, username, name and
wallet, 1 credit per search (3 more with premium modules), a free credit lookup, and errors 400/401/402/500. But API access
needs an **Intermediate or Advanced subscription** (about 49 pounds a month), which is not worth it for occasional use. For a
single case the vendor's website can be used by hand with credits.

Also considered on 2026-12-02 and **not added**:
- `ignorant` (phone on Instagram, Snapchat, Amazon): obsolete (owner).
- `holehe` (email registrations): last commit 2024-09-10, last PyPI release 1.61 on 2022-07-21, 122 open issues, GPL-3.0. Its job
  is already done by `sfp_tool_user_scanner`, which checks about 200 sites for an email address and is maintained.

## Privacy and fair use

Both modules produce personal information about whoever holds the number. They stay optional, are described as such in the
module list, and the report's existing rules apply (third-party details labelled, nothing presented as the target's on a
match alone). Use is for investigating numbers the owner is entitled to investigate; that is the person's statement, as
for every other module, and nothing here changes it.

## Testing

- Unit tests with recorded fixtures: parse, event mapping, bad input rejected, error and credit-exhausted paths.
- A catalog test (every module's `setup()` runs, already in place) covers loading.
- `sfp_tool_phonsint`: a self-test against a number we control that is known to be registered (and one that is not), run in
  the release-candidate scan, so a silently broken site check is caught as the rc.4x tools' silent failures were.
- Live check on baden with a number you own, through the phone profile, before anything is called done.

## Order

1. `sfp_tool_phonsint`: built (rc.54). Next: run it inside the stack against a number and accounts the owner controls.
2. OSINT Industries: scrapped on 2026-12-02 (API needs a paid Intermediate plan).
3. The two do not depend on each other.

## Decisions

Settled (2026-11-30):

- `phonsint` is the module for phone registrations, and it is built.
- Browser impersonation against bot protection: accepted by the owner.
- OSINT Industries: no account yet; the module waits. Interim default of 5 requests per scan, revised when pricing is known.
- Each module goes into the profile of every scan type it supports.
