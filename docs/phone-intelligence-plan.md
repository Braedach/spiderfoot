# Phone number intelligence: plan for two new modules

Status: PROPOSAL, nothing built. For discussion.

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

## Module 1: `ignorant`, investigated (2026-11-30): do not build

Findings from the project's public repository, its PyPI page and its source (read, not run):

- **Unmaintained.** Last PyPI release 1.2 on 2021-03-26. The last commit that touched code is from 2021; the only later
  commit (2023-12-29) edits the README; the last push of any kind was 2024-07-27. 57 open issues. GPL-3.0.
- **Three sites only:** Amazon, Snapchat and Instagram.
- **It does not message the number** (the question we most needed answered): Amazon is a sign-in form post, Snapchat a
  phone-validation call, Instagram a lookup call. None of the three sends an SMS in the code as written.
- **But it is unreliable, and in one case wrong by design.**
  - Instagram: any reply other than the text "No users found" is reported as *registered*. A block, a challenge, a rate-limit
    reply or an API change therefore reads as "the number has an Instagram account": a false positive. It also calls the
    private mobile-app API with the app's embedded signing key and a 2020 app version.
  - Amazon: reads the page for one element; a CAPTCHA or page change reads as "not registered": a false negative.
  - Snapchat: depends on one undocumented endpoint and a hard-coded country table.
- **Verdict:** three fragile checks, one of which fabricates positives, in an abandoned project. It would also need a throwaway
  number test to prove it still works at all. The cost of building it exceeds its value, and a tool that reports wrong
  results damages the intelligence this fork exists to protect. **Not built.**

### A better candidate found on the way: `phonsint` (needs a decision before any work)

The author of `user-scanner` (already in the image, MIT) published `phonsint` in September 2026 for exactly this question.

- MIT licence; v0.1.0 released 2026-09-30 (older than the 14-day cool-down); 57 stars; 0 open issues; one author. Brand new,
  so unproven.
- Checks Facebook, Instagram, Microsoft, Amazon and more, and returns more than yes or no: the **owner's display name, a masked
  email (for example `j******e@gmail.com`) and profile photo links**. It says it never sends an SMS, and that anything that
  could is classed `LOUD_MODULES` and skipped unless `--allow-loud` is passed.
- **Points that need review before it is trusted:** (1) its "never sends a message" claim is the author's, and must be checked
  by reading each module, and by a throwaway-number test; (2) it uses TLS-fingerprint impersonation (`curl_cffi`) to get past
  bot protection at Cloudflare, Akamai and similar, and a Meta proof-of-work flow. That is circumventing those sites'
  protections, which is a policy decision for you, not just a technical one; (3) names, masked emails and photos make this
  identity resolution, not just account presence, so the report labelling must be strict; (4) a one-month-old project needs
  its code read for supply-chain safety before it enters a pinned, hash-locked image.
- If you decide it is acceptable, it follows the same pattern as `sfp_tool_user_scanner`: a pinned tool run as a subprocess,
  strict number validation, `ACCOUNT_EXTERNAL_OWNED` events, `LOUD_MODULES` never enabled, optional in the `phone-number`
  profile (the only profile that supplies phone numbers).

## Module 2: `sfp_osint_industries` (paid, keyed)

OSINT Industries is a paid service that looks a number or an email up across many sites and breaches in one request.

**What is not yet verified.** The vendor's own API reference is not public: our search found only marketing pages, a statement
that API access is by contacting them, and an unaffiliated third-party wrapper that labels its own endpoint as possibly
offline. We must not guess the endpoint, authentication, request body, response shape or credit cost from that. **The module
cannot be written until you have an account and the vendor's API documentation**, and ideally one real response for a number
you own, saved as a test fixture (with personal data removed).

**Design (once the documentation exists):**

- Keyed like the other paid modules (`apikey` flag, `apiKeyInstructions`): off until a key is saved in Settings; the key is
  entered by the owner, never in the environment, as for AI Connections and the other keys.
- Event in: `PHONE_NUMBER` (and `EMAILADDR`, if you want it there too). One request per number, cached for the scan so a
  repeated number never costs a second credit.
- **Cost guard:** a per-scan request ceiling and a visible "uses credits" note in the module's description, so a large scan
  cannot spend a balance unnoticed; a clear stop (not a retry loop) on a credit-exhausted or authentication response.
- **Labelling:** what it returns is information about a person's accounts. Results go in as accounts found for the number,
  clearly sourced to the module, with the same Confirmed, Likely, Unlikely, Unconfirmed scoring the report already applies
  to accounts (`hit_scoring.py`), so a registration alone is never presented as the target's identity.
- Added to the `phone-number` (and, if wanted, `email-address`) profile as optional.

## Privacy and fair use

Both modules produce personal information about whoever holds the number. They stay optional, are described as such in the
module list, and the report's existing rules apply (third-party details labelled, nothing presented as the target's on a
match alone). Use is for investigating numbers the owner is entitled to investigate; that is the person's statement, as
for every other module, and nothing here changes it.

## Testing

- Unit tests with recorded fixtures: parse, event mapping, bad input rejected, error and credit-exhausted paths.
- A catalog test (every module's `setup()` runs, already in place) covers loading.
- `sfp_tool_ignorant`: a self-test against a number we control that is known to be registered (and one that is not), run in
  the release-candidate scan, so a silently broken site check is caught as the rc.4x tools' silent failures were.
- Live check on baden with a number you own, through the phone profile, before anything is called done.

## Order

1. You decide on `phonsint` (the bot-protection point above is the one that needs you). If yes: read its code, throwaway-number
   test, then build as its own PR and release candidate. If no: nothing is built for registrations, and the phone profile stays
   as it is.
2. OSINT Industries: waits until there is an account and the vendor's API documentation (2026-11-30: no account yet).
3. Each goes in as its own PR and release candidate; they do not depend on each other.

## Decisions

Answers so far (2026-11-30):

- `ignorant` investigated first: done, result above; **not built**.
- OSINT Industries account: none yet; the module waits.
- Per-scan request ceiling for the paid module: unknown until pricing is known. Interim default **5 requests per scan**, to be
  revised when the vendor's credit costs are known.
- Which scan types: each module goes into the profile of every scan type it supports (a phone lookup into
  `phone-number`; a service that also takes an email into `email-address` as well), as optional, keyed modules.

Still open:

1. Is `phonsint` acceptable given the bot-protection impersonation and the identity details it returns? Recommendation: only
   if its code reads clean and it is limited to the checks that need no impersonation of a browser against bot protection;
   otherwise leave it.
