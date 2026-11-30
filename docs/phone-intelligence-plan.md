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

## Module 1: `sfp_tool_ignorant` (free, open source)

`ignorant` (megadose) checks whether a phone number is registered on a handful of sites by asking their sign-up or recovery
endpoints. Same shape as `sfp_tool_user_scanner`: a pinned tool in the active-scanner image, run as a subprocess, results read
from its output.

**What is not yet verified, and must be before any build.** Our web search found nothing about the project (its current
state, sites supported or release history), so everything below is from memory and unconfirmed:

- Whether the project is maintained, its licence, and whether its sites still work. A tool that returns "not registered" for
  everything because a site changed is worse than none, so the module needs a self-test (below).
- **Whether any check sends a message to the number.** Phone-registration checks often use a password-reset or sign-up flow
  that can text the number's owner. That is contact with a third party and is not acceptable for a passive lookup.
  `sfp_tool_user_scanner` already skips sites whose check can notify the address; this module must do the same, and the
  default must be "run only checks proven not to send anything". The proof is a test with a throwaway number we control,
  never the target's.
- How it takes the number (international format, country code) and what it prints, so the module can parse it exactly.

**Design (once verified):**

- Event in: `PHONE_NUMBER`. Events out: `ACCOUNT_EXTERNAL_OWNED` per site where the number is registered (the same type the
  email tools use, so reporting and scoring treat them alike), `RAW_RIR_DATA` for the raw output.
- Input check before the number reaches a command line: strict pattern (`+` and digits only, 6 to 15 digits), never a leading
  hyphen, as `sfp_tool_user_scanner` does for email.
- Pinned exactly in `deploy/requirements-tools.in` and the lock (hash-checked), newest version at least 14 days old, per the
  cool-down rule. Its update checks and prompts switched off. Outbound traffic through the scan's proxy setting.
- Flags: `tool`, `slow`; scope: it only talks to the services' own endpoints, never the target, so it is not an active
  module in the scope-guard sense, but it is a request on someone's behalf to a third party, so it appears in the "what left
  the stack" note.
- Added to the `phone-number` profile as an optional module.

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

1. Verify `ignorant` (maintained? what it sends? throwaway-number test) and decide from the result. No code before this.
2. Get OSINT Industries API access and documentation; save a sample response.
3. Build whichever is ready as its own PR and release candidate; the two do not depend on each other.

## Decisions for you

1. Do you want `ignorant` investigated first (small, free) and built only if it is maintained and sends nothing?
2. Do you have, or will you get, an OSINT Industries account and its API documentation? Until then that module waits.
3. Per-scan request ceiling for the paid module: a default of 5 requests, or something else?
4. Should the paid module also run on email-address scans, or phone only?
