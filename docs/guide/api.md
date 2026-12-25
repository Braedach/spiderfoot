# The REST API

Everything the interface does goes through SpiderFoot's REST API, and a script can call the same API. This page covers
signing in, the common jobs (start a scan, follow it, get the results, export them, workspaces), what the API can and
cannot do, and its limits.

The examples use `https://spiderfoot.example.com` for your install and `$SF_TOKEN` for an access token. Every example
on this page was run against a 6.2.0 install, and every address was checked against the routes of 6.3.0.

## Where it is

The API is served through the interface's address, under `/api/v1/`. There is no separate port to open.

| Address | What it is |
|---|---|
| `/api/v1/...` | the API. Every route is here. |
| `/api/...` (without `v1`) | **removed.** These older paths answer `410 Gone`, with the new path in the message and in a `Link` header. A script that used one needs `v1` added, for example `/api/scans` becomes `/api/v1/scans`. |
| `/api/docs` | the interactive reference (Swagger): every route with its fields, and a **Try it out** button |
| `/api/redoc` | the same reference as one long page |
| `/api/openapi.json` | the machine-readable description, for generating a client |
| `/health`, `/version` | health (no sign-in needed) and the API version (signed in) |

The reference pages need no sign-in. They load their scripts from `cdn.jsdelivr.net`, so they stay blank on a machine
with no internet access. `/api/openapi.json` works anywhere.

The reference lists about 400 routes because it includes everything the code defines, including parts this project
does not use or test (see [What it does not do](#what-it-does-not-do)). The routes on this page are the ones the
interface uses, and they are tested.

## Signing in

### Access tokens (for scripts)

An administrator makes a token under **Settings > Access Tokens**, as described in
[Accounts and sign-in](accounts.md#access-tokens). It starts with `sf_`, is shown once, and acts with the role you give
it (never higher than yours). It can expire after a number of days, or never. Revoke it there, or on
your **Account** page, when it is no longer needed.

Send it with every request:

```bash
curl -H "Authorization: Bearer $SF_TOKEN" https://spiderfoot.example.com/api/v1/scans
```

`X-API-Key: <token>` also works. A `?api_key=` query parameter works too, but avoid it: the token ends up in proxy logs
and browser history.

### Signing in as a user

A script can also sign in with a username and password, the way the interface does:

```bash
curl -X POST https://spiderfoot.example.com/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "pat", "password": "..."}'
```

The answer holds an `access_token` (send it as `Authorization: Bearer ...`, as above), its lifetime in seconds
(`expires_in`, 24 hours by default) and a `refresh_token`. Send the `refresh_token` to `POST /api/v1/auth/refresh` as
`{"refresh_token": "..."}` to get a new access token. An account with two-factor sign-in has a second step
(`/api/v1/auth/login/mfa`). Five wrong passwords in a row lock the account for 30 minutes. For anything that runs on its
own, an access token is simpler.

### Roles

Every route checks the role of the token ([Accounts and sign-in](accounts.md#users-and-roles)). A request the role does not
allow answers `403`:

```json
{"detail": "Permission denied: requires 'scan:delete'", "required_permission": "scan:delete", "your_role": "viewer"}
```

The same permission is in the `X-Required-Permission` header. `/api/docs` shows the permission each route needs (and the
lowest role that has it), also as `x-required-permission` in `/api/openapi.json`. In short:

| Needs | Examples |
|---|---|
| any signed-in user | your own profile, password, sessions and tokens; reading the audit log |
| **viewer** | every `GET` on scans, workspaces, results, reports, engines, schedules; queries sent as `POST` (`/frontend/...`, exports to STIX/SARIF) |
| **analyst** | start, change, stop scans; workspaces and tags; reports; read the configuration |
| **operator** | delete scans, workspaces and schedules; engines; notification destinations and rules |
| **admin** | configuration, modules, keys, users, SSO, tenants, rate limits, roles, and any route not listed |

A route with no assigned permission needs the admin role. If the rule locks the wrong people out, `SF_RBAC_ENFORCE=false`
switches it off (see the warning in [Accounts](accounts.md#users-and-roles)).

## Common jobs

### Find what to scan with

```bash
curl -H "Authorization: Bearer $SF_TOKEN" https://spiderfoot.example.com/api/v1/scan-profiles
curl -H "Authorization: Bearer $SF_TOKEN" "https://spiderfoot.example.com/api/v1/data/modules?page_size=500"
curl -H "Authorization: Bearer $SF_TOKEN" https://spiderfoot.example.com/api/v1/data/entity-types
```

These return the profiles (the same ones as the **New Scan** page, described in
[Searches and profiles](searches-and-profiles.md)), the modules with what each one consumes and provides, and the event
types.

### Start a scan

```bash
curl -X POST https://spiderfoot.example.com/api/v1/scans \
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "example.com footprint", "target": "example.com", "profile": "passive-only"}'
```

```json
{"id": "132952B2", "name": "example.com footprint", "target": "example.com", "status": "STARTING", "message": "Scan created and starting"}
```

Keep the `id`: every other scan route uses it. Choose the modules in one of three ways:

| Field | What runs |
|---|---|
| `profile` | a profile by its `name` from `/api/v1/scan-profiles`, with that profile's settings. This is what **New Scan** does. |
| `modules` | exactly the modules listed, for example `["sfp_dnsresolve", "sfp_whois"]` |
| neither | every module that can run, which is slow and noisy. Pick a profile instead. |

Other fields:

- `scope`: `"external"` (the default) or `"internal"`, the same as the External/Internal choice in the interface
  ([Internal and external testing](../design/internal-network-plan.md)).
- `authorised_to_test: true`: required by the profiles that test a target actively. Without it, the API refuses the
  scan with a `422` that says why. Send it only for targets you are allowed to test.
- `subject_country`, `subject_region`, `subject_label`: optional context for a person search.

The target type (domain, IP address, network, email, phone number, name, username) is worked out from the target, the
same way as on the **New Scan** page. Put a person's name in quote marks: `"\"Pat Example\""`.

### Follow it

```bash
curl -H "Authorization: Bearer $SF_TOKEN" https://spiderfoot.example.com/api/v1/scans/132952B2
curl -H "Authorization: Bearer $SF_TOKEN" https://spiderfoot.example.com/api/v1/scans/132952B2/progress
```

The first call returns the scan with its `status` (`STARTING`, `RUNNING`, `FINISHED`, `ABORTED`, or `ERROR-FAILED` when
it failed) and `result_count`. The second gives the percentage done (the share of modules that have given a result) and the
modules still running, each with the events it has `waiting` and, when its pace is known, roughly how many seconds that takes
(`left_s`). There is no estimate for the whole scan. Poll every few seconds. `/progress/stream` sends the same information as a server-sent event stream, and the
WebSocket at `/ws/scans/{id}?token=<access token or API key>` sends each result as it arrives.

`POST /api/v1/scans/{id}/stop` stops a running scan. It answers `409` if the scan has already finished.

### Get the results

| Route | Gives |
|---|---|
| `GET /api/v1/scans/{id}/summary` | how many results of each type |
| `GET /api/v1/scans/{id}/modules` | how each module ended: `state` (ran, partial, stopped) and, when its source was not fully checked, a `reason` such as `quota`, with `resets_at` when known |
| `GET /api/v1/scans/{id}/events?event_type=IP_ADDRESS` | the results of one type as JSON, or of all types without `event_type`. Add `filter_fp=true` to leave out false positives, `limit` and `offset` for one page at a time, `q` to search in the data, the module and the source, or `correlation_id` for the results behind one correlation. |
| `GET /api/v1/scans/{id}/events/unique` | each distinct value once, with a count |
| `GET /api/v1/scans/{id}/correlations` | the correlation findings, with their risk |
| `GET /api/v1/scans/{id}/logs` | the scan's log |

Each result has its `type`, `data`, the `module` that found it, its `risk`, and `hash` and `source_event_hash`, which
link it to the result it came from. Without `limit`, `q` or `correlation_id`, `/events` returns every matching result in
one answer, so on a big scan ask for pages (`limit=200&offset=0`; `total` in the answer counts every match). Paged results
also have `source_data`, the data of the result each one came from, and `false_positive`.

### Export

```bash
curl -H "Authorization: Bearer $SF_TOKEN" -o scan.json \
  "https://spiderfoot.example.com/api/v1/scans/132952B2/export?format=json"
```

`format` is `json`, `csv`, `stix` (STIX 2.1) or `sarif` (SARIF 2.1.0). `max_events` caps the size (0, the default,
means everything).

`GET /api/v1/scans/{id}/events/export?filetype=csv` (or `xlsx`) is the download the results page offers, and
`/logs/export` downloads the log. For the scan's report, see [Results and the AI report](results.md).

### Clean up

`DELETE /api/v1/scans/{id}` deletes a scan with its results, log, AI reports, notifications and
search entries ([what goes and what stays](results.md#deleting-a-scan)). There is no undo. A scan that is still
running is stopped first, so the answer can take up to two minutes; `409` means that it is stopped but has not ended yet and
was not deleted, so send the request again later. `POST /api/v1/scans/bulk/delete` does the same for a list of scans and
puts the ones it could not delete under `errors`. `POST /api/v1/scans/{id}/clear`
deletes the results and keeps the scan. `POST /api/v1/scans/{id}/archive` only marks a scan as archived in its metadata: it
stays in the list.

### Workspaces

A workspace groups the scans and targets of one piece of work ([Workspaces](../design/workspaces.md) has every route):

```bash
# make one
curl -X POST https://spiderfoot.example.com/api/v1/workspaces \
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "Example Ltd", "description": "Annual review"}'

# add a finished scan to it; its target is added too
curl -X POST -H "Authorization: Bearer $SF_TOKEN" \
  https://spiderfoot.example.com/api/v1/workspaces/ws_0123456789ab/scans/132952B2

# export it, scans and results included, to import on another install
curl -H "Authorization: Bearer $SF_TOKEN" -o workspace.json \
  https://spiderfoot.example.com/api/v1/workspaces/ws_0123456789ab/export
```

## Lists, errors and limits

**Lists** (`/scans`, `/workspaces`, `/data/modules`) come in pages: `?page=2&page_size=100`, at most 1000 a page. The
answer has `items`, `total`, `pages`, `has_next` and `has_previous`.

**Errors** have the same shape (except `429`, below):

```json
{"error": {"code": "SCAN_NOT_FOUND", "message": "Scan not found", "status": 404, "details": null}}
```

| Status | Means |
|---|---|
| `401` | no token, or a token that is wrong, expired or revoked |
| `403` | the role does not allow it; the answer names the permission |
| `404` | no such scan, workspace or other item |
| `409` | it cannot be done in the current state, such as stopping a finished scan |
| `413` | the request body is too large |
| `422` | a field is missing or wrong. `details` names the field. |
| `429` | too many requests. Wait for the number of seconds in `Retry-After`. |

**Rate limits.** Each client has a limit for each group of routes, per minute: 30 for scans, 120 for results data,
30 for settings, 20 for reports, 10 for exports, 10 for sign-in routes and 60 for the rest. Sign-in itself allows 5
attempts a minute, on top of the account lockout above. Every answer
carries `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`. A client over its limit gets `429`, with
`Retry-After` and a body of `{"error": "Too Many Requests", "detail": ..., "retry_after": ...}` instead of the usual
shape. A script that polls a scan every few seconds stays well inside the limits.

## What it can do

The interface uses all of the following, so the API can do it too:

- scans: start, stop, rerun, clone, compare two, delete, archive, tag, annotate results and mark false positives
- results: summaries, single types, unique values, correlations, the graph, the timeline, and search across scans
- exports: JSON, CSV, Excel, STIX 2.1 and SARIF; logs
- workspaces, with export and import
- schedules (`/api/v1/schedules`) for scans that repeat: a target, a scan profile (or a module list), whether the target
  is on the internet or on this network, and an interval. `last_scan_id` is the newest scan and `last_error` says why a
  run did not start. A run is skipped while the previous one is still going. Scheduled scans never run invasive modules,
  because each such scan has to be confirmed when it starts
- `POST /api/v1/config/reset` puts every setting back to its factory value and deletes the saved API keys
- the AI report and AI search ([Results and the AI report](results.md))
- module settings and keys, global settings, users, roles, two-factor sign-in and single sign-on, all for
  administrators
- health and status (`/health`, `/api/v1/auth/status`)

## What it does not do

Some limits are deliberate and some are gaps:

- **Only Access Tokens sign in.** The `/api/v1/keys` and `/api/v1/config/api-keys` routes in the reference come from upstream.
  Keys made there do not sign in to anything, and the interface does not use them.
- **No scans through GraphQL.** Its `startScan` and `rerunScan` answer that the REST API is the way to start a scan.
- **No bulk import of targets.** Start one scan per target, or use a network range (for example `10.20.30.0/24`) as the
  target.
- **Parts of the reference this project does not use or test:** GraphQL (`/api/v1/graphql`), STIX/TAXII feeds, ASM,
  tenants, the second roles system (`rbac-v2`) and IaC generation. They may work, but no guide covers them and no test
  checks them against this stack.
- **No Go client.** Upstream's `cli/` was removed in 6.2.1. Use `curl`, any HTTP library, or a client generated from
  `/api/openapi.json`.
