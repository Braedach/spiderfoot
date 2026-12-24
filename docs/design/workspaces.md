# Workspaces

Status: **partly built.** Creating workspaces, adding targets and finished scans, the summary and the workspace AI
report work, from the Workspaces page and the API, and are tested against PostgreSQL. Scans can be launched from a
workspace or run from New Scan and added to it.

## What a workspace is

A named folder for **one piece of work**: the targets and scans that belong together, so they can be looked at as one.
It holds:

- a list of **targets** (domains, IP addresses and ranges, email addresses, names);
- **scans**, added from the scan list (finished scans can be imported);
- a combined **summary**;
- **cross-scan correlations** (below);
- one **AI report** over all its scans (below);
- export and import, clone, clear, archive, and marking one workspace as active.

**Where the data lives:** in the database (`tbl_workspaces`, created with the schema), so workspaces survive a
redeploy and are in the database backup. An export is a download from the API, not a file on the server.

## Launching scans

**Launch Scan** lists the workspace's targets with the search each would run (the search New Scan uses for that kind of
target) and how many modules. Tick the ones to scan, up to 20 at a time. If any search tests its target actively (a
domain or an IP address), one confirmation of authorisation names those targets, and nothing starts without it. Each
scan is created exactly as New Scan creates it and is added to the workspace as it starts. Bitcoin and Ethereum
addresses have no search, so they cannot be launched.

Removing a target also unlinks its scans from the workspace (the scans are not deleted). A deleted scan leaves every
workspace. When a linked scan finishes, the workspace's cross-scan correlations are recalculated.

**Targets** are matched ignoring quote marks and case, so `"Pat Example"` (how a name scan stores its target) and
`Pat Example` are one target; adding a target the workspace already has returns the existing one.

**Export** is a JSON download of the details, targets and scans, with each scan's results. **Import** creates a new
workspace with those targets and links each scan that exists in this install's database; scans that do not are listed
in `scans_missing`, because a scan's results cannot be imported. The file can be up to 50 MB
(`SF_API_MAX_UPLOAD_SIZE`, and the same limit in `frontend/nginx.conf`); a proxy in front may set a lower one. A **clone** copies the targets, not the scans.

## API

Every route needs a signed-in user or an access token, like the rest of the API (`/api/docs` lists the fields). How to
call them, with examples: [The REST API](../guide/api.md).

| Route | Does |
|---|---|
| `GET /api/v1/workspaces`, `POST /api/v1/workspaces` | list, create |
| `GET`, `PUT`, `DELETE /api/v1/workspaces/{id}` | read, update, delete |
| `PATCH /api/v1/workspaces/{id}/metadata` | change the description and metadata |
| `GET /api/v1/workspaces/{id}/summary` | the combined summary |
| `GET`, `POST /api/v1/workspaces/{id}/targets`, `DELETE .../targets/{target_id}` | targets |
| `POST`, `DELETE /api/v1/workspaces/{id}/scans/{scan_id}` | add or remove a scan |
| `POST /api/v1/workspaces/{id}/correlations/run` | recalculate the cross-scan correlations now |
| `POST /api/v1/workspaces/{id}/clone`, `/clear`, `/archive`, `/unarchive` | as named |
| `GET /api/v1/workspaces/{id}/export`, `POST /api/v1/workspaces/import` | export and import |
| `POST /api/v1/agents/report/start` with `workspace_id` and the workspace's `scan_ids` | the workspace AI report (a background job; `GET /api/v1/reports?workspace_id=` lists the reports) |
| `GET /api/v1/workspaces/{id}/launch-plan?scope=external` | for each target, the search a launch would run and whether it tests the target actively |
| `POST /api/v1/workspaces/{id}/multi-scan` with `target_ids`, `scope`, `authorised_to_test` | start one scan per target and add it to the workspace (needs the permission to create scans; refused for a token limited to some modules) |

## Examples of use

**1. A client engagement (authorised testing)**
Workspace "Client A, Q1 review": targets `clienta.example`, `shop.clienta.example`, `198.51.100.0/28`. Run a domain scan and an
IP scan from New Scan, add both to the workspace, then produce one report covering the whole client instead of one per scan.

**2. Your own network, inside and outside** (the plan in `docs/design/internal-network-plan.md`)
Workspace "Home network": an internal range such as `192.168.0.0/16`, the public address and the public domain. One internal
scan, one external scan, one comparison: what the internet can reach that you did not intend.

**3. A person (due diligence, your own exposure)**
Workspace "Pat Example": a name, two email addresses, a phone number and a username. Each search runs its own profile; the
workspace collects the accounts, breaches and mentions found across all of them, and the AI report reads them together.

**4. Watching something over time**
Workspace "example.com monthly": the same domain scanned every month (Schedules), each scan added to the workspace, so the
summary and the comparison show what changed: new hosts, new ports, new breaches.

## Cross-scan correlations

The correlation rules marked `scope: workspace` (the `cross_scan_*` rules such as "domain name found in multiple scans",
and the `outlier_*` rules) compare scans with each other. One scan cannot answer that, so a scan **never runs them**.
A workspace does, across all its linked scans:

- A value counts as shared only when it was found in **more than one scan**. Many copies in one scan are not a finding.
  An outlier rule flags a value that is rare across the combined results.
- The findings are **stored on the workspace**. No scan is changed, and a scan's own Correlations tab shows only
  its own findings.
- They are recalculated **automatically when a scan is linked or unlinked, and when a linked scan is deleted** (a
  deleted scan also leaves every workspace that listed it). The **Run Correlations** button on the workspace's
  Correlations tab, and `POST /api/v1/workspaces/{id}/correlations/run`, run it on demand.
- Each run replaces the previous findings. With fewer than two scans there is nothing to compare, so there are none.

## The workspace report

The **AI Report** card on a workspace writes one report over the workspace's scans, as a background job (the page shows its
steps, and it keeps going if you leave). With several scans of the same target, as when the same email address, phone
number and name are scanned again every month:

- **one scan per target.** The newest finished scan of each target is reported on, judged against its own target (a
  phone number's scan is scoped to that number, not to the workspace). A target whose scans all ended early uses the
  newest one, and the report says its results are incomplete. Scans still running are named and left out.
- **across the targets.** Identifiers (email addresses, phone numbers, usernames, names, accounts) and other findings
  that more than one target's scan found are listed once, with the targets that found them; a target found inside
  another target's results is called out.
- **what changed.** Each target's reported scan is compared with its previous finished scan, finding by finding (page
  content, link lists and raw records left out): new, no longer found, and unchanged counts, with the items. When the
  two scans ran different modules, the report says so, because a change may come from that. Older scans are used for
  nothing else.

Deleting a scan keeps the workspace's report while any other scan it draws on exists, the previous scans it only
compares with included, so the report can still quote the deleted scan. It goes with the last of them ([Deleting a scan](../guide/results.md#deleting-a-scan)).

The code is `spiderfoot/agents/workspace_digest.py`; the per-target digests are the same as a single scan's report.

## Not built yet

- **Search across a workspace's scans** and **merging workspaces** exist in the workspace code but have no API route or
  page.

## Plan

1. **Done.** The table is created with the schema; create, add target, add a scan, summary, export and delete are
   tested against PostgreSQL (`SF_TEST_POSTGRES=1 scripts/run-tests.sh test/unit/test_workspace_postgres.py`).
2. **Done.** **Launch scans the New Scan way:** see Launching scans above.
3. **Done.** **Workspace report** (medium): one AI report and one per-host and per-target summary over all the workspace's scans,
   using the multi-scan support the report generator already has; the coverage section lists which scans it covers.
4. **Inside and outside in a workspace** (large, follows `docs/design/internal-network-plan.md`): a workspace can hold an internal
   range and the external addresses and domains of the same network; the comparison report (reachable from the internet,
   intended or not; inside only; published but internal; changed since last time) is a workspace view.
5. **Over time**: a scheduled scan can name a workspace and each run is added to it. (The change between the last two
   runs of each target is already in the workspace report.)

Each step is its own PR with tests, released through a candidate, and added to the verification matrix in
`docs/development/testing.md` (a workspace with a domain and an IP target, launched, reported).
