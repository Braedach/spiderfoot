# Workspaces

Status: **under review** (2026-12-02). Inherited from upstream and never tested in this fork. Creating workspaces, adding
targets and adding finished scans are available; launching scans from a workspace is switched off until it is rebuilt (see
the plan below).

## What a workspace is

A named folder for **one piece of work**: the targets and scans that belong together, so they can be looked at as one.
What it holds and does today (from the code):

- a list of **targets** (domains, IP addresses and ranges, email addresses, names);
- **scans**, added from the scan list (finished scans can be imported);
- a combined **summary** and a **search across all its scans**;
- one **AI report** over all its scans (the report generator accepts several scans);
- export and import, clone, merge, archive, and marking one workspace as active.

**Where the data lives:** in the database (`tbl_workspaces`), so it is kept with everything else. On the production host the
database directory is a bind mount (`/srv/spiderfoot/postgres`), so workspaces survive a redeploy and are in the database
backup. The table is created by the code the first time it is used, not by a schema migration (to fix in step 1). An export
is a download from the API, not a file on the server.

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
Workspace "braedach.example monthly": the same domain scanned every month (Schedules), each scan added to the workspace, so the
summary and the comparison show what changed: new hosts, new ports, new breaches.

## What does not work yet (found 2026-12-02)

- **Launch Scan did nothing.** The page sent an empty module list, and the server answered "Multi-target scan started for N
  targets" without starting any scan. It now answers that the feature is not available yet, and the button is off.
- The code behind it (`SpiderFootWorkspace.start_multiscan`) is not wired to that endpoint, and would bypass everything a New
  Scan does: no profile and its settings, no authorisation confirmation, no scope guard enforcement, and in one mode it runs the
  scan inside the API process (scans there die with the API worker, the reason scans were moved to the scan workers).
- No end-to-end test covers workspaces.

## Plan

1. **Make the basics trustworthy** (small): create the table with a schema migration instead of at first use; tests for create, add target, add an existing scan, summary, cross-scan search,
   export, delete; fix what they find. The notice on the page stays until this is done.
2. **Launch scans the New Scan way** (medium): "Launch Scan" asks for a search type or profile per target (the six search
   types are suggested from each target's type), shows the authorisation confirmation once for the active profiles, and
   starts each scan through the same path as New Scan (`dispatch_scan`: profile options, scope guard, stealth, the scan
   workers). Each scan is added to the workspace as it starts. One limit per workspace launch (number of scans at once).
3. **Workspace report** (medium): one AI report and one per-host and per-target summary over all the workspace's scans,
   using the multi-scan support the report generator already has; the coverage section lists which scans it covers.
4. **Inside and outside in a workspace** (large, follows `docs/design/internal-network-plan.md`): a workspace can hold an internal
   range and the external addresses and domains of the same network; the comparison report (reachable from the internet,
   intended or not; inside only; published but internal; changed since last time) is a workspace view.
5. **Over time**: a scheduled scan can name a workspace; each run is added to it, and the workspace shows the change between
   the last two runs of each target.

Each step is its own PR with tests, released through a candidate, and added to the verification matrix in
`docs/development/testing.md` (a workspace with a domain and an IP target, launched, reported).
