# Results and the AI report

## The scan page

A scan's page has these tabs:

| Tab | What it shows |
|---|---|
| **Summary** | counts by type of finding, what is still running, and **Sources not fully checked**: every source that was not asked, or not completely, with the reason |
| **Browse** | every finding, by type, 200 to a page, with the module that found it and where it came from. The filter searches all pages |
| **Correlations** | findings that the correlation rules link together, highest risk first. Open one to see the results it was made from |
| **Graph**, **GeoMap** | how findings connect, and where addresses are |
| **AI Report** | the AI-written report (below) |
| **IaC** | Terraform, Ansible or Docker Compose drafts that rebuild what was found, with a check of each draft: a list of files and their results, with no diagram (see [Infrastructure as Code](#infrastructure-as-code)) |
| **Scan Settings** | the target, modules and options the scan ran with (keys masked) |
| **Log** | what each module did, including what it **could not check**: a refused key, a used-up quota, a service that did not answer |

Read **Sources not fully checked** before trusting an empty result: "not checked" and "nothing found" are different things.
The reasons are explained in [Module outcomes](../design/module-outcomes.md); the Log tab has the details. A scan made before
6.3.0 has no such list.

**Export** saves a scan's findings as CSV, Excel, JSON, GEXF (for graph tools such as Gephi) or a STIX 2.1 bundle. The Excel
file has a Modules sheet, and the JSON file a `modules` list, with how each module ended.

**Not confirmed from outside** marks what only the scanner's own network showed: a name or private address that the public DNS
does not know, or an answer from the address SpiderFoot itself sits behind. The result is kept, but the internet may see
something else ([DNS](../design/dns.md#a-private-address-in-the-results), [Scanning your own address](../design/scanned-from-inside.md)).

**How much of a result is kept.** Results are stored whole: certificates, WHOIS records, service replies, lists of names.
Only downloaded web pages are shortened, to the first 1,024 characters ("Database Storage" on the Modules page sets how
many); what modules find in a page is a result of its own. A single result over 1,000,000 characters is cut, and the Log
says so. In Browse, the unique view shows a long result in full. Scans made before 6.3.0 keep what they stored,
at most 1,024 characters a result.

**Similar Domains - Unconfirmed** lists look-alike names that nobody could vouch for, in one result that no other module
follows up. Its first line says why: the DNS lookups failed, or the names are under a domain that answers to any name
(wildcard DNS), so an answer does not show that somebody registered them. Scan a name yourself to look into it.

Settings for all of this are in [`deploy/REFERENCE.md`](../../deploy/REFERENCE.md#ai-report-and-search-indexing).


## Infrastructure as Code

The IaC feature turns what a scan found (open ports, services, web server, operating system) into drafts for rebuilding
that environment in a test lab: **Terraform**, **Ansible**, **Docker Compose**, and Packer if you tick it. Pick a cloud
provider, tick the file types and press **Generate**. Nothing is deployed or contacted; the files are only text for you
to review and download. A scan that found no infrastructure (an email, phone or name search, for example) produces a
generic skeleton with placeholder values, not a copy of anything real.

It appears in two places, and they differ:

| | A scan's **IaC** tab | A workspace's **IaC Map** tab |
|---|---|---|
| Runs on | that one scan | every scan linked to the workspace (untick any to leave it out) |
| Shows | the list of generated files, and the result of checking each one | **a diagram of the merged infrastructure**, then the same file list and checks |
| Diagram | **no** | yes: the **map exists only in the workspace** |

The workspace tab runs the single-scan generator once for each linked scan and merges the answers, so a scan that fails
is listed as failed while the others still appear on the map. A single scan's tab can look as if nothing happened,
because it has only the file list and the check results.

**The checks** parse each file and look for faults: Terraform variables that are used but never declared, Ansible
playbooks with no `hosts`, tasks with no module, compose files with bad ports. A file marked failed needs a fix before
you use it. These are drafts: review them, and test them in an isolated lab. The AI review of a bundle (the IaC advisor)
needs the AI provider set under **Settings > AI Connections**.

## The AI report

Press **Generate AI Report** on a scan's AI Report tab. The report is written from the scan's own events and correlations in
the database, so it works on any finished scan without rescanning.

- It runs as a background job. The page shows the steps (reading the events, preparing the context, writing, formatting),
  the time spent, and a clear message if it fails. You can leave the page; a refresh picks the job up again.
- It reads a **digest** of the whole scan: exact counts for every event type and module, the target's own findings, related
  context, correlations (highest risk first), what went wrong during the scan and what was not tested. When a type has more
  than 200 findings, 200 are listed (confirmed first, spread across hosts) and the report says how many there were.
- The digest is limited to 900,000 characters (`SF_REPORT_DIGEST_MAX_CHARS`); the account-confidence list may take at most a
  fifth of it. What does not fit is counted in the report.
- The report has a section on sources that were not fully checked, such as one whose quota ran out. The same list is on the
  scan's Summary tab.
- **Scan facts**, after the AI's own text, is written by SpiderFoot from the scan data: how many modules were switched on and
  how many gave results, the sources that were not fully checked and why, which module reported each open port,
  vulnerability and listing, and the count of every result type. Where the AI's text differs, this section is right.
- A CVE number that is not in the scan is marked "(not in this scan)" where the AI wrote it, and named at the top of the
  report. One that the scan only lists for a product it recognised, without knowing that the installed version has the
  flaw, is marked "(listed for the product, not confirmed)". Other statements of the AI are not checked against the scan, so compare what matters with Scan facts.
- The tokens a report used, sent and written, are stored with it (`total_tokens_used` in the API). An AI service that does
  not report its usage leaves this at 0.
- Expect about three minutes for a scan of 40,000 events; the AI service gives up after ten.
- The report covers what the scan stored. A module that could not check something says so in the scan log, and the digest
  includes "what was not tested", so the report should not claim that a source was consulted when it was not.

## Reports over several scans

A workspace's **AI Report** covers all its scans: the newest finished scan of each target, what the targets have in
common, and what changed since each target's previous scan. See [Workspaces](../design/workspaces.md#the-workspace-report).

## Choosing the AI provider

The provider, its key and its model are set under **Settings > AI Connections** (administrators only), never in the environment. Only one provider is
active at a time and there is no automatic fallback to another.

| Provider | Where the digest goes | Tested here |
|---|---|---|
| Anthropic | Anthropic's API (a third party) | **yes** |
| DeepSeek | the provider's API (a third party) | **yes**, with a full scan report |
| OpenAI | the provider's API (a third party) | not yet |
| Ollama | your own machine or network: nothing leaves | **not yet** (on the list) |
| Mock | nowhere: canned text, for tests only | test only |

Keys are stored encrypted with the deployment's `SF_JWT_SECRET_KEY`; if that secret changes, saved keys can no longer be
read and must be entered again.

**Usage limits.** A large scan produces a large digest, and a report can use a lot of a provider's quota or hit a usage cap.
Ways to reduce it, in order: choose a smaller model for the provider; lower `SF_REPORT_DIGEST_MAX_CHARS`; or run Ollama
locally, where there is no quota (the model's context size then limits how much of a big scan it can read). Comparing the
providers on the same scan (time, tokens, quality) is planned.

## Searching a scan

Finished scans are indexed for search in the background by the AI service (`sf-agents`): one at a time, at low priority,
for scans that finished in the last 14 days. Searching a scan that is not indexed yet (`POST /api/v1/rag/search` with a
`scan_id`) starts its indexing first and answers `202` with the progress; `GET /api/v1/rag/index/{scan_id}` shows it too.

- **The report does not depend on the index.** It is written from the digest. The index is only for search.
- Embeddings are made locally (`fastembed`, a small model downloaded once into the shared cache folder; no key needed).
  Nothing leaves the stack for indexing. Indexing and searching must use the same embedding model, so
  [changing it](settings.md#changing-the-embedding-model) means indexing earlier scans again.
- If the model cannot be loaded, searching answers `503` with the reason and the scan is not marked as indexed. **AI
  Connections** shows what is in use and whether it works.

## Scan progress

The scan page shows which modules are working now (with their own progress line where they have one, for example "55 of
118 servers tested so far"), how many events are waiting, results a minute, and how long since the last result. **The bar is
not time remaining**: it is the share of modules that have produced a result, so it sits near its top while slow tools
finish. After five minutes without a new result, the page also shows roughly how long each busy module still needs. That is
an estimate for the module, not for the scan: new results give it more to do. For the whole scan there is no honest estimate.

At the end, a scan [asks again](../design/second-chances.md) the sources that did not answer, so it can stay busy for some minutes
after the last tool is done.

## Deleting a scan

Deleting a scan on the Scans page (or through the API) cannot be undone. With it go its results, correlations, settings,
log, tags and notes, its AI reports, the notifications about it, and its entries in the search index.

A scan that is still running is stopped first, and deleted once its modules and tools have ended. That can take up to two
minutes. If it needs longer, the scan stays in the list, stopped, and a message says so: delete it again a little later.

What stays:

- **A workspace report**, while at least one of the scans it draws on exists, including an older one it was only
  compared with. A report made before 6.3.0 does not list them all, so it stays while any scan older than the report
  exists. It can still quote the deleted scan; delete it on the workspace's AI Report tab.
- Files you chose to write or export: downloads, screenshots kept by gowitness (`screenshot_dir`) and JSONL output files.
- A copy of the report in **another** browser that showed it. The browser you delete the scan in drops its copy.
- The audit log's record that a scan was deleted, and database backups.

Once a day the sf-agents service removes anything a deleted scan still left behind, for example because the search index
could not be reached, and logs how many of each kind. It removes nothing while the database holds no scans at all, because
that may be a wrong database or an unfinished restore.
