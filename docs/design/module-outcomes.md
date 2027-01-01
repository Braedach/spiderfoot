# Module outcomes

A module that stops leaves the same gap in the results as one that looked and found nothing. Each scan therefore records
how every module ended (`spiderfoot/scan/module_outcomes.py`), so that people and the AI can tell the two apart.

`state` is `ran` (it finished its work), `partial` (part of its requests or results failed) or `stopped` (it took no more
results). A partial or stopped module has a reason:

| Code | Shown as | Decided from |
|---|---|---|
| `quota` | Quota used up | the [quota guard](quota-guard.md), or the module's own message. `resets_at` is set when the provider said when |
| `rate-limited` | Rate limited | HTTP 429 to the last or to some requests |
| `own-limit` | Limit in Settings reached | SpiderFoot's own limit, such as the number of web searches for each module |
| `key-refused` | Key refused | HTTP 401 or 403, or the module's message |
| `refused` | Request refused | HTTP 401 or 403 to a module that has no key option: a block, or a service that now wants an account |
| `key-or-quota` | Key refused or quota used up | the module's message names both, because the provider did not say which |
| `key-missing` | No key set | every key option is empty and nothing was sent, or the module's message |
| `unreachable` | Service not reachable | no answer or HTTP 5xx, also when it was [asked again later](second-chances.md) |
| `timed-out` | Timed out | a request or tool that ran out of time |
| `tool-failed` | Tool did not run | a command-line tool that ended with an error and no results. `stopped` when every run did |
| `not-set-up` | Not set up | a setting, file or tool is missing, for example Web Search with no server |
| `module-error` | Error in the module | its code raised an exception. The only one that is a fault of the software |
| `not-started` | Not started | it could not be loaded, or its service has closed |
| `stopped` | Stopped by itself | none of the above fits: `detail` holds the module's own message |

`answered` is the number of requests that got an answer. It tells "asked, nothing found" from "nothing asked": the report
lists the breach and leak databases that way, and never says that none was consulted when one answered.

`detail` is the module's last message, with saved credentials removed. The APILayer services (ipstack, ipapi.com,
numverify) give an error code, which tells a refused key from a used-up month and from a passing limit
(`spiderfoot/plugins/apilayer.py`). A module that asks many sources itself writes in
`not_checked` which of them gave no answer (and in `not_checked_reason` the code): the web searches with their engines,
the site checks of user-scanner and phonsint, the DNS filters, and the dark web search engines. A failed request makes a module `partial` only
when all its requests go to one provider and the answer did not come later in the scan; a module that visits many sites expects some to fail.

Tool modules count their runs with `toolFailed` (exit code and output), `noteToolRun` (a module that judges the run itself)
and `toolStopped` (time limit), all in the module base classes. A target that does not answer is not a failed tool.

A module that knows what it could not check calls `noteGap(kind, text, reason)`, one sentence with the numbers for each kind
of gap. A later call with the same kind replaces the sentence, and an empty text takes it away once the gap is closed. It
fills `not_checked`, also for a module that stopped. crt.sh, testssl.sh, sslcert, katana, nikto, gowitness, TLD Searcher and
Interesting File Finder use it, and so does the limit on targets of the tool modules (`pastTargetLimit`).

A module with a limit of its own calls `leftOut(what, item, limit, option)` for each thing the limit leaves out, which
counts them and keeps the sentence up to date. sqlmap, katana, gau, gobuster, ffuf, CVE by version, the AI Endpoint Probe
and the Edge Gateway Probe do. The spider's `maxpages` and `maxlevels` bound every crawl and are only in the scan log.

A DNS lookup that got no answer is added to the same sentence by itself, for every module
([failed checks](failed-checks.md)).

## Where it goes

- Stored in `tbl_scan_metadata.modules`, every few seconds while the scan runs (when a state changes) and once at its end.
- `GET /api/v1/scans/{id}/modules`, the scan's Summary tab, a Modules sheet in the Excel export and `modules` in the JSON
  export. CSV has no room for it.
- The AI report's digest, with the modules that ran. Evidence rule H in `spiderfoot/agents/report_generator.py` tells the
  model that such a source was not checked, that finding nothing there means nothing, and that a quota, a rate limit or a
  missing key is not a fault of the module. The report's Scan facts section, which code writes (`spiderfoot/agents/report_checks.py`), lists the same sources.
- AI answers to a search over scans (`/rag/correlate`). The agents that judge one result at a time get no list, because they
  draw no conclusions about a whole scan.

## Limits

A module that swallows a failure without logging it, in something other than an HTTP request, counts as `ran`.
