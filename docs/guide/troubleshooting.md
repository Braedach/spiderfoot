# System health and troubleshooting

## Is it healthy?

- **Dashboard**, System Health: whether the API, database, cache and scan workers answer.
- On the host: `docker ps --format '{{.Names}} {{.Status}}'` (or `podman ps`). Ten containers should be `healthy`
  ([the list](install.md#5-start-it)); the scan worker runs only with `COMPOSE_PROFILES=scan`.
- A service that is not healthy: `docker logs <name> --tail 100`.

## Common problems

| What you see | Why, and what to do |
|---|---|
| a container is not healthy after the first start | usually a folder permission from [Install, step 2](install.md#2-create-the-data-folders): check the owner of the folder in its log |
| a blank page after an upgrade | the browser kept the previous version: reload the page |
| after an upgrade, `spiderfoot-api` or `spiderfoot-scanner` is "not found" or "manifest unknown" | the stack file is older than the tag. Those two images are no longer published: sf-api and sf-celery-worker run `spiderfoot-base`. Take the stack file from the same tag as the images and redeploy from it ([Upgrading](../../UPGRADING.md)) |
| **Launch Scan** asks you to confirm you are authorised | the scan would run an invasive module (a port scanner or a web test). Tick the box if you are authorised to test the target; otherwise choose a profile without invasive modules, such as Passive Only |
| New Scan says some modules were left out | the scope: an internal scan leaves out modules that only ask public services, an external scan leaves out internal-only ones. Check External or Internal is right for the target |
| the scan log says deliveries were withheld | a private address or internal name was not sent to an outside service: expected, nothing to do |
| a scan stays **Queued** | two scans run at a time; it starts when one finishes. If none is running, check that the scan workers are up (`COMPOSE_PROFILES=scan`) |
| a scan was marked **failed** with "no heartbeat" | its worker process stopped (often out of memory). The scan's results so far are kept; run it again |
| the scan stopped at the start, saying the DNS server cannot be reached | sf-dns, or the DNS server in Settings, did not answer. There is no silent fallback to another DNS server: fix the address (Settings > Network) or the network |
| a module reports a refused or missing key | the key is missing or wrong: Modules page, **Test key** |
| a module reports its quota is used up | the plan ran out for this period. The module stops asking for the rest of that scan and the log says when the quota resets (VirusTotal: 00:00 UTC). It comes back by itself, or upgrade the plan. [Quota guard](../design/quota-guard.md) |
| Spamhaus "refused the lookup" | lookups that arrive through a public DNS server are refused: add a free Spamhaus DQS key |
| a module quietly finds nothing it found before | a DNS filter, ad blocker or IDS/IPS on your network may block that service (New Scan explains) |
| an active module's hosts are "out of scope" in the log | the scope guard refused a host that is not the target's: expected, see [Scope guard](../design/scope-guard.md) |
| the AI report fails | the AI Connections provider refused the key, ran out of quota, or took more than ten minutes: the report page says which. [Results](results.md#choosing-the-ai-provider) |
| a script gets **410 Gone** | it uses an older `/api/...` path. Add `v1`: `/api/scans` is now `/api/v1/scans` ([The REST API](api.md#where-it-is)) |
| a request gets **403** "Permission denied: requires '...'" | the account or token's role lacks that permission (the answer names it). Use an account with the role, or see [Roles](api.md#roles). If the rule locks everyone out, [the emergency switch](accounts.md#users-and-roles) |
| a token gets **403** naming an endpoint or module list, or **429** | the token's own limits (**Settings > Access Tokens**): its allowed endpoints, allowed modules, or requests a minute. Make a token with wider limits |
| AI provider keys or two-factor stopped working after a change to the settings file | `SF_JWT_SECRET_KEY` changed: enter the AI keys again, and have an administrator reset two-factor for each user |

## Logs worth knowing

- A scan's own **Log** tab: what each module did and could not do. Start here.
- `sf-api`: sign-in, API errors and the configuration.
- `sf-celery-worker-active`: the scans themselves.
- `sf-agents`: the AI report and search indexing.
- `sf-dns`: every lookup a scan makes.

When reporting a problem, include the build (shown in the interface), what you did, and the relevant log lines, with
your own addresses and names removed.
