# Documentation

These pages describe **6.3.0** (`v6.3.0-bd.1`), the newest release. For an older release, read the documentation at its tag, for
example [`v6.2.1-bd.2`](https://github.com/Braedach/spiderfoot/tree/v6.2.1-bd.2/docs).

## Using it

| | |
|---|---|
| [Install](guide/install.md) | a first install, step by step, then upgrading and backing up |
| [Searches and profiles](guide/searches-and-profiles.md) | what each kind of search and profile runs |
| [API keys](guide/api-keys.md) | adding and testing keys, which are worth having, how they are stored |
| [Settings](guide/settings.md) | the Settings page, option by option |
| [Accounts and sign-in](guide/accounts.md) | users and roles, two-factor sign-in, single sign-on, access tokens |
| [SAML sign-in](guide/saml.md) | Microsoft Entra, Google Workspace, Authentik and Keycloak (under development) |
| [Results and the AI report](guide/results.md) | the scan page, exports, the AI report and its providers, search |
| [Notifications and monitoring](guide/notifications.md) | messages by email, chat, phone or webhook, and watching a domain for changes |
| [Links to pages](guide/addresses.md) | the address of every page, tab and section |
| [The REST API](guide/api.md) | scripting SpiderFoot: tokens, starting scans, results, exports, limits |
| [System health and troubleshooting](guide/troubleshooting.md) | is it healthy, common problems, which log to read |

## Modules

| | |
|---|---|
| [How modules are classified](modules/classification.md) | the module type every module declares, what reads it, and how to write a module to the standard |

## How it works

| | |
|---|---|
| [How a scan runs](design/scan-flow.md) | events, queues, the scope guard and the scan workers |
| [Simultaneous scans](design/simultaneous-scans.md) | what scans that run at the same time share, and how nothing is lost |
| [Gentle scans](design/gentle-scans.md) | how fast active tools go, and the second look at hosts that seemed closed |
| [Second chances](design/second-chances.md) | what happens when a source or a tool does not answer in time |
| [Failed checks](design/failed-checks.md) | why a lookup or request that failed is never read as "nothing found" |
| [Slowing down on trouble](design/slow-down.md) | what a scan does when a target refuses requests or lookups fail |
| [Request ceiling per target](design/target-rate.md) | the shared limit on the web tools' requests to one address |
| [Tool capacity](design/tool-capacity.md) | how many scanning tools run at once |
| [Refused paths](design/refused-paths.md) | how paths a proxy or firewall refused are asked again |
| [Copies of a site](design/ffuf-copies.md) | how ffuf avoids fuzzing the same site twice |
| [DNS](design/dns.md) | sf-dns and the encrypted DNS policy |
| [Quad9 and scanning under load](design/dns-under-load.md) | why Quad9 was replaced: lookups that failed while several scans ran, and the load measured |
| [Scope guard](design/scope-guard.md) | how active modules are kept on the target |
| [Quota guard](design/quota-guard.md) | how a module stops when its API key's quota is used up |
| [Module outcomes](design/module-outcomes.md) | how a scan records which sources were not fully checked, and why |
| [Scanning your own address](design/scanned-from-inside.md) | what a scan of the address SpiderFoot itself sits behind can and cannot show |
| [Internal and external testing](design/internal-network-plan.md) | scanning your own network from inside and outside |
| [Workspaces](design/workspaces.md) | grouping scans into one piece of work, and its API (partly built) |

## Running, building and contributing

| | |
|---|---|
| [deploy/README.md](../deploy/README.md) | running the stack, building and publishing images |
| [deploy/REFERENCE.md](../deploy/REFERENCE.md) | the deployment reference: memory, DNS, Tor, AI, supply chain |
| [UPGRADING.md](../UPGRADING.md) | what to do when moving between builds |
| [Building and releasing](development/building.md) | tags and the release flow |
| [Testing](development/testing.md) | the test suites and their known gaps |
| [CONTRIBUTING.md](../CONTRIBUTING.md) · [SECURITY.md](../SECURITY.md) | contributing, and reporting a security problem |
| [CHANGELOG.md](../CHANGELOG.md) | what each release changed, and what is not released yet |
| [changelog-archive.md](changelog-archive.md) | the full entries up to 6.3.0 |
| [correlations/README.md](../correlations/README.md) | writing correlation rules |
