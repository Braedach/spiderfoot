# Links to pages

Every page, tab and section has its own address. Copy it from the address bar to bookmark it or send it to someone. It
survives a reload, and the browser's Back button returns to the last tab. Whoever opens a link signs in first if needed,
then sees that page if their role allows it.

| Page | Address |
|---|---|
| Scan list, by status and page | `/scans?status=FINISHED&page=2` |
| New Scan, by tab | `/scans/new?tab=` `profile`, `data` or `module` |
| A scan, by tab | `/scans/<id>?tab=` `browse`, `correlations`, `graph`, `geomap`, `report`, `iac`, `settings` or `log` |
| One type of finding in a scan | `/scans/<id>?tab=browse&type=IP_ADDRESS` |
| A workspace, by tab | `/workspaces/<id>?tab=` `targets`, `scans`, `correlations`, `geomap`, `iac` or `report` |
| A module's options and key | `/modules?module=sfp_shodan` |
| Modules by key | `/modules?show=` `recommended`, `needs_credential`, `key_exists` or `credential_missing` |
| A module's description | `/documentation?module=sfp_shodan` |
| Modules by how they work | `/documentation?kind=` `passive`, `active`, `invasive`, `key` or `tool` |
| Event types, guides | `/documentation?tab=events`, `/documentation?tab=guides&guide=running-a-scan`, and a part of a guide with `&section=the-ai-report` |
| Notifications, by tab | `/notifications?tab=` `destinations` or `history` |
| Settings, by tab | `/settings?tab=` `data`, `mail`, `ai`, `users`, `sso` or `tokens` |
| A Settings section | `/settings?section=network` |
| A watched domain | `/monitoring?domain=example.com` |

The addresses of pages that moved into Settings still work: `/users`, `/sso-settings`, `/ai-connections` and `/api-keys` open
their tab.

Without `?tab=` a page opens on its first tab, and so does a name that does not exist.

Addresses are kept in the browser's history and may be logged by a reverse proxy, so a search text, a scan target or a
key is never put in one. For the same reason a filter you type is gone after a reload. The exception is a watched domain
in Monitoring, which the links in notifications need.
