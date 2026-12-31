# Install

A first install, step by step. The commands use Docker; Podman works the same with `podman-compose` and
`deploy/stack-podman.yml` (its header lists the few extra steps). Building your own images instead of pulling the
published ones: [Building and releasing](../development/building.md).

## What you need

- A Linux machine or virtual machine with **16 GB of RAM** (the services' memory limits add up to about 11 GB), at
  least **4 CPU cores** and **30 GB of free disk**.
- Docker with the compose plugin (or Podman with `podman-compose`), and `git`.
- A user that can run `sudo`.
- Outbound access to the internet, including TCP port 853 (encrypted DNS) to the DNS server you will choose.

## 1. Get the files for the release you want

```bash
git clone https://github.com/Braedach/spiderfoot.git
cd spiderfoot
git checkout <tag>          # the release you are installing, from the Releases page (v6.2.1-bd.2 is the newest)
```

A tag that ends in `-rc.N`, such as `v6.3.0-bd.1-rc.5`, is a release candidate: a test build, marked *Pre-release* on the
Releases page. From here on, follow the guide of the tag you install: `git checkout` gives you that version of it.

The stack file must come from the same release as the images: a new release can add or change services.

## 2. Create the data folders

The database, cache and search index live here, so they survive upgrades.

```bash
sudo mkdir -p /srv/spiderfoot/{postgres,redis,qdrant,embeddings-cache}
sudo chown -R 1000:1000 /srv/spiderfoot/embeddings-cache
```

## 3. Create the settings file and its passwords

```bash
./deploy/bootstrap-spiderfoot-env.sh
```

It writes `/srv/spiderfoot/stack-spiderfoot-env.env` (readable by root only) and prints the generated secrets
**once**: the database password, `SF_JWT_SECRET_KEY` and the admin password. Save them in a password manager now.
Never change `SF_JWT_SECRET_KEY` afterwards: the AI provider keys you save later are encrypted with it.
Running the script again is safe; it never overwrites an existing file.

Every API route checks the caller's role (default deny). If that ever locks the wrong people out, add
`SF_RBAC_ENFORCE=false` to this file and restart the API: sign-in is still required, but every signed-in user can then do
what an administrator can. Use it only to get back in, then remove it ([Accounts](accounts.md#users-and-roles)).

## 4. Tell it which release to run

```bash
sudo nano /srv/spiderfoot/stack-spiderfoot-env.env
```

Set `SPIDERFOOT_TAG=<tag>` (the same release as step 1). There is no default, on purpose: the stack never runs
`latest` by accident.

## 5. Start it

```bash
export COMPOSE_PROFILES=scan
docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env -f deploy/stack-docker.yml up -d
docker ps --format '{{.Names}} {{.Status}}'
```

The first start downloads the images and takes a few minutes. You should see **ten** containers marked `healthy`:

| Container | What it does | Image |
|---|---|---|
| `sf-frontend-ui` | the web interface, on port 5001 (the only published port) | `spiderfoot-frontend` |
| `sf-api` | the REST API behind the interface | `spiderfoot-base` |
| `sf-celery-worker-active` | runs the scans and the external tools (2 scans at a time). Needs `COMPOSE_PROFILES=scan`, or no scan can run | `spiderfoot-active-scanner` |
| `sf-celery-worker` | reports, exports and other background work | `spiderfoot-base` |
| `sf-dns` | the scan workers' DNS server ([how DNS works](../design/dns.md)) | `spiderfoot-base` |
| `sf-agents` | the AI report and search indexing | `spiderfoot-base` |
| `sf-postgres` | the database: scans, results, settings, keys | `postgres:15-alpine` |
| `sf-redis` | the task queue, scan heartbeats and progress | `redis:7-alpine` |
| `sf-qdrant` | the search index of scan findings (rebuildable from the database) | `qdrant/qdrant` |
| `sf-tor` | Tor, used only for `.onion` addresses by the dark-web modules | `spiderfoot-base` |

Ten containers, but only three SpiderFoot images: five containers share `spiderfoot-base`, each started with its own
command from the stack file, so it is downloaded and stored once. What is in each image, and what is left out, is in
[Building and releasing](../development/building.md#the-images).

`sf-dns` has a fixed address (`172.30.253.53` in `172.30.253.0/24` by default with Docker). If that range is already used on your
network, set `SF_DNS_SUBNET` and `SF_DNS_ADDRESS` together in the settings file before starting.

## 6. Sign in

Open `http://<server>:5001`, sign in as `admin` with the password from step 3, and change it under **Settings > Users**.
For access from other machines, put a reverse proxy with HTTPS in front of it. Do not expose port 5001 to the internet.

## 7. Set the DNS server

**Settings > System > Network & Proxy > DNS Server**. The default is
`94.140.14.140#unfiltered.adguard-dns.com` (AdGuard's unfiltered resolver), so a new installation needs no change. Every public name a scan and its tools look up goes to this
server, encrypted, so a router or firewall that rewrites DNS cannot change what a scan sees, and the operator of the
server sees those names. Do not use a filtering resolver such as `9.9.9.9` or `1.1.1.2`: it hides malicious domains from
scans. Left empty, scans use your network's own DNS. [Which server to choose](../design/dns.md#which-dns-server-to-choose).

The dashboard's **System Health** should then show every core service healthy, including DNS (sf-dns).

## 8. Add API keys (recommended)

Most modules work without keys; keys add a lot. On the **Modules** page open a module, paste its key, and press
**Test key** to check the service accepts it. The **Recommended** filter on that page lists the keys most worth having;
[API keys](api-keys.md) says more. The AI report
needs an AI provider: choose it under **Settings > AI Connections**.

## 9. Run a first scan

**New Scan**, tab **By Search Type**: type a target you own or are authorised to test (your own domain or address),
leave **External** selected (choose **Internal** for an address or range on your own network), and press **Launch
Scan**. If the scan would run an invasive module, tick the authorisation box first. The scan page shows progress; **Sources not
fully checked** on its **Summary** tab lists what could not be checked, and why, and the **Log** tab has the details.
What each search does: [Searches and profiles](searches-and-profiles.md).

Before an active scan of a site behind a reverse proxy of your own, make sure the proxy has free disk space and rotates its
logs: such a scan sends many requests, and the proxy may log each one.

To be told when a scan ends, set up a destination and a rule on the **Notifications** page
([Notifications and monitoring](notifications.md)).

## 10. Upgrade to a newer release

Read the release notes first: they say when an upgrade is breaking, and [`UPGRADING.md`](../../UPGRADING.md) says what
to do. Then:

```bash
cd spiderfoot && git fetch --tags && git checkout <new tag>
sudo nano /srv/spiderfoot/stack-spiderfoot-env.env          # SPIDERFOOT_TAG=<new tag>
docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env -f deploy/stack-docker.yml pull
docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env -f deploy/stack-docker.yml up -d
```

Use `pull` then `up -d`: stopping and starting reuses the old containers. Let running scans finish and back up the database
(next step) first: an update can change or clean up data in a way only a backup can undo. If the interface shows a blank page
afterwards, reload it (the browser kept the previous version).

## 11. Back up

The database holds scans, results, settings and keys:

```bash
docker exec sf-postgres pg_dump -U spiderfoot -d spiderfoot | gzip > spiderfoot-$(date +%F).sql.gz
```

Treat the dump as a secret: **module API keys are stored in the database in plain text** (only the AI provider keys
are encrypted, with `SF_JWT_SECRET_KEY`). Keep the settings file from step 3 with it, somewhere safe: it holds the
passwords, and the AI provider keys in the dump can only be decrypted with its `SF_JWT_SECRET_KEY`. Restoring: create the stack, stop `sf-api` and the workers, and load
the dump into `sf-postgres` with `psql`.

Problems: [System Health and troubleshooting](troubleshooting.md).
