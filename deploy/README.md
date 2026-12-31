# deploy/

How SpiderFoot is built, released and run. The detail (memory, DNS, Tor, AI, supply-chain policy) is in
[`REFERENCE.md`](REFERENCE.md).

```
deploy/
  publish.sh                    build the 3 images, scan them, push to GHCR, create the GitHub release (build host only)
  scan-gate.sh                  the Trivy + Grype gate publish.sh runs on every image
  stack-docker.yml              Docker Compose stack (production, development and general use)
  stack-podman.yml              the same stack for Podman (run with podman-compose)
  stack-*.env.example           environment templates, names only, no secrets
  bootstrap-spiderfoot-env.sh   generates the real env file and its secrets, once per deployment
  docker/                       every Dockerfile (base, active-scanner, frontend, test) and the entrypoint
  requirements*.lock            hash-locked Python dependencies
```

Both stacks run the same ten services: `sf-postgres`, `sf-redis`, `sf-qdrant`, `sf-api`, `sf-celery-worker`,
`sf-celery-worker-active` (needs `COMPOSE_PROFILES=scan`), `sf-dns`, `sf-frontend-ui` (port 5001), `sf-agents` and `sf-tor`.
They only pull images; they never build.

## 1. Run it (pull published images)

Needs Docker with the compose plugin, or Podman with `podman-compose`. A host with 16 GB of RAM (the services' memory limits add up to about 11 GB), at least 4 CPU cores and 30 GB of free disk. The step-by-step guide is [Install](../docs/guide/install.md).

```bash
git clone https://github.com/Braedach/spiderfoot.git && cd spiderfoot
git checkout <tag>                                  # the stack file must come from the tag you deploy

sudo mkdir -p /srv/spiderfoot/{postgres,redis,qdrant,embeddings-cache}
sudo chown -R 1000:1000 /srv/spiderfoot/embeddings-cache
./deploy/bootstrap-spiderfoot-env.sh                # prints the secrets once: save them in a password manager
sudo nano /srv/spiderfoot/stack-spiderfoot-env.env  # set SPIDERFOOT_TAG=<tag> (required, no default)

export COMPOSE_PROFILES=scan
docker compose --env-file /srv/spiderfoot/stack-spiderfoot-env.env -f deploy/stack-docker.yml up -d
docker ps --format '{{.Names}} {{.Status}}'         # wait for ten containers marked healthy
```

Open http://localhost:5001 and log in as `admin` with the password the script printed. Put a reverse proxy in front for
anything beyond your own machine. Choose the AI provider and key under *Settings > AI Connections*; no key lives in the
environment. Podman: use `podman-compose -f deploy/stack-podman.yml --profile scan` instead, because podman-compose 1.3.0 does not
read `COMPOSE_PROFILES` (the file's header lists the extra steps).

**Upgrade:** check out the new tag, change `SPIDERFOOT_TAG`, then `pull` and `up -d`. Do not stop and start: that reuses
the old containers. Back up the database and read [`UPGRADING.md`](../UPGRADING.md) first.

## 2. Build the images yourself

Run from the repository root with the tag checked out. Tag the result as `ghcr.io/braedach/spiderfoot-<service>:<tag>`
and the stack file runs it unchanged. Allow 30 GB of disk, 6 GB of RAM and 20 to 45 minutes (the active scanner
compiles Go and C tools).

```bash
TAG=v6.2.1-bd.2                                    # or the release candidate you are testing
R=ghcr.io/braedach/spiderfoot
docker build -f deploy/docker/Dockerfile.base -t $R-base:$TAG .
docker build -f deploy/docker/Dockerfile.active-scanner --build-arg BASE_IMAGE=$R-base:$TAG -t $R-active-scanner:$TAG .
docker build -f deploy/docker/Dockerfile.frontend -t $R-frontend:$TAG frontend/
```

`BASE_IMAGE` must name the image you just built, so build `base` first. Then follow section 1, minus the pull.

## 3. Publish to your own registry (`publish.sh`)

`publish.sh` builds the same three images (base, active-scanner, frontend; sf-api and the general worker run base), checks each carries the commit's revision, runs the scan gate (a fixable
critical or high vulnerability or an unallowed secret blocks the push), pushes, and creates a GitHub release. To use it
on your own fork, change `GHCR_NAMESPACE` and `GH_REPO_SLUG` near the top of the script, and the `image:` names in the
stack files.

- **Needs:** `git`, `docker`, the `gh` CLI, a **classic** GitHub token with `write:packages` and `repo` (GHCR pushes
  do not work with fine-grained tokens), and 12 GB free under Docker's root.
- **Token:** read from `$GHCR_TOKEN_FILE` (default `/etc/davros/ghcr-token`; root-only, `chmod 600`). Create that file
  first: the script never asks for a token and never writes the file. Never pass the token as an argument or commit it.
  A classic `repo` token reaches every repository you own: make one for this only, with an expiry.
- **Tag:** must be annotated and already pushed. `v<version>-bd.<N>` is a release, `-rc.<M>` a test build; an `-rc`
  never moves `:latest`. The version must match `VERSION` at that commit, now 6.3.0: its newest candidate is
  `v6.3.0-bd.1-rc.5`, and its release will be `v6.3.0-bd.1`. For a later version, bump `VERSION` (and `frontend/package.json`) first.

```bash
git checkout main && git pull --ff-only
git tag -a v6.3.0-bd.1-rc.N -m "rc.N: what changed" && git push origin v6.3.0-bd.1-rc.N
nohup ./deploy/publish.sh v6.3.0-bd.1-rc.N > build-rcN.log 2>&1 < /dev/null &
tail -f build-rcN.log                              # healthy run ends: Scan gate passed, Pushed 3 images, Release URL
./deploy/publish.sh v6.3.0-bd.1-rc.N --check       # status only
```

Run it in a login shell on a dedicated build host. It runs unattended, stops before building if it cannot sign in, and
leaves no sign-in behind. If the gate fails, nothing is pushed: fix the cause in a pull
request and cut the **next** rc, never change a published tag. A brand-new image name is created private on GHCR; set it
to public once.

## Release process

1. Develop on a branch, open a pull request, merge to `main` when the tests pass.
2. Tag `main` as a release candidate and build it (section 3).
3. Deploy the candidate, test it with live scans and watch the database connection count stay flat.
4. Fixes found go into the next candidate. **A public release takes no new fixes**: it is tagged on the commit of a
   candidate that passed, as `v<version>-bd.N` (6.2.0 was `v6.2.0-bd.1`; 6.2.1 is at `v6.2.1-bd.2`; 6.3.0 will be `v6.3.0-bd.1`; a rebuild of the same version takes the
   next `N`), which also moves `:latest`.

## Housekeeping

- **Secrets:** `bootstrap-spiderfoot-env.sh` never overwrites an existing file. Use different secrets for each
  deployment. Rotating one has consequences, listed in the env example file.
- **Backups:** `pg_dump` the database ([Install, backing up](../docs/guide/install.md#11-back-up)); the other state
  under `/srv/spiderfoot/` can be rebuilt. Treat a dump as a secret: it holds the module keys.
- **Test target:** `stack-docker.yml` has an opt-in OWASP Juice Shop (`COMPOSE_PROFILES=scan,testing`, port 5002).
