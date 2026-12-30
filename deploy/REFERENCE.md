# Deployment reference

The detail behind [`README.md`](README.md): how a build is cut and deployed, the supply-chain policy, the active
scanner's tools, and the AI provider settings. What changed in each build is in the [changelog](../CHANGELOG.md); the
history of this file is in git.

## Layout

```
deploy/
├── publish.sh                  # build + push + release — run on the build host only
├── stack-podman.yml            # the same stack for a Podman host — use podman-compose, see below
├── stack-podman.llm-external.yml # optional override: join an existing llm-net rather than create one
├── stack-podman.env.example    # tracked template — names only, no real values
├── stack-docker.yml            # Docker deployment: production and development
├── stack-docker.env.example    # tracked template — names only, no real values
├── bootstrap-spiderfoot-env.sh # generates the real env file (secrets) once per deployment
├── scan-gate.sh                # Trivy + Grype gate publish.sh runs on every image
├── docker/                     # fork-owned Dockerfiles (base, frontend, active-scanner, go-build.sh)
└── requirements*.in / .lock    # hash-locked Python: the app, and the active scanner's tools
```

**`stack-podman.yml` is deployed with `podman-compose`** (on a Podman host, through the deploy tool if you use one). It used to be a
hard requirement: `sf-agents` had a GPU device in Podman's own CDI syntax, which Docker Compose's CLI cannot parse.
That device was removed in stack-podman 2.13.0, but the file has not been tested with Docker Compose's CLI since, so
`podman-compose` remains the supported way to run it.

Both stacks run the same 10 services (9, plus the active-scan worker under the `scan` profile): `sf-postgres`,
`sf-redis`, `sf-qdrant`, `sf-api`, `sf-celery-worker`, `sf-celery-worker-active`, `sf-frontend-ui`, `sf-agents`,
`sf-dns` and `sf-tor`. Both can also start `sf-juiceshop` (profile `testing`). They only ever **pull** images. They never
build anything. The two files are kept in step on purpose, and a test checks it: what is tested with one is
what runs with the other. Their only differences are the default sf-dns subnet (Docker
`172.30.253.0/24`, Podman `10.89.253.0/24`) and how `llm-net` is made external.

## The flow: branch → merge → test build → release

Nothing is pushed straight to `main`. Work happens on a branch and reaches `main` only through a pull request, once
its unit tests pass. Every build, test builds included, is made from a tagged commit on `main`. A **release
candidate** is then deployed and soaked, and a problem it shows is fixed by the next pull request and the next
candidate, never by changing a published tag. A release is cut only from a commit whose candidate has passed.
An AI does the grunt work under human supervision.  It is fast & efficient,
but follows guidelines set within another repository.  The AI model employed is mid-level
and has proven itself to be very competant, and is capable of push-back on development decisions.

| Step | Where | Command / action |
|---|---|---|
| 1. Develop | workstation | branch off `main`, commit, run the unit tests, push the branch, open a PR |
| 2. Merge | GitHub | merge the PR (merge commit) once the tests pass and the change has been reviewed; delete the branch |
| 3. Test build | workstation, then build host | on `main`, create an **annotated** tag `v6.3.0-bd.1-rc.N` (`git tag -a`) and push it, then run `publish.sh` on the build host in a **login shell**. Exact commands in "Cutting a build" below |
| 4. Soak | test host | paste the stack file from the same tag into the deploy tool if its version changed, set `SPIDERFOOT_TAG`, **redeploy** the stack, then soak and test ("Deploying a build" below). The test host is the development host, or the production host while it is the only deployment in use |
| 5. Fix forward | workstation | anything the soak shows goes back to step 1 and ships as the next candidate. Write the release notes for each candidate, with a **Breaking change** section when it needs one |
| 6. Release | build host | tag the commit of the candidate that passed as `v6.3.0-bd.N` (the newest release is `v6.2.1-bd.2`), push it, `./deploy/publish.sh v6.3.0-bd.N` |
| 7. Deploy | production host | set `SPIDERFOOT_TAG=v6.3.0-bd.N` in the stack's environment and redeploy |

Why merge before building: a candidate built from a branch tip is not the code that ends up on `main` once other
work merges, so the thing that soaked is not the thing that is released. Building from `main` means the tag, the
images and the history all name the same commit. The cost is that an unproven change is on `main` before it has run
live; the unit tests and the review are the gate for that, and `main` is never deployed without a tag.

### Cutting a build, step by step

Every command, in order. The examples use 6.3.0, the version being tested (its first candidate is `v6.3.0-bd.1-rc.1`; the newest release is `v6.2.1-bd.2`); the tag's
version must match `VERSION`. Replace `N` with the next free rc number (`git tag -l 'v6.3.0-bd.1-rc.*' | sort -V | tail -1`).

**1. Workstation: tag the commit and push the tag.**

```bash
git checkout main && git pull --ff-only          # builds are always cut from main
git tag -a v6.3.0-bd.1-rc.N -m "rc.N: one line on what changed" HEAD
git push origin v6.3.0-bd.1-rc.N
git ls-remote --tags origin | grep 'rc\.N'           # must list the tag, and a "^{}" line for the commit
```

The tag must be **annotated** (`-a`, with a message). `publish.sh` rejects a lightweight tag with
"Tag … does not exist on origin" even when it was pushed. Never reuse or move a tag that has been
published: a fix gets the next rc number.

**2. On the build host: start the build in the background.**

```bash
cd /opt/spiderfoot/src && nohup ./deploy/publish.sh v6.3.0-bd.1-rc.N > /opt/spiderfoot/spiderfoot-build-rcN.log 2>&1 < /dev/null &
```

- If you start it over SSH or `docker exec`, use a **login** shell (`bash -lc`): a plain `bash -c` may not have
  `/usr/local/bin` (where a source-built `git` lives) on its `PATH`, and the script then fails with `git: command not found`.
- Run it from `/opt/spiderfoot/src`, the dedicated clone. `publish.sh` fetches the tag and checks it out there itself.
- `nohup … &` with a log file lets the build outlive the SSH session. A full build takes about 35-45 minutes.
- Only one build at a time: `publish.sh` removes the project's local images before and after a run.

**3. Watch it.**

```bash
tail -n 40 /opt/spiderfoot/spiderfoot-build-rcN.log
```

The log has a lot of Docker output; the lines that matter start with `[INFO]`, `[OK]`, `[WARN]`, `[ERROR]` or `[scan]`.

Healthy order: `Source at v…-rc.N (<commit>)`, three `<image>: built`, `All 3 images carry revision <commit>`, three
`[scan] <image>: PASS`, `Scan gate passed for all 3 images`, `Pushed 3 images at …`, `Release: https://github.com/…`,
`Build and publish complete`. The images exist in the registry only after `Pushed 3 images`.

**4. If the scan gate fails:** nothing is pushed. The per-image reports are in
`/opt/spiderfoot/.spiderfoot-publish/scan-<tag>/` (`trivy-<image>.json`; the fixable HIGH/CRITICAL findings are the
blockers). Fix it (usually a dependency bump, see "Bumping pins" and the written exceptions under "Supply-chain
policy"), merge the fix by PR, then cut the **next** rc. Example: rc.28 failed on `soupsieve` 3.0.4 (a newly published
HIGH, fixed in 4.0); the lock was bumped and rc.29 passed.

**5. Edit the release notes if the build is a breaking change.** `publish.sh` creates the GitHub pre-release. If the new
build needs a new stack file, new environment variables, a host-side step or changes a default, put a **Breaking change**
section at the top of the notes saying what and why (`gh release edit <tag> --notes-file …`).

### Deploying a build

The stack files (`deploy/stack-podman.yml`, `deploy/stack-docker.yml`) are **not inside the images**, so a new tag does
not update them. For each deploy:

1. Paste the stack file from the tag you are deploying into the deploy tool (Dockhand), if its version header changed.
2. Do any host-side step the release notes list (for example `chown -R 1000:1000 /srv/spiderfoot/embeddings-cache`).
3. Set `SPIDERFOOT_TAG=v6.3.0-bd.1-rc.N` in the stack's environment, and nothing else.
4. **Redeploy** the stack (in Dockhand: Redeploy; with compose: `up -d`, or `down` then `up -d`). Do **not** just Stop
   and Start: that restarts the existing stopped containers, which keep their old image and environment, so the new tag
   and stack file are ignored (rc.31 once came up on rc.29 this way). Redeploy recreates any container whose image,
   environment or definition changed. There is no GPU device to strip any more (removed in stack-podman 2.13.0), so the
   stack comes up as one unit.
5. Check every container is `healthy` and that the running image tags are the new ones
   (`podman ps --format '{{.Names}} {{.Image}} {{.Status}}'`). If a service is still on the old tag, the stack was
   started rather than redeployed, or the tag change was not saved first.

6. **Soak before the release notes go out.** Use the build for 20 minutes the way a user does (dashboard open, two or
   three scans, a settings change) and watch the database connection count: it must stay flat.
   `select client_addr, state, count(*) from pg_stat_activity where datname='spiderfoot' group by 1,2` in `sf-postgres`;
   a healthy idle stack holds about 25 connections. rc.33 passed its unit tests and leaked one connection per request,
   which only showed under real use (dashboard frozen, every call 500 after about 15 minutes).
7. Check the dashboard's System health: every deployed subsystem `healthy`, and Tor `working` (it can read `checking`
   for the first minute while Tor builds its first circuit). If Tor stays `not working`, look at `podman logs sf-tor`
   and at whether a firewall or IDS/IPS between the host and the internet blocks Tor.

### Memory limits

From stack-podman.yml 2.18.0 and stack-docker.yml 2.8.0 every service has `mem_limit` and `memswap_limit` set to the same value, so a
container is killed for memory rather than pushing the host into swap. The values come from 30 days of working-set data on the production
host (Beszel):

| Service | Limit | Seen at most (30 days, 8-hour averages) |
|---|---|---|
| `sf-celery-worker-active` | 6 GB | about 5 GB, with two scans at once |
| `sf-api` | 2.5 GB | about 1.9 GB. Since 6.3.0 it needs about 500 MB less once in use: 700 to 750 MB in a test with four workers, about 1,260 MB before |
| `sf-agents` | 1.5 GB | about 1 GB (a large AI report digest) |
| `sf-celery-worker` | 512 MB | about 0.3 GB |
| `sf-postgres` | 512 MB (256 MB until stack-podman.yml 2.19.0) | about 75 MB in 1-minute samples, but a single large query can need several times that for a few seconds |
| `sf-qdrant` | 256 MB | about 77 MB |
| `sf-tor` | 128 MB | about 23 MB |
| `sf-dns` | 128 MB | 23 to 52 MB in a test of 1,000 lookups from 100 threads (it came after these measurements) |
| `sf-redis`, `sf-frontend-ui` | 64 MB each | 32 MB and 9 MB |

The sum is about 11.6 GB, so size the host for the limits plus whatever else it runs (16 GB is enough for the stack alone). If a container is
killed for memory (`podman inspect` shows `OOMKilled`), raise the active worker first. Postgres was raised to 512 MB on
2026-12-03 after it was killed serving the scan list of a 33,000-event scan; Beszel's 1-minute samples do not show such spikes. The limits were first applied in the Dockhand copy
of the compose on 2026-11-26; a deploy from an older repo stack file drops them.

### DNS (sf-dns)

`sf-dns` (rc.64) is the DNS server of the two scan workers: their `dns:` points at it, so every lookup of a scan and of
the tools it runs goes through one policy (see `docs/design/dns.md`). It is built from the base image, runs as uid 1000 with a
read-only root and no capabilities, and binds port 53 by lowering `net.ipv4.ip_unprivileged_port_start` inside its
own container. It has a fixed address on its own network `spiderfoot-dns-net`: `SF_DNS_ADDRESS` in
`SF_DNS_SUBNET` (defaults: `172.30.253.53` in `172.30.253.0/24` with Docker, `10.89.253.53` in `10.89.253.0/24` with
Podman); change both if that subnet is in use on your network.
It reads the DNS server setting from the database every 60 seconds. `sf-api` does not use it.
Check it from a worker: `python3 -c "import dns.resolver as r; x=r.Resolver(); x.nameservers=['172.30.253.53']; print(x.resolve('example.com','A')[0])"`.

### Tor

`sf-tor` is a Tor client built from the base image. It publishes no port; only the stack's own containers can use it,
and only `.onion` addresses are sent through it (Settings > Tor, default `sf-tor:9050`). It is on by default, so the
host makes Tor connections from the moment the stack starts. To run without Tor, delete the `sf-tor` service from the
stack file and turn off "Use Tor" in Settings; the dark-web modules then skip `.onion` pages. The general outbound
proxy (Settings > Network & Proxy) is a separate setting for sites that must leave through a proxy.

### Tag scheme

`v<version>-bd.<N>` for a release (the first was `v6.2.0-bd.1`; the newest is `v6.2.1-bd.2`, built from the commit of `v6.2.1-bd.1-rc.8`), `…-rc.<M>` appended for a test
build. Bare `vX.Y.Z` tags are **upstream's** namespace (upstream already owns
`v6.1.0`) and `publish.sh` refuses them. A release tag moves `:latest`; an
`-rc` tag **never does**, so a test build cannot reach anything that follows
`:latest`. The stacks do not follow `:latest` anyway: `SPIDERFOOT_TAG` is
required and has no default.

## Build + publish

```bash
./deploy/publish.sh v6.3.0-bd.1-rc.N      # test build
./deploy/publish.sh v6.2.1-bd.2           # release (the newest)
./deploy/publish.sh v6.2.1-bd.2 --check   # status only
```

Builds the 3 images (`base`, `active-scanner`, `frontend`; sf-api and sf-celery-worker run `base` with their own command since publish.sh 1.4.0),
verifies each image's revision label equals the commit being shipped, pushes
`ghcr.io/braedach/spiderfoot-<service>:<tag>`, and creates a GitHub Release
(a *pre-release* for `-rc`) carrying the pushed image digests.

**Needs:**
- `git`, `docker` and the `gh` CLI on the build host — nothing else. The
  Python, Node, Go and C toolchains all run inside the Dockerfiles' own
  build stages.
- a **classic** GitHub PAT, `write:packages` + `repo` scope (GHCR push does
  not work reliably with a fine-grained PAT, regardless of the scopes
  granted). It is **not** limited to this repository — see "Token scope"
  below
- the tag already pushed to `origin`
- a clean clone dedicated to publishing — it checks the tag out in place
- roughly 30GB free disk and 6GB RAM: `active-scanner` compiles Go and C tools
  from source, and a cache-cold build can take over 20 minutes. `publish.sh` refuses to start with under 12 GB
  free under Docker's root, and removes this project's local images (`spiderfoot-*` and the `ghcr.io/braedach/...`
  tags of the project's services) before a build and again on any exit, so a run that stops at the scan gate or the
  push no longer leaves about 4 GB behind. Other projects' images are never touched. The build cache is shared by every
  project on the host and cannot be pruned for one of them, so it is cleared (before a build and after a successful
  one) only when BuildKit reports no other running build. Otherwise a `[WARN]` line says it was left alone.

The build token lives in one file, `/etc/davros/ghcr-token` by default (`GHCR_TOKEN_FILE` changes it; root-only, `chmod 600`, outside every repository
and Docker build context, shared by every project built on that host), and `publish.sh` reads it directly: no
per-project copy and no symlink. The script only reads the file. It never asks for a token (standard input is closed, so
it runs unattended), and never writes, replaces or deletes the file, because every project relies on it. Create or
replace the token on the build host, outside this script. Never pass it as an argument or env var, and never commit it.

It signs in before building. A failed sign-in is tried 3 times, 10 seconds apart, to get past a short network fault;
then, or at once if the file is missing, the script stops with nothing built and names the file.

Docker saves a sign-in, token included, in its config directory. The script uses a private temporary `DOCKER_CONFIG`
and deletes it on every exit, so no sign-in is left in `~/.docker/config.json`. Settings in `~/.docker` (contexts,
proxies, plugins installed for one user) are therefore not used; plugins installed system-wide are. `kill -9` or a power
cut skips the clean-up. Versions before 1.5.0 did leave a sign-in: remove it once with `docker logout ghcr.io`
(and `docker logout` if you used the docker.io variables).

The script refuses to run if its state directory (log, scan reports and publish state) is inside the repo.

**Token scope.** A classic PAT with `repo` can read and write *every*
repository the account can reach, private ones included; it cannot be narrowed
to one repo (only fine-grained tokens can, and those do not work for GHCR
pushes). Whatever host holds it therefore holds that access. Use a token
created only for this, keep it only on the build host, give it an expiry, and
rotate it.

**One-time GitHub setup:**
- A brand-new image name is created **private** on GHCR; flip it to Public
  once in the package settings. The 3 names above already exist.
- `publish.sh` is the only publisher. Upstream's GitHub Actions publish
  workflows (`docker.yml`, `release.yml` and others) were removed in 6.2.1.

## Supply-chain policy

Written after a baseline scan (2026-10-23) of the images production was running
found the active-scanner at 42 critical / 985 high findings, the frontend at 2 /
57, and secrets-scanning noise from a bundled exploit repository. The causes
were structural, so the fixes are rules, not one-off patches:

- **The tag pins SpiderFoot's source, nothing else.** The old Dockerfiles pulled
  16 Go tools at `@latest`, six repositories at branch HEAD, unpinned pip and npm
  packages and wordlists from moving branches, so rebuilding the same tag
  tomorrow gave a different image. Everything the fork-owned Dockerfiles install
  is now pinned: base images by digest, Python by exact version **and hash**
  (`deploy/requirements.lock`, `pip install --require-hashes`), tools by version.
- **A 14-day cool-down applies to individually maintained software.** Do not
  adopt a release younger than 14 days: a hijacked maintainer account is caught
  within days, not hours (the March 2026 Trivy compromise lasted about three
  hours; its malicious container images about ten). Lock compilation enforces it
  (`--exclude-newer`).
- **...except for a published security fix, as a named, written exception.**
  Taken so far: `certifi` and Pillow 13 (critical CA-trust and image-decoding
  findings), on 2026-10-24 `brotli` 1.2.1 (critical), `filelock` 4.2.1 and
  `pypdf` 6.21.2 (high), and on 2026-10-28 `dnspython` 2.9.0 in both locks
  (high — DoS via DNS compression pointer traversal, CVE-2026-114605), on 2026-11-14
  `soupsieve` 4.0.1 (high — polynomial-time DoS in selector parsing, fixed in 4.0, which
  was 10 days old; bs4 CSS selection re-verified against it) in the application lock and, the same
  day, in the tools lock (maigret declares `soupsieve<3.0`, which held it at 2.10 with two high
  findings; maigret does not import soupsieve, it reaches it through beautifulsoup4, and both tools were run
  against 4.0.1), plus the `cryptography` override in the tools lock (dropped with sslyze 7 on 2026-12-26), and on 2026-11-16 `dnspython` 2.9.2 in both locks (high, GHSA-vvf4-9x63-8xvv, found by the rc.38 scan gate in 2.9.0 and 2.9.1; 2.9.2 was 13 days old; the lock blocks were changed by hand, with PyPI's hashes, so no other pin moved). Each is an `--exclude-newer-package`
  date in the compile command below, and must pass the scan gate. Move them back
  under the 14-day rule at the next rebuild — **do a plain recompile without
  reapplying every exception's date first** and only re-add the ones the gate
  still reports; rc.8 lost `brotli`/`filelock`/`pypdf`/`certifi` back to vulnerable
  pre-exception versions this way until the diff was checked against the prior
  lock and the still-needed overrides were restored.
- **...and official OS base images are exempt.** `node`, `nginx`, `python`,
  `debian` are rebuilt every day or two as patches land, so an old build is a
  *less* patched build. They are pinned by digest and refreshed deliberately; the
  scan gate is their control.
- **Nothing is pushed unless every image passes the scan gate**
  (`deploy/scan-gate.sh`): no fixable critical/high vulnerability and no unallowed
  secret, by Trivy; Grype cross-checks and is reported. Accepted findings live in
  `deploy/trivyignore.txt`, each with a written justification. The scanners are
  themselves pinned by digest.
- **An unfixable CVE in an unused binary is removed, not waited on** (e.g. curl in
  the frontend image).
- **Images must be scannable.** Upstream's base deleted the package database, so
  its OS packages were invisible to scanners and "0 findings" meant "can't see".
  The fork-owned base keeps the read-only package list and removes the package
  managers.
- **Rebuild on a schedule, not only on commits.** Upstream has had no commit since
  2026-06-02, yet OS packages and dependencies keep acquiring CVEs. A release
  number (`-bd.N`) is a *build* number: cut a new one at least monthly.

Known dependency overrides (`pip check` will say so; expected, and tested): Pillow 13
although fastembed declares `<13` (`requirements-overrides.txt`), and `soupsieve` 4 for maigret
(`requirements-tools-overrides.txt`). sslyze 7 accepts `cryptography` 50, so that override is gone.

### Active scanner

`deploy/docker/Dockerfile.active-scanner` replaces upstream's. Everything is pinned
and checksum-verified; Python tools live in their own hash-locked venv.

- **Go tools** are built by `docker/go-build.sh` with their vulnerable
  dependencies raised to the floor list in the Dockerfile (`GO_FLOORS`), and
  nuclei is built from source on the current Go. The first scan found 2 critical /
  112 high, all inside binaries' embedded dependencies. When the gate reports a new
  one, raise the floor to the first fixed release (at least 14 days old, or a named
  exception). gowitness is built from a checkout (its `go.mod` has `replace`
  directives); gau is pinned to a commit.
- **sslyze** (Python, in the tools venv) is corrected after the install, like arjun: sslyze 7.0.1 no longer tests the cipher
  `TLS_RSA_WITH_IDEA_CBC_SHA` over TLS 1.2, and does not say so. The build checks that the correction took.
- **Identity tools** (Python, in the tools venv): `maigret` (username search on about 11,000 sites) and
  `user-scanner` (email registrations on about 200 sites), added 2026-11-14 with 69 dependencies; the tools venv
  grew from about 60 MB to about 310 MB. Both are pinned exactly (they release every one to two weeks). Their
  modules run them with no update check (maigret `--no-autoupdate`, user-scanner's own settings file), no
  recursion, no AI report, no cross-scan pivoting, and only in scans about a person. Before the build the lock was
  installed with `--require-hashes` into a clean venv and scanned with the gate's own Trivy in `rootfs` mode
  (`fs` mode does not read installed packages and reports nothing): clean after the soupsieve exception.
- **nuclei templates** are pinned to the commit behind a release (v10.5.4 since 2026-12-25), at least 14 days old. To
  refresh them, look up the commit (`git ls-remote`), then with the pinned nuclei run `nuclei -ud <dir> -validate -duc`.
  Validation of v10.5.4 fails on one template, `shiro-deserialization-detection`: it has a misspelt field, and its
  severity is "unknown", which the modules' severity filter leaves out anyway. Any other error needs a look. Then run
  Trivy's secret scan with `deploy/trivy-secret.yaml`.
- **Removed:** amass (own dependencies carry 2 critical / 48 high; v5 is a different
  architecture; subfinder + dnsx cover it), gospider and hakrawler (katana),
  waybackurls (gau), LinkFinder (katana `-jc`), CMSeeK (whatweb, httpx), retire.js
  (never worked). **Replaced:** PyPI `trufflehog` (abandoned v2) by TruffleHog v3.
  Their modules still exist and report "binary not found".
- **Runtime needs** (set in the stacks): `HOME=/home/spiderfoot` (the stacks run it
  as uid 1000, which has no passwd entry) and tmpfs over `.config`, `.cache` and
  `.pdcp`, or katana and nuclei exit without scanning. `cap_add: NET_RAW` and
  `no-new-privileges: false` for this worker only: nmap, naabu and masscan carry
  `cap_net_raw` as a file capability, which the kernel ignores for a non-root
  process while no-new-privileges is on (tested). massdns needs none.
- **Module paths:** most tool modules default to blank and auto-search `PATH`.
  Five don't - `gobuster`, `testssl.sh`, `whatweb`, `wafw00f`, `snallygaster`
  require an explicit `*_path` with no fallback, and nothing anywhere had ever
  set one (see the dated entry below); their defaults now point at the real
  path baked into this image (e.g. `/tools/testssl.sh/testssl.sh`).
- **Testing an image:** run each tool module against a local server with the
  stack's exact container flags (`--read-only`, `--user 1000:1000`,
  `--cap-drop ALL --cap-add NET_RAW`, the tmpfs mounts). That found a dozen
  modules written for old command lines (dalfox, gowitness, gobuster, tlsx,
  arjun, TruffleHog) and the HOME / capability problems above.
- **Internal targets need their own DNS and port handling.** Found by a real
  end-to-end scan against `sf-juiceshop` (below): `naabu` and `dnsx` ship their
  own bundled resolvers and cannot see a Docker/Podman compose hostname at
  all (`naabu`: `-system-resolver` added, a pure fallback; `dnsx`: pointed at
  the container's own resolver via `-r`, since its flag replaces rather than
  falls back). Separately, `httpx` and `sfp_spider` only ever probed/crawled
  their fixed default ports (`80,443,8080,8443` for httpx; the implicit
  default for the spider) and never acted on a port a scanner actually found
  open, so a web app on anything else (Juice Shop: 3000) was invisible to
  every tool downstream of them; both now also watch `TCP_PORT_OPEN` and act
  on exactly that port (4 events on the first scan -> 9 with the tool fixes
  alone -> full crawl with `sfp_spider` fixed too).
- **Two core URL helpers were corrupting every link a crawl discovered**,
  independent of port: `SpiderFootHelpers.urlBaseUrl()` dropped an explicit
  port entirely (so a link resolved against it pointed at the wrong port),
  and `urlRelativeToAbsolute()` split the *whole* URL - scheme included - on
  `/` and dropped empty segments, which also dropped the empty segment
  between the two slashes of `scheme://` (`"http://host/x"` ->
  `"http:/host/x"`) and let a long enough run of `../` eat into the domain
  itself once it ran out of path to pop. One test file had been updated to
  assert the bug's own output as correct instead of the bug being fixed;
  both are fixed now, with tests asserting the correct result. See
  `spiderfoot/helpers.py`.
- **A single-page app's catch-all 200 made every path-fuzzer wordlist entry a
  false hit.** Juice Shop, like most Angular/React/Vue apps, serves its index
  page with HTTP 200 for any path at all (client-side routing fallback) -
  confirmed by requesting a random nonexistent path directly. `gobuster`'s and
  `ffuf`'s own status-code filters can't tell that from a real hit, so nearly
  every entry in a ~4,750-word wordlist "hit", each spawning its own
  downstream crawl/probe - a scan that should take minutes ran for 16+ hours.
  `ffuf` has auto-calibration built in (`-ac`, now on by default); `gobuster`
  doesn't, so it gets a probe-one-random-path-first check instead
  (`soft_404_detection`, default on), passed to its own `--exclude-length`.
  Checked the same class of bug in every other wordlist-driven tool module:
  `arjun` (parameter discovery) correctly found nothing on the same target,
  by design - its own response-diffing isn't fooled by an identical response
  regardless of parameter; `sfp_tool_massdns` has no wildcard-DNS defence of
  its own, but nothing in the current `tools-only` profile feeds it a bulk
  candidate list, so this is a flagged, currently-dormant risk, not fixed.
- **`v6.1.0-bd.1-rc.5`: the first build that produces real, trustworthy results
  end to end**, not just a clean scan gate. A full `tools-only` run against
  Juice Shop went from never finishing (16+ hrs, aborted at 22,665 events, on
  `rc.4`) to `FINISHED` in ~40 minutes with 839 varied, plausible events across
  ten modules (`rc.5`) - the gobuster/ffuf fix above plus everything in the
  commits before it, proven by actually running the thing, not just by the
  gate passing.
- **2026-10-25: five tool modules had no binary path configured, anywhere, ever.**
  `gobuster`, `testssl.sh`, `whatweb`, `wafw00f`, `snallygaster` all errored
  "did not set a path to the tool" during a live external scan. This looked
  like a scan-profile artifact (the scan used a hand-built module list rather
  than a named profile) but wasn't - traced `api/routers/scan.py` through
  `scan/scanner.py` and confirmed a profile only ever selects *which* modules
  run, never their options, so no profile choice could have fixed this.
  These five modules, unlike most others here, ship with no `PATH` fallback
  and require an explicit path; a direct query of `tbl_config` on Postgres
  confirmed none had ever been set, in any profile, on any scan - including
  `rc.5`'s own Juice Shop run, which hit the identical five errors unnoticed.
  Fixed by baking the real, confirmed binary paths from this image into each
  module's own default `opts` (`/tools/bin/gobuster`,
  `/tools/testssl.sh/testssl.sh`, `/usr/bin/whatweb`,
  `/opt/venv-tools/bin/wafw00f`, `/opt/venv-tools/bin/snallygaster`). Full
  module suite (1387 passed) clean after. Not in any built image yet - lands
  in the build after `rc.5`. `wappalyzer`'s gap is unrelated (needs an API
  key, not a path) and is a user decision, not a code fix.
- **2026-10-25: `rc.5` proven end to end against two real targets.** OWASP
  Juice Shop (`rc5-juiceshop`): `FINISHED`, ~40 minutes, 839 events. Then a
  live, authorised external target, `demo.testfire.net` (`rc5-demotestfire-pass1`,
  the 27-module HTTP/DNS/TLS-only set, port-scanners deliberately excluded for
  this first pass): `FINISHED`, ~2 hours, 5,324 events, with the UDM SE
  gateway's IDS/IPS watched live throughout and clean the whole run. Both runs
  surfaced the five-tool path-default gap above, now fixed. With the backend
  now validated on real targets, work has moved to the GUI: a Settings/API-key
  cleanup is underway (see "Frontend" below), and further validation passes
  (a port-scanner pass against `demo.testfire.net`, more external targets) are
  still to come.
- **Accepted, not fixed:** gosu (Go 1.24.6) in every Postgres image and Node
  packages in Qdrant's SBOM file: neither is ours to patch; revisit when the
  maintainers ship. Grype's openssl findings are Debian-backport false positives.

### AI providers (AI Connections)

The provider behind AI reports and analysis is set in the GUI, under **Settings > AI Connections** (administrators only).
How it behaves:

- **One active provider.** Anthropic, OpenAI, DeepSeek, Ollama and Mock each keep their own key, model and base URL,
  but a single setting chooses the active one. Every report and agent call uses it; there is no routing between them.
- **No automatic fallback between providers.** A failed request fails; it is never retried on another provider, so
  scan findings only go to the provider the administrator chose. (The server-side fallback described under "AI model"
  is within Anthropic and is unrelated.)
- **The key is not an environment variable.** This fork's stacks (`stack-podman.yml`, `stack-docker.yml`) no longer
  pass `ANTHROPIC_API_KEY` to any service, the env templates no longer list it and the bootstrap script no longer
  writes it. The provider and its key are entered only in the GUI. Until a provider and key are saved there, AI
  reports fail with a message pointing at AI Connections.
- **Applied per request.** `sf-agents` and the Celery workers re-read the settings on each request (cached for a few
  seconds), so a change takes effect without a redeploy. Requests already running finish on the old provider.
- **Keys are write-only and encrypted.** They are stored in `tbl_config` under scope `LLM`, encrypted with Fernet using
  a key derived (HKDF-SHA256) from the stack's `SF_JWT_SECRET_KEY`; the API only ever reports "key set". **Rotating
  `SF_JWT_SECRET_KEY` makes stored keys undecryptable**; they then show as "No key" and must be entered again. The
  API, `sf-agents` and both Celery workers all receive that secret (as `SF_JWT_SECRET`) for this reason.
- **Ollama** needs a network route from `sf-api` and `sf-agents` to the Ollama server; see "Ollama and the LLM network" below.
- **One model per provider**, chosen from what the provider offers: the page asks the provider for its model list using the stored key (Anthropic's models API, an OpenAI-compatible `/models` endpoint for OpenAI and DeepSeek, Ollama's `/api/tags`), through `GET /api/v1/ai/providers/<id>/models`. The key never reaches the browser. If the provider cannot be reached the page falls back to typing a model name, and a blank model uses the provider's default.
- **Current default models** (checked 2026-12-24): Anthropic `claude-sonnet-5-5`, OpenAI `gpt-6-luna`, DeepSeek `deepseek-flash`, Ollama `llama3` (use whichever model you have pulled). A model you chose yourself is never changed, so choose again when a provider retires it: OpenAI shuts down `gpt-4o`, `gpt-4o-mini` and `gpt-4.1` on 14 January 2027, and DeepSeek announced the end of `deepseek-chat` and `deepseek-reasoner` for 24 July 2026.
- **Room to reason.** DeepSeek and current OpenAI models reason before they answer, and the reasoning counts towards the output limit. SpiderFoot allows them at least 32,768 output tokens per request (Ollama 8,192, Claude 8,192), whatever smaller limit the caller asked for. It is a limit, not a target: you pay for the tokens used, which include the reasoning. A reply without any text is reported as an error that gives the reason.

Code: `spiderfoot/ai/llm_settings.py` (storage, encryption, resolution), `spiderfoot/ai/openai_chat.py` (what each provider accepts), `spiderfoot/ai/provider_models.py` (model lists), `spiderfoot/api/routers/ai_providers.py`
(admin-only API), `frontend/src/pages/AIConnections.tsx`.

### Ollama and the LLM network (read this if you deploy the stack)

`sf-api` (lists the models) and `sf-agents` (runs the chats) each join **a second network, `llm-net`, for one reason: so
they can reach Ollama as `http://ollama:11434`.** Nothing else uses it, and the Celery workers do not join it. The cloud
providers (Anthropic, OpenAI, DeepSeek) do not need it at all.

**Joining a network Ollama already uses.** If Ollama runs as its own container stack, SpiderFoot may have no other way to
reach it: a host firewall often drops container-to-host traffic on port 11434, and a public address behind a login
page cannot be used by a server-side call. Then join the network Ollama already lives on.

With Docker (`stack-docker.yml`), set `SF_LLM_NETWORK=<that network>` and `SF_LLM_NETWORK_EXTERNAL=true` in the stack's
environment. Nothing in the file changes.

With Podman, set
`SF_LLM_NETWORK=<that network>` and add `deploy/stack-podman.llm-external.yml` as a second `-f` to every
`podman-compose` invocation (see that file's header for why a templated `external:` in the base file is not used
instead: it is a real podman-compose bug, not a style choice).

**Otherwise you need to add nothing.** The stack creates its own empty network,
`spiderfoot-llm-net`, which does no harm if you do not use Ollama. If you run Ollama in a container, either attach that
container to `spiderfoot-llm-net`, or join the network your Ollama already uses as above. Then, in **Settings > AI Connections**, set Ollama's API base URL to
`http://<ollama container name>:11434`. If Ollama runs on another host, skip all of this and use an address the
containers can reach.

**Security: who can reach what.**
- Every container on this network can reach `sf-api` (8001) and `sf-agents` (8100). Attach only the Ollama container, and
  never anything untrusted or multi-user.
- Reusing an existing network also lets `sf-api` and `sf-agents` reach everything else on it. Reuse a network only if
  its members are ones you trust.
- If you do not use Ollama, remove the two `llm-net` attachments from your stack file, or leave the default empty network.
- An external network must already exist, or the deploy fails.

### AI report and search indexing

`sf-agents` writes the AI report and indexes finished scans for search. All of these settings are optional; the value in the
stack file is the default, so set one in the env file only to change it.

| Variable | Default | What it does |
|---|---|---|
| `SF_REPORT_DIGEST_MAX_CHARS` | `900000` | Size of the scan digest the report model reads, in characters (about 4 per token, so 900,000 is about 225,000 tokens; Sonnet 5's context window is 1,000,000). What does not fit is counted in the report, never dropped silently. |
| `SF_REPORT_MAX_EVENTS_PER_SCAN` | `2000` | Most events the report reads from the vector store for one scan (only the small vector part of the report). |
| `SF_REPORT_BACKFILL` | `auto` | Whether the report indexes the scan itself before writing. `auto` skips it when the digest is present (always, for stored scans); `always` is the old behaviour (16 minutes for 42,000 events, longer than the report's 10-minute limit); `never` skips it. |
| `SF_INDEX_AUTO` | `true` | `false` stops the background indexing of finished scans. A scan is then indexed only when it is searched. |
| `SF_INDEX_RECENT_DAYS` | `14` | How far back the background indexing looks for finished scans that are not indexed. Older scans are indexed the first time they are searched. |
| `SF_INDEX_POLL_S` | `120` | Seconds between looks for finished scans that need indexing. |
| `SF_INDEX_FIRST_DELAY_S` | `60` | Seconds after `sf-agents` starts before the first look. |
| `SF_INDEX_PAUSE_S` | `0.05` | Pause between batches of 500 events, so indexing leaves CPU for running scans. Raise it to slow indexing down. |

`sf-api` needs `SF_QDRANT_BACKEND=http`, `SF_QDRANT_HOST`, `SF_QDRANT_PORT`, `SF_QDRANT_GRPC_PORT`, `SF_QDRANT_PREFIX` and
`SF_AGENTS_URL` (set in the stack files from rc.52). Without them its search uses an in-memory store and finds nothing. The scan
workers need none of these: with no Qdrant server configured they skip indexing.

Each scan is indexed once; a marker stored in Qdrant records that it is complete, so the work survives a restart and is not repeated.
Indexing a large scan runs at about 45 events a second and uses several CPU cores of `sf-agents` at low priority.

`SF_PUBLIC_ADDRESS` is optional and not in the stack files. In the `environment:` of `sf-celery-worker-active` it tells a scan which public
address SpiderFoot sits behind, instead of asking Cloudflare once per scan; `off` switches the check off
([Scanning your own address](../docs/design/scanned-from-inside.md)).

### AI model

`sf-agents` uses `claude-sonnet-5-5` (`SF_LLM_MODEL`). Anthropic's safeguards on it can decline a request
(HTTP 200, `stop_reason: refusal`, category `cyber`, `bio`, `frontier_llm`, `reasoning_extraction` or
`general_harms`), and this tool feeds it exploit, vulnerability and leaked-secret text. **Tested live on 2026-10-24:**
a realistic OSINT report prompt (open database port, `.git` exposure, an outdated plugin with a CVE id) was declined
by 5.5 with `cyber`, answered by `claude-sonnet-5`, and a milder wording passed on 5.5.

So refusals are handled by the API: `SF_LLM_FALLBACK=default` (the default) sends each request with the server-side
fallback option, and a declined one is re-run on a fallback model inside the same call. It uses the beta endpoint and
works on the Claude API only; set `SF_LLM_FALLBACK=` (empty) to turn it off, or set `SF_LLM_MODEL=claude-sonnet-5` to
skip 5.5 altogether. If a request is declined and the fallback declines too, the call raises "Claude declined the
request (category: ...)".

### Bumping pins

```bash
cd deploy && uv pip compile requirements.in -o requirements.lock --generate-hashes \
  --python-version 3.12 --no-header --exclude-newer <today-14d>T00:00:00Z \
  --exclude-newer-package <pkg>=<day after its fixed release> \
  --override requirements-overrides.txt --allow-unsafe
```

Delete the old lock first (otherwise uv keeps its pins). Re-compile the tools
lock the same way from `requirements-tools.in` and `requirements-tools-overrides.txt`, adding
`--no-emit-package <pkg>` for each package `requirements-tools.in` lists as left out (tool dependencies the
modules never load, such as IPython and Flask). Without those flags they come back.

The test runner (pytest, pytest-asyncio) is not in either lock: `Dockerfile.test` installs it. Then `publish.sh` rebuilds and
gates; nothing is pushed on a failure.

## Deploy

Docker (`stack-docker.yml`) and Podman
(`stack-podman.yml`) are set up the same way; each file's header has the full
sequence. In short:

```bash
mkdir -p /srv/spiderfoot/{postgres,redis,qdrant,embeddings-cache}
chown -R 1000:1000 /srv/spiderfoot/embeddings-cache   # api and workers run non-root and share this model cache
./deploy/bootstrap-spiderfoot-env.sh    # see "Generating the secrets" below
# then set SPIDERFOOT_TAG in the file it wrote, deploy the stack, and set the AI provider and key in the GUI
```

`sf-tor` needs no directory and no setting. State is bind-mounted at an absolute `/srv/spiderfoot/<service>` path, not a
relative one and not a named volume, so it is visible and backupable as plain
files. Compose silently drops Podman-only mount flags such as `:U`, so
directory ownership is set on the host (postgres data dir: uid 70).

### Testing against a safe target

Both stack files have an opt-in `sf-juiceshop` service (OWASP Juice
Shop), a deliberately vulnerable app for exercising the scanner end-to-end
without an authorisation question. Enable it only while testing. `COMPOSE_PROFILES` must include `testing`
to start it. It publishes host port 5002 -
on a host that is not itself sandboxed, bind it to `127.0.0.1` with a local
compose override rather than editing the tracked file.

### Generating the secrets

```bash
./deploy/bootstrap-spiderfoot-env.sh
```

Run it **on the host that runs the stack** (never the build host), once per
deployment. Each deployment gets its own secrets: the development host must
never hold production credentials. It writes
`/srv/spiderfoot/stack-spiderfoot-env.env` (chmod 600) and prints the generated
secrets **once** — copy them into your password manager then. Re-running it is
always safe: it never overwrites or rotates an existing file. It leaves one
thing for you: set `SPIDERFOOT_TAG` to an exact published tag. There is no API key
to set: the AI provider and key are entered in the GUI. Rotating a generated secret later
has consequences, listed in `stack-podman.env.example`.

The script was recovered from this project's earlier history (it had been
deleted and was referenced by documentation but existed nowhere); see its own
changelog.

## What to keep in mind

- The stacks apply `no-new-privileges`, `cap_drop`, `read_only` and tmpfs
  where the services tolerate it (found by trial — see `stack-podman.yml`'s
  Warnings). Every service has `mem_limit` and `memswap_limit` (see "Memory limits"); `pids_limit` is not set yet.
- AI features call Anthropic directly (Claude Sonnet 5.5, see "AI model") (`sf-agents`; the provider and key are set in
  the GUI, see "AI providers"). There is no LLM proxy: the LiteLLM gateway was removed
  after its supply-chain breach, and it had only relayed to Anthropic anyway.
- This runs 276 modules, 33 of which drive an external tool, including active recon tools that make
  outbound requests to third parties. Only scan targets you are authorised to
  investigate.
- `sf-tor` connects to the Tor network from the moment the stack starts (see "Tor" above). It keeps no state on
  disk: its circuit data lives in tmpfs and is rebuilt on every start.
- Never commit an `*.env` file, the GHCR token, or any API key. `*.env` is
  gitignored; keep it that way.
