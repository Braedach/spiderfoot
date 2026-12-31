# Building and releasing

The images are built and published by `deploy/publish.sh` on a dedicated build host, never by GitHub Actions and never on
the host that runs the stack. The commands are in [deploy/README.md](../../deploy/README.md#2-build-the-images-yourself);
the full detail (build cache, scan gate, supply-chain policy, pins) is in
[deploy/REFERENCE.md](../../deploy/REFERENCE.md#build--publish).

## The images

`publish.sh` builds three images; the stack files run them (and the official PostgreSQL, Redis and Qdrant images).

| Image | Built from | Runs | What is in it |
|---|---|---|---|
| `spiderfoot-base` | `deploy/docker/Dockerfile.base` on `python:3.12-slim-trixie` (Debian 13) | sf-api, sf-celery-worker, sf-agents, sf-dns, sf-tor, each with its own `command` in the stack file | the application and its hash-locked venv (`deploy/requirements.lock`), plus `ca-certificates` and `tor` |
| `spiderfoot-active-scanner` | `deploy/docker/Dockerfile.active-scanner`, the same Debian 13 base | sf-celery-worker-active | the application venv without the local-embedding stack, the tools venv (`deploy/requirements-tools.lock`), the Go and C tools, nuclei templates, wordlists, nmap, nikto, sqlmap, testssl.sh, whatweb, sslscan and chromium (for gowitness) |
| `spiderfoot-frontend` | `deploy/docker/Dockerfile.frontend`: built on `node:26-alpine`, served by `nginx:1.30-alpine` | sf-frontend-ui | the built interface and nginx |

Until 6.3.0 there were also `spiderfoot-api` and `spiderfoot-scanner` images. They held exactly the base image's
files plus a start command, so the stack files now give that command instead. Tags published before then keep them.

### Keeping them small

Nothing goes into an image unless something in it uses it. When you add a package, say in the Dockerfile or the
lock's input file which module or service needs it. What is deliberately left out, and why:

- **Operating-system packages.** No `dnsutils` (DNS goes through dnspython), no `libxml2`, `libxslt1.1` or
  `libjpeg62-turbo` (the lxml, xmlsec and Pillow wheels bring their own copies), and `bsdextrautils` instead of
  `bsdmainutils` (only `hexdump` is needed, for testssl.sh). The active scanner does have `bind9-dnsutils`: testssl.sh stops
  without `dig`. `testssl.sh --version` works all the same, so the build runs it against a closed port to find out.
- **Application packages.** `requirements.txt` lists only what the code imports. The test runner (pytest,
  pytest-asyncio) is installed by `deploy/docker/Dockerfile.test` and CI, not by the production lock.
- **The active scanner has no embedding libraries.** fastembed, onnxruntime, numpy and what only they need (about
  150 MB) are removed in a build stage by `deploy/docker/prune-venv.py`. Only sf-api and sf-agents embed. If a module
  in the active worker ever needs one of them, take it off that list.
- **Tool dependencies the modules never load** (IPython, Flask, reportlab, Pillow and their own dependencies) are left
  out of the tools lock with `uv pip compile --no-emit-package`. The list, with the reason for each, is at the end of
  `deploy/requirements-tools.in`. Recompiling without those flags brings them back
  ([Bumping pins](../../deploy/REFERENCE.md#bumping-pins)).
- **Go tools are linked with `-s`** (no symbol table or debug information). Vulnerability scanners still read their
  module versions.

Every image keeps `/var/lib/dpkg/status`, so the scan gate can see what is installed, and has no package manager or pip.

## Tags

| Tag | Meaning |
|---|---|
| `v<version>-bd.<N>-rc.<M>` | a release candidate: a test build. Never moves `:latest` |
| `v<version>-bd.<N>` | a release, tagged on the commit of a candidate that passed testing. Moves `:latest` |

The first release was `v6.2.0-bd.1`; the newest is `v6.2.1-bd.2`. 6.3.0 is being tested: its newest candidate is `v6.3.0-bd.1-rc.5`, and its
release will be `v6.3.0-bd.1`. Bump `VERSION` and `frontend/package.json` before the first candidate of a new version (`publish.sh` refuses a tag whose version differs from `VERSION`).

A published tag is never moved or rebuilt. A build that fails the scan gate pushes nothing; the fix goes into the next
candidate.

## From change to release

1. Work on a branch and open a pull request. Run the tests that cover the change
   ([Testing](testing.md)); the full unit suite runs before a candidate is cut.
2. Merge to `main`.
3. Tag `main` as the next candidate and build it with `publish.sh`. The build checks each image carries the commit
   being shipped, and blocks the push on any fixable critical or high finding (Trivy, Grype, `npm audit`).
4. Deploy the candidate and test it with live scans of targets you are authorised to test.
5. **A release takes no new fixes.** Anything found goes into the next candidate; the release is tagged on a candidate
   that passed as it was.

## Writing or changing a module

See [CONTRIBUTING.md](../../CONTRIBUTING.md). In short: every module declares its module type; a module that needs a
key must have a key test (`testApiKey`); every module must say in the scan log when it could not check something, and
must have unit tests that do not touch the network.
