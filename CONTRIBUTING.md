# Contributing

Bug reports, fixes and new modules are welcome. Open an [issue](https://github.com/Braedach/spiderfoot/issues) first
for anything large, so the approach can be agreed before the work. Security problems go through
[SECURITY.md](SECURITY.md), not issues.

## Setting up

You need Docker, Python 3.12 (what the images and CI use), and Node.js 24 or newer for the interface (the images build it with Node 26).

```bash
git clone https://github.com/Braedach/spiderfoot.git && cd spiderfoot
scripts/run-tests.sh test/unit          # the unit suite, in an image built from the production lock file
cd frontend && npm ci && npm test       # the interface
```

`scripts/run-tests.sh` builds its test image the first time; pass it a path to run part of the suite. To run the whole
stack locally, follow the [installation guide](docs/guide/install.md). More about the suites and their known gaps:
[Testing](docs/development/testing.md).

## Making a change

1. Branch from `main`, and keep a pull request to one fix or feature.
2. Add tests. Unit tests must not touch the network or replace a standard function without restoring it (the runner
   fails a test that does).
3. Say what changed and why in the pull request, and add a line under **Unreleased** in [CHANGELOG.md](CHANGELOG.md).
4. Use example values in code, tests and documentation: `example.com`, `192.0.2.x`, `198.51.100.x`, `203.0.113.x`, and
   private ranges such as `10.20.30.x`. Never a real person's name, address, phone number, key or host.

Python follows PEP 8 with lines up to 120 characters; the interface code must pass `npm run lint` and `tsc --noEmit`.

## Writing a module

Modules live in `modules/` and subclass `SpiderFootAsyncPlugin` (or `SpiderFootModernPlugin`); copy a small recent one,
such as `sfp_mastodon.py`, as a start. A module must:

- declare its **module type** (`module_type = ModuleType(...)`): category, whom it contacts, which networks it may
  reach, whether it is invasive, its key, speed, network, reliability, results and service. Profiles, the scope rules
  and the pages read it; do not add the module to a list anywhere else
  ([Writing a module](docs/modules/classification.md#7-writing-a-module));
- declare what it watches and produces, using event types that exist in the catalogue (`spiderfoot/db`);
- say in the scan log when it could not check something (no key, a refused key, a used-up quota, a service that did not
  answer), instead of returning nothing quietly: "not checked" must never look like "nothing found";
- make its requests with `fetch_url`, so the quota guard stops it once its key's quota is used up; set the guard's
  class settings where the provider needs them ([Quota guard](docs/design/quota-guard.md)). It also gives the source time to
  answer, waits out short rate limits and asks again later in the scan
  ([Second chances](docs/design/second-chances.md#for-module-authors));
- if it runs a command-line tool, say how each run ended (`toolFailed`, `noteToolRun`, `toolStopped`), so that a tool that did
  not run is listed as not checked ([Module outcomes](docs/design/module-outcomes.md));
- if it needs an API key, have a key test (`testApiKey`, using the helpers in `spiderfoot/key_check.py`) that never puts
  the key in its message;
- if it contacts the target, say so in its type (`contacts`), so the scope guard checks it; mark it `invasive` if it
  tests for weaknesses, so a scan asks for authorisation before it runs;
- have unit tests with the service's answers mocked.

## Commit messages

Use a conventional prefix: `feat(scope):`, `fix(scope):`, `docs(scope):`, `test(scope):`, `refactor(scope):`,
`ci(scope):` or `security(scope):`.
