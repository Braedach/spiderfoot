# Tests

SpiderFoot includes various test suites.


## Unit and Integration Tests

Unit and integration tests require test dependencies to be installed:

```
pip3 install -r test/requirements.txt
```

To run the unit suite against the production dependency set, run `scripts/run-tests.sh` from the repository root (it
builds a test image once and runs pytest in Docker). See [Testing](../docs/development/testing.md) for the details
and the known gaps.

Module integration tests are excluded.

To run all unit and integration tests, including module integration tests, run:

```
python3 -m pytest -n auto --dist loadfile --durations=5 --cov-report html --cov=. .
```


## Module Integration Tests

The module integration tests check module integration with remote third-party data sources.

To run the tests:

```
python3 -m pytest -n auto --dist loadfile --durations=5 --cov-report html --cov=. test/integration/modules/
```


## Acceptance Tests

**Not in use.** These tests come from the original project and drive its old web interface, which this project replaced. They are
not run by CI and are kept for reference only. The interface has its own tests: `cd frontend && npm ci && npm test`.

The acceptance tests check that the web interface is working as
intended and that SpiderFoot is operating correctly as a whole.

These tests use a headless browser (Firefox by default), and
must be run with `./test/acceptance` as current working directory.

Requires SpiderFoot web server to be running on default port (`8001`).

Requires test dependencies to be installed:

```
pip3 install -r test/acceptance/requirements.txt
```

To run the tests, start the SpiderFoot web interface on the default port:

```
uvicorn sfapi:app --host 127.0.0.1 --port 8001
```

Then run robot for the browser you have (`scan-firefox.robot` or `scan-chrome.robot`):

```
cd test/acceptance
robot --outputdir results scan-firefox.robot
```
