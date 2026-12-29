#!/usr/bin/env bash
# Run the backend test suite against the production dependency set (deploy/requirements.lock), in Docker.
#
#   scripts/run-tests.sh                 the whole unit suite
#   scripts/run-tests.sh test/unit/x.py  one file or folder (any pytest arguments)
#   SF_TEST_POSTGRES=1 scripts/run-tests.sh test/unit/x.py
#                                        the same, with a throwaway PostgreSQL (removed afterwards), so tests that need
#                                        one (they skip without SF_POSTGRES_DSN) run too. Run a file or a few files this
#                                        way: in one pass over the whole suite with a database, some tests fail because of
#                                        state an earlier test left behind, and pass on their own.
#
# Every test has a time limit (TEST_TIMEOUT seconds, default 120); a test that hangs is reported as a failure with its
# stack and the run continues. Results: test-results/junit.xml and test-results/summary.txt.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
LOCK_HASH="$(sha256sum deploy/requirements.lock deploy/docker/Dockerfile.test | sha256sum | cut -c1-12)"
IMAGE="spiderfoot-test:${LOCK_HASH}"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "Building $IMAGE (once per change of deploy/requirements.lock)..."
  docker build -q -f deploy/docker/Dockerfile.test -t "$IMAGE" . >/dev/null
fi
mkdir -p test-results
ARGS=("$@"); [ ${#ARGS[@]} -eq 0 ] && ARGS=(test/unit)
DB_ARGS=()
if [ "${SF_TEST_POSTGRES:-0}" = "1" ]; then
  RUN_ID="sftest-$$-$RANDOM"
  PG_PASS="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
  docker network create "$RUN_ID" >/dev/null
  trap 'docker rm -f "$RUN_ID-pg" >/dev/null 2>&1; docker network rm "$RUN_ID" >/dev/null 2>&1' EXIT
  docker run -d --rm --name "$RUN_ID-pg" --network "$RUN_ID" -e POSTGRES_USER=sf -e POSTGRES_PASSWORD="$PG_PASS" \
    -e POSTGRES_DB=sftest --tmpfs /var/lib/postgresql/data postgres:15-alpine >/dev/null
  for _ in $(seq 1 60); do docker exec "$RUN_ID-pg" pg_isready -U sf -d sftest >/dev/null 2>&1 && break; sleep 1; done
  DB_ARGS=(--network "$RUN_ID" -e "SF_POSTGRES_DSN=postgresql://sf:${PG_PASS}@${RUN_ID}-pg:5432/sftest")
fi
docker run --rm -v "$ROOT":/w -w /w -e TEST_TIMEOUT="${TEST_TIMEOUT:-120}" "${DB_ARGS[@]}" "$IMAGE" \
  python -m pytest -p no:cacheprovider -q -o log_cli=false -o addopts="--strict-markers --tb=short" \
    --timeout="${TEST_TIMEOUT:-120}" --timeout-method=thread \
    --junitxml=test-results/junit.xml --durations=15 -rfE "${ARGS[@]}" 2>&1 | tee test-results/output.txt | tail -60
python3 - <<'PY' | tee test-results/summary.txt
import xml.etree.ElementTree as ET
r = ET.parse("test-results/junit.xml").getroot()
s = r if r.tag == "testsuite" else r.find("testsuite")
print(f"tests={s.get('tests')} failures={s.get('failures')} errors={s.get('errors')} skipped={s.get('skipped')} time={float(s.get('time')):.0f}s")
PY
