#!/usr/bin/env bash
# Run the backend test suite against the production dependency set (deploy/requirements.lock), in Docker.
#
#   scripts/run-tests.sh                 the whole unit suite
#   scripts/run-tests.sh test/unit/x.py  one file or folder (any pytest arguments)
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
docker run --rm -v "$ROOT":/w -w /w -e TEST_TIMEOUT="${TEST_TIMEOUT:-120}" "$IMAGE" \
  python -m pytest -p no:cacheprovider -q -o log_cli=false -o addopts="--strict-markers --tb=short" \
    --timeout="${TEST_TIMEOUT:-120}" --timeout-method=thread \
    --junitxml=test-results/junit.xml --durations=15 -rfE "${ARGS[@]}" 2>&1 | tee test-results/output.txt | tail -60
python3 - <<'PY' | tee test-results/summary.txt
import xml.etree.ElementTree as ET
r = ET.parse("test-results/junit.xml").getroot()
s = r if r.tag == "testsuite" else r.find("testsuite")
print(f"tests={s.get('tests')} failures={s.get('failures')} errors={s.get('errors')} skipped={s.get('skipped')} time={float(s.get('time')):.0f}s")
PY
