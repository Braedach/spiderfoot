"""deploy/publish.sh and the shared build token, run against stand-ins for docker, gh, git, df and sleep.

Nothing is built, pulled or pushed and no network is used. The rules: never ask for a token or write its file, stop
before building when sign-in fails, leave no sign-in behind, and leave other projects' builds on the host alone.
"""
import os
import pty
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERSION = (ROOT / "VERSION").read_text().strip()
TAG = f"v{VERSION}-bd.99-rc.1"
TOKEN = "stand-in-build-token"
SHA = "a" * 40

DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >> "$FAKE/calls"
[[ -z "${GH_TOKEN:-}" ]] || echo "GH_TOKEN seen by docker" >> "$FAKE/leaks"
cfg="${DOCKER_CONFIG:-$HOME/.docker}"
case "$1 ${2:-}" in
  "login ghcr.io")
    n=$(( $(cat "$FAKE/logins" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$FAKE/logins"
    got=$(cat)
    if [[ "$n" -le "${FAIL_LOGINS:-0}" ]]; then echo "dial tcp: i/o timeout" >&2; exit 1; fi
    [[ "$got" == "$GOOD_TOKEN" ]] || { echo "denied: denied" >&2; exit 1; }
    mkdir -p "$cfg"; echo "$got" > "$cfg/config.json"; stat -c %a "$cfg" > "$FAKE/config-mode" ;;
  "buildx history")
    [[ "${HISTORY:-idle}" != broken ]] || exit 1
    [[ "${HISTORY:-idle}" != busy ]] || echo "default/default/otherproject" ;;
  "build "*)
    [[ -s "$cfg/config.json" ]] || { echo "not signed in" >&2; exit 1; }
    [[ -z "${HANG:-}" ]] || { touch "$FAKE/building"; exec /bin/sleep 3; }
    exit "${BUILD_RC:-0}" ;;
  "info "*) echo /var/lib/docker ;;
  "image inspect") echo "$FAKE_SHA" ;;
  "images "*) echo "spiderfoot-base:old"; echo "otherproject:1" ;;
  "push "*) [[ -s "$cfg/config.json" ]] || exit 1; echo "digest: sha256:$FAKE_SHA$(printf 'b%.0s' {1..24})" ;;
esac
"""
GH = r"""#!/usr/bin/env bash
echo "gh $*" >> "$FAKE/calls"
[[ "${GH_TOKEN:-}" == "$GOOD_TOKEN" ]] || exit 1
[[ "$2" != view ]]
"""
GIT = r"""#!/usr/bin/env bash
case "$*" in *rev-parse*) echo "$FAKE_SHA" ;; esac
"""


class Host:
    """A pretend build host in a temporary folder."""

    def __init__(self, path):
        self.fake, self.tmp, self.home = path / "fake", path / "tmp", path / "home"
        repo, bin_ = path / "src", path / "bin"
        for d in (self.fake, self.tmp, self.home, bin_, repo / "deploy", repo / "frontend"):
            d.mkdir(parents=True)
        shutil.copy(ROOT / "deploy" / "publish.sh", repo / "deploy")
        (repo / "VERSION").write_text(VERSION)
        tools = {bin_ / "docker": DOCKER, bin_ / "gh": GH, bin_ / "git": GIT,
                 bin_ / "sleep": '#!/usr/bin/env bash\necho "sleep $*" >> "$FAKE/calls"\n',
                 bin_ / "df": "#!/usr/bin/env bash\necho Avail; echo 50G\n",
                 repo / "deploy" / "scan-gate.sh": '#!/usr/bin/env bash\nexit "${SCAN_RC:-0}"\n'}
        for f, body in tools.items():
            f.write_text(body)
            f.chmod(0o755)
        self.token = path / "ghcr-token"
        self.token.write_text(TOKEN + "\n")
        self.script, self.log = repo / "deploy" / "publish.sh", path / ".spiderfoot-publish" / "publish.log"
        self.env = {"PATH": f"{bin_}:{os.environ['PATH']}", "HOME": str(self.home), "TMPDIR": str(self.tmp),
                    "FAKE": str(self.fake), "FAKE_SHA": SHA, "GOOD_TOKEN": TOKEN, "GHCR_TOKEN_FILE": str(self.token)}

    def start(self, stdin=subprocess.DEVNULL, **env):
        return subprocess.Popen(["bash", str(self.script), TAG], env={**self.env, **env}, stdin=stdin,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)

    def run(self, **env):
        p = self.start(**env)
        out, _ = p.communicate(timeout=60)
        self.check_nothing_left(out)
        return p.returncode, out

    def calls(self):
        f = self.fake / "calls"
        return f.read_text().splitlines() if f.exists() else []

    def called(self, start):
        return [c for c in self.calls() if c.startswith(start)]

    def check_nothing_left(self, out):
        assert list(self.tmp.iterdir()) == [], "a temporary folder was left behind"
        assert not (self.home / ".docker").exists(), "a sign-in was left in the user's Docker folder"
        assert not (self.fake / "leaks").exists()
        assert TOKEN not in out + "".join(self.calls()) + self.log.read_text()


@pytest.fixture
def host(tmp_path):
    return Host(tmp_path)


def test_good_token_publishes(host):
    rc, out = host.run()
    assert rc == 0, out
    assert "Build and publish complete" in out
    assert len(host.called("docker login")) == 1
    assert len(host.called("docker build ")) == 3 and len(host.called("docker push")) == 3
    assert host.called("gh release create")
    assert (host.fake / "config-mode").read_text().strip() == "700"
    assert host.token.read_text() == TOKEN + "\n"


def test_missing_token_file_stops_and_names_it(host):
    host.token.unlink()
    rc, out = host.run()
    assert rc == 1 and str(host.token) in out and "Nothing was built" in out
    assert host.calls() == [] and not host.token.exists()


def test_refused_token_stops_with_nothing_touched(host):
    host.token.write_text("refused\n")
    rc, out = host.run()
    assert rc == 1 and str(host.token) in out and "Nothing was built" in out
    assert len(host.called("docker login")) == 3
    assert not [c for c in host.calls() if not c.startswith(("docker login", "sleep"))]
    assert host.token.read_text() == "refused\n"


def test_short_network_fault_is_retried(host):
    rc, out = host.run(FAIL_LOGINS="2")
    assert rc == 0, out
    assert len(host.called("docker login")) == 3 and len(host.called("sleep")) == 2


def test_refused_token_does_not_ask_on_a_terminal(host):
    host.token.write_text("refused\n")
    master, slave = pty.openpty()
    try:
        p = host.start(stdin=slave)
        out, _ = p.communicate(timeout=30)
    finally:
        os.close(master)
        os.close(slave)
    assert p.returncode == 1, out
    host.check_nothing_left(out)


@pytest.mark.parametrize("env", [{"BUILD_RC": "1"}, {"SCAN_RC": "1"}])
def test_a_failed_run_cleans_up_and_pushes_nothing(host, env):
    rc, _ = host.run(**env)
    assert rc == 1
    assert not host.called("docker push") and not host.called("gh")
    assert host.calls()[-1] == "docker rmi spiderfoot-base:old"   # and never otherproject:1


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_an_interrupted_run_cleans_up(host, sig):
    p = host.start(HANG="1")
    for _ in range(200):
        if (host.fake / "building").exists() or p.poll() is not None:
            break
        time.sleep(0.05)
    assert len(list(host.tmp.iterdir())) == 1   # the sign-in, while it is needed
    os.killpg(p.pid, sig)
    out, _ = p.communicate(timeout=30)
    assert p.returncode != 0
    host.check_nothing_left(out)


@pytest.mark.parametrize("history,prunes", [("idle", 2), ("busy", 0), ("broken", 0)])
def test_build_cache_is_cleared_only_when_no_other_build_runs(host, history, prunes):
    rc, out = host.run(HISTORY=history)
    assert rc == 0, out
    assert len(host.called("docker builder prune")) == prunes
    assert ("left alone" in out) == (prunes == 0)
    assert all("--filter label=" in c for c in host.called("docker image prune"))
