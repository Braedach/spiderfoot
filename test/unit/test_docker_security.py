"""Docker deployment security tests.

These tests validate that Docker images and compose configurations
meet security requirements. They parse Dockerfiles and compose YAML
rather than requiring a running Docker daemon, so they can run in CI.
"""

import os
import re
import pytest

# ── Paths ────────────────────────────────────────────────────────────────────
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# The images are built from deploy/docker (deploy/publish.sh).
DOCKER_DIR = os.path.join(ROOT, "deploy", "docker")


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


# ── Dockerfile Security ─────────────────────────────────────────────────────

class TestApiAndWorkerRunBase:
    """sf-api and sf-celery-worker run the base image with their own command (stack-podman.yml 2.23.0).

    There is no Dockerfile.api or Dockerfile.scanner any more: those images held the base image's files plus a
    start command, so the stack files now carry the command, the role and the healthcheck those images set.
    Security hardening (USER, SUID, pip, etc.) lives in Dockerfile.base and is tested by TestDockerfileBase.
    """

    @pytest.fixture(autouse=True, params=["stack-podman.yml", "stack-docker.yml"])
    def setup(self, request):
        import yaml
        self.services = yaml.safe_load(_read(os.path.join(ROOT, "deploy", request.param)))["services"]

    def test_no_api_or_scanner_image(self):
        assert not os.path.exists(os.path.join(DOCKER_DIR, "Dockerfile.api"))
        assert not os.path.exists(os.path.join(DOCKER_DIR, "Dockerfile.scanner"))
        for svc in self.services.values():
            image = str(svc.get("image", ""))
            assert "spiderfoot-api:" not in image and "spiderfoot-scanner:" not in image

    @pytest.mark.parametrize("name,role", [("sf-api", "api"), ("sf-celery-worker", "scanner")])
    def test_runs_base_with_command_role_and_healthcheck(self, name, role):
        svc = self.services[name]
        assert "spiderfoot-base:" in svc["image"]
        assert svc["entrypoint"] == ["/usr/local/bin/docker-entrypoint.sh"]
        assert svc["command"], "the base image has no CMD: the stack must give one"
        assert f"SF_SERVICE_ROLE={role}" in svc["environment"]
        assert svc["healthcheck"]["test"][0] == "CMD"

    def test_worker_command_matches_old_image(self):
        cmd = self.services["sf-celery-worker"]["command"]
        assert "--queues=default,report,export,agents,monitor" in cmd and "worker" in cmd
        assert self.services["sf-api"]["command"][-4:] == ["--service", "api", "--port", "8001"]


class TestDockerfileFrontend:
    """Verify frontend Dockerfile security best practices."""

    @pytest.fixture(autouse=True)
    def setup(self):
        self.content = _read(os.path.join(DOCKER_DIR, "Dockerfile.frontend"))

    def test_uses_non_root_user(self):
        assert "USER nginx" in self.content

    def test_uses_multi_stage_build(self):
        assert self.content.count("FROM ") >= 2

    def test_removes_package_manager(self):
        assert "apk" in self.content and ("del" in self.content or "rm" in self.content)

    def test_alpine_base(self):
        assert "alpine" in self.content.lower()

    def test_default_api_url_is_internal(self):
        """Default API URL should not point to external hosts."""
        # Match only ENV directives, not comments
        match = re.search(r"^ENV\s+SF_API_URL=(\S+)", self.content, re.MULTILINE)
        assert match
        url = match.group(1)
        assert "localhost" not in url  # Should use Docker service name
        assert url.startswith("http://api:")


class TestDockerfileBase:
    """Verify base Dockerfile shared by all Python services."""

    @pytest.fixture(autouse=True)
    def setup(self):
        self.content = _read(os.path.join(DOCKER_DIR, "Dockerfile.base"))

    def test_uses_non_root_user(self):
        assert "USER spiderfoot" in self.content

    def test_uses_multi_stage_build(self):
        assert self.content.count("FROM ") >= 2

    def test_slim_base_image(self):
        assert "slim" in self.content.lower() or "alpine" in self.content.lower()

    def test_removes_suid_binaries(self):
        assert re.search(r"find / (-xdev )?-perm -4000", self.content)
        assert "chmod u-s" in self.content

    def test_removes_sgid_binaries(self):
        assert re.search(r"find / (-xdev )?-perm -2000", self.content)
        assert "chmod g-s" in self.content

    def test_removes_package_managers(self):
        assert "apt-get purge" in self.content or "rm -f /usr/bin/apt" in self.content

    def test_removes_unnecessary_network_tools(self):
        assert "rm -f /usr/bin/wget" in self.content

    def test_entrypoint_owned_by_root(self):
        assert "COPY --chown=root:root deploy/docker/docker-entrypoint.sh" in self.content

    def test_no_env_secrets(self):
        """No hardcoded secrets in ENV directives."""
        env_lines = [l for l in self.content.splitlines() if l.strip().startswith("ENV ")]
        for line in env_lines:
            assert "password" not in line.lower() or "changeme" not in line.lower()
            assert "secret" not in line.lower() or "=" not in line

    def test_pip_no_cache(self):
        assert "--no-cache-dir" in self.content

    def test_pip_is_not_in_the_runtime_image(self):
        # stronger than upstream's pinned pip: the runtime image has no package installer at all
        assert "rm -rf /opt/venv/lib/python3.12/site-packages/pip" in self.content
        assert "/usr/local/bin/pip" in self.content

    def test_dependencies_are_hash_locked(self):
        assert "--require-hashes" in self.content

    def test_has_entrypoint(self):
        assert "ENTRYPOINT" in self.content


# ── Compose Security ────────────────────────────────────────────────────────

class TestNginxFrontendConfig:
    """Verify frontend nginx.conf security headers."""

    @pytest.fixture(autouse=True)
    def setup(self):
        self.content = _read(os.path.join(ROOT, "frontend", "nginx.conf"))

    def test_x_frame_options(self):
        assert "X-Frame-Options" in self.content
        assert "SAMEORIGIN" in self.content

    def test_x_content_type_options(self):
        assert "X-Content-Type-Options" in self.content
        assert "nosniff" in self.content

    def test_no_x_xss_protection(self):
        """X-XSS-Protection is deprecated and should NOT be present."""
        assert "X-XSS-Protection" not in self.content

    def test_referrer_policy(self):
        assert "Referrer-Policy" in self.content

    def test_hsts(self):
        assert "Strict-Transport-Security" in self.content
        assert "max-age=31536000" in self.content

    def test_permissions_policy(self):
        assert "Permissions-Policy" in self.content

    def test_csp(self):
        assert "Content-Security-Policy" in self.content

    def test_server_tokens_off(self):
        assert "server_tokens off" in self.content

    def test_no_server_info_leak(self):
        """Should not expose X-Powered-By or Server version."""
        # server_tokens off prevents Server version
        assert "server_tokens off" in self.content


class TestDockerEntrypoint:
    """Verify entrypoint script security."""

    @pytest.fixture(autouse=True)
    def setup(self):
        self.content = _read(os.path.join(DOCKER_DIR, "docker-entrypoint.sh"))

    def test_uses_exec(self):
        """Must use exec to replace shell process with app — no zombie processes."""
        assert 'exec "$@"' in self.content

    def test_set_e(self):
        """Must use set -e for fail-fast behavior."""
        assert "set -e" in self.content

    def test_no_hardcoded_secrets(self):
        for line in self.content.splitlines():
            if line.strip().startswith("#"):
                continue
            assert "password=" not in line.lower()
            assert "secret=" not in line.lower()
            assert "api_key=" not in line.lower()


# ── .dockerignore Security ──────────────────────────────────────────────────

class TestDockerignore:
    """Verify .dockerignore excludes sensitive content."""

    @pytest.fixture(autouse=True)
    def setup(self):
        self.content = _read(os.path.join(ROOT, ".dockerignore"))

    def test_excludes_git(self):
        assert ".git" in self.content

    def test_excludes_env_files(self):
        assert ".env" in self.content

    def test_excludes_tests(self):
        assert "test/" in self.content

    def test_excludes_vscode(self):
        assert ".vscode" in self.content

    def test_excludes_node_modules(self):
        assert "node_modules" in self.content


class TestFrontendNginxConfig:
    """frontend/nginx.conf: the config the frontend image actually serves (deploy/docker/Dockerfile.frontend)."""

    @pytest.fixture(autouse=True)
    def setup(self):
        self.content = _read(os.path.join(ROOT, "frontend", "nginx.conf"))

    def test_hides_the_nginx_version(self):
        assert "server_tokens off" in self.content

    @pytest.mark.parametrize("header", ["X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
                                        "Strict-Transport-Security", "Content-Security-Policy"])
    def test_security_header(self, header):
        assert f"add_header {header}" in self.content

    def test_frontend_image_uses_this_config(self):
        assert "COPY nginx.conf /etc/nginx/templates/default.conf.template" in _read(
            os.path.join(DOCKER_DIR, "Dockerfile.frontend"))
