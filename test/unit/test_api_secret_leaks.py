"""No API response may contain a saved secret, and a viewer may not read or change the configuration.

A canary value is planted in every kind of secret the configuration holds (a module API key, the database password, the
AI provider key, a proxy password, a credentialed Redis address). Every GET route of the assembled application is then
called, as an administrator, and no response may contain the canary. Before this, ``GET /api/v1/config``,
``/api/v1/config/export`` and ``/api/v1/data/modules/{name}`` returned the keys in plain text to any signed-in user.
"""
from __future__ import annotations

import copy
import re
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

CANARY = "CANARY-SECRET-7f3a91"

CONFIG = {
    "_debug": False,
    "_dnsserver": "192.0.2.53",
    "_pgpassword": CANARY + "-pg",
    "_llm_api_key": CANARY + "-llm",
    "_socks5pwd": CANARY + "-socks",
    "_apikey": CANARY + "-platform",
    "_redis_url": f"redis://:{CANARY}-redis@sf-redis:6379/0",
    "_minio_secret_key": CANARY + "-minio",
    "__modules__": {
        "sfp_canary": {
            "name": "Canary",
            "descr": "Test module.",
            "cats": ["Passive DNS"],
            "labels": ["apikey"],
            "provides": [],
            "consumes": [],
            "group": [],
            "meta": {},
            "opts": {"api_key": CANARY + "-module", "delay": 1, "api_key_empty": ""},
            "optdescs": {"api_key": "The key.", "delay": "Delay.", "api_key_empty": "Unset key."},
        },
    },
}


def _fake_config():
    cfg = MagicMock()
    cfg.get_config.side_effect = lambda: copy.deepcopy(CONFIG)
    cfg.config = copy.deepcopy(CONFIG)
    cfg.get_module_config.side_effect = lambda name: copy.deepcopy(CONFIG["__modules__"].get(name))
    cfg.config_summary.return_value = {}
    cfg.app_config.version = "test"
    return cfg


def _path_for(path: str) -> str:
    def sub(m):
        name = m.group(1).split(":")[0]
        return "sfp_canary" if name in ("module_name", "name", "module", "mod") else "x"
    return re.sub(r"\{([^}]+)\}", sub, path)


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "false")
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    import spiderfoot.api.dependencies as deps
    import spiderfoot.api.main as main
    fake = _fake_config()
    with patch.object(deps, "app_config", fake), \
         patch.object(deps, "get_fresh_config_values", return_value={}):
        # Routers import get_app_config by name; point each at the fake.
        patched = []
        import sys
        for mod_name, mod in list(sys.modules.items()):
            if mod_name.startswith("spiderfoot.api.routers.") and hasattr(mod, "get_app_config"):
                p = patch.object(mod, "get_app_config", return_value=fake)
                p.start()
                patched.append(p)
            if mod_name.startswith("spiderfoot.api.routers.") and hasattr(mod, "get_fresh_config_values"):
                p = patch.object(mod, "get_fresh_config_values", return_value={})
                p.start()
                patched.append(p)
        try:
            c = TestClient(main.app, raise_server_exceptions=False)
            c.get("/health")  # builds the middleware stack, which installs the rate limiter's settings
            import spiderfoot.api.rate_limit_middleware as rl
            if rl._config is not None:
                monkeypatch.setattr(rl._config, "enabled", False)  # the sweep sends hundreds of requests
            yield c
        finally:
            for p in patched:
                p.stop()


SKIP = re.compile(r"^/(ws|api/graphql)|/stream|/events/live|/sse")


def _get_paths():
    import spiderfoot.api.main as main
    return sorted(p for p, ops in main.app.openapi()["paths"].items() if "get" in ops)


def test_the_sweep_reaches_the_routes(client):
    """Guard for the sweep itself: it must see the whole API and get real answers from the module and config routes."""
    paths = _get_paths()
    assert len(paths) > 200
    for p in ("/api/v1/config", "/api/v1/config/export", "/api/v1/data/modules/sfp_canary", "/api/v1/module-config/sfp_canary"):
        assert p in paths or p.replace("sfp_canary", "{module_name}") in paths, p
        assert client.get(p).status_code == 200, p


def test_no_get_route_returns_a_secret(client):
    leaks, reached = [], 0
    for path in _get_paths():
        if SKIP.search(path):
            continue
        try:
            r = client.get(_path_for(path))
        except Exception:  # a handler that cannot run without services is not a leak
            continue
        reached += 1
        if CANARY in r.text:
            leaks.append(f"{path} ({r.status_code})")
    assert reached > 200
    assert not leaks, "secrets returned by: " + ", ".join(sorted(set(leaks)))


def test_masked_values_are_not_written_back():
    from spiderfoot.db.secret_options import SECRET_MASK, drop_masked, mask_config, restore_masked

    masked = mask_config(CONFIG)
    assert masked["_pgpassword"] == SECRET_MASK
    assert masked["__modules__"]["sfp_canary"]["opts"]["api_key"] == SECRET_MASK
    assert masked["__modules__"]["sfp_canary"]["opts"]["api_key_empty"] == ""  # "no key" still shows
    assert masked["_dnsserver"] == "192.0.2.53"
    assert CANARY not in repr(masked)

    restored = restore_masked(masked, CONFIG)
    assert restored == CONFIG
    assert drop_masked({"api_key": SECRET_MASK, "delay": 2}) == {"delay": 2}


def _role_client(role: str):
    from fastapi import FastAPI
    from spiderfoot.api.dependencies import get_api_key
    from spiderfoot.api.routers import config as config_router
    from spiderfoot.auth.rbac import Role, UserContext

    app = FastAPI()
    app.dependency_overrides[get_api_key] = lambda: "k"

    @app.middleware("http")
    async def _user(request, call_next):
        request.state.user = UserContext(user_id="u", username="u", role=Role(role))
        return await call_next(request)

    app.include_router(config_router.router, prefix="/api/v1")
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize("method,path,body", [
    ("get", "/api/v1/config", None),
    ("get", "/api/v1/config/export", None),
    ("get", "/api/v1/module-config/sfp_canary", None),
    ("patch", "/api/v1/config", {"options": {"_debug": True}}),
    ("put", "/api/v1/config", {"_debug": True}),
    ("post", "/api/v1/config/import", {"config": {"_debug": True}}),
    ("patch", "/api/v1/modules/sfp_canary/options", {"options": {"delay": 2}}),
])
def test_viewer_is_refused(monkeypatch, method, path, body):
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    fake = _fake_config()
    from spiderfoot.api.routers import config as config_router
    with patch.object(config_router, "get_app_config", return_value=fake):
        c = _role_client("viewer")
        r = getattr(c, method)(path, json=body) if body is not None else getattr(c, method)(path)
    assert r.status_code == 403, (path, r.status_code, r.text)
    fake.save_config.assert_not_called()
    fake.import_config.assert_not_called()
    fake.factory_reset.assert_not_called()
    fake.set_module_options.assert_not_called()


@pytest.mark.parametrize("method,path,body", [
    ("patch", "/api/v1/config", {"options": {"_debug": True}}),
    ("get", "/api/v1/config/export", None),
])
def test_analyst_can_read_but_not_write(monkeypatch, method, path, body):
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    fake = _fake_config()
    from spiderfoot.api.routers import config as config_router
    with patch.object(config_router, "get_app_config", return_value=fake):
        c = _role_client("analyst")
        assert c.get("/api/v1/config").status_code == 200
        r = getattr(c, method)(path, json=body) if body is not None else getattr(c, method)(path)
    assert r.status_code == 403


def test_admin_reads_masked_and_saves_without_overwriting_keys(monkeypatch):
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    from spiderfoot.db.secret_options import SECRET_MASK
    fake = _fake_config()
    fake.validate_config.return_value = (True, [])
    fake.set_module_options.return_value = True
    fake.save_config.return_value = True
    fake.import_config.return_value = 1
    from spiderfoot.api.routers import config as config_router
    with patch.object(config_router, "get_app_config", return_value=fake):
        c = _role_client("admin")
        r = c.get("/api/v1/config")
        assert r.status_code == 200 and CANARY not in r.text
        assert r.json()["config"]["_pgpassword"] == SECRET_MASK

        assert c.patch("/api/v1/config", json={"options": {"_pgpassword": SECRET_MASK, "_debug": True}}).status_code == 200
        fake.set_config_option.assert_called_once_with("_debug", True)

        assert c.patch("/api/v1/modules/sfp_canary/options",
                       json={"options": {"api_key": SECRET_MASK, "delay": 3}}).status_code == 200
        fake.set_module_options.assert_called_once_with("sfp_canary", {"delay": 3})

        exported = c.get("/api/v1/config/export").json()
        assert CANARY not in str(exported)
        assert c.post("/api/v1/config/import", json={"config": exported}).status_code == 200
        fake.import_config.assert_called_once()
        # the masked keys in the file are not taken for new keys
        assert SECRET_MASK not in str(fake.import_config.call_args)


def test_rbac_is_enforced_when_the_variable_is_unset(monkeypatch):
    monkeypatch.delenv("SF_RBAC_ENFORCE", raising=False)
    from spiderfoot.auth.rbac import rbac_enforced
    assert rbac_enforced() is True
    monkeypatch.setenv("SF_RBAC_ENFORCE", "false")
    assert rbac_enforced() is False


@pytest.mark.parametrize("path", [
    "/api/v1/data/modules/sfp_canary/test-key",
    "/api/v1/data/modules/sfp_canary/enable",
    "/api/v1/data/modules/sfp_canary/disable",
    "/api/v1/data/modules/sfp_canary/validate-config",
])
def test_viewer_cannot_test_keys_or_switch_modules(monkeypatch, path):
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    from fastapi import FastAPI
    from spiderfoot.api.dependencies import get_api_key
    from spiderfoot.api.routers import data as data_router
    from spiderfoot.auth.rbac import Role, UserContext

    for role, allowed in (("viewer", False), ("operator", False)):
        app = FastAPI()
        app.dependency_overrides[get_api_key] = lambda: "k"

        @app.middleware("http")
        async def _user(request, call_next, role=role):
            request.state.user = UserContext(user_id="u", username="u", role=Role(role))
            return await call_next(request)

        app.include_router(data_router.router, prefix="/api/v1")
        with patch.object(data_router, "get_app_config", return_value=_fake_config()):
            r = TestClient(app, raise_server_exceptions=False).post(path, json={})
        assert r.status_code == 403, (role, path, r.status_code)
