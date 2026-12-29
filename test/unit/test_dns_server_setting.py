"""A DNS server value that sf-dns cannot read is refused when it is saved (it used to be stored as typed)."""
from __future__ import annotations

import pytest

from spiderfoot.config.app_config import AppConfig, NetworkConfig, dns_server_problem


@pytest.mark.parametrize("value", [
    "", "  ", None, NetworkConfig().dns_server, "9.9.9.10", " 1.1.1.1 ", "94.140.14.140#unfiltered.adguard-dns.com",
    "tls://9.9.9.10#dns10.quad9.net", "tls://192.0.2.1:8853", "192.0.2.1:8853#dns.example.com", "2a10:50c0::1:ff",
    "[2a10:50c0::1:ff]", "tls://2a10:50c0::1:ff#unfiltered.adguard-dns.com", "https://dns10.quad9.net/dns-query",
    "https://192.0.2.1:8443/dns-query",
])
def test_every_form_sf_dns_reads_is_accepted(value):
    assert dns_server_problem(value) is None


@pytest.mark.parametrize("value", [
    "94.140.14.14O#unfiltered.adguard-dns.com", "94.140.14.140 #unfiltered.adguard-dns.com",
    "94.140.14.140# unfiltered.adguard-dns.com", "unfiltered.adguard-dns.com", "tls://dns10.quad9.net",
    "9.9.9.10, 1.1.1.1", "1.1.1.400", "9.9.9.10:abc", "9.9.9.10:0", "9.9.9.10:70000", "http://9.9.9.10/dns-query",
    "https://", "https://host:99999/dns-query", "tls://", "#dns.example.com",
])
def test_a_value_that_cannot_be_read_is_refused(value):
    assert dns_server_problem(value)


def test_validation_names_the_field():
    errors = AppConfig.from_dict({"_dnsserver": "quad9"}).validate()
    assert [e.field for e in errors if e.field == "_dnsserver"] == ["_dnsserver"]
    assert not [e for e in AppConfig.from_dict({"_dnsserver": ""}).validate() if e.field == "_dnsserver"]


@pytest.mark.parametrize("method", ["patch", "put"])
def test_the_api_does_not_save_a_bad_value(method):
    from unittest.mock import MagicMock, patch

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from spiderfoot.api.dependencies import Config, get_api_key
    from spiderfoot.api.routers import config as router_module
    from spiderfoot.auth.rbac import Role, UserContext

    cfg = MagicMock()
    cfg.validate_config = lambda options: Config.validate_config(cfg, options)
    cfg.get_config.return_value = {}
    app = FastAPI()
    app.dependency_overrides[get_api_key] = lambda: "k"

    @app.middleware("http")
    async def _user(request, call_next):
        request.state.user = UserContext(user_id="u", username="u", role=Role("admin"))
        return await call_next(request)

    app.include_router(router_module.router)
    body = {"_dnsserver": "94.140.14.14O"}
    with patch.object(router_module, "get_app_config", return_value=cfg):
        reply = getattr(TestClient(app), method)("/config", json={"options": body} if method == "patch" else body)
    assert reply.status_code == 422
    assert "_dnsserver" in reply.json()["detail"]
    cfg.save_config.assert_not_called()
