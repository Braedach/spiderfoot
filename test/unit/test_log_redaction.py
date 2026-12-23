"""API keys and passwords stay out of the logs, whoever logs them."""
import importlib.util
import logging
import socket
from pathlib import Path

import dns.name
import pytest
import requests

from spiderfoot import log_redaction
from spiderfoot.key_check import run_key_check
from spiderfoot.observability.logging_config import LOG_FORMAT_TEXT
from spiderfoot.services.dns_service import DnsService
from spiderfoot.services.http_service import HttpService
from spiderfoot.sflib.config import configUnserialize

KEY = "Zq7rT4kLm9XcV2bN8pWs"


@pytest.fixture(autouse=True)
def forget(monkeypatch):
    """Each test starts without known secrets."""
    monkeypatch.setattr(log_redaction, "_known", frozenset())
    monkeypatch.setattr(log_redaction, "_known_re", None)


@pytest.fixture
def lines(caplog):
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="spiderfoot")
    caplog.handler.setFormatter(logging.Formatter(LOG_FORMAT_TEXT))
    return lambda: caplog.text


def _config(module, option):
    return {"__modules__": {module: {"opts": {option: KEY}}}}


@pytest.mark.parametrize("error", [requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError])
@pytest.mark.parametrize("url", [
    f"https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv",
    f"https://ipqualityscore.com/api/json/ip/{KEY}/192.0.2.1",
    f"https://api.example.com/v1?query=example.com&api_key={KEY}",
])
def test_the_http_service_does_not_log_a_key_in_the_address(monkeypatch, lines, url, error):
    log_redaction.remember_secrets(_config("sfp_x", "api_key"))

    def fail(self, *args, **kwargs):
        raise error(f"Max retries exceeded with url: {url}")
    monkeypatch.setattr(requests.Session, "request", fail)
    HttpService().fetch_url(url)
    assert "fetching https://" in lines() and KEY not in lines()


def test_the_dns_service_does_not_log_a_key_in_the_name(monkeypatch, lines):
    log_redaction.remember_secrets(_config("sfp_spamhaus", "dqs_key"))
    name = f"1.2.0.192.{KEY.lower()}.zen.dq.spamhaus.net"

    def fail(*args, **kwargs):
        raise socket.gaierror(f"no answer for {name}")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr("dns.resolver.Resolver.resolve", fail)
    DnsService().resolve_host(name)
    assert "zen.dq.spamhaus.net" in lines() and KEY.lower() not in lines().lower()


@pytest.mark.parametrize("text", [
    f"GET /v2/files/exports/{KEY}/recent.csv",
    f"NXDOMAIN: 1.2.0.192.{KEY}.zen.dq.spamhaus.net",
    "no answer: abcdefghijkl.1.2.0.192.dnsbl.httpbl.org",
    f"https://api.example.com/?q=a&access_token={KEY}",
    f"https://api.example.com/?apiKey={KEY}&q=a",
    f"Authorization: Bearer {KEY}",
    f"redis://user:{KEY}@redis:6379/0",
])
def test_the_usual_places_are_hidden_without_knowing_the_key(text):
    clean = log_redaction.redact(text)
    assert "***" in clean and KEY not in clean and "abcdefghijkl" not in clean


@pytest.mark.parametrize("text", [
    "Received event, INTERNET_NAME, from sfp_dnsresolve", "https://www.example.com/a?page=2&sort=key",
    "NXDOMAIN: www.example.com", "mail to bob@example.com failed", "Bearer token refused", "2001:db8::1 port 443",
])
def test_ordinary_lines_are_left_alone(text):
    assert log_redaction.redact(text) == text


def test_loading_the_settings_is_enough(lines):
    configUnserialize({"sfp_x:api_key": KEY}, {"__modules__": {"sfp_x": {"opts": {"api_key": ""}}}})
    logging.getLogger("urllib3.connectionpool").debug("GET /json/%s/x", KEY)
    assert "GET /json/***/x" in lines()


def test_encoded_and_combined_keys_are_hidden():
    log_redaction.remember_values("customer:a/b+c==d3f4g5h6")
    assert "a%2Fb%2Bc" not in log_redaction.redact("GET /x/a%2Fb%2Bc%3D%3Dd3f4g5h6/y")
    assert log_redaction.redact("customer sent a/b+c==d3f4g5h6") == "customer sent ***"


def test_a_short_password_does_not_blank_out_the_log():
    log_redaction.remember_values("scan", "spiderfoot", "")
    assert log_redaction.redact("spiderfoot scan started") == "spiderfoot scan started"


def test_a_traceback_is_cleaned(lines):
    log_redaction.remember_values(KEY)
    try:
        raise ValueError(f"bad address /{KEY}/")
    except ValueError:
        logging.getLogger("sf.tasks.scan").exception("failed")
    assert "Traceback" in lines() and "bad address /***/" in lines() and KEY not in lines()


def test_arguments_keep_their_number_and_type():
    """uvicorn's access log unpacks its five arguments."""
    record = log_redaction.redact_record(logging.LogRecord(
        "uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d', ("192.0.2.1", "GET", f"/ws?token={KEY}", "1.1", 200), None))
    assert record.args == ("192.0.2.1", "GET", "/ws?token=***", "1.1", 200)


def test_a_record_with_the_wrong_number_of_arguments_is_cleaned():
    log_redaction.remember_values(KEY)
    record = log_redaction.redact_record(logging.LogRecord("x", logging.INFO, "", 0, "a %s %s", (KEY,), None))
    assert KEY not in record.getMessage()


def test_a_key_typed_for_a_test_is_hidden(monkeypatch, lines):
    def fail(self, *args, **kwargs):
        raise requests.exceptions.ConnectionError("offline")
    monkeypatch.setattr(requests.Session, "request", fail)
    config = {"__modules__": {"sfp_abusech": {"opts": {"api_key": ""}}}}
    run_key_check("sfp_abusech", config, {"api_key": KEY})
    logging.getLogger("spiderfoot.x").info("asked with %s", KEY)
    assert "asked with ***" in lines()


def test_sf_dns_hides_keys_without_the_spiderfoot_package():
    path = Path(__file__).parents[2] / "spiderfoot/dns_service/resolver.py"
    spec = importlib.util.spec_from_file_location("sf_dns_resolver", path)
    resolver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(resolver)
    name = dns.name.from_text(f"1.2.0.192.{KEY}.zen.dq.spamhaus.net")
    assert resolver._loggable(name) == "1.2.0.192.***.zen.dq.spamhaus.net."
