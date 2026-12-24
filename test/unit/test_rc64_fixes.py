"""rc.64: fixes found on the rc.63 verification scans."""
import socket
import threading

import pytest


@pytest.fixture
def listener(monkeypatch):
    """A local TCP listener reachable only through a patched socket.getaddrinfo, the way a scan's DNS server is."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    accepted = []

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            accepted.append(c)

    threading.Thread(target=serve, daemon=True).start()
    real = socket.getaddrinfo

    def patched(host, *a, **k):
        if host == "only-the-scan-resolver-knows.example":
            return real("127.0.0.1", *a, **k)
        return real(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", patched)
    yield port, accepted
    srv.close()
    for c in accepted:
        c.close()


def test_ssl_socket_resolves_through_the_scan_resolver(listener):
    from spiderfoot.sflib.network import safeSSLSocket
    port, accepted = listener
    with pytest.raises(Exception):  # the listener speaks no TLS; reaching it is what counts
        safeSSLSocket("only-the-scan-resolver-knows.example", port, 2)
    assert accepted  # rc.63: socket.connect((name, port)) skipped the patched resolver and failed to resolve


def test_http_service_sockets_resolve_through_the_scan_resolver(listener):
    from spiderfoot.services.http_service import HttpService
    port, accepted = listener
    svc = HttpService.__new__(HttpService)
    svc.safe_socket("only-the-scan-resolver-knows.example", port, 2).close()
    with pytest.raises(Exception):
        svc.safe_ssl_socket("only-the-scan-resolver-knows.example", port, 2)
    assert len(accepted) == 2


# ---------------------------------------------------------------- the user's own services stay on the local DNS

def test_service_hosts_are_found_in_settings_and_module_options():
    from spiderfoot.sflib.dns_override import service_hosts
    cfg = {"_searxng_url": "https://searxng.home.example/", "_dnsserver": "1.1.1.1",
           "__modules__": {"sfp_tool_phonsint": {"opts": {"api_endpoint": "http://phones.lan.example:5000"}},
                           "sfp_pgp": {"opts": {"keyserver_fetch1": "https://keys.openpgp.org/"}}},
           "llm": {"api_base": "http://ollama.home.example:11434"}}
    assert service_hosts(cfg) == {"searxng.home.example", "phones.lan.example", "ollama.home.example"}


def test_a_registered_service_host_uses_the_system_resolver(monkeypatch):
    from spiderfoot.sflib import dns_override
    monkeypatch.setattr(dns_override, "_SERVICE_HOSTS", set())
    assert not dns_override.is_internal_name("searxng.home.example")
    dns_override.register_service_hosts({"_searxng_url": "https://SearXNG.home.example/"})
    assert dns_override.is_internal_name("searxng.home.example")
    assert not dns_override.is_internal_name("www.home.example")  # only the configured host, not its domain


# ---------------------------------------------------------------------------------------------- tools in /usr/bin

@pytest.mark.parametrize("modname", ["sfp_tool_nbtscan", "sfp_tool_onesixtyone"])
def test_an_empty_path_setting_uses_the_installed_tool(monkeypatch, modname):
    """nbtscan and onesixtyone are in the image's /usr/bin; an empty path setting stopped them before rc.64."""
    import importlib
    from unittest.mock import MagicMock
    from spiderfoot import SpiderFootEvent

    mod = importlib.import_module(f"modules.{modname}")
    tool = modname.replace("sfp_tool_", "")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/bin/sh" if name == tool else None)
    started = []

    class FakePopen:
        def __init__(self, args, **kw):
            started.append(args)
            self.returncode = 0

        def communicate(self, *a, **kw):
            return (b"", b"")

    monkeypatch.setattr(mod, "Popen", FakePopen)
    m = getattr(mod, modname)()
    m.setup(MagicMock(), {})
    m.notifyListeners = MagicMock()
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "10.20.30.40", "sfp_test", None))
    assert not m.errorState
    assert started and started[0][0] == "/bin/sh"


# ---------------------------------------------------------------------------------------------- internal range scans

def _nmap(target_value, target_type="NETBLOCK_OWNER", **opts):
    from unittest.mock import MagicMock
    from modules.sfp_nmap import sfp_nmap
    from spiderfoot import SpiderFootTarget
    m = sfp_nmap()
    m.__name__ = "sfp_nmap"
    m.setup(MagicMock(), opts)
    m.setTarget(SpiderFootTarget(target_value, target_type))
    m._check_nmap = lambda: True
    m.emitted = []
    m.notifyListeners = lambda e: m.emitted.append((e.eventType, e.data))
    return m


def _nmap_xml(hosts):
    body = "".join(
        f'<host><status state="up"/><address addr="{h}"/><ports>'
        + "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="http"/></port>' for p in ports)
        + "</ports></host>" for h, ports in hosts.items())
    return f"<nmaprun>{body}</nmaprun>"


def test_an_internal_scan_scans_its_own_range_and_reports_the_live_hosts(monkeypatch):
    import subprocess
    from spiderfoot import SpiderFootEvent
    m = _nmap("10.20.30.0/24")
    runs = []

    def fake_run(cmd, **kw):
        runs.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, _nmap_xml({"10.20.30.5": [22, 80], "10.20.30.9": []}), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    m.handleEvent(SpiderFootEvent("NETBLOCK_OWNER", "10.20.30.0/24", "sfp_test", None))
    cmd = runs[0]
    assert cmd[-1] == "10.20.30.0/24" and "-Pn" not in cmd and any(a.startswith("-PS") for a in cmd)
    assert ("IP_ADDRESS", "10.20.30.5") in m.emitted and ("IP_ADDRESS", "10.20.30.9") in m.emitted
    assert ("TCP_PORT_OPEN", "10.20.30.5:22/tcp (http)") in m.emitted
    # the hosts the range run covered are not scanned again one by one
    m.handleEvent(SpiderFootEvent("IP_ADDRESS", "10.20.30.9", "sfp_nmap", None))
    assert len(runs) == 1


def test_a_public_netblock_is_still_not_scanned_unless_asked():
    from spiderfoot import SpiderFootEvent
    m = _nmap("203.0.113.10", "IP_ADDRESS")
    m._run_nmap = lambda *a, **k: pytest.fail("a public netblock must not be scanned with scan_netblocks off")
    m.handleEvent(SpiderFootEvent("NETBLOCK_OWNER", "203.0.113.0/24", "sfp_test", None))
    assert m.emitted == []


def test_a_range_outside_the_internal_target_is_not_scanned():
    m = _nmap("10.20.30.0/24")
    assert m._is_internal_range("10.20.30.0/25")
    assert not m._is_internal_range("10.20.31.0/24")


def test_a_single_address_command_is_unchanged():
    m = _nmap("10.20.30.0/24", timing="T1", scan_type="connect")
    cmd = m._build_nmap_cmd("10.20.30.5")
    assert "-Pn" in cmd and "-T1" in cmd and "-sT" in cmd and not any(a.startswith("-PS") for a in cmd)


# ---------------------------------------------------------------------------------------------- nmap raw sockets

@pytest.mark.parametrize("env,scan_type,expected", [
    ("1", "default", "-sS"), ("1", "syn", "-sS"), ("1", "udp", "-sU"), ("1", "connect", "-sT"),
    ("", "default", "-sT"), ("", "syn", "-sT"), ("0", "syn", "-sT"),
])
def test_nmap_uses_raw_scans_in_the_worker(monkeypatch, env, scan_type, expected):
    """The active worker is uid 1000 with CAP_NET_RAW and NMAP_PRIVILEGED=1; before rc.64 only root got -sS."""
    import os
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    if env:
        monkeypatch.setenv("NMAP_PRIVILEGED", env)
    else:
        monkeypatch.delenv("NMAP_PRIVILEGED", raising=False)
    m = _nmap("10.20.30.0/24", scan_type=scan_type, os_detection=True, timing="T2")
    cmd = m._build_nmap_cmd("10.20.30.5")
    assert expected in cmd and "-T2" in cmd
    assert ("-O" in cmd) == (env == "1")  # OS detection needs raw sockets too
