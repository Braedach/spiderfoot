"""rc.63: faults found on the rc.62 scans (nmap duplicates, ffuf budget, gobuster catch-alls, dead pool connections ...)."""
import json
import subprocess
from unittest.mock import MagicMock, patch

import psycopg2
import pytest

from spiderfoot import SpiderFootEvent
from modules.sfp_commoncrawl import sfp_commoncrawl
from modules.sfp_nmap import sfp_nmap
from modules.sfp_subdomain_takeover import sfp_subdomain_takeover
from modules.sfp_tool_ffuf import sfp_tool_ffuf
from modules.sfp_tool_gobuster import sfp_tool_gobuster
from modules.sfp_tool_trufflehog import sfp_tool_trufflehog
from spiderfoot.db.db_core import DbCore


def make(cls, **opts):
    m = cls()
    m.sf = MagicMock()
    m.opts = dict(cls.opts, **opts)
    m.results = {}
    m.errorState = False
    m.notifyListeners = MagicMock()
    m.__name__ = cls.__name__
    return m


def ev(etype, data):
    return SpiderFootEvent(etype, data, "sfp_test", None)


def nmap_xml(addr, ports=(443,)):
    ps = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="https"/></port>' for p in ports)
    return (f'<nmaprun><host><status state="up"/><address addr="{addr}" addrtype="ipv4"/>'
            f'<ports>{ps}</ports></host></nmaprun>')


# ---------------------------------------------------------------- nmap

class NmapRun:
    """Fake nmap: maps the target (last argument) to the address nmap would pick."""

    def __init__(self, picks, ports=(443, 80)):
        self.picks, self.targets = picks, []
        self.ports = list(ports) if isinstance(ports, list) else [ports]  # one entry per run, the last repeats

    def __call__(self, cmd, **kw):
        target = cmd[-1]
        self.targets.append(target)
        if target not in self.picks:
            return MagicMock(returncode=1, stdout="", stderr="Failed to resolve")
        ports = self.ports[min(len(self.targets) - 1, len(self.ports) - 1)]
        return MagicMock(returncode=0, stdout=nmap_xml(self.picks[target], ports), stderr="")


def nmap_module(resolve, **opts):
    m = make(sfp_nmap, **opts)
    m._nmap_available = True
    m._is_root = True
    m.sf.resolveHost.side_effect = lambda n: resolve.get(n, [])
    return m


def test_nmap_scans_a_server_once_however_many_names_point_at_it():
    resolve = {f"n{i}.example.com": ["203.0.113.5"] for i in range(5)}
    m = nmap_module(resolve)
    run = NmapRun({n: "203.0.113.5" for n in resolve} | {"203.0.113.5": "203.0.113.5"})
    with patch("modules.sfp_nmap.subprocess.run", side_effect=run), patch.object(m, "_check_nmap", return_value=True):
        for n in resolve:
            m.handleEvent(ev("INTERNET_NAME", n))
        m.handleEvent(ev("IP_ADDRESS", "203.0.113.5"))
    assert run.targets == ["n0.example.com"]


def test_nmap_still_scans_the_address_a_name_did_not_reach():
    # nmap given a name scans one of its addresses; the other one must still be scanned when it comes up
    m = nmap_module({"www.example.com": ["203.0.113.5", "203.0.113.6"]})
    run = NmapRun({"www.example.com": "203.0.113.5", "203.0.113.5": "203.0.113.5", "203.0.113.6": "203.0.113.6"})
    with patch("modules.sfp_nmap.subprocess.run", side_effect=run), patch.object(m, "_check_nmap", return_value=True):
        m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
        m.handleEvent(ev("IP_ADDRESS", "203.0.113.6"))
        m.handleEvent(ev("IP_ADDRESS", "203.0.113.5"))
    assert run.targets == ["www.example.com", "203.0.113.6"]


def test_nmap_a_failed_run_does_not_mark_the_address_scanned():
    m = nmap_module({"www.example.com": ["10.20.30.20"]})
    run = NmapRun({"10.20.30.20": "10.20.30.20"})  # the name run fails
    with patch("modules.sfp_nmap.subprocess.run", side_effect=run), patch.object(m, "_check_nmap", return_value=True):
        m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
        m.handleEvent(ev("IP_ADDRESS", "10.20.30.20"))
    assert run.targets == ["www.example.com", "10.20.30.20"]


def test_nmap_internal_addresses_are_each_scanned_and_reported():
    m = nmap_module({})
    run = NmapRun({f"10.20.30.{i}": f"10.20.30.{i}" for i in (1, 2, 3)})
    with patch("modules.sfp_nmap.subprocess.run", side_effect=run), patch.object(m, "_check_nmap", return_value=True):
        for i in (1, 2, 3, 2):
            m.handleEvent(ev("IP_ADDRESS", f"10.20.30.{i}"))
    assert run.targets == ["10.20.30.1", "10.20.30.2", "10.20.30.3"]
    ports = [c.args[0].data for c in m.notifyListeners.call_args_list if c.args[0].eventType == "TCP_PORT_OPEN"]
    assert sorted(ports) == sorted(f"10.20.30.{i}:{p}/tcp (https)" for i in (1, 2, 3) for p in (443, 80))


@pytest.mark.parametrize("scan_type,timing,flag", [("syn", "T1", "-sS"), ("connect", "T0", "-sT"), ("udp", "T2", "-sU")])
def test_nmap_stealth_settings_reach_the_command_unchanged(scan_type, timing, flag):
    m = nmap_module({}, scan_type=scan_type, timing=timing, max_retries=1, port_range="--top-ports 1000")
    cmd = m._build_nmap_cmd("10.20.30.1")
    assert flag in cmd and f"-{timing}" in cmd and "-Pn" in cmd
    assert cmd[cmd.index("--max-retries") + 1] == "1"
    assert cmd[cmd.index("--top-ports") + 1] == "1000" and cmd[-1] == "10.20.30.1"


# ---------------------------------------------------------------- ffuf

def ffuf_run(n_results=0):
    def run(cmd, **kw):
        out = cmd[cmd.index("-o") + 1]
        with open(out, "w") as f:
            json.dump({"results": [{"url": f"https://h/p{i}", "status": 200, "length": 10} for i in range(n_results)]}, f)
        return MagicMock(returncode=0, stdout="", stderr="")
    return run


def ffuf_module(**opts):
    m = make(sfp_tool_ffuf, **opts)
    m._runs, m._subdirs = 0, {}
    m.info = MagicMock()
    return m


def test_ffuf_every_site_root_before_sub_folders_use_the_budget():
    m = ffuf_module(max_targets=3, max_subdirs_per_host=1)
    urls = [f"https://a/d{i}/x.html" for i in range(10)] + ["https://b/", "https://c/", "https://d/", "https://e/"]
    with patch.object(sfp_tool_ffuf, "_find_binary", return_value="/bin/ffuf"), \
            patch("modules.sfp_tool_ffuf.os.path.isfile", return_value=True), \
            patch("modules.sfp_tool_ffuf.subprocess.run", side_effect=ffuf_run()) as run:
        for u in urls:
            m.handleEvent(ev("LINKED_URL_INTERNAL", u))
    targets = [c.args[0][c.args[0].index("-u") + 1] for c in run.call_args_list]
    roots = [t for t in targets if t.count("/") == 3 and t.endswith("/FUZZ")]
    assert {"https://b/FUZZ", "https://c/FUZZ"} <= set(roots) and len(roots) == 3
    assert sum(t.startswith("https://a/d") for t in targets) == 1  # one sub-folder of site a
    cap = [c for c in m.info.call_args_list if "Limit of 3 (max_targets)" in c.args[0]]
    assert len(cap) == 1  # said once, not once per refused site
    assert "1 site(s) not fuzzed" in m.not_checked and "https://e" in m.not_checked and "sub-folder(s) not fuzzed" in m.not_checked


def test_ffuf_drops_a_catch_all_site_and_says_so():
    m = ffuf_module(catchall_threshold=50)
    with patch.object(sfp_tool_ffuf, "_find_binary", return_value="/bin/ffuf"), \
            patch("modules.sfp_tool_ffuf.os.path.isfile", return_value=True), \
            patch("modules.sfp_tool_ffuf.subprocess.run", side_effect=ffuf_run(908)):
        m.handleEvent(ev("DOMAIN_NAME", "h"))
    assert not m.notifyListeners.called
    assert any("answer every path" in c.args[0] for c in m.info.call_args_list)


# ---------------------------------------------------------------- gobuster

REFUSAL = ("Error: the server returns a status code that matches the provided options for non existing urls. "
           "https://h/0b5c8f9e-1 => 200 (Length: 1576). Please exclude the response length or the status code")


def test_gobuster_reads_the_catch_all_length():
    assert sfp_tool_gobuster._wildcard_length(REFUSAL) == 1576
    assert sfp_tool_gobuster._wildcard_length("Error: connection refused") is None


def test_gobuster_retries_a_catch_all_site_with_that_length_excluded():
    m = make(sfp_tool_gobuster, soft_404_detection=False)
    m._runs = 0
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        if "--exclude-length" in cmd:
            with open(cmd[-1], "w") as f:
                f.write("admin                (Status: 301) [Size: 0] [--> https://h/admin/]\n")
            return MagicMock(returncode=0, stdout="", stderr="")
        return MagicMock(returncode=1, stdout="", stderr=REFUSAL)

    with patch("modules.sfp_tool_gobuster.subprocess.run", side_effect=run), \
            patch("modules.sfp_tool_gobuster.os.path.isfile", return_value=True):
        m.handleEvent(ev("LINKED_URL_INTERNAL", "https://h/"))
    assert len(calls) == 2
    assert calls[1][calls[1].index("--exclude-length") + 1] == "1576"
    assert m.notifyListeners.called


def test_gobuster_timeout_message_names_the_site():
    m = make(sfp_tool_gobuster)
    m.error = MagicMock()
    with patch("modules.sfp_tool_gobuster.subprocess.run", side_effect=subprocess.TimeoutExpired(["g"], 1)):
        m.execute_command(["gobuster", "dir", "-u", "https://h/x/"])
    assert "https://h/x/" in m.error.call_args.args[0]


# ---------------------------------------------------------------- commoncrawl, trufflehog, subdomain takeover

def test_commoncrawl_reads_index_ids_from_collinfo():
    m = make(sfp_commoncrawl, indexes=2)
    m.fetch_url = MagicMock(return_value={"code": "200", "content": json.dumps(
        [{"id": "CC-MAIN-2025-47"}, {"id": "CC-MAIN-2025-51"}, {"id": "CC-MAIN-2025-43"}])})
    assert m.getLatestIndexes() == ["CC-MAIN-2025-51", "CC-MAIN-2025-47"]


def test_commoncrawl_404_is_no_captures_not_an_outage():
    m = make(sfp_commoncrawl)
    m.indexBase = ["CC-MAIN-2025-51", "CC-MAIN-2025-47"]
    m.error = MagicMock()
    m.fetch_url = MagicMock(side_effect=[{"code": "404", "content": "No Captures"}, {"code": "200", "content": "{}"}])
    assert m.search("example.com") == ["{}"]
    assert not m.error.called and not m.errorState


def test_commoncrawl_says_when_no_index_answered():
    m = make(sfp_commoncrawl)
    m.indexBase = ["CC-MAIN-2025-51"]
    m.error, m.info = MagicMock(), MagicMock()
    m.fetch_url = MagicMock(return_value={"code": "504", "content": ""})
    assert m.search("example.com") is None and m.error.called


def test_trufflehog_finds_the_shipped_binary_when_no_path_is_set(tmp_path):
    m = make(sfp_tool_trufflehog, trufflehog_path="")
    m.error = MagicMock()
    with patch("modules.sfp_tool_trufflehog.shutil.which", return_value=None), \
            patch("modules.sfp_tool_trufflehog.os.path.isfile", return_value=False) as isfile:
        m.handleEvent(ev("PUBLIC_CODE_REPO", "https://github.com/x/y"))
    isfile.assert_called_with("/tools/bin/trufflehog")


def test_subdomain_takeover_never_takes_a_404_page_for_the_list():
    assert sfp_subdomain_takeover._parse_fingerprints("404: Not Found") is None
    assert sfp_subdomain_takeover._parse_fingerprints("[]") is None
    good = json.dumps([{"service": "s3", "cname": ["s3.amazonaws.com"], "fingerprint": ["NoSuchBucket"]}])
    assert sfp_subdomain_takeover._parse_fingerprints(good)[0]["service"] == "s3"


# ---------------------------------------------------------------- database pool, correlation probe

class FakeConn:
    def __init__(self, dead=False, closed=0):
        self.dead, self.closed = dead, closed

    def cursor(self):
        conn = self
        cur = MagicMock()
        cur.__enter__ = lambda s: s
        cur.__exit__ = lambda s, *a: False

        def execute(sql):
            if conn.dead:
                raise psycopg2.OperationalError("server closed the connection unexpectedly")
        cur.execute = execute
        return cur

    def rollback(self):
        pass


def test_pool_checkout_replaces_dead_connections():
    live = FakeConn()
    pool = MagicMock(maxconn=5)
    pool.getconn.side_effect = [FakeConn(dead=True), FakeConn(closed=1), live]
    with patch.object(DbCore, "_pool", pool, create=True):
        assert DbCore._checkout() is live
    assert [c.kwargs.get("close") for c in pool.putconn.call_args_list] == [True, True]


def test_pool_checkout_gives_up_when_postgres_is_down():
    pool = MagicMock(maxconn=2)
    pool.getconn.side_effect = lambda: FakeConn(dead=True)
    with patch.object(DbCore, "_pool", pool, create=True), pytest.raises(OSError):
        DbCore._checkout()


def test_correlation_probe_does_not_query_a_missing_column_on_postgres():
    from spiderfoot.correlation import rule_executor
    src = open(rule_executor.__file__).read()
    assert "information_schema.columns" in src
    assert "SELECT scan_id, type, data FROM tbl_scan_results" not in src


# ---------------------------------------------------------------- DNS filter providers

def test_providers_with_dns_over_tls_are_asked_over_it():
    import dns.nameserver
    from spiderfoot.sflib.provider_dns import provider_resolver
    res = provider_resolver([("9.9.9.9", "dns.quad9.net"), ("192.0.2.1", None)])
    dot, plain = res.nameservers
    assert isinstance(dot, dns.nameserver.DoTNameserver) and (dot.address, dot.port) == ("9.9.9.9", 853)
    assert dot.hostname == "dns.quad9.net"
    assert str(plain.address if hasattr(plain, "address") else plain) == "192.0.2.1"
    assert res.search == []  # no search domain is ever appended


@pytest.mark.parametrize("name", ["sfp_quad9", "sfp_adguard_dns", "sfp_cleanbrowsing", "sfp_opendns", "sfp_cloudflaredns"])
def test_tls_capable_providers_never_use_plain_dns(name):
    import re
    src = open(f"modules/{name}.py").read()
    pairs = re.findall(r'\("([0-9.]+)", (None|"[^"]+")\)', src)
    assert pairs and all(tls != "None" for _, tls in pairs)


@pytest.mark.parametrize("name", ["sfp_comodo", "sfp_yandexdns", "sfp_opennic", "sfp_dns_for_family"])
def test_plain_only_providers_say_not_checked_when_plain_dns_is_redirected(name):
    import importlib
    cls = getattr(importlib.import_module(f"modules.{name}"), name)
    m = make(cls)
    m.info = MagicMock()
    with patch(f"modules.{name}.plain_dns_intercepted", return_value=True), \
            patch(f"modules.{name}.provider_resolver") as resolver:
        m.handleEvent(ev("INTERNET_NAME", "www.example.com"))
    assert not resolver.called and m.errorState
    assert "was not checked" in m.info.call_args.args[0]
    assert not m.notifyListeners.called


def test_the_interception_probe_is_asked_once():
    from spiderfoot.sflib import provider_dns
    provider_dns.reset_probe()
    try:
        with patch("spiderfoot.sflib.provider_dns.dns.query.udp", return_value=MagicMock()) as udp:
            assert provider_dns.plain_dns_intercepted() and provider_dns.plain_dns_intercepted()
        assert udp.call_count == 1
        provider_dns.reset_probe()
        with patch("spiderfoot.sflib.provider_dns.dns.query.udp", side_effect=TimeoutError):
            assert not provider_dns.plain_dns_intercepted()
    finally:
        provider_dns.reset_probe()


# ---------------------------------------------------------------- DNSDumpster (API)

def dumpster(code, content="", api_key="placeholder"):
    from modules.sfp_dnsdumpster import sfp_dnsdumpster
    m = make(sfp_dnsdumpster, api_key=api_key)
    m.error = MagicMock()
    m._last_call = -10.0
    m.fetch_url = MagicMock(return_value={"code": code, "content": content})
    return m


def test_dnsdumpster_reads_hosts_from_the_api_with_the_key_in_a_header():
    body = json.dumps({"a": [{"host": "www.example.com", "ips": [{"ip": "203.0.113.5"}]}],
                       "ns": [{"host": "ns1.example.com.", "ips": []}], "mx": [], "cname": [], "txt": ["v=spf1"]})
    m = dumpster("200", body)
    assert m.query("example.com") == ["ns1.example.com", "www.example.com"]
    url, kw = m.fetch_url.call_args.args[0], m.fetch_url.call_args.kwargs
    assert url == "https://api.dnsdumpster.com/domain/example.com" and kw["headers"] == {"X-API-Key": "placeholder"}


# rc.65: a 429 means the free key's 50 a day are used up, so the module stops for the rest of the scan
@pytest.mark.parametrize("code,stops", [("401", True), ("429", True), ("500", False)])
def test_dnsdumpster_says_what_was_not_checked(code, stops):
    m = dumpster(code)
    assert m.query("example.com") == []
    assert m.error.called and m.errorState is stops


def test_dnsdumpster_without_a_key_asks_nothing():
    m = dumpster("200", api_key="")
    m.handleEvent(ev("DOMAIN_NAME", "example.com"))
    assert not m.fetch_url.called and m.errorState
    assert "did not set an API key" in m.error.call_args.args[0]



# ---------------------------------------------------------------- rc.64: a starved first nmap run gets one more

def test_nmap_runs_an_address_again_when_the_first_run_found_too_little():
    # rc.63 testfire: the run at scan start found port 53 only; the later IP event must run again and find the rest
    m = nmap_module({"demo.example.com": ["203.0.113.7"]})
    run = NmapRun({"demo.example.com": "203.0.113.7", "203.0.113.7": "203.0.113.7", "www.demo.example.com": "203.0.113.7"},
                  ports=[(53,), (53, 80, 443, 8080)])
    m.sf.resolveHost.side_effect = lambda n: ["203.0.113.7"]
    with patch("modules.sfp_nmap.subprocess.run", side_effect=run), patch.object(m, "_check_nmap", return_value=True):
        m.handleEvent(ev("INTERNET_NAME", "demo.example.com"))
        m.handleEvent(ev("IP_ADDRESS", "203.0.113.7"))
        m.handleEvent(ev("INTERNET_NAME", "www.demo.example.com"))  # two runs made: no third
    assert run.targets == ["demo.example.com", "203.0.113.7"]
    ports = [c.args[0].data for c in m.notifyListeners.call_args_list if c.args[0].eventType == "TCP_PORT_OPEN"]
    assert sorted(ports) == sorted(f"203.0.113.7:{p}/tcp (https)" for p in (53, 80, 443, 8080))  # 53 reported once


def test_nmap_a_run_that_found_enough_ports_is_not_repeated():
    m = nmap_module({})
    run = NmapRun({"203.0.113.8": "203.0.113.8", "a.example.com": "203.0.113.8"}, ports=(22, 443))
    m.sf.resolveHost.side_effect = lambda n: ["203.0.113.8"]
    with patch("modules.sfp_nmap.subprocess.run", side_effect=run), patch.object(m, "_check_nmap", return_value=True):
        m.handleEvent(ev("IP_ADDRESS", "203.0.113.8"))
        m.handleEvent(ev("INTERNET_NAME", "a.example.com"))
    assert run.targets == ["203.0.113.8"]
