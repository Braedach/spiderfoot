"""AI and LLM Exposure (passive) and AI Endpoint Probe (invasive), with the KEV catalogue and the target mocked."""
from __future__ import annotations

import json
from unittest.mock import MagicMock

from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import read_declared_types
from spiderfoot.scan.scan_profile import get_profile_manager

from modules.sfp_ai_exposure import fingerprint, find_version, kev_for, parse_record, service_text, services, where
from modules.sfp_ai_endpoint_probe import identify_root, read_mcp, read_models
from test.unit.test_api_upgrades import _module

KEV = {"catalogVersion": "2026.12.17", "vulnerabilities": [
    {"cveID": "CVE-2025-3248", "vendorProject": "Langflow", "product": "Langflow", "dateAdded": "2025-05-05",
     "vulnerabilityName": "Langflow Missing Authentication Vulnerability", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-9198", "vendorProject": "IBM", "product": "Langflow", "dateAdded": "2026-08-04",
     "vulnerabilityName": "IBM Langflow Code Injection Vulnerability", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2026-42208", "vendorProject": "BerriAI", "product": "LiteLLM", "dateAdded": "2026-05-08",
     "vulnerabilityName": "BerriAI LiteLLM SQL Injection Vulnerability", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2025-62593", "vendorProject": "Ray-Project", "product": "Ray", "dateAdded": "2026-08-17",
     "vulnerabilityName": "Ray-Project Ray Code Injection Vulnerability", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2020-0001", "vendorProject": "Raytheon", "product": "Ray Something", "dateAdded": "2020-01-01",
     "vulnerabilityName": "Not Ray", "knownRansomwareCampaignUse": "Unknown"},
]}

ROOT = SpiderFootEvent("ROOT", "example.com", "", None)


def ev(kind, data, parent=None, module="sfp_test"):
    return SpiderFootEvent(kind, data, module, parent or ROOT)


def passive(answers=None, **opts):
    return _module("sfp_ai_exposure", answers or [("200", KEV)], kev_cache_hours=0, **opts)


def by_type(m, etype):
    return [e.data for e in m.events if e.eventType == etype]


# -- recognising the services --------------------------------------------------------------------------------------

def test_products_are_recognised_by_name():
    assert fingerprint("Ollama")[0][0] == "ollama"
    assert fingerprint("Open WebUI 0.6.5 (http://203.0.113.5:3000)")[0][0] == "open_webui"
    assert fingerprint("langflow")[0][0] == "langflow"
    assert fingerprint("vLLM (OpenAI-compatible model API) (http://h:8000)") == [("vllm", "vLLM")]
    assert fingerprint("OpenAI-compatible model API (http://h:8000)")[0][0] == "openai_compat"
    assert fingerprint("MCP server (Streamable HTTP) (http://h:8000)")[0][0] == "mcp"
    assert fingerprint("nginx/1.24.0") == [] and fingerprint("Microsoft-IIS/10.0 Rayburn") == []


def test_versions_are_read_next_to_the_name():
    assert find_version("ollama", "Ollama 0.6.2 (http://h:11434)") == "0.6.2"
    assert find_version("langflow", "Langflow v1.2.0") == "1.2.0"
    assert find_version("open_webui", "Open WebUI") is None


def test_kev_entries_are_chosen_per_product_newest_first():
    assert [v["cveID"] for v in kev_for("langflow", KEV["vulnerabilities"])] == ["CVE-2026-9198", "CVE-2025-3248"]
    assert [v["cveID"] for v in kev_for("ray", KEV["vulnerabilities"])] == ["CVE-2025-62593"]     # not Raytheon
    assert kev_for("mcp", KEV["vulnerabilities"]) == []


SHODAN = str({"ip_str": "203.0.113.5", "hostnames": ["ollama-docs.example.com"], "data": [
    {"port": 11434, "ip_str": "203.0.113.5", "product": "Ollama", "version": "0.6.2",
     "data": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", "http": {"html": "Ollama is running", "title": None}},
    {"port": 443, "ip_str": "203.0.113.5", "data": "HTTP/1.1 200 OK\r\nServer: nginx\r\n",
     "http": {"title": "Acme blog", "html": "<html>" + "We love Langflow and n8n. " * 100 + "</html>"}},
]})


def test_a_shodan_record_is_read_service_by_service_skipping_page_bodies_and_names():
    record = parse_record(SHODAN)
    svcs = list(services(record))
    assert [(p, h) for p, h, _ in svcs] == [(11434, "203.0.113.5"), (443, "203.0.113.5")]
    assert "Ollama is running" in service_text(svcs[0][2])
    assert "Langflow" not in service_text(svcs[1][2])


def test_the_passive_module_reports_ollama_from_shodan_with_its_port_and_version():
    m = passive()
    m.handleEvent(ev("RAW_RIR_DATA", SHODAN, ev("IP_ADDRESS", "203.0.113.5"), module="sfp_shodan"))
    [finding] = by_type(m, "VULNERABILITY_GENERAL")
    assert finding.startswith("Ollama exposed at 203.0.113.5:11434") and "from sfp_shodan" in finding
    assert "Version: 0.6.2" in finding
    assert by_type(m, "SOFTWARE_USED") == ["Ollama 0.6.2"]


def test_an_unknown_version_is_said_first_and_the_flaws_are_a_list_to_check():
    record = SHODAN.replace("'product': 'Ollama', 'version': '0.6.2'", "'product': 'Langflow'").replace("Ollama is running", "Langflow")
    m = passive()
    m.handleEvent(ev("RAW_RIR_DATA", record, ev("IP_ADDRESS", "203.0.113.5"), module="sfp_shodan"))
    [finding] = by_type(m, "VULNERABILITY_GENERAL")
    assert finding.splitlines()[1] == "Version unknown: whether a known flaw applies is not confirmed."
    assert "CVE-2026-9198" in finding and "whatever its version" in finding
    raw = json.loads(by_type(m, "RAW_RIR_DATA")[0])
    assert raw["version"] is None and raw["flaws_confirmed"] is False and raw["kev"]


def test_raw_data_from_other_modules_is_not_read():
    m = passive()
    m.handleEvent(ev("RAW_RIR_DATA", SHODAN, ev("IP_ADDRESS", "203.0.113.5"), module="sfp_whois"))
    assert m.events == []


def test_a_censys_record_is_read_too():
    rec = {"ip": "198.51.100.4", "services": [
        {"port": 7860, "transport_protocol": "tcp", "software": [{"vendor": "langflow", "product": "langflow",
                                                                  "version": "1.2.0"}]}]}
    m = passive()
    m.handleEvent(ev("RAW_RIR_DATA", json.dumps(rec), ev("IP_ADDRESS", "198.51.100.4"), module="sfp_censys"))
    finding = by_type(m, "VULNERABILITY_GENERAL")[0]
    assert finding.startswith("Langflow exposed at 198.51.100.4:7860")
    assert "CISA lists 2 flaws in Langflow" in finding and "1 of them used by ransomware groups" in finding
    assert finding.index("CVE-2026-9198") < finding.index("CVE-2025-3248")
    assert by_type(m, "SOFTWARE_USED") == ["Langflow 1.2.0"]
    assert json.loads(by_type(m, "RAW_RIR_DATA")[0])["kev"] == ["CVE-2026-9198", "CVE-2025-3248"]


def test_the_probes_technology_is_turned_into_a_finding_once():
    m = passive()
    port = ev("TCP_PORT_OPEN", "203.0.113.8:4000", ev("IP_ADDRESS", "203.0.113.8"))
    tech = ev("WEBSERVER_TECHNOLOGY", "LiteLLM 1.74.0 (http://203.0.113.8:4000)", port, module="sfp_ai_endpoint_probe")
    m.handleEvent(tech)
    m.handleEvent(tech)
    [finding] = by_type(m, "VULNERABILITY_GENERAL")
    assert finding.startswith("LiteLLM exposed at 203.0.113.8:4000") and "CVE-2026-42208" in finding
    assert by_type(m, "SOFTWARE_USED") == ["LiteLLM 1.74.0"]
    assert len(m.calls) == 1                         # the catalogue is downloaded once a scan


def test_port_11434_alone_is_a_possible_ollama_and_can_be_switched_off():
    m = passive()
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.9:11434", ev("IP_ADDRESS", "203.0.113.9")))
    finding = by_type(m, "VULNERABILITY_GENERAL")[0]
    assert finding.startswith("Possible Ollama at 203.0.113.9:11434") and "Not confirmed" in finding
    m = passive(report_default_ports=False)
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.9:11434"))
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.9:443"))
    assert m.events == []


def test_its_own_events_are_ignored_and_a_failed_download_is_said():
    m = passive()
    m.handleEvent(SpiderFootEvent("SOFTWARE_USED", "Langflow 1.2.0", "sfp_ai_exposure", ROOT))
    assert m.events == []
    m = passive([("503", "")])
    m.error = MagicMock()
    m.handleEvent(ev("SOFTWARE_USED", "Langflow", ev("IP_ADDRESS", "203.0.113.5")))
    assert "could not be downloaded" in by_type(m, "VULNERABILITY_GENERAL")[0]
    m.error.assert_called_once()


def test_where_reads_the_host_and_port():
    port = ev("TCP_PORT_OPEN", "[2001:db8::5]:11434", ev("IPV6_ADDRESS", "2001:db8::5"))
    assert where(ev("SOFTWARE_USED", "Ollama", port)) == ("2001:db8::5", 11434)
    assert where(ev("SOFTWARE_USED", "Ollama", ev("IP_ADDRESS", "203.0.113.5"))) == ("203.0.113.5", None)


# -- the probe ------------------------------------------------------------------------------------------------------

def probe(routes, **opts):
    """The probe with each URL path answered from routes (path -> (code, body[, headers])); anything else is a 404."""
    m = _module("sfp_ai_endpoint_probe", [("404", "")], **opts)
    m.requests = []

    def fetch(url, **kw):
        m.calls.append(url)
        m.requests.append(kw)
        path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
        code, body, *headers = routes.get(path, ("404", "Not Found"))
        return {"code": code, "content": body if isinstance(body, str) else json.dumps(body),
                "headers": headers[0] if headers else {}}
    m.fetch_url = fetch
    return m


def test_root_markers_are_titles_or_exact_answers_not_page_text():
    assert identify_root({"code": "200", "content": "Ollama is running"}) == ("ollama", "Ollama")
    assert identify_root({"code": "200", "content": "<html><title>Open WebUI</title></html>"})[0] == "open_webui"
    assert identify_root({"code": "200", "content": "<title>Acme</title><p>We run Ollama is running Langflow</p>"}) is None
    assert identify_root({"code": "404", "content": "<title>Langflow</title>"}) is None


def test_ollama_is_reported_with_its_version_and_open_model_list():
    m = probe({"/": ("200", "Ollama is running"), "/api/version": ("200", {"version": "0.6.2"}),
               "/api/tags": ("200", {"models": [{"name": "llama3.2:latest"}, {"name": "qwen2.5:7b"}]})})
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.5:11434"))
    assert m.calls == ["http://203.0.113.5:11434/", "http://203.0.113.5:11434/api/version",
                       "http://203.0.113.5:11434/api/tags"]
    assert by_type(m, "WEBSERVER_TECHNOLOGY") == ["Ollama 0.6.2 (http://203.0.113.5:11434)"]
    [vuln] = by_type(m, "VULNERABILITY_GENERAL")
    assert "answers without a login" in vuln and "2 models: llama3.2:latest, qwen2.5:7b" in vuln
    assert all(not kw.get("data") and not kw.get("postData") for kw in m.requests)   # GET only
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.5:11434"))                           # once per port
    assert len(m.calls) == 3


def test_open_webui_with_signup_open_is_a_finding_and_with_login_only_a_technology():
    cfg = {"name": "Open WebUI", "version": "0.6.5", "features": {"auth": True, "enable_signup": True}}
    m = probe({"/": ("200", "<title>Open WebUI</title>"), "/api/config": ("200", cfg)})
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.6:3000"))
    assert by_type(m, "WEBSERVER_TECHNOLOGY") == ["Open WebUI 0.6.5 (http://203.0.113.6:3000)"]
    assert "sign-up is open" in by_type(m, "VULNERABILITY_GENERAL")[0]

    cfg["features"]["enable_signup"] = False
    m = probe({"/": ("200", "<title>Open WebUI</title>"), "/api/config": ("200", cfg)})
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.6:3000"))
    assert by_type(m, "WEBSERVER_TECHNOLOGY") and by_type(m, "VULNERABILITY_GENERAL") == []


def test_langflow_version_feeds_the_passive_module():
    m = probe({"/": ("200", "<title>Langflow</title>"), "/api/v1/version": ("200", {"version": "1.2.0"})})
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.7:7860"))
    assert by_type(m, "WEBSERVER_TECHNOLOGY") == ["Langflow 1.2.0 (http://203.0.113.7:7860)"]


def test_an_openai_compatible_api_without_a_key_is_named_by_its_owner_field():
    models = {"object": "list", "data": [{"id": "meta-llama/Llama-3.1-8B", "object": "model", "owned_by": "vllm"}]}
    m = probe({"/": ("404", {"detail": "Not Found"}), "/v1/models": ("200", models)})
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.8:8000"))
    assert by_type(m, "WEBSERVER_TECHNOLOGY") == ["vLLM (OpenAI-compatible model API) (http://203.0.113.8:8000)"]
    assert "without an API key (1 models: meta-llama/Llama-3.1-8B)" in by_type(m, "VULNERABILITY_GENERAL")[0]
    assert read_models({"code": "401", "content": '{"error": "no key"}'}) is None
    assert read_models({"code": "200", "content": '{"object": "list", "data": []}'}) == ("OpenAI-compatible model API", [])


def test_mcp_is_found_by_its_json_rpc_answer_to_a_plain_get():
    err = {"jsonrpc": "2.0", "error": {"code": -32000, "message": "Not Acceptable: Client must accept text/event-stream"},
           "id": None}
    m = probe({"/mcp": ("406", err)})
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.9:8000"))
    assert m.calls[-1] == "http://203.0.113.9:8000/mcp"
    assert m.requests[-1]["headers"] == {"Accept": "application/json"}
    assert by_type(m, "WEBSERVER_TECHNOLOGY") == ["MCP server (Streamable HTTP) (http://203.0.113.9:8000)"]
    assert by_type(m, "VULNERABILITY_GENERAL")

    assert read_mcp({"code": "401", "content": "", "headers": {
        "WWW-Authenticate": 'Bearer resource_metadata="https://h/.well-known/oauth-protected-resource"'}}) == "auth"
    assert read_mcp({"code": "405", "content": "<html>Method Not Allowed</html>", "headers": {}}) is None


def test_other_ports_and_ordinary_web_servers_are_left_alone():
    m = probe({"/": ("200", "<title>Acme</title>")})
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.10:22"))
    assert m.calls == []
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.10:443"))
    assert m.calls == ["https://203.0.113.10:443/", "https://203.0.113.10:443/v1/models", "https://203.0.113.10:443/mcp"]
    assert m.events == []


# -- classification and profiles ----------------------------------------------------------------------------------

def test_the_passive_module_is_passive_and_the_probe_is_invasive():
    types = read_declared_types()
    assert types["sfp_ai_exposure"].kind == "Passive"
    assert types["sfp_ai_endpoint_probe"].kind == "Invasive"


def _resolved():
    from spiderfoot import SpiderFootHelpers
    catalog = SpiderFootHelpers.loadModulesAsDict("modules", ["sfp_template.py"])
    all_modules = {n: {"meta": catalog[n].get("meta", {})} for n in catalog}
    pm = get_profile_manager()
    return {name: set(pm.get(name).resolve_modules(all_modules)) for name in pm.list_names()}


def test_the_probe_stays_out_of_the_passive_and_quick_profiles_and_the_passive_module_joins_them():
    resolved = _resolved()
    for name in ("passive-only", "quick-recon", "ip-address"):
        assert "sfp_ai_endpoint_probe" not in resolved[name], name
    for name in ("vuln-assessment", "full-footprint"):
        assert "sfp_ai_endpoint_probe" in resolved[name], name
    for name in ("passive-only", "vuln-assessment", "full-footprint", "ip-address"):
        assert "sfp_ai_exposure" in resolved[name], name
