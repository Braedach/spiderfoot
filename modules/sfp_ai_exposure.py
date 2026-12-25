"""SpiderFoot module: find exposed AI and LLM services in what a scan already holds, and name the flaws attackers use.

Self-hosted AI tools are often put on the internet with no login: Ollama, OpenAI-compatible model servers (vLLM,
LM Studio, LocalAI, llama.cpp), Open WebUI, ComfyUI, Langflow, Flowise, LiteLLM, Ray, MLflow, n8n and MCP servers.
Anyone who reaches one can use its models at the owner's cost, read its prompts and keys, and with several of them
run code on the server.

This module contacts none of them. It reads what Shodan, Censys and Netlas saw on the target's addresses (their full
host records, so the port and the HTTP title of each service are known), plus the products, banners, headers and web
technologies other modules report (the AI Endpoint Probe among them), and recognises these services by their names,
page titles and API answers. Ollama's port, 11434, is reported on its own as a possible Ollama server. For each
service it reports one finding: what it is and where, why it matters, and the flaws CISA's Known Exploited
Vulnerabilities (KEV) catalogue records for that product, newest first (Langflow, LiteLLM, Ray, MLflow and n8n are
there).

A version, when one is seen, is reported as software ("Langflow 1.2.0") so that CVEs by Software Version can match it
against NVD.

Event flow:
  IN:  RAW_RIR_DATA (from sfp_shodan, sfp_censys, sfp_netlas), SOFTWARE_USED, TCP_PORT_OPEN_BANNER, WEBSERVER_BANNER,
       WEBSERVER_TECHNOLOGY, WEBSERVER_HTTPHEADERS, TCP_PORT_OPEN
  OUT: VULNERABILITY_GENERAL, SOFTWARE_USED, RAW_RIR_DATA
"""

from __future__ import annotations

import ast
import json
import re
import threading
import time
import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA's own copy of the same catalogue on GitHub, used when cisa.gov does not answer
KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

# Modules whose RAW_RIR_DATA is a host record with one entry per service (port)
HOST_RECORD_MODULES = ("sfp_shodan", "sfp_censys", "sfp_netlas")
# Event types whose text names a product
TEXT_EVENTS = ("SOFTWARE_USED", "TCP_PORT_OPEN_BANNER", "WEBSERVER_BANNER", "WEBSERVER_TECHNOLOGY",
               "WEBSERVER_HTTPHEADERS")
MAX_RECORD = 2_000_000          # bytes of a host record that are read
MAX_SERVICE_TEXT = 60_000       # bytes of one service that are searched

_I = re.IGNORECASE
_V = r"[\s/_:=\"'-]*v?(\d+\.\d+(?:\.\d+){0,2}(?:[a-z]\d*)?)"

_OPENAI_RISK = ("An OpenAI-compatible model API without a key lets anyone run its models on the owner's hardware "
                "or account, and read what the models were set up with.")

# One entry per product.
#   names:   the product in banners, technologies, page titles and API answers
#   version: the version next to the name
#   kev:     (vendors or None for any, product pattern) for the KEV catalogue; None when KEV lists nothing for it
#   risk:    why an exposed one matters
FAMILIES = {
    "ollama": {
        "label": "Ollama",
        "names": re.compile(r"\bollama\b", _I),
        "kev": (None, re.compile(r"\bollama\b", _I)),
        "risk": "Ollama has no login of its own: anyone who reaches it can list, run, download and delete models "
                "and use the server's GPU.",
    },
    "open_webui": {
        "label": "Open WebUI",
        "names": re.compile(r"\bopen[ _-]?webui\b", _I),
        "kev": (None, re.compile(r"\bopen ?webui\b", _I)),
        "risk": "Open WebUI is the chat front end to the owner's models, with their chats, documents and keys: check "
                "that sign-up is closed and that it asks for a login.",
    },
    "comfyui": {
        "label": "ComfyUI",
        "names": re.compile(r"\bcomfy[ _-]?ui\b", _I),
        "kev": (None, re.compile(r"\bcomfy ?ui\b", _I)),
        "risk": "ComfyUI has no login: anyone can queue jobs on its GPU, and its custom nodes can run code on the "
                "server.",
    },
    "langflow": {
        "label": "Langflow",
        "names": re.compile(r"\blangflow\b", _I),
        "kev": (None, re.compile(r"\blangflow\b", _I)),
        "risk": "Langflow runs Python code from its flows, and several of its flaws let anyone run code on the server "
                "without logging in.",
    },
    "flowise": {
        "label": "Flowise",
        "names": re.compile(r"\bflowise(?:ai)?\b", _I),
        "kev": (None, re.compile(r"\bflowise\b", _I)),
        "risk": "Flowise holds the API keys of the models and tools its flows use, and older versions had no login.",
    },
    "litellm": {
        "label": "LiteLLM",
        "names": re.compile(r"\blitellm\b", _I),
        "kev": (None, re.compile(r"\blitellm\b", _I)),
        "risk": "LiteLLM holds the API keys of every model provider behind it.",
    },
    "vllm": {
        "label": "vLLM",
        "names": re.compile(r"\bvllm\b", _I),
        "kev": (None, re.compile(r"\bvllm\b", _I)),
        "risk": _OPENAI_RISK,
    },
    "lm_studio": {
        "label": "LM Studio",
        "names": re.compile(r"\blm[ _-]?studio\b", _I),
        "kev": None,
        "risk": _OPENAI_RISK,
    },
    "localai": {
        "label": "LocalAI",
        "names": re.compile(r"\blocalai\b", _I),
        "kev": (None, re.compile(r"\blocalai\b", _I)),
        "risk": _OPENAI_RISK,
    },
    "llama_cpp": {
        "label": "llama.cpp server",
        "names": re.compile(r"\bllama\.cpp\b|\bllama[ _-]server\b|\bllamacpp\b", _I),
        "kev": (None, re.compile(r"\bllama\.cpp\b", _I)),
        "risk": _OPENAI_RISK,
    },
    "openai_compat": {
        "label": "OpenAI-compatible model API",
        "names": re.compile(r"\bopenai[ _-]compatible\b", _I),
        "kev": None,
        "risk": _OPENAI_RISK,
    },
    "ray": {
        "label": "Ray (dashboard and jobs API)",
        "names": re.compile(r"\bray[ _-]dashboard\b|\bray_version\b|\bray[ _-]cluster\b", _I),
        "kev": (("ray-project", "anyscale"), re.compile(r"^\s*ray\b", _I)),
        "risk": "Ray's dashboard and jobs API have no login: anyone who reaches them can run code on the cluster.",
    },
    "mlflow": {
        "label": "MLflow",
        "names": re.compile(r"\bmlflow\b", _I),
        "kev": (None, re.compile(r"\bmlflow\b", _I)),
        "risk": "MLflow's tracking server has no login by default and holds the owner's models, experiments and "
                "data.",
    },
    "n8n": {
        "label": "n8n",
        "names": re.compile(r"\bn8n\b", _I),
        "kev": (("n8n",), re.compile(r"\bn8n\b", _I)),
        "risk": "n8n's workflows and AI agents hold the credentials of every service they connect to.",
    },
    "mcp": {
        "label": "MCP server",
        "names": re.compile(r"\bmodel[ _-]context[ _-]protocol\b|\bmcp[ _-]server\b", _I),
        "kev": None,
        "risk": "An MCP server offers tools to whoever connects; without authentication anyone can call them, with the "
                "server's access.",
    },
}

for _fam in FAMILIES.values():
    _fam["version"] = re.compile(r"(?:" + _fam["names"].pattern + r")" + _V, _I)

# Ports only one product uses by default: open on the internet, they are probably that product
DEFAULT_PORTS = {11434: "ollama"}

_HOST_TYPES = ("TCP_PORT_OPEN", "LINKED_URL_INTERNAL", "INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS", "DOMAIN_NAME")


def fingerprint(text: str) -> list[tuple[str, str]]:
    """(family, what matched) for each product this text names. The OpenAI-compatible label only when no product is."""
    text = text or ""
    found = [(family, m.group(0)) for family, fp in FAMILIES.items() if (m := fp["names"].search(text))]
    named = [f for f in found if f[0] != "openai_compat"]
    return named or found


def find_version(family: str, text: str) -> str | None:
    m = FAMILIES[family]["version"].search(text or "")
    return m.group(1) if m else None


def product_versions(obj, depth: int = 0):
    """(product, version) for each nested record that has both, as Shodan and Censys give them."""
    if depth > 8:
        return
    if isinstance(obj, dict):
        product, version = obj.get("product"), obj.get("version")
        if isinstance(product, str) and isinstance(version, (str, int, float)) and str(version).strip():
            yield product, str(version).strip()
        for v in obj.values():
            yield from product_versions(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            yield from product_versions(v, depth + 1)


def parse_record(data: str):
    """A host record: JSON (Censys, Netlas) or the printed Python dict sfp_shodan reports."""
    data = (data or "")[:MAX_RECORD]
    try:
        return json.loads(data)
    except ValueError:
        pass
    try:
        return ast.literal_eval(data)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return None


def services(record, depth: int = 0):
    """Each nested record with a port: one service. (port, host or None, the record)."""
    if depth > 8:
        return
    if isinstance(record, dict):
        port = record.get("port")
        if isinstance(port, int) or (isinstance(port, str) and port.isdigit()):
            host = record.get("ip_str") or record.get("ip")
            yield int(port), (str(host).lower() if host else None), record
            return
        for v in record.values():
            yield from services(v, depth + 1)
    elif isinstance(record, list):
        for v in record:
            yield from services(v, depth + 1)


# Keys of a service record that are not searched: page bodies (a company site may write about these products), host
# names (n8n.example.com is a name, not a product) and certificates
_SKIP_KEYS = {"html", "body", "html_tags", "favicon", "robots", "sitemap", "securitytxt", "screenshot", "ssl", "tls",
              "cert", "certificate", "certificates", "hostnames", "domains", "names", "dns", "reverse_dns", "ptr",
              "location", "org", "isp", "asn", "_shodan", "opts", "links", "redirects"}
SHORT_BODY = 512   # a body this short is an API answer ("Ollama is running"), not a page about anything


def service_text(obj, depth: int = 0) -> str:
    """The searchable text of one service: names, titles, banners, headers and products, not bodies or host names."""
    if depth > 8:
        return ""
    if isinstance(obj, dict):
        parts = []
        for k, v in obj.items():
            key = str(k).lower()
            if key in ("html", "body") and isinstance(v, str) and len(v) <= SHORT_BODY:
                parts.append(v)
            elif key not in _SKIP_KEYS:
                parts.append(service_text(v, depth + 1))
        return " ".join(p for p in parts if p)
    if isinstance(obj, list):
        return " ".join(t for t in (service_text(v, depth + 1) for v in obj) if t)
    return str(obj) if isinstance(obj, (str, int, float)) else ""


def kev_for(family: str, catalogue: list) -> list[dict]:
    """The KEV entries for a product, newest first."""
    rule = FAMILIES[family]["kev"]
    if not rule:
        return []
    vendors, product_re = rule
    out = []
    for v in catalogue or []:
        if vendors and str(v.get("vendorProject", "")).strip().lower() not in vendors:
            continue
        if product_re.search(str(v.get("product", ""))):
            out.append(v)
    return sorted(out, key=lambda v: str(v.get("dateAdded", "")), reverse=True)


def split_host_port(data: str) -> tuple[str, int | None]:
    data = (data or "").strip()
    if data.startswith("["):
        host, _, rest = data[1:].partition("]")
        port = rest.lstrip(":")
    elif data.count(":") == 1:
        host, _, port = data.partition(":")
    else:
        host, port = data, ""
    return host.lower(), (int(port) if port.isdigit() else None)


def where(event) -> tuple[str | None, int | None]:
    """(host, port) the event was found on: its own data or that of the nearest event before it."""
    seen = 0
    port = None
    while event is not None and seen < 12:
        seen += 1
        etype, data = getattr(event, "eventType", ""), str(getattr(event, "data", "") or "")
        if etype == "WEBSERVER_TECHNOLOGY":
            m = re.search(r"\((https?://[^)\s]+)\)", data)
            if m:
                parts = urllib.parse.urlsplit(m.group(1))
                if parts.hostname:
                    return parts.hostname.lower(), parts.port or (443 if parts.scheme == "https" else 80)
        if etype == "LINKED_URL_INTERNAL":
            try:
                parts = urllib.parse.urlsplit(data)
                if parts.hostname:
                    return parts.hostname.lower(), port or parts.port
            except ValueError:
                pass
        elif etype == "TCP_PORT_OPEN":
            host, p = split_host_port(data)
            if host:
                return host, port or p
        elif etype in _HOST_TYPES and data:
            return data.strip().lower(), port
        event = getattr(event, "sourceEvent", None)
    return None, port


class sfp_ai_exposure(SpiderFootAsyncPlugin):
    """Exposed AI and LLM services (Ollama, model APIs, Open WebUI, Langflow, MCP...) in the scan's results, with CISA's
    exploited flaws for each."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('CISA Known Exploited Vulnerabilities', 'https://www.cisa.gov/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "AI and LLM Exposure",
        'summary': "Recognise exposed AI services (Ollama, vLLM, LM Studio, LocalAI, llama.cpp, Open WebUI, ComfyUI, "
                   "Langflow, Flowise, LiteLLM, Ray, MLflow, n8n, MCP servers) in what Shodan, Censys, Netlas and "
                   "other modules found, and list the flaws CISA records as exploited for each. Contacts no target.",
        'dataSource': {
            'website': "https://www.cisa.gov/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [KEV_PAGE, "https://github.com/cisagov/kev-data"],
            'description': "CISA's Known Exploited Vulnerabilities catalogue: the flaws CISA has evidence attackers "
                           "use, with the date each was added and whether ransomware groups use it.",
        },
    }

    opts = {
        'kev_url': KEV_URL,
        'kev_mirror_url': KEV_MIRROR_URL,
        'kev_cache_hours': 24,
        'max_kev_listed': 15,
        'report_default_ports': True,
    }

    optdescs = {
        'kev_url': "Where to download CISA's Known Exploited Vulnerabilities catalogue (JSON).",
        'kev_mirror_url': "CISA's copy of the catalogue on GitHub, used when the first address does not answer. "
                          "Empty = no second try.",
        'kev_cache_hours': "Keep the catalogue this many hours and reuse it for every scan (0 = download it each scan).",
        'max_kev_listed': "Most exploited flaws listed in each finding (newest first). The finding gives the total.",
        'report_default_ports': "Report an open port 11434 (Ollama's default) as a possible Ollama server even when "
                                "nothing confirms it.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._lock = threading.Lock()
        self._kev = None          # the catalogue's entries once loaded; [] when it could not be had
        self._kev_version = ""

    def watchedEvents(self) -> list:
        return ["RAW_RIR_DATA", "TCP_PORT_OPEN"] + list(TEXT_EVENTS)

    def producedEvents(self) -> list:
        return ["VULNERABILITY_GENERAL", "SOFTWARE_USED", "RAW_RIR_DATA"]

    # -- the catalogue --------------------------------------------------------------------------------------------

    def _download(self, url: str) -> dict | None:
        res = self.fetch_url(url, timeout=max(int(self.opts.get("_fetchtimeout", 30) or 30), 60),
                             useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
        if str(res.get("code") or "") != "200" or not res.get("content"):
            return None
        try:
            body = json.loads(res["content"]) if isinstance(res["content"], str) else res["content"]
        except ValueError:
            return None
        return body if isinstance(body, dict) and isinstance(body.get("vulnerabilities"), list) else None

    def catalogue(self) -> list:
        """The KEV entries: from the local copy while it is fresh, else downloaded (once per scan)."""
        with self._lock:
            if self._kev is not None:
                return self._kev
            label = "sf_ai_exposure_kev"
            hours = float(self.opts.get("kev_cache_hours", 24) or 0)
            body = None
            if hours:
                try:
                    saved = json.loads(self.sf.cacheGet(label, 0) or "null")
                except (ValueError, TypeError):
                    saved = None
                if isinstance(saved, dict) and time.time() - float(saved.get("fetched", 0)) < hours * 3600:
                    body = saved.get("body")
            if body is None:
                for url in (self.opts.get("kev_url"), self.opts.get("kev_mirror_url")):
                    if url:
                        body = self._download(url)
                        if body:
                            break
                if body and hours:
                    try:
                        self.sf.cachePut(label, json.dumps({"fetched": time.time(), "body": body}))
                    except (OSError, TypeError, ValueError):
                        pass
            if not body:
                self.error("Could not download CISA's Known Exploited Vulnerabilities catalogue from cisa.gov or its "
                           "GitHub copy; AI services are still reported, without the list of exploited flaws.")
                self._kev = []
            else:
                self._kev = body["vulnerabilities"]
                self._kev_version = str(body.get("catalogVersion") or "")
            return self._kev

    # -- events ---------------------------------------------------------------------------------------------------

    def handleEvent(self, event: SpiderFootEvent) -> None:
        if self.errorState:
            return
        name = getattr(self, '__name__', self.__class__.__name__)
        if getattr(event, "module", "") == name:
            return                                   # our own SOFTWARE_USED and RAW_RIR_DATA
        etype = event.eventType

        if etype == "RAW_RIR_DATA":
            if getattr(event, "module", "") in HOST_RECORD_MODULES:
                self._host_record(event, name)
            return

        host, port = where(event)
        host = host or "unknown host"
        if etype == "TCP_PORT_OPEN":
            family = DEFAULT_PORTS.get(port) if port else None
            if family and self.opts.get("report_default_ports", True):
                self._report(event, name, host, port, family, f"port {port} open", None, confirmed=False)
            return

        for family, evidence in fingerprint(event.data):
            self._report(event, name, host, port, family, evidence, find_version(family, event.data), confirmed=True)

    def _host_record(self, event, name):
        record = parse_record(str(event.data or ""))
        if record is None:
            return
        parent_host, _ = where(getattr(event, "sourceEvent", None))
        for port, host, svc in services(record):
            text = service_text(svc)[:MAX_SERVICE_TEXT]
            for family, evidence in fingerprint(text):
                version = None
                for product, ver in product_versions(svc):
                    if FAMILIES[family]["names"].search(product):
                        version = ver
                        break
                version = version or find_version(family, text)
                self._report(event, name, host or parent_host or "unknown host", port, family, evidence, version,
                             confirmed=True)

    def _report(self, event, name, host, port, family, evidence, version, confirmed):
        fam = FAMILIES[family]
        place = f"{host}:{port}" if port else host
        key = f"{'svc' if confirmed else 'port'}:{place}:{family}"
        with self._lock:
            if not confirmed and f"svc:{place}:{family}" in self.results:
                return                               # already confirmed there
            first = key not in self.results
            self.results[key] = True
            new_version = bool(version) and f"ver:{host}:{family}:{version}" not in self.results
            if new_version:
                self.results[f"ver:{host}:{family}:{version}"] = True

        if new_version and event.eventType != "SOFTWARE_USED":
            # For CVEs by Software Version, which matches the version against NVD
            self.notifyListeners(SpiderFootEvent("SOFTWARE_USED", f"{fam['label'].split(' (')[0]} {version}", name,
                                                 event))
        if not first:
            return

        kev = kev_for(family, self.catalogue()) if fam["kev"] else []
        ransom = sum(1 for v in kev if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known")
        if confirmed:
            lines = [f"{fam['label']} exposed at {place} (recognised by '{evidence[:80]}' in {event.eventType}"
                     f"{' from ' + event.module if event.eventType == 'RAW_RIR_DATA' else ''})."]
        else:
            lines = [f"Possible {fam['label']} at {place}: {evidence}, its default port. Not confirmed: the AI "
                     "Endpoint Probe (invasive) checks it."]
        # Before the rest: long texts are cut in lists and in the AI report
        lines.append(f"Version: {version} (CVEs by Software Version matches it against NVD)." if version
                     else "Version unknown: whether a known flaw applies is not confirmed.")
        lines.append(fam["risk"])
        if kev:
            lines.append(f"CISA lists {len(kev)} flaws in {fam['label'].split(' (')[0]} as exploited by attackers"
                         f"{f', {ransom} of them used by ransomware groups' if ransom else ''}. This is a list for the "
                         "product, whatever its version: check yours against it. Newest first:")
            limit = max(int(self.opts.get("max_kev_listed", 15) or 0), 0)
            for v in kev[:limit]:
                flag = ", ransomware" if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known" else ""
                lines.append(f" - {v.get('cveID')} (added {v.get('dateAdded')}{flag}): {v.get('vulnerabilityName', '')}")
            if len(kev) > limit:
                lines.append(f" - and {len(kev) - limit} older ones")
            lines.append("If your version is affected, update to the fixed release and look for signs of compromise.")
            lines.append(f"<SFURL>{KEV_PAGE}</SFURL>")
        elif fam["kev"] and self._kev == []:
            lines.append("The list of exploited flaws could not be downloaded for this scan.")
        lines.append("Put it behind a login or a VPN, or bind it to localhost, unless it is meant to be public.")
        self.notifyListeners(SpiderFootEvent("VULNERABILITY_GENERAL", "\n".join(lines), name, event))
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps({
            "ai_service": fam["label"], "host": host, "port": port, "confirmed": confirmed,
            "evidence": evidence[:200], "version": version, "kev_catalogue": self._kev_version,
            "flaws_confirmed": False,
            "kev": [v.get("cveID") for v in kev]}), name, event))

# End of sfp_ai_exposure class
