"""SpiderFoot module: ACTIVE, read-only check of open ports for AI and LLM services that answer without a login.

For a target you are authorised to test. Each open port on the list (by default the ports these tools use out of the
box) is asked, with GET requests only, what it is:

    GET /            Ollama ("Ollama is running"), or the page title of Open WebUI, ComfyUI, Langflow, Flowise,
                     LiteLLM, the Ray dashboard, MLflow or n8n
    GET /v1/models   an OpenAI-compatible model API (vLLM, LM Studio, LocalAI, llama.cpp, LiteLLM) that lists its
                     models without a key
    GET /mcp         an MCP server (Streamable HTTP): it answers a plain GET with a JSON-RPC error, or with 401
                     and an OAuth hint when it asks for a login

Once a product is recognised, one or two more GETs read what it shows to anyone: Ollama's model list (/api/tags) and
version, Open WebUI's public settings (whether a login is required and sign-up open), ComfyUI's system stats, the
version of Langflow, Flowise, LiteLLM, Ray, MLflow or n8n, and whether MLflow lists its experiments.

The product is reported as a web technology ("Ollama 0.6.2 (http://203.0.113.5:11434)"), which AI and LLM Exposure
turns into a finding with CISA's list of exploited flaws. A service that hands out its models, settings or data with no
login is reported as a vulnerability here, with what it showed.

The module sends no POST, never runs a model, never logs in and never changes anything. It contacts only the host and
port named in the event (the scope guard holds active modules to the target).

Event flow:
  IN:  TCP_PORT_OPEN
  OUT: WEBSERVER_TECHNOLOGY, VULNERABILITY_GENERAL, RAW_RIR_DATA
"""

from __future__ import annotations

import json
import re
import threading

from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

_I = re.IGNORECASE

# What the root page (GET /) of each product shows. Titles are matched inside <title>, never in the page text, so a
# page that writes about these products is not taken for one.
_TITLE = r"<title[^>]*>[^<]{0,120}?"
ROOT_MARKERS = [
    ("ollama", "Ollama", re.compile(r"^\s*Ollama is running\s*$", _I)),
    ("open_webui", "Open WebUI", re.compile(_TITLE + r"\bOpen WebUI\b", _I)),
    ("comfyui", "ComfyUI", re.compile(_TITLE + r"\bComfyUI\b", _I)),
    ("langflow", "Langflow", re.compile(_TITLE + r"\bLangflow\b", _I)),
    ("flowise", "Flowise", re.compile(_TITLE + r"\bFlowise\b", _I)),
    ("litellm", "LiteLLM", re.compile(_TITLE + r"\bLiteLLM\b", _I)),
    ("ray", "Ray Dashboard", re.compile(_TITLE + r"\bRay Dashboard\b", _I)),
    ("mlflow", "MLflow", re.compile(_TITLE + r"\bMLflow\b", _I)),
    ("n8n", "n8n", re.compile(_TITLE + r"\bn8n\b", _I)),
]

# The read-only GETs that tell what a recognised product shows to anyone
DETAIL_PATHS = {
    "ollama": ["/api/version", "/api/tags"],
    "open_webui": ["/api/config"],
    "comfyui": ["/system_stats"],
    "langflow": ["/api/v1/version"],
    "flowise": ["/api/v1/version"],
    "litellm": ["/openapi.json"],
    "ray": ["/api/version"],
    "mlflow": ["/version", "/api/2.0/mlflow/experiments/search?max_results=5"],
    "n8n": ["/rest/settings"],
}

# owned_by in an OpenAI-compatible model list -> the server that wrote it
OWNED_BY = {"vllm": "vLLM", "llamacpp": "llama.cpp server", "organization_owner": "LM Studio", "library": "Ollama",
            "localai": "LocalAI", "litellm": "LiteLLM"}

MAX_LISTED = 20


def parse_port_event(data: str) -> tuple[str, int] | None:
    """(host, port) from a TCP_PORT_OPEN value such as "203.0.113.5:11434" or "[2001:db8::1]:8080"."""
    data = (data or "").strip()
    if data.startswith("["):
        host, _, rest = data[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = data.rpartition(":")
    if not host or not port.isdigit():
        return None
    return host.lower(), int(port)


def _ok(res) -> bool:
    return bool(res) and str(res.get("code") or "") == "200"


def _json(res):
    if not _ok(res):
        return None
    content = res.get("content")
    if isinstance(content, (dict, list)):
        return content
    try:
        return json.loads(content or "")
    except (ValueError, TypeError):
        return None


def identify_root(res) -> tuple[str, str] | None:
    """(family, label) when the root page is one of the products."""
    if not _ok(res):
        return None
    text = str(res.get("content") or "")[:200000]
    for family, label, marker in ROOT_MARKERS:
        if marker.search(text):
            return family, label
    return None


def read_models(res) -> tuple[str, list[str]] | None:
    """(server label, model ids) when /v1/models answered with an OpenAI-style model list without a key."""
    body = _json(res)
    if not isinstance(body, dict) or body.get("object") != "list" or not isinstance(body.get("data"), list):
        return None
    ids, owners = [], set()
    for m in body["data"]:
        if isinstance(m, dict) and m.get("id"):
            ids.append(str(m["id"]))
            owners.add(str(m.get("owned_by") or "").lower())
    label = next((OWNED_BY[o] for o in owners if o in OWNED_BY), "OpenAI-compatible model API")
    return label, ids


def read_mcp(res) -> str | None:
    """"open" when /mcp answered a plain GET as an MCP server does, "auth" when it asked for an OAuth login."""
    if not res:
        return None
    code = str(res.get("code") or "")
    headers = {str(k).lower(): str(v) for k, v in (res.get("headers") or {}).items()}
    body = str(res.get("content") or "")[:4000]
    if code == "401" and "resource_metadata" in headers.get("www-authenticate", "").lower():
        return "auth"
    if code in ("200", "400", "405", "406") and ('"jsonrpc"' in body or "mcp-session-id" in headers):
        return "open"
    return None


def details(family: str, answers: dict) -> tuple[str | None, list[str], dict]:
    """(version, what anyone can see without a login, raw facts) from the detail answers of a product."""
    version, open_facts, raw = None, [], {}
    if family == "ollama":
        v = _json(answers.get("/api/version"))
        if isinstance(v, dict):
            version = v.get("version")
        tags = _json(answers.get("/api/tags"))
        if isinstance(tags, dict) and isinstance(tags.get("models"), list):
            names = [str(m.get("name") or m.get("model")) for m in tags["models"] if isinstance(m, dict)]
            raw["models"] = names
            open_facts.append(f"its model list, without a login ({len(names)} models"
                              f"{': ' + ', '.join(names[:MAX_LISTED]) if names else ''})")
    elif family == "open_webui":
        cfg = _json(answers.get("/api/config"))
        if isinstance(cfg, dict):
            version = cfg.get("version")
            feats = cfg.get("features") if isinstance(cfg.get("features"), dict) else {}
            raw = {"name": cfg.get("name"), "version": version, "features": feats}
            if feats.get("auth") is False:
                open_facts.append("no login required (authentication is switched off)")
            if feats.get("enable_signup") is True:
                open_facts.append("sign-up is open: anyone can create an account")
    elif family == "comfyui":
        st = _json(answers.get("/system_stats"))
        if isinstance(st, dict):
            system = st.get("system") if isinstance(st.get("system"), dict) else {}
            version = system.get("comfyui_version")
            gpus = [str(d.get("name")) for d in st.get("devices") or [] if isinstance(d, dict) and d.get("name")]
            raw = {"system": system, "devices": gpus}
            open_facts.append("its system stats, without a login" + (f" (GPU: {', '.join(gpus[:4])})" if gpus else ""))
    elif family in ("langflow", "flowise"):
        v = _json(answers.get("/api/v1/version"))
        if isinstance(v, dict):
            version = v.get("version")
            raw = v
    elif family == "litellm":
        spec = _json(answers.get("/openapi.json"))
        if isinstance(spec, dict) and isinstance(spec.get("info"), dict):
            version = spec["info"].get("version")
    elif family == "ray":
        v = _json(answers.get("/api/version"))
        if isinstance(v, dict) and v.get("ray_version"):
            version = v.get("ray_version")
            raw = v
            open_facts.append("its dashboard API, which has no login (the jobs API can run code on the cluster)")
    elif family == "mlflow":
        res = answers.get("/version")
        if _ok(res) and re.fullmatch(r"\s*\d+\.\d+(?:\.\d+)*\S*\s*", str(res.get("content") or "")):
            version = str(res.get("content")).strip()
        exp = _json(answers.get("/api/2.0/mlflow/experiments/search?max_results=5"))
        if isinstance(exp, dict) and "experiments" in exp:
            names = [str(e.get("name")) for e in exp.get("experiments") or [] if isinstance(e, dict)]
            raw["experiments"] = names
            open_facts.append("its experiments, without a login" + (f" ({', '.join(names)})" if names else ""))
    elif family == "n8n":
        s = _json(answers.get("/rest/settings"))
        data = s.get("data") if isinstance(s, dict) and isinstance(s.get("data"), dict) else s
        if isinstance(data, dict):
            version = data.get("versionCli")
    return (str(version).strip() if version else None), open_facts, raw


class sfp_ai_endpoint_probe(SpiderFootAsyncPlugin):
    """ACTIVE, read-only: ask open ports whether they are AI services (Ollama, model APIs, Open WebUI, Langflow, MCP...)
    that answer without a login."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET},
        reach=Reach.ANY,
        invasive=True,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "AI Endpoint Probe",
        'summary': "ACTIVE, for authorised targets: ask open ports, with read-only GET requests, whether they are "
                   "Ollama, an OpenAI-compatible model API, Open WebUI, ComfyUI, Langflow, Flowise, LiteLLM, Ray, "
                   "MLflow, n8n or an MCP server, and report what each shows without a login. Never runs a model "
                   "or logs in.",
    }

    opts = {
        'http_ports': "80,1234,3000,4000,5000,5678,7860,8000,8080,8188,8265,11434",
        'https_ports': "443,8443",
        'check_openai_api': True,
        'check_mcp': True,
        'mcp_path': "/mcp",
        'max_targets': 100,
    }

    optdescs = {
        'http_ports': "Open ports to ask over plain HTTP (comma-separated): Ollama 11434, LM Studio 1234, Open WebUI "
                      "and Flowise 3000, LiteLLM 4000, MLflow 5000, n8n 5678, Langflow 7860, vLLM 8000, ComfyUI 8188, "
                      "Ray 8265. Ports on neither list are ignored.",
        'https_ports': "Open ports to ask over HTTPS.",
        'check_openai_api': "Ask /v1/models when the root page names no product (one more GET per port).",
        'check_mcp': "Ask the MCP path when nothing else matched (one more GET per port).",
        'mcp_path': "Where an MCP server answers (the specification's examples use /mcp).",
        'max_targets': "Most ports asked in one scan (0 = no limit).",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._lock = threading.Lock()
        self._asked = 0

    def watchedEvents(self) -> list:
        return ["TCP_PORT_OPEN"]

    def producedEvents(self) -> list:
        return ["WEBSERVER_TECHNOLOGY", "VULNERABILITY_GENERAL", "RAW_RIR_DATA"]

    def _ports(self, option: str) -> set:
        return {int(p) for p in str(self.opts.get(option, "")).replace(" ", "").split(",") if p.isdigit()}

    def scheme(self, port: int) -> str | None:
        if port in self._ports("https_ports"):
            return "https"
        return "http" if port in self._ports("http_ports") else None

    @staticmethod
    def base_url(scheme: str, host: str, port: int) -> str:
        return f"{scheme}://[{host}]:{port}" if ":" in host else f"{scheme}://{host}:{port}"

    def get(self, url: str, headers: dict | None = None) -> dict | None:
        return self.fetch_url(url, timeout=int(self.opts.get("_fetchtimeout", 10) or 10), verify=False,
                              headers=headers or {"Accept": "application/json, text/html;q=0.9"},
                              useragent=self.opts.get("_useragent", "SpiderFoot"), sizeLimit=4_000_000)

    # -- events ---------------------------------------------------------------------------------------------------

    def handleEvent(self, event: SpiderFootEvent) -> None:
        if self.errorState:
            return
        target = parse_port_event(event.data)
        scheme = self.scheme(target[1]) if target else None
        if not scheme:
            return
        host, port = target
        with self._lock:
            if f"{host}:{port}" in self.results:
                return
            limit = int(self.opts.get("max_targets", 100) or 0)
            if limit and self._asked >= limit:
                self.info(f"AI Endpoint Probe: not asking {host}:{port}: max_targets ({limit}) reached.")
                return
            self.results[f"{host}:{port}"] = True
            self._asked += 1
        self.probe(event, self.base_url(scheme, host, port))

    def probe(self, event, base: str) -> None:
        name = getattr(self, '__name__', self.__class__.__name__)
        hit = identify_root(self.get(base + "/"))
        if hit:
            family, label = hit
            answers = {}
            for path in DETAIL_PATHS.get(family, []):
                if self.checkForStop():
                    return
                answers[path] = self.get(base + path)
            version, open_facts, raw = details(family, answers)
            self._emit(event, name, base, label, version, open_facts, raw)
            return

        if self.opts.get("check_openai_api", True) and not self.checkForStop():
            models = read_models(self.get(base + "/v1/models"))
            if models:
                label, ids = models
                tech = label
                if label not in ("OpenAI-compatible model API", "LM Studio"):
                    tech = f"{label} (OpenAI-compatible model API)"
                facts = [f"its model list, without an API key ({len(ids)} models"
                         f"{': ' + ', '.join(ids[:MAX_LISTED]) if ids else ''}): anyone can run them"]
                self._emit(event, name, base, tech, None, facts, {"models": ids})
                return

        if self.opts.get("check_mcp", True) and not self.checkForStop():
            path = "/" + str(self.opts.get("mcp_path") or "/mcp").lstrip("/")
            state = read_mcp(self.get(base + path, headers={"Accept": "application/json"}))
            if state == "open":
                self._emit(event, name, base, "MCP server (Streamable HTTP)", None,
                           [f"an MCP endpoint at {path} that answered without asking for a login"], {"path": path})
            elif state == "auth":
                self._emit(event, name, base, "MCP server (Streamable HTTP, OAuth login required)", None, [],
                           {"path": path})

    def _emit(self, event, name, base, label, version, open_facts, raw) -> None:
        tech = f"{label} {version}" if version else label
        self.notifyListeners(SpiderFootEvent("WEBSERVER_TECHNOLOGY", f"{tech} ({base})", name, event))
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(
            {"ai_service": label, "url": base, "version": version, "open": open_facts, **(raw or {})}, default=str),
            name, event))
        if open_facts:
            lines = [f"{label} at {base} answers without a login. Anyone who reaches it sees:"]
            lines += [f" - {fact}" for fact in open_facts]
            lines.append("Put it behind a login or a VPN, or bind it to localhost, unless it is meant to be public. "
                         "(Read-only GET requests found this; no model was run and nothing was changed.)")
            self.notifyListeners(SpiderFootEvent("VULNERABILITY_GENERAL", "\n".join(lines), name, event))

# End of sfp_ai_endpoint_probe class
