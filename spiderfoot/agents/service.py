"""
Agents Service Runner
======================
FastAPI service that hosts all SpiderFoot AI agents.

Exposes (mounted at /agents):
  - POST /process              — Submit events for agent processing
  - POST /report               — Generate scan report
  - GET  /status               — Agent status and metrics
  - GET  /metrics              — Prometheus metrics endpoint
  - GET  /health               — Health check

Agents run when they are asked to, through the REST API. The service also listens on the Redis channel ``sf:events``,
but nothing in SpiderFoot publishes there: sending every result of a scan to the AI model would cost thousands of calls.
"""

import asyncio
import contextlib
import json
import logging
import os
import sys
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

from spiderfoot.auth.middleware import install_auth_middleware
from spiderfoot.auth.models import AuthConfig
from spiderfoot.auth.rbac import require_permission
from pydantic import BaseModel, Field

# Add project root to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

logger = logging.getLogger("sf.agents.service")

# ---------------------------------------------------------------------------
# Report persistence (found missing 2026-09-12: this /report endpoint is the
# only path exercised by the frontend's ReportTab, but it never saved
# anything server-side — the generated markdown only ever reached
# localStorage in the browser that requested it. sf-api's own
# api/routers/reports.py already has a working Postgres-backed ReportStore;
# this just reuses it so a report survives a different browser/device too.
# Lazily initialised and best-effort: if SF_POSTGRES_DSN isn't set (e.g. a
# standalone/dev run of sf-agents with no DB wired up), persistence is
# silently skipped and the endpoint behaves exactly as before.
# ---------------------------------------------------------------------------
_report_store: Any = None
_report_store_init_attempted = False


def _get_report_store() -> Any:
    """Lazily initialise the shared ReportStore singleton, if available."""
    global _report_store, _report_store_init_attempted
    if _report_store is not None or _report_store_init_attempted:
        return _report_store
    _report_store_init_attempted = True
    try:
        from spiderfoot.reporting.report_storage import ReportStore, StoreConfig
        _report_store = ReportStore(StoreConfig())
        logger.info(
            "Report persistence enabled (backend=%s)",
            _report_store.config.backend.value,
        )
    except Exception as exc:
        logger.info(
            "Report persistence unavailable, generated reports will only "
            "exist client-side (localStorage) until this is fixed: %s", exc,
        )
        _report_store = None
    return _report_store

# Agent registry and background execution state
_agents: Dict[str, Any] = {}
_event_listener_task: Optional[asyncio.Task] = None
_inflight_tasks: set[asyncio.Task] = set()
_dispatch_semaphore: Optional[asyncio.Semaphore] = None


def _positive_int_env(name: str, default: int) -> int:
    """Read a positive integer from the environment."""
    try:
        return max(1, int(os.environ.get(name, str(default))))
    except (TypeError, ValueError):
        logger.warning("Invalid integer env var %s; using %s", name, default)
        return max(1, default)


def _init_agents() -> None:
    """Initialize all agent instances."""
    from spiderfoot.agents.credential_analyzer import CredentialAnalyzerAgent
    from spiderfoot.agents.finding_validator import FindingValidatorAgent
    from spiderfoot.agents.iac_advisor import IaCAdvisorAgent
    from spiderfoot.agents.report_generator import ReportGeneratorAgent
    from spiderfoot.agents.text_summarizer import TextSummarizerAgent
    from spiderfoot.agents.threat_intel import ThreatIntelAnalyzerAgent

    agent_classes = [
        FindingValidatorAgent,
        CredentialAnalyzerAgent,
        TextSummarizerAgent,
        ReportGeneratorAgent,
        ThreatIntelAnalyzerAgent,
        IaCAdvisorAgent,
    ]

    for cls in agent_classes:
        try:
            agent = cls.create()
            if agent.config.enabled:
                _agents[agent.config.name] = agent
                logger.info(
                    "Agent '%s' initialized (model=%s)",
                    agent.config.name,
                    agent.config.llm_model,
                )
            else:
                logger.info("Agent '%s' disabled via config", agent.config.name)
        except Exception as exc:
            logger.error("Failed to initialize agent %s: %s", cls.__name__, exc)


async def _start_event_listener() -> None:
    """Listen for events on Redis pub/sub and dispatch to agents."""
    redis_url = os.environ.get("SF_REDIS_URL", "redis://redis:6379/0")
    client = None
    pubsub = None

    try:
        import redis.asyncio as aioredis

        client = aioredis.from_url(redis_url)
        pubsub = client.pubsub()
        await pubsub.subscribe("sf:events", "sf:agent_requests")

        logger.info("Event listener started on Redis pub/sub")

        async for message in pubsub.listen():
            if message.get("type") != "message":
                continue

            try:
                event = json.loads(message["data"])
                event_type = event.get("event_type", "")

                for agent in _agents.values():
                    if _matches_event_type(event_type, agent.event_types):
                        await _schedule_agent_event(agent, event, client)

            except Exception as exc:
                logger.warning("Error processing event: %s", exc)

    except asyncio.CancelledError:
        logger.info("Event listener cancelled")
        raise
    except ImportError:
        logger.warning("redis package not available — event listener disabled")
    except Exception as exc:
        logger.error("Event listener error: %s", exc)
    finally:
        if pubsub is not None:
            with contextlib.suppress(Exception):
                await pubsub.unsubscribe("sf:events", "sf:agent_requests")
            close_pubsub = getattr(pubsub, "aclose", None) or getattr(pubsub, "close", None)
            if close_pubsub is not None:
                result = close_pubsub()
                if asyncio.iscoroutine(result):
                    await result

        if client is not None:
            with contextlib.suppress(Exception):
                await client.aclose()


async def _schedule_agent_event(agent: Any, event: Dict[str, Any], redis_client: Any) -> None:
    """Schedule one agent execution with service-wide backpressure."""
    global _dispatch_semaphore

    if _dispatch_semaphore is None:
        max_inflight = _positive_int_env("SF_AGENTS_MAX_INFLIGHT", 100)
        _dispatch_semaphore = asyncio.Semaphore(max_inflight)

    await _dispatch_semaphore.acquire()
    task = asyncio.create_task(_run_agent_event(agent, event, redis_client))
    _inflight_tasks.add(task)
    task.add_done_callback(_agent_task_done)


async def _run_agent_event(agent: Any, event: Dict[str, Any], redis_client: Any) -> None:
    """Run an agent event and persist the result if available."""
    try:
        result = await agent.handle_event(event)
        if result is not None:
            await _persist_agent_result(result, redis_client)
    finally:
        if _dispatch_semaphore is not None:
            _dispatch_semaphore.release()


def _agent_task_done(task: asyncio.Task) -> None:
    """Remove completed tasks and surface unexpected background failures."""
    _inflight_tasks.discard(task)
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.warning("Agent background task failed: %s", exc)


async def _persist_agent_result(result: Any, redis_client: Any) -> None:
    """Store agent outputs for API/UI polling and publish a result event."""
    if redis_client is None:
        return

    ttl = _positive_int_env("SF_AGENT_RESULT_TTL_SECONDS", 86400 * 7)
    payload = json.dumps(result.to_dict(), default=str)
    scan_id = result.scan_id or "global"
    event_id = result.event_id or str(int(time.time() * 1000))
    key = f"sf:agent_result:{scan_id}:{result.agent_name}:{event_id}"

    try:
        await redis_client.set(key, payload, ex=max(60, ttl))
        await redis_client.publish("sf:agent_results", payload)
    except Exception as exc:
        logger.warning("Unable to persist agent result %s: %s", key, exc)


def _matches_event_type(event_type: str, patterns: List[str]) -> bool:
    """Check if event_type matches any of the agent's patterns (supports * wildcard)."""
    for pattern in patterns:
        if pattern.endswith("*"):
            if event_type.startswith(pattern[:-1]):
                return True
        elif event_type == pattern:
            return True
    return False


# ── Indexing finished scans into the vector store (see spiderfoot/agents/indexer.py) ────────────────────────────
_indexer = None
_index_poller_task: "asyncio.Task | None" = None


def _build_indexer():
    """The real indexer: Postgres for events, Qdrant and the embedding model for storing them. None when not available."""
    from spiderfoot.agents.indexer import ScanIndexer
    from spiderfoot.agents.report_generator import _load_scan_events
    from spiderfoot.ai.qdrant_client import get_qdrant_client
    from spiderfoot.correlation.vector import VectorCorrelationConfig, VectorCorrelationEngine
    from spiderfoot.services.embedding_service import get_embedding_service

    qdrant = get_qdrant_client()
    config = VectorCorrelationConfig()
    qdrant.ensure_collection(config.collection_name, vector_size=int(os.environ.get("SF_EMBEDDING_DIMENSIONS", "384")))
    engine = VectorCorrelationEngine(qdrant=qdrant, embeddings=get_embedding_service(), config=config)
    days = _positive_int_env("SF_INDEX_RECENT_DAYS", 14)

    def candidates() -> list:
        from spiderfoot.db import SpiderFootDb
        dsn = os.environ.get("SF_POSTGRES_DSN")
        if not dsn:
            return []
        dbh = SpiderFootDb({"__database": dsn, "__dbtype": "postgresql"})
        try:
            rows = dbh.scanInstanceList() or []
        finally:
            dbh.close()
        cutoff = time.time() - days * 86400
        # (guid, name, target, created, started, ended, status, result_count), newest first
        return [r[0] for r in rows if r[6] == "FINISHED" and int(r[7] or 0) > 0 and float(r[5] or 0) >= cutoff]

    def exists(scan_id: str) -> bool:
        from spiderfoot.db import SpiderFootDb
        dsn = os.environ.get("SF_POSTGRES_DSN")
        if not dsn:
            return True
        dbh = SpiderFootDb({"__database": dsn, "__dbtype": "postgresql"})
        try:
            return dbh.scanInstanceGet(scan_id) is not None
        finally:
            dbh.close()

    from spiderfoot.scan.scan_leftovers import purge_outside_database
    return ScanIndexer(_load_scan_events, engine, qdrant, candidates=candidates, exists=exists, purge=purge_outside_database)


def _get_indexer():
    global _indexer
    if _indexer is None:
        _indexer = _build_indexer()
    return _indexer


async def _index_poller() -> None:
    """Every few minutes, queue the recently finished scans that are not indexed yet."""
    await asyncio.sleep(_positive_int_env("SF_INDEX_FIRST_DELAY_S", 60))
    interval = _positive_int_env("SF_INDEX_POLL_S", 120)
    while True:
        try:
            indexer = await asyncio.to_thread(_get_indexer)
            queued = await asyncio.to_thread(indexer.enqueue_candidates)
            if queued:
                logger.info("Queued %d finished scan(s) for indexing", queued)
        except asyncio.CancelledError:
            raise
        except Exception as exc:                                    # keep polling: Qdrant or Postgres may be briefly away
            logger.warning("Index poll failed: %s", exc)
        await asyncio.sleep(interval)


async def _leftovers_poller() -> None:
    """Soon after the start, and then once a day, remove what deleted scans left behind (spiderfoot/scan/scan_leftovers.py)."""
    from spiderfoot.scan.scan_leftovers import clean_up
    await asyncio.sleep(120)                                        # the database may still be upgrading its tables
    while True:
        wait = 86400
        try:
            await asyncio.to_thread(clean_up)
        except Exception as exc:                                    # Postgres may be briefly away
            logger.warning("Could not clean up after deleted scans, trying again in an hour: %s", exc)
            wait = 3600
        await asyncio.sleep(wait)


@asynccontextmanager
async def lifespan(app):
    """Application lifespan — init agents, start listener, and drain on shutdown."""
    global _dispatch_semaphore, _event_listener_task

    _init_agents()
    logger.info("Initialized %d agents", len(_agents))
    max_inflight = _positive_int_env("SF_AGENTS_MAX_INFLIGHT", 100)
    _dispatch_semaphore = asyncio.Semaphore(max_inflight)

    _event_listener_task = asyncio.create_task(_start_event_listener())
    global _index_poller_task
    if os.environ.get("SF_INDEX_AUTO", "true").strip().lower() not in ("0", "false", "no", "off"):
        _index_poller_task = asyncio.create_task(_index_poller())
    leftovers_task = asyncio.create_task(_leftovers_poller())

    yield

    leftovers_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await leftovers_task

    if _index_poller_task:
        _index_poller_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _index_poller_task
    if _indexer is not None:
        _indexer.stop()

    if _event_listener_task:
        _event_listener_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _event_listener_task

    if _inflight_tasks:
        _done, pending = await asyncio.wait(_inflight_tasks, timeout=10)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    for agent in _agents.values():
        await agent.close()

    logger.info("Agents service shutdown")


# --- FastAPI Application ---

app = FastAPI(
    title="SpiderFoot Agents Service",
    description="AI-powered analysis agents for OSINT data enrichment",
    version="0.1.0",
    lifespan=lifespan,
)


# Every route except /health needs a signed-in user (or access token) whose role allows it. This service used to have no
# sign-in at all, and the frontend's proxy passed /api/v1/agents/ straight to it. The same middleware and roles as the main API.
install_auth_middleware(app, AuthConfig())


class ProcessRequest(BaseModel):
    events: List[Dict[str, Any]] = Field(default_factory=list, max_length=100)
    agent_name: Optional[str] = None  # specific agent, or all matching


class ReportRequest(BaseModel):
    scan_id: str = ""
    scan_ids: List[str] = Field(default_factory=list)
    target: str
    scan_name: str = ""
    findings: List[Dict[str, Any]] = Field(default_factory=list)
    correlations: List[Dict[str, Any]] = Field(default_factory=list)
    stats: Dict[str, Any] = Field(default_factory=dict)
    agent_results: List[Dict[str, Any]] = Field(default_factory=list)
    geo_data: Dict[str, Any] = Field(default_factory=dict)
    # Added 2026-09-12 (PR #393): a workspace report previously had no way
    # to be found again except by guessing at scan_ids[0] - callers used to
    # bury this in `stats.workspace_id`, which never survived the round
    # trip through report_generator.py's AgentResult anyway. Top-level and
    # threaded straight into _persist_report() below instead.
    workspace_id: str = ""


class IaCReviewRequest(BaseModel):
    """Request body for the IaC Advisor review endpoint."""

    scan_id: str = ""
    target: str = ""
    provider: str = "aws"
    bundle: Dict[str, Any] = Field(default_factory=dict)
    files: Dict[str, Any] = Field(default_factory=dict)


@app.post("/process", dependencies=[Depends(require_permission("report:create"))])
async def process_events(request: ProcessRequest):
    """Submit events for agent processing."""
    results = []

    for event in request.events:
        event_type = event.get("event_type", "")

        for name, agent in _agents.items():
            if request.agent_name and name != request.agent_name:
                continue
            if _matches_event_type(event_type, agent.event_types):
                result = await agent.handle_event(event)
                if result:
                    results.append(result.to_dict())

    return {"results": results, "total": len(results)}


@app.post("/index/{scan_id}", dependencies=[Depends(require_permission("report:create"))])
async def index_scan(scan_id: str):
    """Index one scan now (ahead of the queue) and return how far it has got. Poll GET /index/{scan_id} for progress."""
    try:
        return await asyncio.to_thread(lambda: _get_indexer().request(scan_id, front=True))
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Indexing is not available: {exc}") from exc


@app.get("/index/{scan_id}", dependencies=[Depends(require_permission("report:read"))])
async def index_status(scan_id: str):
    try:
        return await asyncio.to_thread(lambda: _get_indexer().status(scan_id))
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Indexing is not available: {exc}") from exc


@app.get("/index", dependencies=[Depends(require_permission("report:read"))])
async def index_overview():
    try:
        return await asyncio.to_thread(lambda: _get_indexer().overview())
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Indexing is not available: {exc}") from exc


@app.get("/embedding", dependencies=[Depends(require_permission("report:read"))])
async def embedding_in_use():
    """The embedding model findings are indexed with, tried once (shown on AI Connections)."""
    from spiderfoot.services.embedding_service import describe_embedding
    return await asyncio.to_thread(describe_embedding, True)


# ── Reports as background jobs, so the page can show real progress ─────────────────────────────────────────────
# POST /report/start returns at once with a job id; GET /report/status/{id} says which step the report is on and for how long;
# GET /report/result/{id} returns what POST /report returns. (POST /report still works as before.) Jobs live in this process:
# a restart of the agents service loses them, and a status call then answers 404.
_report_jobs: Dict[str, Dict[str, Any]] = {}
_MAX_REPORT_JOBS = 50


def _job_view(job: Dict[str, Any]) -> Dict[str, Any]:
    from spiderfoot.agents.report_generator import REPORT_PHASES
    now = time.time()
    keys = [k for k, _ in REPORT_PHASES]
    current = job.get("phase")
    index = keys.index(current) if current in keys else -1
    steps = []
    for i, (key, label) in enumerate(REPORT_PHASES):
        state = "done" if job["status"] == "done" or i < index else "running" if (i == index and job["status"] == "running") else "waiting"
        steps.append({"key": key, "label": label, "state": state})
    return {"job_id": job["id"], "status": job["status"], "phase": current, "steps": steps,
            "elapsed_s": round((job.get("ended") or now) - job["started"], 1),
            "phase_elapsed_s": round((job.get("ended") or now) - job.get("phase_started", job["started"]), 1),
            "error": job.get("error")}


async def _run_report_job(job: Dict[str, Any], request: "ReportRequest") -> None:
    def progress(key: str) -> None:
        job["phase"], job["phase_started"] = key, time.time()

    try:
        agent = _agents["report_generator"]
        event = {
            "event_type": "REPORT_REQUEST", "scan_id": request.scan_id, "scan_ids": request.scan_ids, "target": request.target,
            "scan_name": request.scan_name, "findings": request.findings, "correlations": request.correlations,
            "stats": request.stats, "agent_results": request.agent_results, "geo_data": request.geo_data,
            "id": f"report-{int(time.time())}", "_progress": progress,
        }
        start = time.perf_counter()
        result = await agent.handle_event(event)
        if result is None:
            raise RuntimeError("The report agent returned no result (it may have timed out)")
        result_dict = result.to_dict()
        if result_dict.get("result_type") == "error":
            raise RuntimeError(str(result_dict.get("data", {}).get("error") or "The report could not be generated"))
        await asyncio.to_thread(_persist_report, request, result_dict, (time.perf_counter() - start) * 1000)
        job["result"], job["status"] = result_dict, "done"
    except Exception as exc:                                  # the page shows this message; it must say what happened
        logger.warning("Report job %s failed: %s", job["id"], exc)
        job["error"], job["status"] = str(exc)[:500] or exc.__class__.__name__, "error"
    finally:
        job["ended"] = time.time()


@app.post("/report/start", dependencies=[Depends(require_permission("report:create"))])
async def start_report(request: ReportRequest):
    """Start a report as a background job and return its id at once."""
    if "report_generator" not in _agents:
        raise HTTPException(status_code=503, detail="Report generator agent not available")
    while len(_report_jobs) >= _MAX_REPORT_JOBS:                # drop the oldest finished job (or the oldest job)
        done = [k for k, j in _report_jobs.items() if j["status"] != "running"]
        _report_jobs.pop(done[0] if done else next(iter(_report_jobs)))
    job = {"id": uuid.uuid4().hex, "status": "running", "phase": None, "started": time.time(), "result": None}
    job["phase_started"] = job["started"]
    _report_jobs[job["id"]] = job
    job["task"] = asyncio.create_task(_run_report_job(job, request))
    return _job_view(job)


@app.get("/report/status/{job_id}", dependencies=[Depends(require_permission("report:read"))])
async def report_status(job_id: str):
    job = _report_jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="No such report job (the agents service may have restarted)")
    return _job_view(job)


@app.get("/report/result/{job_id}", dependencies=[Depends(require_permission("report:read"))])
async def report_result(job_id: str):
    job = _report_jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="No such report job (the agents service may have restarted)")
    if job["status"] == "running":
        raise HTTPException(status_code=409, detail="The report is still being written")
    if job["status"] == "error":
        raise HTTPException(status_code=500, detail=job.get("error") or "The report failed")
    return job["result"]


@app.post("/report", dependencies=[Depends(require_permission("report:create"))])
async def generate_report(request: ReportRequest):
    """Generate a scan report."""
    if "report_generator" not in _agents:
        raise HTTPException(status_code=503, detail="Report generator agent not available")

    agent = _agents["report_generator"]
    event = {
        "event_type": "REPORT_REQUEST",
        "scan_id": request.scan_id,
        "scan_ids": request.scan_ids,
        "target": request.target,
        "scan_name": request.scan_name,
        "findings": request.findings,
        "correlations": request.correlations,
        "stats": request.stats,
        "agent_results": request.agent_results,
        "geo_data": request.geo_data,
        "id": f"report-{int(time.time())}",
    }

    start = time.perf_counter()
    result = await agent.handle_event(event)
    if result is None:
        raise HTTPException(status_code=500, detail="Agent returned no result")

    result_dict = result.to_dict()
    # store.save() uses psycopg2, which is blocking — run it off the event
    # loop thread so a slow/contended DB write can't stall every other
    # in-flight request this async service is handling. Everything else in
    # this handler (the LLM call inside agent.handle_event) is already
    # properly async; this keeps that property rather than regressing it.
    await asyncio.to_thread(
        _persist_report, request, result_dict, (time.perf_counter() - start) * 1000,
    )
    return result_dict


def _persist_report(
    request: "ReportRequest", result_dict: Dict[str, Any], elapsed_ms: float,
) -> None:
    """Best-effort save of a generated report to the shared ReportStore.

    Found 2026-09-12: this endpoint is the only path the frontend's
    ReportTab actually calls, and it never saved anything server-side —
    the generated markdown only ever reached the requesting browser's own
    localStorage, so a different browser/device saw no report at all even
    though the underlying scan data was fine. sf-api's own
    api/routers/reports.py already has a working Postgres-backed
    ReportStore for a separate (unused-by-the-UI) report pipeline; this
    reuses it so a report survives a different browser/device too.

    Failure here must never break the response the caller already has —
    it's logged and swallowed, matching this endpoint's existing
    graceful-degradation style (e.g. Qdrant-unavailable handling above).
    """
    if result_dict.get("result_type") != "scan_report":
        return  # generation failed (result_type == "error") — nothing to save
    store = _get_report_store()
    if store is None:
        return
    data = result_dict.get("data", {})
    tokens = data.get("tokens") or {}
    scan_id = result_dict.get("scan_id") or request.scan_id
    title = (
        f"Workspace AI Report: {request.scan_name or data.get('target', request.target)}"
        if request.workspace_id
        else f"AI Threat Intelligence Report: {data.get('target', request.target)}"
    )
    try:
        saved = store.save_for_scans({
            "report_id": str(uuid.uuid4()),
            "scan_id": scan_id,
            "workspace_id": request.workspace_id or None,
            "title": title,
            "status": "completed",
            "report_type": "full",
            "progress_pct": 100.0,
            "message": "Report generation completed",
            "executive_summary": None,
            "recommendations": None,
            "sections": [{
                "title": "AI Threat Intelligence Report",
                "content": data.get("report", ""),
                "section_type": "full_report",
                "source_event_count": data.get("events_analysed", 0),
                "token_count": tokens.get("written"),
            }],
            "metadata": {
                "source": "spiderfoot.agents.report_generator",
                "model": data.get("model"),
                "generated_at": data.get("generated_at"),
                "scan_ids": data.get("scan_ids", []),
                # every scan the report was given, the older ones it only compares with too: see scan/scan_leftovers.py
                "source_scan_ids": list(request.scan_ids or []),
                "target": data.get("target"),
                "qdrant_available": data.get("qdrant_available"),
                "tokens": tokens,
                "cves_not_in_scan": data.get("cves_not_in_scan", []),
                "workspace_id": request.workspace_id or None,
            },
            "generation_time_ms": elapsed_ms,
            "total_tokens_used": sum(tokens.values()),      # sent and written, all attempts
            "created_at": time.time(),
        })
        if not saved:
            logger.info("A report was not saved: its scan was deleted while it was being written")
    except Exception as exc:
        logger.warning("Failed to persist report for scan_id=%s: %s", scan_id, exc)


@app.post("/iac/review", dependencies=[Depends(require_permission("report:create"))])
async def iac_review(request: IaCReviewRequest):
    """Review an IaC bundle for security, best-practice and hardening issues."""
    if "iac_advisor" not in _agents:
        raise HTTPException(status_code=503, detail="IaC Advisor agent not available")

    agent = _agents["iac_advisor"]
    result = await agent.review_bundle(
        bundle=request.bundle,
        files=request.files,
        provider=request.provider,
        scan_id=request.scan_id,
        target=request.target,
    )

    if result is None:
        raise HTTPException(status_code=500, detail="Agent returned no result")

    return result.to_dict()


@app.get("/status", dependencies=[Depends(require_permission("system:health"))])
async def agent_status():
    """Return status and metrics for all agents."""
    return {
        "agents": {
            name: agent.get_metrics() for name, agent in _agents.items()
        },
        "total_agents": len(_agents),
        "inflight_tasks": len(_inflight_tasks),
    }


@app.get("/metrics", dependencies=[Depends(require_permission("system:health"))])
async def prometheus_metrics():
    """Prometheus-compatible metrics endpoint."""
    lines = []
    lines.append("# HELP sf_agent_processed_total Total events processed by agent")
    lines.append("# TYPE sf_agent_processed_total counter")
    for name, agent in _agents.items():
        m = agent.get_metrics()
        lines.append(f'sf_agent_processed_total{{agent="{name}"}} {m["processed_total"]}')

    lines.append("# HELP sf_agent_errors_total Total errors by agent")
    lines.append("# TYPE sf_agent_errors_total counter")
    for name, agent in _agents.items():
        m = agent.get_metrics()
        lines.append(f'sf_agent_errors_total{{agent="{name}"}} {m["errors_total"]}')

    lines.append("# HELP sf_agent_llm_retries_total Total LLM retries by agent")
    lines.append("# TYPE sf_agent_llm_retries_total counter")
    for name, agent in _agents.items():
        m = agent.get_metrics()
        lines.append(f'sf_agent_llm_retries_total{{agent="{name}"}} {m["llm_retries_total"]}')

    lines.append("# HELP sf_agent_avg_processing_time_ms Average processing time in ms")
    lines.append("# TYPE sf_agent_avg_processing_time_ms gauge")
    for name, agent in _agents.items():
        m = agent.get_metrics()
        lines.append(
            f'sf_agent_avg_processing_time_ms{{agent="{name}"}} {m["avg_processing_time_ms"]}'
        )

    lines.append("# HELP sf_agent_active_tasks Active tasks by agent")
    lines.append("# TYPE sf_agent_active_tasks gauge")
    for name, agent in _agents.items():
        m = agent.get_metrics()
        lines.append(f'sf_agent_active_tasks{{agent="{name}"}} {m["active_tasks"]}')

    lines.append("# HELP sf_agents_active Number of active agents")
    lines.append("# TYPE sf_agents_active gauge")
    lines.append(f"sf_agents_active {len(_agents)}")

    lines.append("# HELP sf_agents_inflight_tasks Number of service-level in-flight agent tasks")
    lines.append("# TYPE sf_agents_inflight_tasks gauge")
    lines.append(f"sf_agents_inflight_tasks {len(_inflight_tasks)}")

    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "agents", "agents": len(_agents)}


# --- CLI Entry Point ---

def main():
    import uvicorn

    host = os.environ.get("SF_AGENTS_HOST", "0.0.0.0")
    port = int(os.environ.get("SF_AGENTS_PORT", "8100"))
    workers = int(os.environ.get("SF_AGENTS_WORKERS", "1"))

    logging.basicConfig(
        level=os.environ.get("SF_LOG_LEVEL", "INFO"),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    logger.info("Starting Agents service on %s:%d", host, port)
    uvicorn.run(
        "spiderfoot.agents.service:app",
        host=host,
        port=port,
        workers=workers,
        log_level=os.environ.get("SF_LOG_LEVEL", "info").lower(),
    )


if __name__ == "__main__":
    main()
