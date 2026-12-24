"""Tests for spiderfoot.api.routers.rag_correlation — REST endpoints."""
from __future__ import annotations

import pytest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

# Reset singletons before importing
import spiderfoot.api.routers.rag_correlation as rag_mod
rag_mod._vector_engine = None
rag_mod._multidim_analyzer = None

from spiderfoot.api.main import app

client = TestClient(app, raise_server_exceptions=False, headers={"X-Requested-With": "XMLHttpRequest"})

API = "/api/v1/rag"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_singletons(monkeypatch):
    """Clear singletons between tests, and switch sign-in off for these tests only.

    Setting the variable at import time switched it off for every test collected in the same run.
    """
    monkeypatch.setenv("SF_AUTH_REQUIRED", "false")
    rag_mod._vector_engine = None
    rag_mod._multidim_analyzer = None
    yield
    rag_mod._vector_engine = None
    rag_mod._multidim_analyzer = None


def _mock_engine():
    """Return a mock VectorCorrelationEngine."""
    engine = MagicMock()
    engine.index_events = MagicMock(return_value=None)

    from types import SimpleNamespace
    event = SimpleNamespace(
        event_id="e1", event_type="IP_ADDRESS", data="1.2.3.4",
        scan_id="s1", extra={"asn": "AS13335"},
    )
    hit = SimpleNamespace(event=event, score=0.95)
    result = SimpleNamespace(
        hits=[hit], rag_analysis="RAG analysis text",
        confidence=0.87, risk_assessment="MEDIUM",
    )
    engine.correlate = MagicMock(return_value=result)
    return engine


def _mock_multidim():
    """Return a mock MultiDimAnalyzer."""
    from spiderfoot.correlation.multidim import (
        CorrelationPair, DimensionScore, Dimension, MultiDimResult,
    )
    analyzer = MagicMock()
    pair = CorrelationPair(
        event_a_id="a", event_b_id="b", fused_score=0.75,
        dimension_scores=[DimensionScore(Dimension.ENTITY, 0.8)],
    )
    result = MultiDimResult(
        query="test", total_events=2, elapsed_ms=5.0,
        pairs=[pair], clusters=[["a", "b"]],
        dimension_summary={"entity": 0.8},
    )
    analyzer.analyze = MagicMock(return_value=result)
    analyzer.stats = MagicMock(return_value={"fusion_method": "weighted"})
    return analyzer


# ---------------------------------------------------------------------------
# Index endpoint
# ---------------------------------------------------------------------------

class TestIndex:
    def test_index_success(self):
        engine = _mock_engine()
        rag_mod._vector_engine = engine
        resp = client.post(f"{API}/index", json={
            "events": [
                {"event_id": "e1", "event_type": "IP_ADDRESS",
                 "data": "1.2.3.4", "scan_id": "s1"},
            ],
        })
        assert resp.status_code == 200
        body = resp.json()
        assert body["indexed"] == 1
        assert body["collection"] == "osint_events"
        assert "elapsed_ms" in body

    def test_index_empty_fails(self):
        resp = client.post(f"{API}/index", json={"events": []})
        assert resp.status_code == 422  # validation error


# ---------------------------------------------------------------------------
# Correlate endpoint
# ---------------------------------------------------------------------------

class TestCorrelate:
    def test_correlate_success(self):
        engine = _mock_engine()
        rag_mod._vector_engine = engine
        resp = client.post(f"{API}/correlate", json={
            "query": "find related IPs",
            "strategy": "similarity",
        })
        assert resp.status_code == 200
        body = resp.json()
        assert body["total_hits"] == 1
        assert body["hits"][0]["event_id"] == "e1"
        assert body["analysis"] == "RAG analysis text"

    def test_correlate_bad_strategy(self):
        engine = _mock_engine()
        rag_mod._vector_engine = engine
        resp = client.post(f"{API}/correlate", json={
            "query": "test", "strategy": "invalid",
        })
        assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Multi-dim endpoint
# ---------------------------------------------------------------------------

class TestMultiDim:
    def test_multidim_success(self):
        analyzer = _mock_multidim()
        rag_mod._multidim_analyzer = analyzer
        resp = client.post(f"{API}/multidim", json={
            "query": "test",
            "events": [
                {"event_id": "a", "event_type": "IP_ADDRESS", "data": "1.1.1.1"},
                {"event_id": "b", "event_type": "IP_ADDRESS", "data": "1.1.1.2"},
            ],
        })
        assert resp.status_code == 200
        body = resp.json()
        assert body["total_events"] == 2
        assert len(body["pairs"]) == 1
        assert body["pairs"][0]["fused_score"] == 0.75

    def test_multidim_bad_dimension(self):
        analyzer = _mock_multidim()
        rag_mod._multidim_analyzer = analyzer
        resp = client.post(f"{API}/multidim", json={
            "query": "test",
            "events": [
                {"event_id": "a", "event_type": "IP_ADDRESS", "data": "1.1.1.1"},
            ],
            "dimensions": ["nonexistent"],
        })
        assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Stats endpoint
# ---------------------------------------------------------------------------

class TestStats:
    def test_stats_partial(self):
        """Stats should return even if Qdrant is unavailable."""
        resp = client.get(f"{API}/stats")
        assert resp.status_code == 200
        body = resp.json()
        assert "qdrant_available" in body
        assert "embedding_available" in body


# ---------------------------------------------------------------------------
# Search endpoint
# ---------------------------------------------------------------------------

class TestSearch:
    @patch("spiderfoot.services.embedding_service.get_embedding_service")
    @patch("spiderfoot.ai.qdrant_client.get_qdrant_client")
    def test_search_success(self, mock_qd_fn, mock_emb_fn):
        from types import SimpleNamespace

        mock_emb = MagicMock()
        mock_emb.embed_text.return_value = SimpleNamespace(vector=[0.1] * 384)
        mock_emb_fn.return_value = mock_emb

        mock_qd = MagicMock()
        sr = SimpleNamespace(id="e1", score=0.9, payload={"data": "1.2.3.4"})
        mock_qd.search.return_value = SimpleNamespace(points=[sr])
        mock_qd_fn.return_value = mock_qd

        engine = _mock_engine()
        rag_mod._vector_engine = engine

        resp = client.post(f"{API}/search", json={
            "query": "find malicious IPs",
            "top_k": 5,
        })
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 1


# ---------------------------------------------------------------------------
# Delete collection endpoint
# ---------------------------------------------------------------------------

class TestDeleteCollection:
    def test_delete_success(self):
        with patch("spiderfoot.ai.qdrant_client.get_qdrant_client") as mock_fn:
            mock_qd = MagicMock()
            mock_fn.return_value = mock_qd
            resp = client.delete(f"{API}/collection",
                                 params={"collection": "test_col"})
            assert resp.status_code == 200
            mock_qd.delete_collection.assert_called_once_with("test_col")


# ---------------------------------------------------------------------------
# Model validation
# ---------------------------------------------------------------------------

class TestModels:
    def test_event_payload(self):
        from spiderfoot.api.routers.rag_correlation import EventPayload
        e = EventPayload(event_id="x", event_type="IP_ADDRESS", data="1.2.3.4")
        assert e.scan_id == ""
        assert e.metadata == {}

    def test_correlate_request_defaults(self):
        from spiderfoot.api.routers.rag_correlation import CorrelateRequest
        r = CorrelateRequest(query="test")
        assert r.strategy == "similarity"
        assert r.top_k == 20
        assert r.use_reranker is True

    def test_multidim_request_defaults(self):
        from spiderfoot.api.routers.rag_correlation import MultiDimRequest
        r = MultiDimRequest(query="q", events=[
            {"event_id": "a", "event_type": "IP_ADDRESS", "data": "1.1.1.1"},
        ])
        assert r.fusion_method == "weighted"
        assert r.min_score == 0.3


# ---------------------------------------------------------------------------
# Searching one scan: the scan must be indexed, and the answer says how far indexing has got
# ---------------------------------------------------------------------------

class TestScanSearchOnDemand:
    def _setup(self, mock_qd_fn, mock_emb_fn):
        from types import SimpleNamespace
        mock_emb = MagicMock()
        mock_emb.embed_text.return_value = SimpleNamespace(vector=[0.1] * 384)
        mock_emb_fn.return_value = mock_emb
        mock_qd = MagicMock()
        mock_qd.search.return_value = SimpleNamespace(points=[SimpleNamespace(id="e1", score=0.9, payload={"data": "x"})])
        mock_qd_fn.return_value = mock_qd
        return mock_qd

    @patch("spiderfoot.services.embedding_service.get_embedding_service")
    @patch("spiderfoot.ai.qdrant_client.get_qdrant_client")
    def test_a_scan_that_is_not_indexed_answers_202_with_progress_and_starts_the_indexing(self, mock_qd_fn, mock_emb_fn):
        qd = self._setup(mock_qd_fn, mock_emb_fn)
        with patch.object(rag_mod, "_agents_index", return_value={"scan_id": "S1", "status": "indexing", "indexed": 400,
                                                                   "total": 1000, "percent": 40.0}) as ask:
            resp = client.post(f"{API}/search", json={"query": "q", "scan_id": "S1"})
        assert resp.status_code == 202
        body = resp.json()
        assert body["status"] == "indexing" and body["percent"] == 40.0 and body["indexed"] == 400 and body["total"] == 1000
        assert "indexed for search" in body["message"]
        ask.assert_called_once_with("S1", True, {})                          # asking also starts it, ahead of the queue
        qd.search.assert_not_called()                                         # nothing was searched: the index is not ready

    @patch("spiderfoot.services.embedding_service.get_embedding_service")
    @patch("spiderfoot.ai.qdrant_client.get_qdrant_client")
    def test_a_finished_index_is_searched_by_scan_in_the_shared_collection(self, mock_qd_fn, mock_emb_fn):
        qd = self._setup(mock_qd_fn, mock_emb_fn)
        with patch.object(rag_mod, "_agents_index", return_value={"scan_id": "S1", "status": "done"}):
            resp = client.post(f"{API}/search", json={"query": "q", "scan_id": "S1", "event_type": "IP_ADDRESS"})
        assert resp.status_code == 200 and resp.json()["total"] == 1
        kwargs = qd.search.call_args.kwargs
        assert kwargs["collection"] == "osint_events"
        assert len(kwargs["filter_"].must) == 2                                # scan_id and event_type

    @patch("spiderfoot.services.embedding_service.get_embedding_service")
    @patch("spiderfoot.ai.qdrant_client.get_qdrant_client")
    def test_a_search_without_a_scan_is_unchanged_and_never_asks_the_indexer(self, mock_qd_fn, mock_emb_fn):
        self._setup(mock_qd_fn, mock_emb_fn)
        with patch.object(rag_mod, "_agents_index") as ask:
            resp = client.post(f"{API}/search", json={"query": "q"})
        assert resp.status_code == 200
        ask.assert_not_called()

    @patch("spiderfoot.services.embedding_service.get_embedding_service")
    @patch("spiderfoot.ai.qdrant_client.get_qdrant_client")
    def test_when_the_indexing_service_is_unreachable_the_old_per_scan_search_is_used(self, mock_qd_fn, mock_emb_fn):
        self._setup(mock_qd_fn, mock_emb_fn)
        mgr = MagicMock()
        mgr.search_scan.return_value = []
        with patch.object(rag_mod, "_agents_index", return_value=None), \
                patch.object(rag_mod, "_get_collection_manager", return_value=mgr):
            resp = client.post(f"{API}/search", json={"query": "q", "scan_id": "S1"})
        assert resp.status_code == 200 and resp.json()["total"] == 0
        mgr.search_scan.assert_called_once()

    def test_the_status_and_start_routes_pass_through_and_say_503_when_unreachable(self):
        with patch.object(rag_mod, "_agents_index", return_value={"scan_id": "S1", "status": "queued", "percent": 0.0}) as ask:
            assert client.get(f"{API}/index/S1").json()["status"] == "queued"
            ask.assert_called_with("S1", False, {})
            assert client.post(f"{API}/index/S1").status_code == 200
            ask.assert_called_with("S1", True, {})
        with patch.object(rag_mod, "_agents_index", return_value=None):
            assert client.get(f"{API}/index/S1").status_code == 503
            assert client.post(f"{API}/index/S1").status_code == 503

    def test_the_callers_credentials_are_passed_on_to_the_agents_service(self):
        from starlette.requests import Request
        raw = [(b"authorization", b"Bearer abc"), (b"x-api-key", b"sf_k"), (b"accept", b"*/*")]
        request = Request({"type": "http", "method": "GET", "path": "/", "headers": raw})
        assert rag_mod._agents_headers(request) == {"authorization": "Bearer abc", "x-api-key": "sf_k"}
        assert rag_mod._agents_headers(Request({"type": "http", "method": "GET", "path": "/", "headers": []})) == {}

    def test_the_agents_call_is_built_safely_and_failures_return_none(self):
        import io
        import json as _json

        class Resp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False
        seen = {}

        def fake_urlopen(request, timeout=0):
            seen["url"], seen["method"] = request.full_url, request.get_method()
            return Resp(_json.dumps({"status": "done"}).encode())
        with patch.object(rag_mod.urllib.request, "urlopen", fake_urlopen):
            assert rag_mod._agents_index("a/b?c", True) == {"status": "done"}
            assert seen["method"] == "POST" and "a%2Fb%3Fc" in seen["url"]          # the id cannot change the path
            assert rag_mod._agents_index("S1", False) == {"status": "done"} and seen["method"] == "GET"
        with patch.object(rag_mod.urllib.request, "urlopen", side_effect=OSError("down")):
            assert rag_mod._agents_index("S1", False) is None


# ---------------------------------------------------------------------------
# Settings > AI & Search: what is really in use
# ---------------------------------------------------------------------------

LOCAL = {"provider": "fastembed", "model": "all-MiniLM-L6-v2", "dimensions": 384, "sends_to": None, "ok": True, "message": None}


class TestSettingsInUse:
    @pytest.fixture(autouse=True)
    def _env(self, monkeypatch):
        import os
        for name in list(os.environ):
            if name.startswith(("SF_QDRANT_", "SF_RERANKER_", "SF_VECTOR_")):
                monkeypatch.delenv(name)
        monkeypatch.setattr(rag_mod, "describe_embedding", lambda *_a: dict(LOCAL))
        monkeypatch.setattr("spiderfoot.ai.llm_settings.resolve", lambda: None)
        self.agents = {**LOCAL, "auto_index": True, "recent_days": 14}
        monkeypatch.setattr(rag_mod, "_agents_embedding", lambda _h: self.agents)

    def _get(self):
        resp = client.get(f"{API}/settings")
        assert resp.status_code == 200, resp.text
        return resp.json()

    def test_same_model_on_both_sides(self):
        body = self._get()
        assert body["same_model"] is True and body["recent_days"] == 14 and body["indexing"]["ok"] is True

    def test_a_different_model_on_each_side_is_reported(self):
        self.agents["model"] = "other"
        assert self._get()["same_model"] is False

    def test_an_ai_service_that_does_not_answer_is_unknown_not_fine(self):
        self.agents = None
        body = self._get()
        assert body["indexing"] is None and body["same_model"] is None and body["auto_index"] is None

    def test_without_a_qdrant_server_the_store_is_a_problem(self):
        store = self._get()["vector_store"]
        assert store["url"] is None and store["reachable"] is False and "SF_QDRANT_BACKEND" in store["message"]

    def _qdrant(self, monkeypatch, answers):
        from spiderfoot.ai.qdrant_client import HttpVectorBackend
        monkeypatch.setenv("SF_QDRANT_BACKEND", "http")
        monkeypatch.setenv("SF_QDRANT_HOST", "qdrant")
        monkeypatch.setenv("SF_QDRANT_API_KEY", "secret-key")
        monkeypatch.setattr(HttpVectorBackend, "_request", lambda _s, _m, path, body=None: answers.get(path, {"error": "404"}))

    def test_the_qdrant_address_is_whole_and_the_key_is_not_shown(self, monkeypatch):
        self._qdrant(monkeypatch, {"/collections": {"result": {}}, "/collections/sf_osint_events": {"result": {
            "points_count": 7, "config": {"params": {"vectors": {"size": 384, "distance": "Cosine"}}}}}})
        body = self._get()
        assert body["vector_store"] == {"url": "http://qdrant:6333", "reachable": True, "findings": 7, "dimensions": 384, "message": None}
        assert "secret-key" not in str(body)

    def test_an_index_of_another_size_is_reported(self, monkeypatch):
        self._qdrant(monkeypatch, {"/collections": {"result": {}}, "/collections/sf_osint_events": {"result": {
            "points_count": 7, "config": {"params": {"vectors": {"size": 1536, "distance": "Cosine"}}}}}})
        assert "1536" in self._get()["vector_store"]["message"]

    def test_qdrant_down_and_empty_are_told_apart(self, monkeypatch):
        self._qdrant(monkeypatch, {})
        assert self._get()["vector_store"]["reachable"] is False
        self._qdrant(monkeypatch, {"/collections": {"result": {}}})
        store = self._get()["vector_store"]
        assert store["reachable"] is True and store["findings"] == 0

    def test_the_reranker_names_the_provider_that_gets_the_text(self, monkeypatch):
        assert "keep the order" in self._get()["reranker"]["message"]
        from spiderfoot.ai.llm_settings import EffectiveLLM
        monkeypatch.setattr("spiderfoot.ai.llm_settings.resolve", lambda: EffectiveLLM(
            provider="openai", model="deepseek-flash", api_key="secret-key", api_base="https://api.deepseek.com/v1", source="gui", preset="deepseek"))
        body = self._get()
        assert body["reranker"]["sends_to"] == "api.deepseek.com" and body["reranker"]["model"] == "deepseek-flash"
        assert "secret-key" not in str(body)

    def test_a_reranker_that_is_gone_is_named(self, monkeypatch):
        monkeypatch.setenv("SF_RERANKER_PROVIDER", "cross_encoder")
        reranker = self._get()["reranker"]
        assert reranker["ok"] is False and "cross_encoder" in reranker["message"]


def test_a_search_says_why_it_cannot_embed():
    from spiderfoot.services.embedding_service import EmbeddingUnavailable
    with patch("spiderfoot.services.embedding_service.get_embedding_service", side_effect=EmbeddingUnavailable("fastembed is not installed")):
        resp = client.post(f"{API}/search", json={"query": "q"})
    assert resp.status_code == 503 and "fastembed is not installed" in resp.text
