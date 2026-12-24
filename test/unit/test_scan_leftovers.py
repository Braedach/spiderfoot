"""Which scans a report covers, and removing a deleted scan from the search index, Redis and the indexer's work."""
from __future__ import annotations

import fnmatch
import json
import threading

import pytest

from spiderfoot.agents.indexer import ScanIndexer
from spiderfoot.ai import qdrant_client as qc
from spiderfoot.correlation import vector_collection_manager as vcm
from spiderfoot.scan import liveness
from spiderfoot.scan.scan_leftovers import covered_scans, purge_outside_database


@pytest.mark.parametrize("scan_id,workspace,metadata,expected", [
    ("A", None, "{}", {"A"}),
    ("A", None, '{"scan_ids": ["A"]}', {"A"}),
    ("A", "w", '{"scan_ids": ["A", "B"]}', {"A", "B"}),
    ("A", "w", '{"scan_ids": ["A"], "source_scan_ids": ["A", "OLD"]}', {"A", "OLD"}),
    ("A", "w", "{}", None),                         # a workspace report that does not list its scans
    ("", None, '{"scan_ids": []}', None),
    ("A", None, "not json", None),
    ("A", None, "[]", None),
    ("A", None, '{"scan_ids": "A"}', None),
    ("A", None, '{"scan_ids": null}', {"A"}),
])
def test_covered_scans(scan_id, workspace, metadata, expected):
    assert covered_scans(scan_id, workspace, metadata) == expected


class FakeRedis:
    def __init__(self, keys): self.keys = keys
    def scan_iter(self, match, count): return [k for k in self.keys if fnmatch.fnmatch(k, match)]
    def delete(self, *keys): self.keys -= set(keys)


def test_a_deleted_scan_leaves_the_index_and_redis(monkeypatch):
    client = qc.QdrantClient()
    for name in ("osint_events", "index_state", "scan_A"):
        client.ensure_collection(name, vector_size=1)
    for sid in ("A", "B"):
        client.upsert("osint_events", [qc.VectorPoint(id=sid, vector=[1.0], payload={"scan_id": sid})])
        client.upsert("index_state", [qc.VectorPoint(id=sid, vector=[1.0], payload={"scan_id": sid})])
    redis = FakeRedis({"sf:agent_result:A:x:1", "sf:agent_result:B:x:1", "sf:scan:progress:A"})
    monkeypatch.setattr(vcm, "QdrantClient", lambda *_: client)
    monkeypatch.setattr(liveness, "_redis", lambda: redis)
    purge_outside_database("A")
    assert client.list_collections() == ["sf_osint_events", "sf_index_state"]
    assert client.payload_values("osint_events", "scan_id", set()) == {"B"}
    assert client.payload_values("index_state", "scan_id", set()) == {"B"}
    assert redis.keys == {"sf:agent_result:B:x:1"}


def test_an_unreachable_index_or_redis_does_not_fail_the_deletion(monkeypatch):
    def broken(*_):
        raise OSError("no route")
    monkeypatch.setattr(vcm, "QdrantClient", broken)
    monkeypatch.setattr(liveness, "_redis", broken)
    purge_outside_database("A")


def test_qdrant_payload_values_reads_every_page_and_reports_errors(monkeypatch):
    backend = qc.HttpVectorBackend(qc.QdrantConfig())
    sent = []
    pages = [{"status": "ok", "result": {"points": [{"payload": {"scan_id": "A"}}, {"payload": {}}], "next_page_offset": "p2"}},
             {"status": "ok", "result": {"points": [{"payload": {"scan_id": "B"}}], "next_page_offset": None}},
             {"status": "error", "error": "timed out"}]

    def request(method, path, body=None):
        sent.append(json.loads(json.dumps(body)))
        return pages[len(sent) - 1]
    monkeypatch.setattr(backend, "_request", request)
    assert backend.payload_values("c", "scan_id", {"K"}) == {"A", "B"}
    assert sent[0]["filter"] == {"must_not": [{"key": "scan_id", "match": {"any": ["K"]}}]} and sent[1]["offset"] == "p2"
    with pytest.raises(RuntimeError, match="timed out"):
        backend.payload_values("c", "scan_id", {"K"})


@pytest.mark.parametrize("deleted", [True, False])
def test_a_scan_deleted_while_it_is_indexed_is_purged(deleted):
    class Store:
        def get(self, *_): return []
        def ensure_collection(self, *_, **__): pass
        def upsert(self, *_): pass

    class Engine:
        def index_events(self, events): return len(events)

    purged, checked = [], threading.Event()

    def exists(_):
        checked.set()
        return not deleted
    indexer = ScanIndexer(lambda _: ["x"], Engine(), Store(), pause_s=0, exists=exists, purge=purged.append)
    indexer._index("S")
    assert checked.is_set() and purged == (["S"] if deleted else [])
    assert indexer.status("S")["status"] == ("none" if deleted else "done")
