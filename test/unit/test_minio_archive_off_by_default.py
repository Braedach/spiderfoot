"""The scan-end MinIO archive does nothing unless MinIO is configured (this stack has none; it used to retry localhost:9000)."""
from __future__ import annotations

from unittest import mock

from spiderfoot import service_integration as si


def test_nothing_is_attempted_without_an_endpoint(monkeypatch):
    monkeypatch.delenv("SF_MINIO_ENDPOINT", raising=False)
    monkeypatch.delenv("SF_MINIO_ENABLED", raising=False)
    with mock.patch("spiderfoot.storage.minio_manager.get_storage_manager") as get:
        si._archive_scan_summary_to_minio("ABC12345", 1.0)
    get.assert_not_called()


def test_nothing_is_attempted_when_switched_off_even_with_an_endpoint(monkeypatch):
    monkeypatch.setenv("SF_MINIO_ENDPOINT", "minio:9000")
    monkeypatch.setenv("SF_MINIO_ENABLED", "false")
    with mock.patch("spiderfoot.storage.minio_manager.get_storage_manager") as get:
        si._archive_scan_summary_to_minio("ABC12345", 1.0)
    get.assert_not_called()


def test_it_still_archives_when_configured(monkeypatch):
    monkeypatch.setenv("SF_MINIO_ENDPOINT", "minio:9000")
    monkeypatch.delenv("SF_MINIO_ENABLED", raising=False)
    with mock.patch("spiderfoot.db.SpiderFootDb") as db, mock.patch("spiderfoot.storage.minio_manager.get_storage_manager") as get:
        db.build_config_from_env.return_value = {}
        db.return_value.scanInstanceGet.return_value = ("name", "target")
        db.return_value.scanResultEvent.return_value = []
        si._archive_scan_summary_to_minio("ABC12345", 1.0)
    get.return_value.put_artefact.assert_called_once()
