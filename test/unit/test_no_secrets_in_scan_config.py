"""A scan's stored configuration must not hold API keys or passwords."""
import sqlite3
import threading
from unittest.mock import MagicMock

import pytest

from spiderfoot.db.secret_options import is_secret_option, without_secrets


@pytest.mark.parametrize("name", [
    "_llm_api_key", "_pgpassword", "_socks5pwd", "_minio_secret_key", "sfp_abusech:api_key", "sfp_spamhaus:dqs_key",
    "sfp_apileak:github_token", "sfp__stor_db:postgresql_password", "sfp_censys:censys_api_key_secret",
    "sfp_bugbounty:hackerone_api_token", "_redis_url", "_cache_redis_url", "_eventbus_nats_url", "sfp_bluesky:access_token",
])
def test_secrets_are_recognised(name):
    assert is_secret_option(name)


@pytest.mark.parametrize("name", [
    "_maxthreads", "_scan_selection", "_scope_guard_mode", "sfp_ripe:expandasnetblocks", "sfp_pgp:keyserver_fetch1",
    "sfp_archiveorg:passwordpages", "sfp_dideo:keywords", "sfp_spamhaus:netblocklookup", "_useragent", "_pguser",
    "sfp_accounts:usernamesize", "_authorised_to_test",
])
def test_ordinary_options_are_kept(name):
    assert not is_secret_option(name)


def test_without_secrets():
    out = without_secrets({"_maxthreads": 4, "_llm_api_key": "x", "sfp_a:api_key": "y", "sfp_a:cacheperiod": 18})
    assert out == {"_maxthreads": 4, "sfp_a:cacheperiod": 18}


def _manager():
    from spiderfoot.db.db_config import ConfigManager
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    cur = conn.cursor()
    cur.execute("CREATE TABLE tbl_scan_config (scan_instance_id TEXT, component TEXT, opt TEXT, val TEXT, "
                "PRIMARY KEY (scan_instance_id, component, opt))")
    m = ConfigManager.__new__(ConfigManager)
    m.dbh, m.conn, m.db_type, m.dbhLock = cur, conn, "sqlite", threading.RLock()
    m._log_db_error = MagicMock()
    m._is_transient_error = lambda e: False
    return m, cur


def test_scan_config_set_does_not_store_secrets():
    m, cur = _manager()
    m.scanConfigSet("S1", {"_maxthreads": 4, "_llm_api_key": "SECRET", "sfp_a:api_key": "SECRET", "sfp_a:cacheperiod": 18})
    cur.execute("SELECT component, opt FROM tbl_scan_config ORDER BY 1, 2")
    assert cur.fetchall() == [("GLOBAL", "_maxthreads"), ("sfp_a", "cacheperiod")]


def test_scrub_removes_old_secrets_and_keeps_the_rest():
    m, cur = _manager()
    cur.executemany("INSERT INTO tbl_scan_config VALUES (?,?,?,?)", [
        ("S1", "GLOBAL", "_maxthreads", "4"), ("S1", "GLOBAL", "_pgpassword", "SECRET"),
        ("S2", "GLOBAL", "_pgpassword", "SECRET"), ("S2", "sfp_a", "api_key", "SECRET"), ("S2", "sfp_a", "cacheperiod", "18"),
    ])
    assert m.scanConfigScrubSecrets() == 3
    cur.execute("SELECT scan_instance_id, component, opt FROM tbl_scan_config ORDER BY 1, 2, 3")
    assert cur.fetchall() == [("S1", "GLOBAL", "_maxthreads"), ("S2", "sfp_a", "cacheperiod")]
    assert m.scanConfigScrubSecrets() == 0          # safe to run again


def test_scan_options_endpoint_masks_secret_values():
    from spiderfoot.scan.scan_metadata_service import _masked_config
    out = _masked_config({"_maxthreads": "4", "sfp_a:api_key": "REAL-VALUE", "sfp_b:api_key": "", "_pgpassword": "pw"})
    assert out == {"_maxthreads": "4", "sfp_a:api_key": "********", "sfp_b:api_key": "", "_pgpassword": "********"}
    assert _masked_config(None) == {}
