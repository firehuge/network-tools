"""Tests for abuse.ch URLhaus / ThreatFox / MalwareBazaar IOC feed sync."""
from __future__ import annotations

import os
import re
import tempfile

import pytest


def test_abusech_ssrf_guard():
    import app.main  # noqa: F401
    from app.p4 import threat_intel as ti

    with pytest.raises(ValueError):
        ti._abusech_request("GET", "http://urlhaus-api.abuse.ch/v1/urls/recent/limit/2/", "fake-key")
    with pytest.raises(ValueError):
        ti._abusech_request("GET", "https://172.16.0.10/api/v1/", "fake-key")
    with pytest.raises(ValueError):
        ti._abusech_request("GET", "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/2/", "")


def test_sync_abusech_iocs_persists_all_three_feeds(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-abusech-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, threat_intel as ti
        init13()

        def fake_req(method, url, key, json_body=None, form_body=None):
            if "urlhaus-api" in url:
                return {"urls": [{"url": "https://192.0.2.50/drop.bin", "threat": "malware_download", "tags": ["elf"], "date_added": "2026-12-23"}]}
            if "threatfox-api" in url:
                return {"data": [{"ioc_type": "ip:port", "ioc": "198.51.100.10:443", "threat_type": "botnet_cc", "malware_printable": "Cobalt Strike", "confidence_level": 100}]}
            if "mb-api" in url:
                return {"data": [{"sha256_hash": "a" * 64, "file_type": "exe", "signature": "AgentTesla", "first_seen": "2026-12-23"}]}
            raise AssertionError(url)

        res = ti.sync_abusech_iocs(org_id=1, auth_key="test-key", limit_per_feed=5, fetcher=fake_req)
        assert res["total_synced"] == 3
        assert res["counts"] == {"urlhaus": 1, "threatfox": 1, "malwarebazaar": 1}
        assert res["errors"] == {}

        rows = db_mod.q("SELECT feed, ioc_type, malware_family FROM threat_intel_iocs WHERE org_id=1 ORDER BY feed")
        assert len(rows) == 3
        assert [r["feed"] for r in rows] == ["malwarebazaar", "threatfox", "urlhaus"]

    tpl = open(os.path.join(os.path.dirname(__file__), "..", "app", "templates", "threat_intel.html"), encoding="utf-8").read()
    assert "style=" not in tpl
    assert "<script" not in tpl
    for th in re.findall(r"<th\b[^>]*>", tpl):
        assert 'scope="col"' in th or 'scope="row"' in th
