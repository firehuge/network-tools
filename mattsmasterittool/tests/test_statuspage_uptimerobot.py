"""Tests for UptimeRobot v2 external monitor sync into MMIT Status Page."""
from __future__ import annotations

import os
import re
import tempfile

import pytest


def test_uptimerobot_status_mapping():
    import app.main  # noqa: F401
    from app.p4 import statuspage as sp

    assert sp.map_uptimerobot_status(2) == "Operational"
    assert sp.map_uptimerobot_status(8) == "Degraded Performance"
    assert sp.map_uptimerobot_status(9) == "Major Outage"
    assert sp.map_uptimerobot_status(0) == "Under Maintenance"


def test_uptimerobot_sync_idempotent_and_private_by_default(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-ur-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, statuspage as sp
        init13()
        org = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("UR Org", None, db_mod.now()))

        sample_1 = {
            "stat": "ok",
            "monitors": [
                {"id": 1001, "friendly_name": "Public Portal", "url": "https://portal.example.org", "status": 2},
                {"id": 1002, "friendly_name": "API Gateway", "url": "https://api.example.org", "status": 9},
            ],
        }
        r1 = sp.sync_uptimerobot_monitors(org, api_key="test-key", fetcher=lambda _k: sample_1)
        assert r1["created"] == 2
        assert r1["updated"] == 0
        assert r1["total"] == 2

        # Second sync updates status cleanly without duplicating rows
        sample_2 = {
            "stat": "ok",
            "monitors": [
                {"id": 1001, "friendly_name": "Public Portal", "url": "https://portal.example.org", "status": 2},
                {"id": 1002, "friendly_name": "API Gateway", "url": "https://api.example.org", "status": 8},
            ],
        }
        r2 = sp.sync_uptimerobot_monitors(org, api_key="test-key", fetcher=lambda _k: sample_2)
        assert r2["created"] == 0
        assert r2["updated"] == 2

        rows = db_mod.q("SELECT name, status, public FROM sp_components WHERE org_id=? ORDER BY name", (org,))
        assert len(rows) == 2
        assert all(int(r["public"]) == 0 for r in rows)
        by_name = {r["name"]: r["status"] for r in rows}
        assert by_name["API Gateway"] == "Degraded Performance"
        assert by_name["Public Portal"] == "Operational"


def test_uptimerobot_ssrf_allowlist_and_template_hygiene():
    import app.main  # noqa: F401
    from app.p4 import statuspage as sp

    with pytest.raises(ValueError):
        sp._uptimerobot_fetch_monitors("k", base_url="http://api.uptimerobot.com/v2")
    with pytest.raises(ValueError):
        sp._uptimerobot_fetch_monitors("k", base_url="https://172.16.0.10/v2")

    tpl = open(os.path.join(os.path.dirname(__file__), "..", "app", "templates", "statuspage.html"), encoding="utf-8").read()
    assert "style=" not in tpl
    assert "<script" not in tpl
    for th in re.findall(r"<th\b[^>]*>", tpl):
        assert 'scope="col"' in th or 'scope="row"' in th
