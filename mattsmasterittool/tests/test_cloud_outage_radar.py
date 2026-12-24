"""Tests for Upstream Cloud & SaaS Outage Radar in app/p4/statuspage.py."""
from __future__ import annotations

import os
import re
import tempfile

import pytest


def test_upstream_ssrf_allowlist_and_parsers():
    import app.main  # noqa: F401
    from app.p4 import statuspage as sp

    with pytest.raises(ValueError):
        sp._fetch_upstream_json("http://www.githubstatus.com/api/v2/summary.json")
    with pytest.raises(ValueError):
        sp._fetch_upstream_json("https://172.16.0.10/api/v2/summary.json")

    ind, desc, active = sp._parse_upstream_status(
        "statuspage_v2",
        {
            "status": {"indicator": "minor", "description": "Minor Service Outage"},
            "incidents": [{"status": "investigating"}, {"status": "resolved"}],
        },
    )
    assert ind == "minor"
    assert active == 1
    assert "Minor" in desc

    ind2, desc2, active2 = sp._parse_upstream_status(
        "gcp_incidents",
        [{"end": "2026-01-01T00:00:00Z"}, {"severity": "high", "external_desc": "Compute Engine latency"}],
    )
    assert ind2 == "critical"
    assert active2 == 1
    assert "Compute Engine" in desc2


def test_sync_upstream_cloud_status_persists_org_scoped(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-cloud-radar-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, statuspage as sp
        init13()

        org_id = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Radar Org", None, db_mod.now()))

        def fake_fetch(url: str):
            if "cloud.google.com" in url:
                return [{"end": "2026-01-01T00:00:00Z"}]
            return {
                "status": {"indicator": "none", "description": "All Systems Operational"},
                "incidents": [],
            }

        res = sp.sync_upstream_cloud_status(org_id, providers=["github", "cloudflare", "gcp"], fetcher=fake_fetch)
        assert res["checked"] == 3
        assert res["degraded"] == 0
        assert res["errors"] == 0

        rows = db_mod.q("SELECT provider_key, indicator, active_incidents FROM sp_upstream_providers WHERE org_id=? ORDER BY provider_key", (org_id,))
        assert len(rows) == 3
        assert [r["provider_key"] for r in rows] == ["cloudflare", "gcp", "github"]

    tpl = open(os.path.join(os.path.dirname(__file__), "..", "app", "templates", "statuspage.html"), encoding="utf-8").read()
    assert "style=" not in tpl
    assert "<script" not in tpl
    for th in re.findall(r"<th\b[^>]*>", tpl):
        assert 'scope="col"' in th or 'scope="row"' in th
