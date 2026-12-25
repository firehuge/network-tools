import sqlite3
"""Tests for 490-Pillar Enterprise Server Posture Milestone (590 Combined, Pillars 481-490)."""
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, tenancy


def _setup(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_490p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    return TestClient(app)


def test_v1890_server_posture_490p_healthy_and_findings(tmp_path, monkeypatch):
    client = _setup(tmp_path, monkeypatch)

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute(
            "INSERT INTO api_idem(client_id, key, method, path, body_hash, status, response, created, token_id) VALUES (?,?,?,?,?,?,?,?,?)",
            ("cli-1", "k-ok", "POST", "/api/v1/assets", "sha256-ok", 200, "{}", 1700000000.0, "tok-1"),
        )
        con.execute("INSERT INTO asset_frameworks(asset_id, framework_id) VALUES (?,?)", (1, 1))
        con.execute(
            "INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES (?,?,?,?,?)",
            (10, "2026-12-25T10:00:00Z", "svc-ops", "review", "Initial capture sync"),
        )
        con.execute(
            "INSERT INTO bd_capture_plan(opp_id, win_themes, ptw_low, ptw_high, updated_by, ts) VALUES (?,?,?,?,?,?)",
            (10, "Zero-trust automation", 100000.0, 150000.0, "svc-ops", "2026-12-25T10:00:00Z"),
        )
        con.execute("INSERT INTO bd_criteria(name, weight, active) VALUES (?,?,?)", ("Technical Fit", 5, 1))
        con.execute(
            "INSERT INTO bd_documents(org_id, opp_id, kind, filename, sha256, uploaded_by, ts) VALUES (?,?,?,?,?,?,?)",
            (1, 10, "RFP", "rfp-v1.pdf", "abc123def456", "svc-ops", "2026-12-25T10:00:00Z"),
        )
        con.execute("INSERT INTO bd_feed_budget(day, source, used) VALUES (?,?,?)", ("2026-12-25", "sam-gov", 42))
        con.execute(
            "INSERT INTO bd_feed_items(source, source_id, sha256, status, opp_id, decided_by) VALUES (?,?,?,?,?,?)",
            ("sam-gov", "OPP-100", "sha-item-1", "promoted", 10, "svc-ops"),
        )
        con.execute(
            "INSERT INTO bd_feed_runs(ts, trigger, status, http_status, items, sha256, error, who) VALUES (?,?,?,?,?,?,?,?)",
            ("2026-12-25T10:00:00Z", "cron", "ok", 200, 12, "sha-run-1", "", "svc-ops"),
        )
        con.execute("INSERT INTO bd_gate_defs(code, name, signer_role, sort) VALUES (?,?,?,?)", ("G99", "Final Review", "capture-lead", 99))

    endpoints = [
        ("/api/v1/compliance/server-api-idem-audit", "server_api_idem"),
        ("/api/v1/compliance/server-asset-frameworks-audit", "server_asset_frameworks"),
        ("/api/v1/compliance/server-bd-activity-audit", "server_bd_activity"),
        ("/api/v1/compliance/server-bd-capture-plan-audit", "server_bd_capture_plan"),
        ("/api/v1/compliance/server-bd-criteria-audit", "server_bd_criteria"),
        ("/api/v1/compliance/server-bd-documents-audit", "server_bd_documents"),
        ("/api/v1/compliance/server-bd-feed-budget-audit", "server_bd_feed_budget"),
        ("/api/v1/compliance/server-bd-feed-items-audit", "server_bd_feed_items"),
        ("/api/v1/compliance/server-bd-feed-runs-audit", "server_bd_feed_runs"),
        ("/api/v1/compliance/server-bd-gate-defs-audit", "server_bd_gate_defs"),
    ]

    for url, pillar in endpoints:
        r = client.get(url)
        assert r.status_code == 200, url
        body = r.json()
        assert body["pillar"] == pillar
        assert body["status"] == "pass", f"{pillar}: {body}"
        assert body["score"] == 100
        assert body["summary"]["findings_count"] == 0
        rmd = client.get(f"{url}?format=md")
        assert rmd.status_code == 200
        assert "Audit" in rmd.text

    rollup = grc.audit_enterprise_server_posture()
    assert len(rollup["pillars"]) >= 490

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute(
            "INSERT INTO api_idem(client_id, key, method, path, body_hash, status, response, created, token_id) VALUES (?,?,?,?,?,?,?,?,?)",
            ("cli-2", "k-bad", "POST", "/api/v1/assets", "", 503, "{}", 1700000001.0, ""),
        )
        con.execute("INSERT INTO asset_frameworks(asset_id, framework_id) VALUES (?,?)", (0, -1))
        con.execute("INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES (?,?,?,?,?)", (0, "2026-12-25T10:05:00Z", "", "", "bad"))
        con.execute(
            "INSERT INTO bd_capture_plan(opp_id, win_themes, ptw_low, ptw_high, updated_by, ts) VALUES (?,?,?,?,?,?)",
            (99, "", 200000.0, 100000.0, "", "2026-12-25T10:05:00Z"),
        )
        con.execute("INSERT INTO bd_criteria(name, weight, active) VALUES (?,?,?)", ("", 0, 1))
        con.execute(
            "INSERT INTO bd_documents(org_id, opp_id, kind, filename, sha256, uploaded_by, ts) VALUES (?,?,?,?,?,?,?)",
            (1, 99, "RFP", "", "", "", "2026-12-25T10:05:00Z"),
        )
        con.execute("INSERT INTO bd_feed_budget(day, source, used) VALUES (?,?,?)", ("2026-12-25", "bad-feed", -5))
        con.execute("INSERT INTO bd_feed_budget(day, source, used) VALUES (?,?,?)", ("2026-12-25", "cap-feed", 1200))
        con.execute(
            "INSERT INTO bd_feed_items(source, source_id, sha256, status, opp_id, decided_by) VALUES (?,?,?,?,?,?)",
            ("sam-gov", "OPP-BAD", "", "promoted", 0, ""),
        )
        con.execute(
            "INSERT INTO bd_feed_runs(ts, trigger, status, http_status, items, sha256, error, who) VALUES (?,?,?,?,?,?,?,?)",
            ("2026-12-25T10:05:00Z", "cron", "failed", 502, 5, "", "upstream timeout", "svc-ops"),
        )
        con.execute("INSERT INTO bd_gate_defs(code, name, signer_role, sort) VALUES (?,?,?,?)", ("GBAD", "", "", -1))

    for url, pillar in endpoints:
        r = client.get(url)
        assert r.status_code == 200
        body = r.json()
        assert body["status"] in ("warn", "fail"), f"{pillar} should flag findings: {body}"
        assert body["score"] < 100
        assert body["summary"]["findings_count"] >= 1
        for f in body["findings"]:
            assert f["code"] and f["resource"] and f["detail"]
