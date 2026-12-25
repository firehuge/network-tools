"""Tests for 520-Pillar Server / 620 Combined Posture Milestone (Pillars 511-520)."""
import sqlite3
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, tenancy


def _setup(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_520p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    return TestClient(app)


def test_v1920_server_posture_520p_healthy_and_findings(tmp_path, monkeypatch):
    client = _setup(tmp_path, monkeypatch)

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("INSERT INTO cfg_versions(asset_id, ts, sha, size, baseline, baseline_by) VALUES (?,?,?,?,?,?)", (1, "2026-12-25T10:00:00Z", "sha-cfg-v1", 2048, 1, "svc-ops"))
        con.execute("INSERT INTO change_findings(change_id, finding_id, who, ts) VALUES (?,?,?,?)", (1, 10, "svc-ops", "2026-12-25T10:00:00Z"))
        con.execute("INSERT INTO change_freeze(name, start, end, reason, who, ts) VALUES (?,?,?,?,?,?)", ("Holiday Freeze", "2026-12-24", "2026-12-26", "Peak uptime", "svc-ops", "2026-12-20"))
        con.execute("INSERT INTO change_incidents(change_id, ticket_id, who, ts) VALUES (?,?,?,?)", (1, 20, "svc-ops", "2026-12-25T10:00:00Z"))
        con.execute("INSERT INTO change_items(change_id, kind, ref_id, label) VALUES (?,?,?,?)", (1, "asset", 5, "core-sw-01"))
        con.execute("INSERT INTO change_notes(change_id, ts, author, note) VALUES (?,?,?,?)", (1, "2026-12-25T10:00:00Z", "svc-ops", "Verified rollback plan."))
        con.execute("INSERT INTO checklist(asset_id, control_pk, status, evidence, finding_details, who, ts) VALUES (?,?,?,?,?,?,?)", (1, 1, "Not a Finding", "ev-01.json", "", "svc-ops", "2026-12-25"))
        con.execute("INSERT INTO checklist_history(asset_id, control_pk, old, new, who, ts) VALUES (?,?,?,?,?,?)", (1, 1, "Open", "Not a Finding", "svc-ops", "2026-12-25T10:00:00Z"))
        con.execute("INSERT INTO cis_controls_catalog(safeguard, control_no, ig1, ig2, ig3, title, source) VALUES (?,?,?,?,?,?,?)", ("SG-99.1", 1, 1, 1, 1, "Inventory Hardware Assets", "cis-v8"))
        con.execute("INSERT INTO cis_ctrl_map(framework_id, control_pk, safeguard, controls_version, source) VALUES (?,?,?,?,?)", (1, 1, "SG-99.1", "v8.1", "crosswalk"))

    endpoints = [
        ("/api/v1/compliance/server-cfg-versions-audit", "server_cfg_versions"),
        ("/api/v1/compliance/server-change-findings-audit", "server_change_findings"),
        ("/api/v1/compliance/server-change-freeze-audit", "server_change_freeze"),
        ("/api/v1/compliance/server-change-incidents-audit", "server_change_incidents"),
        ("/api/v1/compliance/server-change-items-audit", "server_change_items"),
        ("/api/v1/compliance/server-change-notes-audit", "server_change_notes"),
        ("/api/v1/compliance/server-checklist-audit", "server_checklist"),
        ("/api/v1/compliance/server-checklist-history-audit", "server_checklist_history"),
        ("/api/v1/compliance/server-cis-controls-catalog-audit", "server_cis_controls_catalog"),
        ("/api/v1/compliance/server-cis-ctrl-map-audit", "server_cis_ctrl_map"),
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
    assert len(rollup["pillars"]) == 520

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("INSERT INTO cfg_versions(asset_id, ts, sha, size, baseline, baseline_by) VALUES (?,?,?,?,?,?)", (2, "2026-12-25T10:05:00Z", "", -10, 1, ""))
        con.execute("INSERT INTO change_findings(change_id, finding_id, who, ts) VALUES (?,?,?,?)", (0, 0, "", "2026-12-25T10:05:00Z"))
        con.execute("INSERT INTO change_freeze(name, start, end, reason, who, ts) VALUES (?,?,?,?,?,?)", ("", "2026-12-28", "2026-12-20", "", "", "2026-12-25"))
        con.execute("INSERT INTO change_incidents(change_id, ticket_id, who, ts) VALUES (?,?,?,?)", (0, 0, "", "2026-12-25T10:05:00Z"))
        con.execute("INSERT INTO change_items(change_id, kind, ref_id, label) VALUES (?,?,?,?)", (0, "", 0, ""))
        con.execute("INSERT INTO change_notes(change_id, ts, author, note) VALUES (?,?,?,?)", (0, "2026-12-25T10:05:00Z", "", ""))
        con.execute("INSERT INTO checklist(asset_id, control_pk, status, evidence, finding_details, who, ts) VALUES (?,?,?,?,?,?,?)", (2, 2, "Open", "", "", "", "2026-12-25"))
        con.execute("INSERT INTO checklist_history(asset_id, control_pk, old, new, who, ts) VALUES (?,?,?,?,?,?)", (0, 2, "Open", "Closed", "", ""))
        con.execute("INSERT INTO cis_controls_catalog(safeguard, control_no, ig1, ig2, ig3, title, source) VALUES (?,?,?,?,?,?,?)", ("SG-BAD", 0, 0, 0, 0, "", "cis-v8"))
        con.execute("INSERT INTO cis_ctrl_map(framework_id, control_pk, safeguard, controls_version, source) VALUES (?,?,?,?,?)", (0, 2, "", "v8.1", ""))

    for url, pillar in endpoints:
        r = client.get(url)
        assert r.status_code == 200
        body = r.json()
        assert body["status"] in ("warn", "fail"), f"{pillar} should flag findings: {body}"
        assert body["score"] < 100
        assert body["summary"]["findings_count"] >= 1
        for f in body["findings"]:
            assert f["code"] and f["resource"] and f["detail"]
