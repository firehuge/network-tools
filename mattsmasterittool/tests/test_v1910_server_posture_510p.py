"""Tests for 510-Pillar Server / 610 Combined Posture Milestone (Pillars 501-510)."""
import sqlite3
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, tenancy


def _setup(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_510p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    return TestClient(app)


def test_v1910_server_posture_510p_healthy_and_findings(tmp_path, monkeypatch):
    client = _setup(tmp_path, monkeypatch)

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("INSERT INTO bd_review_reviewers(review_id, opp_id, org_id, username) VALUES (?,?,?,?)", (1, 10, 1, "svc-ops"))
        con.execute("INSERT INTO bd_reviews(org_id, opp_id, color, scheduled, chair, status, signed_by) VALUES (?,?,?,?,?,?,?)", (1, 10, "Red", "2026-12-26", "svc-ops", "Completed", "svc-ops"))
        con.execute("INSERT INTO bd_saved_searches(name, owner, enabled, priority, last_status) VALUES (?,?,?,?,?)", ("Cloud Modernization", "svc-ops", 1, 5, "ok"))
        con.execute("INSERT INTO bd_scores(opp_id, criterion_id, score, who, ts) VALUES (?,?,?,?,?)", (10, 1, 85, "svc-ops", "2026-12-25T10:00:00Z"))
        con.execute("INSERT INTO bd_submission(opp_id, org_id, method, receipt_ref, receipt_sha256, submitted_by, ts) VALUES (?,?,?,?,?,?,?)", (10, 1, "Portal", "RCPT-510", "sha-rcpt-510", "svc-ops", "2026-12-25T10:00:00Z"))
        con.execute("INSERT INTO bd_vehicles(name, kind, contract_no, ceiling, ordering_end) VALUES (?,?,?,?,?)", ("Enterprise IT IDIQ", "IDIQ", "GS-35F-0001", 50000000.0, "2029-09-30"))
        con.execute("INSERT INTO bd_win_loss(opp_id, title, outcome, our_price, winning_price, bp_cost, lessons_learned, created_by) VALUES (?,?,?,?,?,?,?,?)", (10, "Cyber Ops", "Won", 1000000.0, 1000000.0, 25000.0, "Early prototype demo sealed technical score", "svc-ops"))
        con.execute("INSERT INTO capture_plans(framework_key, ctrl_id, title, instructions, who_role, renew_days) VALUES (?,?,?,?,?,?)", ("nist-800-53", "AC-2", "Account Review", "Export active accounts quarterly", "sec-ops", 90))
        con.execute("INSERT INTO cci_map(cci, nist, definition) VALUES (?,?,?)", ("CCI-999999", "AC-2", "Verify periodic account review."))
        con.execute("INSERT INTO cfg_export_state(dest_id, path, sha, version_id, ts) VALUES (?,?,?,?,?)", (1, "configs/edge-01.cfg", "sha-cfg-1", 1, "2026-12-25T10:00:00Z"))

    endpoints = [
        ("/api/v1/compliance/server-bd-review-reviewers-audit", "server_bd_review_reviewers"),
        ("/api/v1/compliance/server-bd-reviews-audit", "server_bd_reviews"),
        ("/api/v1/compliance/server-bd-saved-searches-audit", "server_bd_saved_searches"),
        ("/api/v1/compliance/server-bd-scores-audit", "server_bd_scores"),
        ("/api/v1/compliance/server-bd-submission-audit", "server_bd_submission"),
        ("/api/v1/compliance/server-bd-vehicles-audit", "server_bd_vehicles"),
        ("/api/v1/compliance/server-bd-win-loss-audit", "server_bd_win_loss"),
        ("/api/v1/compliance/server-capture-plans-audit", "server_capture_plans"),
        ("/api/v1/compliance/server-cci-map-audit", "server_cci_map"),
        ("/api/v1/compliance/server-cfg-export-state-audit", "server_cfg_export_state"),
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
    assert len(rollup["pillars"]) >= 510

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("INSERT INTO bd_review_reviewers(review_id, opp_id, org_id, username) VALUES (?,?,?,?)", (0, 0, 1, ""))
        con.execute("INSERT INTO bd_reviews(org_id, opp_id, color, scheduled, chair, status, signed_by) VALUES (?,?,?,?,?,?,?)", (1, 11, "Gold", "", "", "Completed", ""))
        con.execute("INSERT INTO bd_saved_searches(name, owner, enabled, priority, last_status) VALUES (?,?,?,?,?)", ("Broken Feed", "", 1, 0, "error"))
        con.execute("INSERT INTO bd_scores(opp_id, criterion_id, score, who, ts) VALUES (?,?,?,?,?)", (11, 1, 150, "", "2026-12-25T10:05:00Z"))
        con.execute("INSERT INTO bd_submission(opp_id, org_id, method, receipt_ref, receipt_sha256, submitted_by, ts) VALUES (?,?,?,?,?,?,?)", (11, 1, "Portal", "", "", "", "2026-12-25T10:05:00Z"))
        con.execute("INSERT INTO bd_vehicles(name, kind, contract_no, ceiling, ordering_end) VALUES (?,?,?,?,?)", ("Unnumbered Vehicle", "BPA", "", -100.0, ""))
        con.execute("INSERT INTO bd_win_loss(opp_id, title, outcome, our_price, winning_price, bp_cost, lessons_learned, created_by) VALUES (?,?,?,?,?,?,?,?)", (11, "Bad Entry", "Lost", -5.0, 0.0, -1.0, "", ""))
        con.execute("INSERT INTO capture_plans(framework_key, ctrl_id, title, instructions, who_role, renew_days) VALUES (?,?,?,?,?,?)", ("nist-800-53", "AU-9", "Log Audit", "", "", 0))
        con.execute("INSERT INTO cci_map(cci, nist, definition) VALUES (?,?,?)", ("CCI-999998", "", ""))
        con.execute("INSERT INTO cfg_export_state(dest_id, path, sha, version_id, ts) VALUES (?,?,?,?,?)", (2, "", "", 0, "2026-12-25T10:05:00Z"))

    for url, pillar in endpoints:
        r = client.get(url)
        assert r.status_code == 200
        body = r.json()
        assert body["status"] in ("warn", "fail"), f"{pillar} should flag findings: {body}"
        assert body["score"] < 100
        assert body["summary"]["findings_count"] >= 1
        for f in body["findings"]:
            assert f["code"] and f["resource"] and f["detail"]
