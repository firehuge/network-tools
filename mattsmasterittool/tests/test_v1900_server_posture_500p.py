"""Tests for 500-Pillar Server / 600 Combined Posture Landmark (Pillars 491-500)."""
import sqlite3
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, tenancy


def _setup(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_500p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    return TestClient(app)


def test_v1900_server_posture_500p_landmark_healthy_and_findings(tmp_path, monkeypatch):
    client = _setup(tmp_path, monkeypatch)

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("INSERT INTO bd_gates(opp_id, gate, decision, score, signer, ts) VALUES (?,?,?,?,?,?)", (10, "G1", "approved", 88, "svc-ops", "2026-12-25T10:00:00Z"))
        con.execute("INSERT INTO bd_handoffs(opp_id, status, created_ids, who, ts) VALUES (?,?,?,?,?)", (10, "completed", "proj:1", "svc-ops", "2026-12-25T10:00:00Z"))
        con.execute("INSERT INTO bd_opps(number, name, owner, p_win, archived, est_value_low, est_value_high) VALUES (?,?,?,?,?,?,?)", ("OPP-500", "Platform Modernization", "svc-ops", 75, 0, 100000.0, 250000.0))
        con.execute("INSERT INTO bd_outline(org_id, opp_id, title, page_limit, owner, writer) VALUES (?,?,?,?,?,?)", (1, 10, "Executive Summary", 10, "svc-ops", "svc-ops"))
        con.execute("INSERT INTO bd_pricing(opp_id, description, qty, unit_cost, markup_pct) VALUES (?,?,?,?,?)", (10, "Support Hours", 100.0, 125.0, 15.0))
        con.execute("INSERT INTO bd_pwin_factors(name, weight, active) VALUES (?,?,?)", ("Incumbent Knowledge", 2.0, 1))
        con.execute("INSERT INTO bd_questions(org_id, opp_id, question, answer, answer_sha256, created_by) VALUES (?,?,?,?,?,?)", (1, 10, "Confirm SLA window?", "99.95% uptime", "sha-ans-1", "svc-ops"))
        con.execute("INSERT INTO bd_requirement_history(org_id, req_id, opp_id, old_text, new_text, changed_ts, changed_by) VALUES (?,?,?,?,?,?,?)", (1, 5, 10, "v1", "v2", "2026-12-25T10:00:00Z", "svc-ops"))
        con.execute("INSERT INTO bd_requirements(opp_id, text, req_type, owner, compliance) VALUES (?,?,?,?,?)", (10, "Must encrypt at rest", "Must", "svc-ops", "Compliant"))
        con.execute("INSERT INTO bd_review_comments(org_id, review_id, reviewer, severity, comment, disposition, resolver) VALUES (?,?,?,?,?,?,?)", (1, 1, "svc-ops", "Major", "Clarify DR RPO", "Resolved", "svc-ops"))

    endpoints = [
        ("/api/v1/compliance/server-bd-gates-audit", "server_bd_gates"),
        ("/api/v1/compliance/server-bd-handoffs-audit", "server_bd_handoffs"),
        ("/api/v1/compliance/server-bd-opps-audit", "server_bd_opps"),
        ("/api/v1/compliance/server-bd-outline-audit", "server_bd_outline"),
        ("/api/v1/compliance/server-bd-pricing-audit", "server_bd_pricing"),
        ("/api/v1/compliance/server-bd-pwin-factors-audit", "server_bd_pwin_factors"),
        ("/api/v1/compliance/server-bd-questions-audit", "server_bd_questions"),
        ("/api/v1/compliance/server-bd-requirement-history-audit", "server_bd_requirement_history"),
        ("/api/v1/compliance/server-bd-requirements-audit", "server_bd_requirements"),
        ("/api/v1/compliance/server-bd-review-comments-audit", "server_bd_review_comments"),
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
    assert len(rollup["pillars"]) >= 500

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("INSERT INTO bd_gates(opp_id, gate, decision, score, signer, ts) VALUES (?,?,?,?,?,?)", (11, "", "approved", 150, "", "2026-12-25T10:05:00Z"))
        con.execute("INSERT INTO bd_handoffs(opp_id, status, created_ids, who, ts) VALUES (?,?,?,?,?)", (11, "failed", "", "", "2026-12-25T10:05:00Z"))
        con.execute("INSERT INTO bd_opps(number, name, owner, p_win, archived, est_value_low, est_value_high) VALUES (?,?,?,?,?,?,?)", ("OPP-BAD", "Unowned Opp", "", 120, 0, 500000.0, 100000.0))
        con.execute("INSERT INTO bd_outline(org_id, opp_id, title, page_limit, owner, writer) VALUES (?,?,?,?,?,?)", (1, 11, "", -5, "", ""))
        con.execute("INSERT INTO bd_pricing(opp_id, description, qty, unit_cost, markup_pct) VALUES (?,?,?,?,?)", (11, "Bad Line", 0.0, -10.0, 600.0))
        con.execute("INSERT INTO bd_pwin_factors(name, weight, active) VALUES (?,?,?)", ("", 0.0, 1))
        con.execute("INSERT INTO bd_questions(org_id, opp_id, question, answer, answer_sha256, created_by) VALUES (?,?,?,?,?,?)", (1, 11, "", "Unverified answer", "", ""))
        con.execute("INSERT INTO bd_requirement_history(org_id, req_id, opp_id, old_text, new_text, changed_ts, changed_by) VALUES (?,?,?,?,?,?,?)", (1, 0, 11, "v1", "v2", "", ""))
        con.execute("INSERT INTO bd_requirements(opp_id, text, req_type, owner, compliance) VALUES (?,?,?,?,?)", (11, "", "Must", "", "Non-Compliant"))
        con.execute("INSERT INTO bd_review_comments(org_id, review_id, reviewer, severity, comment, disposition, resolver) VALUES (?,?,?,?,?,?,?)", (1, 2, "", "Critical", "Missing compliance matrix", "Open", ""))

    for url, pillar in endpoints:
        r = client.get(url)
        assert r.status_code == 200
        body = r.json()
        assert body["status"] in ("warn", "fail"), f"{pillar} should flag findings: {body}"
        assert body["score"] < 100
        assert body["summary"]["findings_count"] >= 1
        for f in body["findings"]:
            assert f["code"] and f["resource"] and f["detail"]
