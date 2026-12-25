"""Tests for 660-Pillar / 760-Combined Enterprise Server Posture Milestone (Pillars 651-660)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2090_server_posture_660p_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_660p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO price_treasury_rates_cache(record_date, security_desc, avg_interest_rate_amt, fetched_ts) VALUES ('2026-12-01', 'T-Note', -1.0, '')")
        con.execute("INSERT INTO problem_actions(problem_id, title, owner, due, done) VALUES (1, '', '', '', 0)")
        con.execute("INSERT INTO problem_links(problem_id, kind, ref_id, ts, who) VALUES (1, '', 0, '', '')")
        con.execute("INSERT INTO problem_whys(problem_id, why, answer, ts, who) VALUES (1, '', '', '', '')")
        con.execute("INSERT INTO problems(title, status, owner, root_cause) VALUES ('P1', 'Closed', '', '')")
        con.execute("INSERT INTO profile_assignment(scope_kind, profile_id, profile_version, applied_by, applied_ts, active) VALUES ('org', 'fedramp', '1.0', '', '', 1)")
        con.execute("INSERT INTO profile_deviation(setting_key, justification, expires, state, decided_by, decided_ts) VALUES ('tls_min', '', '', 'approved', '', '')")
        con.execute("INSERT INTO profile_drift(run_id, setting_key, expected, actual, status) VALUES (1, '', '1.3', '1.2', 'drift')")
        con.execute("INSERT INTO profile_drift_run(scope_kind, ts, who, profile_id) VALUES ('org', '', '', '')")
        con.execute("INSERT INTO pw_blocklist_custom(entry, added_at, added_by) VALUES ('', '', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-price-treasury-rates-cache-audit", "server_price_treasury_rates_cache"),
            ("/api/v1/compliance/server-problem-actions-audit", "server_problem_actions"),
            ("/api/v1/compliance/server-problem-links-audit", "server_problem_links"),
            ("/api/v1/compliance/server-problem-whys-audit", "server_problem_whys"),
            ("/api/v1/compliance/server-problems-audit", "server_problems"),
            ("/api/v1/compliance/server-profile-assignment-audit", "server_profile_assignment"),
            ("/api/v1/compliance/server-profile-deviation-audit", "server_profile_deviation"),
            ("/api/v1/compliance/server-profile-drift-audit", "server_profile_drift"),
            ("/api/v1/compliance/server-profile-drift-run-audit", "server_profile_drift_run"),
            ("/api/v1/compliance/server-pw-blocklist-custom-audit", "server_pw_blocklist_custom"),
        ]
        for ep, pillar in endpoints:
            r = client.get(ep)
            assert r.status_code == 200, f"{ep} failed: {r.text}"
            body = r.json()
            assert body["pillar"] == pillar
            assert body["summary"]["findings_count"] >= 1
            assert len(body["findings"]) >= 1
            rmd = client.get(ep + "?format=md")
            assert rmd.status_code == 200
            assert "#" in rmd.text

        rollup = grc.audit_enterprise_server_posture()
        assert rollup["summary"]["pillars_total"] >= 660
