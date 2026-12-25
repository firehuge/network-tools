"""Tests for 640-Pillar Enterprise Server Posture Milestone (Pillars 631-640)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2070_server_posture_640p_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_640p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO people(full_name, status, end_date, years_experience) VALUES ('', 'Terminated', '', -2)")
        con.execute("INSERT INTO people_customers(person_id, org_id, role_hint, ts) VALUES (0, 0, '', '')")
        con.execute("INSERT INTO people_sync_queue(kind, status, done_by, done_ts) VALUES ('', 'Failed', '', '')")
        con.execute("INSERT INTO pm_baselines(project_id, n, ts, who, data) VALUES (0, 1, '', '', '{bad')")
        con.execute("INSERT INTO pm_deps(project_id, pred_id, succ_id, dep_type) VALUES (1, 10, 10, 'XX')")
        con.execute("INSERT INTO pm_events(project_id, ts, actor, action) VALUES (0, '', '', '')")
        con.execute("INSERT INTO pm_gates(task_id, project_id, status, signed_by, ts) VALUES (1, 1, 'Approved', '', '')")
        con.execute("INSERT INTO pm_links(project_id, task_id, kind, ref_id, who, ts) VALUES (1, 1, '', 0, '', '')")
        con.execute("INSERT INTO pm_raid(project_id, kind, title, owner, status, probability, impact, mitigation) VALUES (1, 'Risk', 'R1', '', 'Open', 9, 9, '')")
        con.execute("INSERT INTO poam_milestone_hist(item_id, org_id, ts, who, kind, text) VALUES (1, 1, '', '', '', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-people-audit", "server_people"),
            ("/api/v1/compliance/server-people-customers-audit", "server_people_customers"),
            ("/api/v1/compliance/server-people-sync-queue-audit", "server_people_sync_queue"),
            ("/api/v1/compliance/server-pm-baselines-audit", "server_pm_baselines"),
            ("/api/v1/compliance/server-pm-deps-audit", "server_pm_deps"),
            ("/api/v1/compliance/server-pm-events-audit", "server_pm_events"),
            ("/api/v1/compliance/server-pm-gates-audit", "server_pm_gates"),
            ("/api/v1/compliance/server-pm-links-audit", "server_pm_links"),
            ("/api/v1/compliance/server-pm-raid-audit", "server_pm_raid"),
            ("/api/v1/compliance/server-poam-milestone-hist-audit", "server_poam_milestone_hist"),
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
        assert rollup["summary"]["pillars_total"] >= 640
