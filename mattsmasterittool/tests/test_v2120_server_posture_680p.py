"""Tests for 680-Pillar / 780-Combined Enterprise Server Posture Milestone (Pillars 671-680)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2120_server_posture_680p_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_680p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO rs_allow(org_id, pattern, added_by, ts) VALUES (1, '*', '', '')")
        con.execute("INSERT INTO rs_runs(sched_id, status, sha256) VALUES (1, 'failed', '')")
        con.execute("INSERT INTO rs_schedules(name, owner, report_key, fmt, freq, cron, tz, enabled, fail_count, needs_review) VALUES ('S1', '', 'rep1', 'pdf', 'daily', '0 0 * * *', 'UTC', 1, 3, 1)")
        con.execute("INSERT INTO sam_alerted(k, ts) VALUES ('', '')")
        con.execute("INSERT INTO sam_assign(product_id, org_id, username) VALUES (0, 1, '')")
        con.execute("INSERT INTO sam_entitlements(product_id, qty, unit_cost, vendor, end_date) VALUES (1, 0, -5.0, '', '')")
        con.execute("INSERT INTO sam_hosts(host, procs, cores) VALUES ('srv-01', 0, 0)")
        con.execute("INSERT INTO sam_inventory(host, software, version, seen) VALUES ('', '', '', '')")
        con.execute("INSERT INTO sam_opportunities(notice_id, title, award_amount, raw_sha256, last_seen) VALUES ('N-1', '', -10.0, '', '')")
        con.execute("INSERT INTO sam_org_hosts(org_id, host, procs, cores) VALUES (1, 'srv-02', 0, 0)")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-rs-allow-audit", "server_rs_allow"),
            ("/api/v1/compliance/server-rs-runs-audit", "server_rs_runs"),
            ("/api/v1/compliance/server-rs-schedules-audit", "server_rs_schedules"),
            ("/api/v1/compliance/server-sam-alerted-audit", "server_sam_alerted"),
            ("/api/v1/compliance/server-sam-assign-audit", "server_sam_assign"),
            ("/api/v1/compliance/server-sam-entitlements-audit", "server_sam_entitlements"),
            ("/api/v1/compliance/server-sam-hosts-audit", "server_sam_hosts"),
            ("/api/v1/compliance/server-sam-inventory-audit", "server_sam_inventory"),
            ("/api/v1/compliance/server-sam-opportunities-audit", "server_sam_opportunities"),
            ("/api/v1/compliance/server-sam-org-hosts-audit", "server_sam_org_hosts"),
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
        assert rollup["summary"]["pillars_total"] >= 680
