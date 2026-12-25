"""Tests for 630-Pillar Enterprise Server Posture Milestone (Pillars 621-630)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2060_server_posture_630p_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_630p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO ocr_text(ocr_id, text) VALUES (1, '   ')")
        con.execute("INSERT INTO oncall_overrides(schedule_id, username, start, end, who) VALUES (1, 'svc-ops', '2026-12-25T10:00:00Z', '2026-12-25T09:00:00Z', '')")
        con.execute("INSERT INTO opp_radar_events(org_id, item_id, event_type, actor, created_at) VALUES (1, 1, '', '', '')")
        con.execute("INSERT INTO opp_radar_items(org_id, dedup_key, title, est_value, fit_score, raw_sha256, first_seen, last_seen) VALUES (1, 'dk1', 'Test RFP', -100, 150, '', '2026-12-25', '2026-12-25')")
        con.execute("INSERT INTO opp_radar_watchlists(org_id, name, min_value, max_value, min_fit_score, created_at, updated_at) VALUES (1, '', 500, 100, 120, '2026-12-25', '2026-12-25')")
        con.execute("INSERT INTO org_assign_items(batch_id, table_name, row_pk, prev_org_id, new_org_id) VALUES (1, '', '', 1, 0)")
        con.execute("INSERT INTO patch_group_members(group_id, asset_id) VALUES (0, 0)")
        con.execute("INSERT INTO pathtrace_dns_records(org_id, fqdn, record_type, value) VALUES (1, '', 'BOGUS', '')")
        con.execute("INSERT INTO pathtrace_lb_vips(org_id, vip_name, vip_ip, vip_port, members_json) VALUES (1, 'vip1', '', 70000, '{bad')")
        con.execute("INSERT INTO pathtrace_nat_rules(org_id, rule_name, orig_dst, trans_dst) VALUES (1, '', '', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-ocr-text-audit", "server_ocr_text"),
            ("/api/v1/compliance/server-oncall-overrides-audit", "server_oncall_overrides"),
            ("/api/v1/compliance/server-opp-radar-events-audit", "server_opp_radar_events"),
            ("/api/v1/compliance/server-opp-radar-items-audit", "server_opp_radar_items"),
            ("/api/v1/compliance/server-opp-radar-watchlists-audit", "server_opp_radar_watchlists"),
            ("/api/v1/compliance/server-org-assign-items-audit", "server_org_assign_items"),
            ("/api/v1/compliance/server-patch-group-members-audit", "server_patch_group_members"),
            ("/api/v1/compliance/server-pathtrace-dns-records-audit", "server_pathtrace_dns_records"),
            ("/api/v1/compliance/server-pathtrace-lb-vips-audit", "server_pathtrace_lb_vips"),
            ("/api/v1/compliance/server-pathtrace-nat-rules-audit", "server_pathtrace_nat_rules"),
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
        assert rollup["summary"]["pillars_total"] >= 630
