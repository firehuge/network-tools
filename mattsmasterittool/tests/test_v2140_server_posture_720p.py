"""Tests for 720-Pillar / 820-Combined Enterprise Server Posture Milestone (Pillars 701-720)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2140_server_posture_720p_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_720p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO sn_links(conn_id, kind, local_id, sys_id, last_error) VALUES (1, 'incident', 1, '', 'timeout')")
        con.execute("INSERT INTO snmp_trap_drops(day, src_ip, reason, n) VALUES ('2026-12-25', '192.0.2.10', 'bad_auth', 25)")
        con.execute("INSERT INTO snmp_trap_engines(engine_id, asset_id, who, ts) VALUES ('', 1, '', '')")
        con.execute("INSERT INTO snmp_trap_pan_alias(asset_id, name, canon) VALUES (1, '', '')")
        con.execute("INSERT INTO snmp_trap_pan_pending(asset_id, key, event, first_epoch) VALUES (1, 'k1', '', 0)")
        con.execute("INSERT INTO snmp_trap_state(asset_id, kind, key, open, alert_id) VALUES (1, 'bgp', 'peer1', 1, NULL)")
        con.execute("INSERT INTO snmp_traps(src_ip, version, sec_level) VALUES ('192.0.2.10', 'v2c', 'noAuthNoPriv')")
        con.execute("INSERT INTO sp_components(name, status) VALUES ('', 'Outage')")
        con.execute("INSERT INTO sp_incidents(title, status, resolved, who) VALUES ('', 'resolved', '', '')")
        con.execute("INSERT INTO sp_updates(incident_id, ts, body, who) VALUES (1, '', '', '')")
        con.execute("INSERT INTO sprs_assess(system_id, name, score, has_ssp) VALUES (1, 'Sys1', 50, 0)")
        con.execute("INSERT INTO ssg_content_log(action, who, sha256, version) VALUES ('import', '', '', '')")
        con.execute("INSERT INTO sso_replay(id, exp) VALUES ('', 0)")
        con.execute("INSERT INTO stock_disposals(asset_id, method, cert_ref, witness, performed_by) VALUES (1, '', '', '', '')")
        con.execute("INSERT INTO stock_events(asset_id, ts, actor, new_state) VALUES (1, '', '', '')")
        con.execute("INSERT INTO stv_artifacts(asset_id, control_pk, kind, who, sha256) VALUES (1, 1, 'cmd', '', '')")
        con.execute("INSERT INTO stv_rule_art(asset_id, control_pk, rule_id, result, ts) VALUES (1, 1, 'R-1', 'fail', '')")
        con.execute("INSERT INTO stv_snapshots(asset_id, label, data, who, ts) VALUES (1, '', '', '', '')")
        con.execute("INSERT INTO team_members(team_id, person_id, member_role, ts) VALUES (1, 1, '', '')")
        con.execute("INSERT INTO teaming(org_id, partner_name, partner_uei, doc_sha256, status, exclusion_checked_ts) VALUES (1, 'PartnerA', '', '', 'Active', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-sn-links-audit", "server_sn_links"),
            ("/api/v1/compliance/server-snmp-trap-drops-audit", "server_snmp_trap_drops"),
            ("/api/v1/compliance/server-snmp-trap-engines-audit", "server_snmp_trap_engines"),
            ("/api/v1/compliance/server-snmp-trap-pan-alias-audit", "server_snmp_trap_pan_alias"),
            ("/api/v1/compliance/server-snmp-trap-pan-pending-audit", "server_snmp_trap_pan_pending"),
            ("/api/v1/compliance/server-snmp-trap-state-audit", "server_snmp_trap_state"),
            ("/api/v1/compliance/server-snmp-traps-audit", "server_snmp_traps"),
            ("/api/v1/compliance/server-sp-components-audit", "server_sp_components"),
            ("/api/v1/compliance/server-sp-incidents-audit", "server_sp_incidents"),
            ("/api/v1/compliance/server-sp-updates-audit", "server_sp_updates"),
            ("/api/v1/compliance/server-sprs-assess-audit", "server_sprs_assess"),
            ("/api/v1/compliance/server-ssg-content-log-audit", "server_ssg_content_log"),
            ("/api/v1/compliance/server-sso-replay-audit", "server_sso_replay"),
            ("/api/v1/compliance/server-stock-disposals-audit", "server_stock_disposals"),
            ("/api/v1/compliance/server-stock-events-audit", "server_stock_events"),
            ("/api/v1/compliance/server-stv-artifacts-audit", "server_stv_artifacts"),
            ("/api/v1/compliance/server-stv-rule-art-audit", "server_stv_rule_art"),
            ("/api/v1/compliance/server-stv-snapshots-audit", "server_stv_snapshots"),
            ("/api/v1/compliance/server-team-members-audit", "server_team_members"),
            ("/api/v1/compliance/server-teaming-audit", "server_teaming"),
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
        assert rollup["summary"]["pillars_total"] >= 720
