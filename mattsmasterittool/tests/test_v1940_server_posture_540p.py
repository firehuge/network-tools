"""Tests for Enterprise Server Posture 540-Pillar Milestone (Pillars 531-540)."""
import sqlite3
from fastapi.testclient import TestClient
from app import db
from app.main import app
from app.p4 import grc, tenancy


def test_v1940_server_posture_540p_milestone(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_540p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO cmp_policies(org_id, name, effective_date, renewal_days, summary, required_groups, active) VALUES (1, 'Access Policy', '', 500, '', '', 1)")
        con.execute("INSERT INTO cmp_policy_acks(policy_id, username, version, ts, esign_id) VALUES (1, '', '', '', NULL)")
        con.execute("INSERT INTO cmp_qbr_snapshots(org_id, title, period_from, period_to, html, sha256, cdrl_id) VALUES (1, 'Q4 QBR', '', '', '', '', NULL)")
        con.execute("INSERT INTO conmon_poam_links(org_id, source_key, source_table, source_id, poam_id, severity, status, promoted_by, promoted_at) VALUES (1, 'k1', 'findings', '1', 10, 'critical', 'active', '', '')")
        con.execute('INSERT INTO conmon_runs(system_id, month, ts, "by", summary) VALUES (NULL, ?, ?, ?, ?)', ("", "", "", ""))
        con.execute("INSERT INTO contact_role_defs(org_id, name, active) VALUES (NULL, '', 0)")
        con.execute("INSERT INTO control_class(framework_key, ctrl_id, class, basis, evidence_kind, state, source, reason, ai_disabled, reviewed_by, reviewed_ts) VALUES ('nist', 'AC-1', 'A', 'manual', '', 'none', 'seed', '', 1, '', '')")
        con.execute("INSERT INTO control_class_hist(framework_key, ctrl_id, old_state, new_state, reason, who, ts) VALUES ('nist', 'AC-1', 'decides', 'none', '', '', '')")
        con.execute("INSERT INTO control_evidence_policy(framework_key, ctrl_id, max_age_days, required_kinds, set_by, set_ts) VALUES ('nist', 'AC-1', 500, '', '', '')")
        con.execute("INSERT INTO crosswalk_custom_text(org_id, pack_key, req_id, description, imported_by, imported_ts) VALUES (1, 'fed', 'R-1', 'short', '', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-cmp-policies-audit", "CMP_POLICY_NO_EFFECTIVE_DATE"),
            ("/api/v1/compliance/server-cmp-policy-acks-audit", "POLICY_ACK_NO_ESIGN"),
            ("/api/v1/compliance/server-cmp-qbr-snapshots-audit", "QBR_SNAPSHOT_NO_SHA256"),
            ("/api/v1/compliance/server-conmon-poam-links-audit", "CONMON_POAM_NO_PROMOTION_ATTRIB"),
            ("/api/v1/compliance/server-conmon-runs-audit", "CONMON_RUN_NO_SYSTEM"),
            ("/api/v1/compliance/server-contact-role-defs-audit", "CONTACT_ROLE_BLANK_NAME"),
            ("/api/v1/compliance/server-control-class-audit", "CONTROL_CLASS_UNDECIDED"),
            ("/api/v1/compliance/server-control-class-hist-audit", "CONTROL_HIST_STATE_REGRESSION"),
            ("/api/v1/compliance/server-control-evidence-policy-audit", "EVIDENCE_POLICY_MAX_AGE"),
            ("/api/v1/compliance/server-crosswalk-custom-text-audit", "CROSSWALK_TEXT_TOO_SHORT"),
        ]
        for path, expected_code in endpoints:
            r = client.get(path)
            assert r.status_code == 200, f"{path}: {r.status_code}"
            body = r.json()
            codes = {f["code"] for f in body["findings"]}
            assert expected_code in codes, f"{path}: missing {expected_code} in {codes}"
            assert body["summary"]["findings_count"] == len(body["findings"])
            rmd = client.get(path + "?format=md")
            assert rmd.status_code == 200
            assert "text/markdown" in rmd.headers.get("content-type", "")

        rdata = grc.audit_enterprise_server_posture()
        assert rdata["summary"]["pillars_total"] >= 540
