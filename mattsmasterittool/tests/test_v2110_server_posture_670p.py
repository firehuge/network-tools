"""Tests for 670-Pillar / 770-Combined Enterprise Server Posture Milestone (Pillars 661-670)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2110_server_posture_670p_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_670p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO pw_history(user_id, pw_hash, ts) VALUES (1, '', '')")
        con.execute("INSERT INTO pw_reset_tokens(token_hash, user_id, exp, used, created_by, ts) VALUES ('tok1', 1, '', 0, '', '')")
        con.execute("INSERT INTO rbac_assign(username, template_key, ts, by_user) VALUES ('svc-ops', '', '', '')")
        con.execute("INSERT INTO rbac_idp_map(idp_group, template_key, ts, by_user) VALUES ('grp-ops', '', '', '')")
        con.execute("INSERT INTO rbac_perms(username, perm, org_id, ts, by_user) VALUES ('svc-ops', '*', 1, '', '')")
        con.execute("INSERT INTO rbac_templates(key, name, platform_admin, builtin, description) VALUES ('custom_admin', '', 1, 0, '')")
        con.execute("INSERT INTO report_favorites(username, org_id, report_key, created) VALUES ('svc-ops', 1, '', '')")
        con.execute("INSERT INTO report_schedules(view_id, freq, fmt, emails, owner, enabled) VALUES (1, 'daily', 'pdf', '', '', 1)")
        con.execute("INSERT INTO report_views(name, report, owner) VALUES ('', '', '')")
        con.execute("INSERT INTO revoked_session(sid, exp) VALUES ('', 0)")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-pw-history-audit", "server_pw_history"),
            ("/api/v1/compliance/server-pw-reset-tokens-audit", "server_pw_reset_tokens"),
            ("/api/v1/compliance/server-rbac-assign-audit", "server_rbac_assign"),
            ("/api/v1/compliance/server-rbac-idp-map-audit", "server_rbac_idp_map"),
            ("/api/v1/compliance/server-rbac-perms-audit", "server_rbac_perms"),
            ("/api/v1/compliance/server-rbac-templates-audit", "server_rbac_templates"),
            ("/api/v1/compliance/server-report-favorites-audit", "server_report_favorites"),
            ("/api/v1/compliance/server-report-schedules-audit", "server_report_schedules"),
            ("/api/v1/compliance/server-report-views-audit", "server_report_views"),
            ("/api/v1/compliance/server-revoked-session-audit", "server_revoked_session"),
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
        assert rollup["summary"]["pillars_total"] >= 670
