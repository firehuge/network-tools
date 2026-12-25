"""v18.8.0-beta.1: 480-Pillar Enterprise Server Posture Milestone (580 Combined, Pillars 471-480)."""
import os
os.environ.setdefault("ITOPS_POLLER", "0")
os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
os.environ.setdefault("ITOPS_P4", "0")
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app import db
from app.p4 import tenancy


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_480p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_471_480 = [
    "/api/v1/compliance/server-opp-radar-source-https-and-sync-health-audit",
    "/api/v1/compliance/server-org-member-privileged-role-sprawl-audit",
    "/api/v1/compliance/server-oscal-ar-diff-regression-and-sha256-audit",
    "/api/v1/compliance/server-page-log-delivery-failure-audit",
    "/api/v1/compliance/server-page-unacknowledged-critical-alert-audit",
    "/api/v1/compliance/server-pam-history-secret-rotation-attribution-audit",
    "/api/v1/compliance/server-patch-group-auto-schedule-and-window-audit",
    "/api/v1/compliance/server-path-trace-hop-deny-and-spof-audit",
    "/api/v1/compliance/server-path-trace-spof-and-ha-resilience-audit",
    "/api/v1/compliance/server-org-assign-batch-audit-trail-and-note-audit",
]


def test_enterprise_server_posture_480_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 480
    for route in ROUTES_471_480:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillars_471_480_findings(client):
    _, db = client
    from app.p4 import grc
    db.ex("INSERT INTO opp_radar_sources(org_id, name, endpoint_url, enabled, last_status, last_error, created_at) VALUES (1, 'feed1', 'http://feed.example.test', 1, 'error', '500', '2026-01-01')")
    db.ex("INSERT INTO org_members(username, org_id, role) VALUES ('svc-ops', 1, '')")
    db.ex("INSERT INTO oscal_ar_diffs(org_id, title, baseline_label, current_label, baseline_sha256, current_sha256, newly_failing_count, created_by, created_ts) VALUES (1, 'Q4', 'b1', 'c1', '', '', 3, 'svc-ops', '2026-01-01')")
    db.ex("INSERT INTO page_log(page_id, target, channel, result) VALUES (1, 'svc-ops', 'sms', 'error: gateway timeout')")
    db.ex("INSERT INTO pages(title, severity, status, acked_by) VALUES ('DB Down', 'critical', 'Triggered', '')")
    db.ex("INSERT INTO pam_history(cred_id, who, secret_enc, reason) VALUES (1, '', '', '')")
    db.ex("INSERT INTO patch_groups(name, maint_day, maint_time, auto_enabled, last_auto_run) VALUES ('Linux', '', '', 1, '')")
    db.ex("INSERT INTO path_trace_hops(trace_id, hop_order, stage, device_name, verdict, redundancy) VALUES (1, 1, 'fw', 'fw-1', 'deny', 'spof')")
    db.ex("INSERT INTO path_traces(name, source_cidr, dest_ip, dest_port, spof_count, has_ha) VALUES ('web', '192.0.2.0/24', '198.51.100.1', 443, 2, 0)")
    db.ex("INSERT INTO org_assign_batches(org_id, actor, note, dry_run) VALUES (1, 'svc-ops', '', 0)")
    assert "OPP_RADAR_SOURCE_NON_HTTPS" in {f["code"] for f in grc.audit_server_opp_radar_source_https_and_sync_health_audit()["findings"]}
    assert "ORG_MEMBER_EMPTY_ROLE" in {f["code"] for f in grc.audit_server_org_member_privileged_role_sprawl_audit()["findings"]}
    assert "OSCAL_AR_REGRESSION_DETECTED" in {f["code"] for f in grc.audit_server_oscal_ar_diff_regression_and_sha256_audit()["findings"]}
    assert "PAGE_DELIVERY_FAILED" in {f["code"] for f in grc.audit_server_page_log_delivery_failure_audit()["findings"]}
    assert "CRITICAL_PAGE_UNACKNOWLEDGED" in {f["code"] for f in grc.audit_server_page_unacknowledged_critical_alert_audit()["findings"]}
    assert "PAM_HISTORY_MISSING_ATTRIBUTION" in {f["code"] for f in grc.audit_server_pam_history_secret_rotation_attribution_audit()["findings"]}
    assert "PATCH_GROUP_MISSING_WINDOW" in {f["code"] for f in grc.audit_server_patch_group_auto_schedule_and_window_audit()["findings"]}
    assert "PATH_TRACE_HOP_SPOF" in {f["code"] for f in grc.audit_server_path_trace_hop_deny_and_spof_audit()["findings"]}
    assert "PATH_TRACE_HAS_SPOFS" in {f["code"] for f in grc.audit_server_path_trace_spof_and_ha_resilience_audit()["findings"]}
    assert "ORG_ASSIGN_BATCH_NO_JUSTIFICATION" in {f["code"] for f in grc.audit_server_org_assign_batch_audit_trail_and_note_audit()["findings"]}
