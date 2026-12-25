"""v18.7.0-beta.1: 470-Pillar Enterprise Server Posture Milestone (570 Combined, Pillars 461-470)."""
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
    db_file = tmp_path / "test_470p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_461_470 = [
    "/api/v1/compliance/server-netbox-site-status-and-facility-audit",
    "/api/v1/compliance/server-network-patch-baseline-min-version-audit",
    "/api/v1/compliance/server-network-patch-exec-failure-and-error-audit",
    "/api/v1/compliance/server-network-patch-group-maint-window-audit",
    "/api/v1/compliance/server-network-patch-plan-approval-and-change-audit",
    "/api/v1/compliance/server-ocr-result-failure-and-pii-flag-audit",
    "/api/v1/compliance/server-oidc-auth-state-expired-unused-audit",
    "/api/v1/compliance/server-oidc-mtls-link-subject-and-upn-audit",
    "/api/v1/compliance/server-oncall-contact-channel-and-https-webhook-audit",
    "/api/v1/compliance/server-oncall-schedule-member-coverage-audit",
]


def test_enterprise_server_posture_470_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 470
    for route in ROUTES_461_470:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillars_461_470_findings(client):
    _, db = client
    from app.p4 import grc
    db.ex("INSERT INTO netbox_sites(conn_id, remote_id, name, status, facility, device_count, present) VALUES (1, 's1', 'DC1', 'retired', '', 4, 1)")
    db.ex("INSERT INTO network_patch_baselines(vendor, target_version, min_version, advisory) VALUES ('cisco', '17.12', '', '')")
    db.ex("INSERT INTO network_patch_exec(plan_id, status, error) VALUES (1, 'failed', 'ssh timeout')")
    db.ex("INSERT INTO network_patch_groups(name, ring, maint_window) VALUES ('Core', 'Prod', '')")
    db.ex("INSERT INTO network_patch_plans(asset_id, status, change_id, approved_by) VALUES (1, 'completed', NULL, '')")
    db.ex("INSERT INTO ocr_results(src_kind, src_id, state, pii) VALUES ('doc', 1, 'failed', 'ssn')")
    db.ex("INSERT INTO oidc_auth_state(state, nonce, code_verifier, redirect_uri, created_at, expires_at, used) VALUES ('st1', 'n1', 'v1', 'http://app.example.test/cb', 100.0, 200.0, 0)")
    db.ex("INSERT INTO oidc_mtls_links(user_id, subject_dn, san_upn, updated_at, updated_by) VALUES (1, '', '', '2026-01-01', '')")
    db.ex("INSERT INTO oncall_contacts(username, email, phone, webhook) VALUES ('svc-ops', '', '', 'http://hook.example.test')")
    db.ex("INSERT INTO oncall_schedules(name, members) VALUES ('Primary', '')")
    assert "NETBOX_RETIRED_SITE_HAS_DEVICES" in {f["code"] for f in grc.audit_server_netbox_site_status_and_facility_audit()["findings"]}
    assert "NET_PATCH_BASELINE_MISSING_MIN_VERSION" in {f["code"] for f in grc.audit_server_network_patch_baseline_min_version_audit()["findings"]}
    assert "NET_PATCH_EXEC_FAILED" in {f["code"] for f in grc.audit_server_network_patch_exec_failure_and_error_audit()["findings"]}
    assert "NET_PATCH_GROUP_NO_MAINT_WINDOW" in {f["code"] for f in grc.audit_server_network_patch_group_maint_window_audit()["findings"]}
    assert "NET_PATCH_PLAN_MISSING_CHANGE_ID" in {f["code"] for f in grc.audit_server_network_patch_plan_approval_and_change_audit()["findings"]}
    assert "OCR_PII_DETECTED_IN_EVIDENCE" in {f["code"] for f in grc.audit_server_ocr_result_failure_and_pii_flag_audit()["findings"]}
    assert "OIDC_NON_HTTPS_REDIRECT_URI" in {f["code"] for f in grc.audit_server_oidc_auth_state_expired_unused_audit()["findings"]}
    assert "MTLS_LINK_EMPTY_IDENTITY" in {f["code"] for f in grc.audit_server_oidc_mtls_link_subject_and_upn_audit()["findings"]}
    assert "ONCALL_WEBHOOK_NON_HTTPS" in {f["code"] for f in grc.audit_server_oncall_contact_channel_and_https_webhook_audit()["findings"]}
    assert "ONCALL_SCHEDULE_EMPTY" in {f["code"] for f in grc.audit_server_oncall_schedule_member_coverage_audit()["findings"]}
