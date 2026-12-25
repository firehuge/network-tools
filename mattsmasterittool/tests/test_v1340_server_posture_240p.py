"""Tests for 240-Pillar Enterprise Server Posture Milestone (Pillars 236-240)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_240p.db"
    monkeypatch.setenv("ITOPS_DB", str(db_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    from app import db
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    from app.p4 import MODULES
    for m in MODULES:
        if hasattr(m, "init"):
            m.init()
    from app.main import app
    from app.p4 import tenancy
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope=None: {"user": "svc-ops", "role": "admin", "scopes": ["*"]})
    return TestClient(app), db


def test_v1340_server_posture_240p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    past = (date.today() - timedelta(days=7)).isoformat()
    soon = (date.today() + timedelta(days=5)).isoformat()

    # Pillar 236
    db.ex("INSERT INTO poam_items (id, plan_id, org_id, item_key, weakness, poc, scheduled_completion, milestone_changes, risk_level, status) VALUES (936, 1, 1, 'POAM-936', 'Missing MFA', '', ?, 4, 'High', 'open')", (past,))

    # Pillar 237
    db.ex("INSERT INTO risk_waivers (id, org_id, waiver_code, title, policy_or_control_ref, scope_assets, risk_severity, business_justification, compensating_controls, expires_at, status, requested_by, requested_at, decided_by, updated_at) VALUES (937, 1, 'RW-937', 'Legacy TLS', 'SC-8', 'asset:938', 'High', 'Migration pending', '', ?, 'approved', 'svc-ops', '2026-12-01T00:00:00Z', '', '2026-12-01T00:00:00Z')", (past,))

    # Pillar 238
    db.ex("INSERT INTO host_fw_hosts (asset_id, org_id, mode, backend, last_status, drift) VALUES (938, 1, 'permissive', 'nftables', 'failed', 1)")

    # Pillar 239
    db.ex("INSERT INTO stig_reviews (id, asset_id, org_id, rule_ver, check_digest, status, comments, who, ts, needs_rereview) VALUES (939, 938, 1, 'RHEL-09-001', 'digest-939', 'open', '', '', '2026-12-25T00:00:00Z', 1)")

    # Pillar 240
    db.ex("INSERT INTO cert_ct_discoveries (id, org_id, domain, cert_sha256, common_name, issuer, not_after, tracked_in_cmdb, discovered_at) VALUES (940, 1, 'example.test', 'sha256-940', 'shadow.example.test', 'DemoCA', ?, 0, '2026-12-25T00:00:00Z')", (soon,))

    endpoints = [
        ("/api/v1/compliance/server-poam-overdue-and-milestone-drift-audit", "POAM_ITEM_OVERDUE"),
        ("/api/v1/compliance/server-risk-waiver-expiry-and-compensating-audit", "RISK_WAIVER_EXPIRED_STILL_ACTIVE"),
        ("/api/v1/compliance/server-host-firewall-drift-and-permissive-mode-audit", "HOST_FIREWALL_RULESET_DRIFT"),
        ("/api/v1/compliance/server-stig-rereview-and-open-cat1-audit", "STIG_REVIEW_NEEDS_REREVIEW"),
        ("/api/v1/compliance/server-ct-log-shadow-cert-cmdb-gap-audit", "CT_LOG_SHADOW_CERT_UNTRACKED_IN_CMDB"),
    ]
    for url, expected_code in endpoints:
        r = client.get(url)
        assert r.status_code == 200, url
        body = r.json()
        codes = {f["code"] for f in body["findings"]}
        assert expected_code in codes, (url, codes)
        assert body["score"] < 100
        rmd = client.get(url + "?format=md")
        assert rmd.status_code == 200
        assert expected_code in rmd.text

    from app.p4 import grc
    data = grc.audit_enterprise_server_posture()
    assert len(data["pillars"]) == 240
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_poam_overdue_and_milestone_drift_audit",
        "server_risk_waiver_expiry_and_compensating_audit",
        "server_host_firewall_drift_and_permissive_mode_audit",
        "server_stig_rereview_and_open_cat1_audit",
        "server_ct_log_shadow_cert_cmdb_gap_audit",
    ):
        assert k in keys
