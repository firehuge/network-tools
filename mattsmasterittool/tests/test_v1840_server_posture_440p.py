"""v18.4.0-beta.1: 440-Pillar Enterprise Server Posture Milestone (540 Combined, Pillars 431-440)."""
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
    db_file = tmp_path / "test_440p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_431_440 = [
    "/api/v1/compliance/server-legal-ack-version-and-ip-audit",
    "/api/v1/compliance/server-lifecycle-flag-unacknowledged-eol-audit",
    "/api/v1/compliance/server-lifecycle-preview-stale-pending-audit",
    "/api/v1/compliance/server-linux-evid-item-sha256-and-rc-audit",
    "/api/v1/compliance/server-linux-evid-result-unsigned-and-failed-audit",
    "/api/v1/compliance/server-linux-fix-high-disruption-and-gate-audit",
    "/api/v1/compliance/server-linux-scan-artifact-sha256-and-size-audit",
    "/api/v1/compliance/server-linux-scan-history-low-score-audit",
    "/api/v1/compliance/server-linux-scan-profile-failing-rules-audit",
    "/api/v1/compliance/server-syslog-critical-severity-and-asset-audit",
]


def test_enterprise_server_posture_440_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 440
    for route in ROUTES_431_440:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillars_431_440_findings(client):
    _, db = client
    from app.p4 import grc
    db.ex("INSERT INTO legal_acks(username, ts, version, ip) VALUES ('svc-ops', '2026-01-01', '', '')")
    db.ex("INSERT INTO lifecycle_flags(asset_id, field, old_date, new_date, seen) VALUES (1, 'eos', '2027-01-01', '2026-06-01', 0)")
    db.ex("INSERT INTO lifecycle_previews(asset_id, who, payload, status) VALUES (1, 'svc-ops', '{}', 'failed')")
    db.ex("INSERT INTO linux_evid_items(result_id, op, rc, sha256) VALUES (1, 'sshd', 1, '')")
    db.ex("INSERT INTO linux_evid_results(asset_id, rule, verdict, manifest_sha, signoff_expires) VALUES (1, 'sshd_root', 'fail', '', '2020-01-01')")
    db.ex("INSERT INTO linux_fixes(asset_id, rule, gate, disruption, ansible, bash) VALUES (1, 'sshd_root', '', 'high', '', '')")
    db.ex("INSERT INTO linux_scan_artifacts(asset_id, kind, fname, sha256, size) VALUES (1, 'arf', 'arf.xml', '', 0)")
    db.ex("INSERT INTO linux_scan_history(asset_id, profile_id, passed, failed, score) VALUES (1, 'stig', 10, 40, 20)")
    db.ex("INSERT INTO linux_scan_profiles(asset_id, profile_id, passed, failed, score) VALUES (1, 'stig', 10, 40, 20)")
    db.ex("INSERT INTO logs(host, src_ip, asset_id, severity, app) VALUES ('srv-1', '192.0.2.10', NULL, 2, 'kernel')")
    assert "LEGAL_ACK_MISSING_VERSION" in {f["code"] for f in grc.audit_server_legal_ack_version_and_ip_audit()["findings"]}
    assert "LIFECYCLE_FLAG_UNACKNOWLEDGED" in {f["code"] for f in grc.audit_server_lifecycle_flag_unacknowledged_eol_audit()["findings"]}
    assert "LIFECYCLE_PREVIEW_PENDING_OR_FAILED" in {f["code"] for f in grc.audit_server_lifecycle_preview_stale_pending_audit()["findings"]}
    assert "LINUX_EVID_ITEM_MISSING_SHA256" in {f["code"] for f in grc.audit_server_linux_evid_item_sha256_and_rc_audit()["findings"]}
    assert "LINUX_EVID_RESULT_FAILED" in {f["code"] for f in grc.audit_server_linux_evid_result_unsigned_and_failed_audit()["findings"]}
    assert "LINUX_FIX_HIGH_DISRUPTION_UNGATED" in {f["code"] for f in grc.audit_server_linux_fix_high_disruption_and_gate_audit()["findings"]}
    assert "LINUX_SCAN_ARTIFACT_MISSING_SHA256" in {f["code"] for f in grc.audit_server_linux_scan_artifact_sha256_and_size_audit()["findings"]}
    assert "LINUX_SCAN_HISTORY_BELOW_THRESHOLD" in {f["code"] for f in grc.audit_server_linux_scan_history_low_score_audit()["findings"]}
    assert "LINUX_PROFILE_NONCOMPLIANT" in {f["code"] for f in grc.audit_server_linux_scan_profile_failing_rules_audit()["findings"]}
    assert "SYSLOG_CRITICAL_SEVERITY_EVENT" in {f["code"] for f in grc.audit_server_syslog_critical_severity_and_asset_audit()["findings"]}
