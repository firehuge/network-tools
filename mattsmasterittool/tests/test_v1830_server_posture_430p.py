"""v18.3.0-beta.1: 430-Pillar Enterprise Server Posture Milestone (530 Combined, Pillars 421-430)."""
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
    db_file = tmp_path / "test_430p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_421_430 = [
    "/api/v1/compliance/server-itsm-sync-link-staleness-and-error-audit",
    "/api/v1/compliance/server-jp-connection-https-and-health-audit",
    "/api/v1/compliance/server-jp-item-unassigned-critical-audit",
    "/api/v1/compliance/server-jp-link-external-url-and-state-audit",
    "/api/v1/compliance/server-jp-log-failure-and-http-error-audit",
    "/api/v1/compliance/server-junos-backup-sha256-and-encryption-audit",
    "/api/v1/compliance/server-junos-eol-snapshot-lifecycle-audit",
    "/api/v1/compliance/server-junos-hardening-run-failure-and-backup-audit",
    "/api/v1/compliance/server-junos-log-integrity-and-sha256-audit",
    "/api/v1/compliance/server-junos-pki-cert-expiry-and-status-audit",
]


def test_enterprise_server_posture_430_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 430
    for route in ROUTES_421_430:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillars_421_430_findings(client):
    _, db = client
    from app.p4 import grc
    db.ex("INSERT INTO itsm_sync_links(target_id, provider, local_kind, local_id, external_key, remote_status, last_sync_ts) VALUES (1, 'snow', 'incident', 1, 'INC1', 'error', '')")
    db.ex("INSERT INTO jp_connections(scope_key, kind, enabled, base_url, secret_enc, routing_key_enc, last_test_ok) VALUES ('org1', 'jira', 1, 'http://jira.example.test', '', '', 0)")
    db.ex("INSERT INTO jp_items(conn_id, kind, external_key, status, priority, assignee) VALUES (1, 'jira', 'OPS-1', 'Open', 'Critical', '')")
    db.ex("INSERT INTO jp_links(conn_id, kind, local_kind, local_id, external_key, external_url, state) VALUES (1, 'jira', 'incident', 1, 'OPS-1', 'http://jira.example.test/OPS-1', 'broken')")
    db.ex("INSERT INTO jp_log(ts, kind, action, ok, status) VALUES ('2026-01-01', 'jira', 'sync', 0, 502)")
    db.ex("INSERT INTO junos_backups(asset_id, sha256, size, body_enc) VALUES (1, '', 0, '')")
    db.ex("INSERT INTO junos_eol_snapshots(asset_id, hostname, version, end_of_support, status) VALUES (1, 'srx-1', '18.4R1', '2022-01-01', 'eol')")
    db.ex("INSERT INTO junos_hardening_runs(asset_id, mode, status, backup_id) VALUES (1, 'apply', 'failed', NULL)")
    db.ex("INSERT INTO junos_logs(asset_id, log_file, line_count, sha256) VALUES (1, 'messages', 0, '')")
    db.ex("INSERT INTO junos_pki_certs(asset_id, kind, cert_id, days_left, status) VALUES (1, 'local', 'vpn-cert', -5, 'expired')")
    assert "ITSM_SYNC_LINK_ERROR" in {f["code"] for f in grc.audit_server_itsm_sync_link_staleness_and_error_audit()["findings"]}
    assert "JP_CONN_NON_HTTPS_URL" in {f["code"] for f in grc.audit_server_jp_connection_https_and_health_audit()["findings"]}
    assert "JP_CRITICAL_ITEM_UNASSIGNED" in {f["code"] for f in grc.audit_server_jp_item_unassigned_critical_audit()["findings"]}
    assert "JP_LINK_BROKEN_STATE" in {f["code"] for f in grc.audit_server_jp_link_external_url_and_state_audit()["findings"]}
    assert "JP_LOG_OPERATION_FAILED" in {f["code"] for f in grc.audit_server_jp_log_failure_and_http_error_audit()["findings"]}
    assert "JUNOS_BACKUP_EMPTY_OR_UNENCRYPTED" in {f["code"] for f in grc.audit_server_junos_backup_sha256_and_encryption_audit()["findings"]}
    assert "JUNOS_END_OF_SUPPORT" in {f["code"] for f in grc.audit_server_junos_eol_snapshot_lifecycle_audit()["findings"]}
    assert "JUNOS_HARDENING_RUN_FAILED" in {f["code"] for f in grc.audit_server_junos_hardening_run_failure_and_backup_audit()["findings"]}
    assert "JUNOS_LOG_MISSING_SHA256" in {f["code"] for f in grc.audit_server_junos_log_integrity_and_sha256_audit()["findings"]}
    assert "JUNOS_PKI_CERT_EXPIRED_OR_REVOKED" in {f["code"] for f in grc.audit_server_junos_pki_cert_expiry_and_status_audit()["findings"]}
