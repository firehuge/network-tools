"""Tests for the 290-Pillar Enterprise Server Posture Milestone (Pillars 281-290)."""

import time
import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import tenancy
from app.p4.grc import (
    audit_enterprise_server_posture,
    audit_server_ai_inference_redaction_and_provenance_audit,
    audit_server_api_gateway_error_burst_and_latency_audit,
    audit_server_asset_tls_cert_watch_coverage_audit,
    audit_server_asset_package_sbom_provenance_and_staleness_audit,
    audit_server_auth_event_anomaly_and_breakglass_audit,
    audit_server_cert_renewal_milestone_sla_and_ownership_audit,
    audit_server_cfg_export_destination_tls_and_secret_hygiene_audit,
    audit_server_cfg_target_legacy_ssh_and_tls_verify_audit,
    audit_server_change_model_approval_and_backout_governance_audit,
    audit_server_cloud_inv_connector_sync_and_posture_findings_audit,
)


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    db_file = tmp_path / "test_290p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    yield db_file


def test_pillar_281_ai_inference_redaction_audit(isolated_db):
    db.ex("DELETE FROM ai_runs")
    assert audit_server_ai_inference_redaction_and_provenance_audit()["score"] == 100
    db.ex(
        "INSERT INTO ai_runs(ts, provider, model, model_digest, prompt_sha, prompt_redacted, state, requested_by) VALUES (?,?,?,?,?,?,?,?)",
        (int(time.time()), "openai", "gpt-test", "", "", 0, "error", "svc-ops"),
    )
    res = audit_server_ai_inference_redaction_and_provenance_audit()
    assert res["score"] < 80
    assert res["summary"]["unredacted_runs"] == 1
    assert res["summary"]["unpinned_model_runs"] == 1


def test_pillar_282_api_gateway_error_burst_audit(isolated_db):
    db.ex("DELETE FROM api_requests")
    assert audit_server_api_gateway_error_burst_and_latency_audit()["score"] == 100
    now = int(time.time())
    db.ex(
        "INSERT INTO api_requests(ts, client_id, method, path, status, ip, ms) VALUES (?,?,?,?,?,?,?)",
        (now, "cli-1", "POST", "/api/v1/assets", 502, "192.0.2.10", 6200),
    )
    for _ in range(3):
        db.ex(
            "INSERT INTO api_requests(ts, client_id, method, path, status, ip, ms) VALUES (?,?,?,?,?,?,?)",
            (now, "cli-2", "GET", "/api/v1/admin", 403, "192.0.2.11", 40),
        )
    res = audit_server_api_gateway_error_burst_and_latency_audit()
    assert res["score"] < 80
    assert res["summary"]["server_5xx_count"] == 1
    assert res["summary"]["slow_requests_5s_plus"] == 1


def test_pillar_283_asset_tls_cert_watch_audit(isolated_db):
    db.ex("DELETE FROM asset_cert_watch")
    assert audit_server_asset_tls_cert_watch_coverage_audit()["score"] == 100
    db.ex("INSERT INTO asset_cert_watch(asset_id, ports, paths) VALUES (?,?,?)", (999999, "", ""))
    res = audit_server_asset_tls_cert_watch_coverage_audit()
    assert res["score"] < 80
    assert res["summary"]["empty_watches"] == 1
    assert res["summary"]["orphaned_watches"] == 1


def test_pillar_284_asset_package_sbom_audit(isolated_db):
    db.ex("DELETE FROM asset_packages")
    assert audit_server_asset_package_sbom_provenance_and_staleness_audit()["score"] == 100
    stale_ts = int(time.time()) - 45 * 86400
    db.ex(
        "INSERT INTO asset_packages(asset_id, name, version, kind, last_seen, publisher, arch, source) VALUES (?,?,?,?,?,?,?,?)",
        (1, "openssl-custom", "", "deb", stale_ts, "", "amd64", "apt"),
    )
    res = audit_server_asset_package_sbom_provenance_and_staleness_audit()
    assert res["score"] < 80
    assert res["summary"]["missing_provenance"] == 1
    assert res["summary"]["stale_packages"] == 1


def test_pillar_285_auth_event_anomaly_audit(isolated_db):
    db.ex("DELETE FROM auth_event")
    assert audit_server_auth_event_anomaly_and_breakglass_audit()["score"] == 100
    now = int(time.time())
    db.ex(
        "INSERT INTO auth_event(ts, kind, ip, username, detail) VALUES (?,?,?,?,?)",
        (now, "breakglass_login", "", "svc-ops", "emergency elevation"),
    )
    for _ in range(5):
        db.ex(
            "INSERT INTO auth_event(ts, kind, ip, username, detail) VALUES (?,?,?,?,?)",
            (now, "login_failed", "198.51.100.20", "svc-ops", "bad password"),
        )
    res = audit_server_auth_event_anomaly_and_breakglass_audit()
    assert res["score"] < 80
    assert res["summary"]["breakglass_events"] == 1
    assert res["summary"]["failure_events"] == 5


def test_pillar_286_cert_renewal_milestone_audit(isolated_db):
    db.ex("DELETE FROM cert_renewal_milestones")
    assert audit_server_cert_renewal_milestone_sla_and_ownership_audit()["score"] == 100
    db.ex(
        "INSERT INTO cert_renewal_milestones(org_id, cert_key, cert_name, device_name, status, target_date, owner, ticket_ref, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (1, "k-1", "edge.example.org", "gw-01", "open", "2020-01-01", "", "", "2026-12-25T00:00:00Z"),
    )
    res = audit_server_cert_renewal_milestone_sla_and_ownership_audit()
    assert res["score"] < 80
    assert res["summary"]["overdue_milestones"] == 1
    assert res["summary"]["unowned_milestones"] == 1


def test_pillar_287_cfg_export_dest_audit(isolated_db):
    db.ex("DELETE FROM cfg_export_dests")
    assert audit_server_cfg_export_destination_tls_and_secret_hygiene_audit()["score"] == 100
    db.ex(
        "INSERT INTO cfg_export_dests(label, kind, enabled, tls_verify, last_test_ok, include_secrets) VALUES (?,?,?,?,?,?)",
        ("s3-backup", "s3", 1, 0, 0, 1),
    )
    res = audit_server_cfg_export_destination_tls_and_secret_hygiene_audit()
    assert res["score"] < 80
    assert res["summary"]["tls_verify_disabled"] == 1
    assert res["summary"]["include_secrets_enabled"] == 1


def test_pillar_288_cfg_target_crypto_audit(isolated_db):
    db.ex("DELETE FROM cfg_targets")
    assert audit_server_cfg_target_legacy_ssh_and_tls_verify_audit()["score"] == 100
    db.ex(
        "INSERT INTO cfg_targets(asset_id, vendor, method, host, verify_tls, enabled, last_status, legacy_sha1_kex) VALUES (?,?,?,?,?,?,?,?)",
        (101, "cisco", "ssh", "192.0.2.50", 0, 1, "error", 1),
    )
    res = audit_server_cfg_target_legacy_ssh_and_tls_verify_audit()
    assert res["score"] < 80
    assert res["summary"]["legacy_sha1_kex_targets"] == 1
    assert res["summary"]["tls_verify_disabled"] == 1


def test_pillar_289_change_model_governance_audit(isolated_db):
    db.ex("DELETE FROM change_models")
    assert audit_server_change_model_approval_and_backout_governance_audit()["score"] == 100
    db.ex(
        "INSERT INTO change_models(name, backout, test_plan, owner_group, status, approved_by) VALUES (?,?,?,?,?,?)",
        ("Kernel Patch Std", "", "", "svc-ops", "active", ""),
    )
    res = audit_server_change_model_approval_and_backout_governance_audit()
    assert res["score"] < 80
    assert res["summary"]["missing_backout"] == 1
    assert res["summary"]["unapproved_models"] == 1


def test_pillar_290_cloud_inv_connector_posture_audit(isolated_db):
    db.ex("DELETE FROM cloud_inv_connectors")
    db.ex("DELETE FROM cloud_inv_posture_findings")
    assert audit_server_cloud_inv_connector_sync_and_posture_findings_audit()["score"] == 100
    db.ex(
        "INSERT INTO cloud_inv_connectors(org_id, provider, label, enabled, last_status) VALUES (?,?,?,?,?)",
        (1, "aws", "prod-aws", 1, "failed"),
    )
    db.ex(
        "INSERT INTO cloud_inv_posture_findings(org_id, run_id, provider, account_or_project, region, resource_id, resource_type, rule_id, domain, severity, status, evidence_hash, evaluated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (1, 1, "aws", "111122223333", "us-east-1", "s3://public-bucket", "s3_bucket", "CIS-S3-1", "storage", "critical", "failed", "", "2026-12-25T00:00:00Z"),
    )
    res = audit_server_cloud_inv_connector_sync_and_posture_findings_audit()
    assert res["score"] < 80
    assert res["summary"]["failed_sync_connectors"] == 1
    assert res["summary"]["open_high_crit_findings"] == 1
    assert res["summary"]["missing_evidence_hash"] == 1


def test_enterprise_server_posture_290_pillars_and_endpoints(isolated_db, monkeypatch):
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] >= 290

    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    client = TestClient(app)
    for path in [
        "/api/v1/compliance/server-ai-inference-redaction-and-provenance-audit",
        "/api/v1/compliance/server-api-gateway-error-burst-and-latency-audit",
        "/api/v1/compliance/server-asset-tls-cert-watch-coverage-audit",
        "/api/v1/compliance/server-asset-package-sbom-provenance-and-staleness-audit",
        "/api/v1/compliance/server-auth-event-anomaly-and-breakglass-audit",
        "/api/v1/compliance/server-cert-renewal-milestone-sla-and-ownership-audit",
        "/api/v1/compliance/server-cfg-export-destination-tls-and-secret-hygiene-audit",
        "/api/v1/compliance/server-cfg-target-legacy-ssh-and-tls-verify-audit",
        "/api/v1/compliance/server-change-model-approval-and-backout-governance-audit",
        "/api/v1/compliance/server-cloud-inv-connector-sync-and-posture-findings-audit",
    ]:
        r_json = client.get(path)
        assert r_json.status_code == 200
        assert "score" in r_json.json()
        r_md = client.get(path + "?format=md")
        assert r_md.status_code == 200
        assert "#" in r_md.text
