"""Tests for the Historic 300-Pillar Enterprise Server Posture Milestone (Pillars 291-300)."""

import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import tenancy
from app.p4.grc import (
    audit_enterprise_server_posture,
    audit_server_cmdb_sync_run_errors_and_drift_audit,
    audit_server_evidence_event_hash_chain_integrity_audit,
    audit_server_evidence_vault_artifact_verification_audit,
    audit_server_fim_host_silent_and_baseline_coverage_audit,
    audit_server_host_fw_rule_expiry_and_any_source_audit,
    audit_server_host_fw_sync_drift_and_hash_mismatch_audit,
    audit_server_host_listening_ports_wildcard_exposure_audit,
    audit_server_log_detection_rule_coverage_and_hygiene_audit,
    audit_server_domain_email_auth_bod1801_posture_audit,
    audit_server_http_security_headers_owasp_baseline_audit,
)


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    db_file = tmp_path / "test_300p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    yield db_file


def test_pillar_291_cmdb_sync_run_audit(isolated_db):
    db.ex("DELETE FROM cmdb_sync_runs")
    assert audit_server_cmdb_sync_run_errors_and_drift_audit()["score"] == 100
    db.ex("INSERT INTO cmdb_sync_runs(started, status, sources, assets, errors) VALUES (?,?,?,?,?)", (1700000000, "failed", "aws", 10, 3))
    res = audit_server_cmdb_sync_run_errors_and_drift_audit()
    assert res["score"] < 80
    assert res["summary"]["failed_runs"] == 1


def test_pillar_292_evidence_event_chain_audit(isolated_db):
    db.ex("DELETE FROM evidence_events")
    assert audit_server_evidence_event_hash_chain_integrity_audit()["score"] == 100
    db.ex("INSERT INTO evidence_events(artifact_id, ts, who, kind, prev_hash, hash) VALUES (?,?,?,?,?,?)", (1, 1700000000, "svc-ops", "created", "", "aaa111"))
    db.ex("INSERT INTO evidence_events(artifact_id, ts, who, kind, prev_hash, hash) VALUES (?,?,?,?,?,?)", (1, 1700000001, "svc-ops", "viewed", "zzz999", ""))
    res = audit_server_evidence_event_hash_chain_integrity_audit()
    assert res["score"] < 80
    assert res["summary"]["broken_chain_links"] == 1
    assert res["summary"]["missing_hash"] == 1


def test_pillar_293_evidence_vault_artifact_audit(isolated_db):
    db.ex("DELETE FROM evidence_vault_artifacts")
    assert audit_server_evidence_vault_artifact_verification_audit()["score"] == 100
    db.ex(
        "INSERT INTO evidence_vault_artifacts(org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, control_id, uploaded_by, verified_ok, uploaded_ts) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (1, "SOC2-Ev", "ev.pdf", "application/pdf", "pdf", 128, "", "ev.pdf", "", "svc-ops", 0, 1700000000),
    )
    res = audit_server_evidence_vault_artifact_verification_audit()
    assert res["score"] < 80
    assert res["summary"]["missing_sha256"] == 1
    assert res["summary"]["failed_verification"] == 1


def test_pillar_294_fim_host_silent_audit(isolated_db):
    db.ex("DELETE FROM fim_hosts")
    assert audit_server_fim_host_silent_and_baseline_coverage_audit()["score"] == 100
    db.ex("INSERT INTO fim_hosts(name, os, files, silent_alerted) VALUES (?,?,?,?)", ("srv-01", "linux", 0, 1))
    res = audit_server_fim_host_silent_and_baseline_coverage_audit()
    assert res["score"] < 80
    assert res["summary"]["silent_hosts"] == 1
    assert res["summary"]["zero_baseline_hosts"] == 1


def test_pillar_295_host_fw_rule_audit(isolated_db):
    db.ex("DELETE FROM host_fw_rules")
    assert audit_server_host_fw_rule_expiry_and_any_source_audit()["score"] == 100
    db.ex(
        "INSERT INTO host_fw_rules(asset_id, org_id, direction, action, protocol, port, remote_cidr, status, approved_by, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (1, 1, "in", "allow", "tcp", "22", "0.0.0.0/0", "active", "", "2020-01-01"),
    )
    res = audit_server_host_fw_rule_expiry_and_any_source_audit()
    assert res["score"] < 80
    assert res["summary"]["wildcard_sensitive_rules"] == 1
    assert res["summary"]["expired_rules"] == 1


def test_pillar_296_host_fw_sync_drift_audit(isolated_db):
    db.ex("DELETE FROM host_fw_sync_runs")
    assert audit_server_host_fw_sync_drift_and_hash_mismatch_audit()["score"] == 100
    db.ex(
        "INSERT INTO host_fw_sync_runs(asset_id, org_id, ts, mode, backend, ruleset_hash, expected_hash, drift, status) VALUES (?,?,?,?,?,?,?,?,?)",
        (1, 1, 1700000000, "enforce", "nftables", "abc", "def", 1, "failed"),
    )
    res = audit_server_host_fw_sync_drift_and_hash_mismatch_audit()
    assert res["score"] < 80
    assert res["summary"]["drift_runs"] == 1
    assert res["summary"]["failed_runs"] == 1


def test_pillar_297_host_listening_ports_audit(isolated_db):
    db.ex("DELETE FROM host_listening_ports")
    assert audit_server_host_listening_ports_wildcard_exposure_audit()["score"] == 100
    db.ex(
        "INSERT INTO host_listening_ports(org_id, asset_id, proto, port, bind_addr, process) VALUES (?,?,?,?,?,?)",
        (1, 1, "tcp", 6379, "0.0.0.0", ""),
    )
    res = audit_server_host_listening_ports_wildcard_exposure_audit()
    assert res["score"] < 80
    assert res["summary"]["risky_wildcard_ports"] == 1
    assert res["summary"]["unattributed_ports"] == 1


def test_pillar_298_log_detection_rule_audit(isolated_db):
    db.ex("DELETE FROM log_rules")
    assert audit_server_log_detection_rule_coverage_and_hygiene_audit()["score"] == 100
    db.ex(
        "INSERT INTO log_rules(name, pattern, alert_sev, make_ticket, ticket_group, enabled) VALUES (?,?,?,?,?,?)",
        ("ssh-brute", "", "critical", 1, "", 1),
    )
    res = audit_server_log_detection_rule_coverage_and_hygiene_audit()
    assert res["score"] < 80
    assert res["summary"]["empty_pattern_rules"] == 1
    assert res["summary"]["missing_ticket_group"] == 1


def test_pillar_299_domain_bod1801_audit(isolated_db):
    db.ex("DELETE FROM net_intel_domain_posture_cache")
    assert audit_server_domain_email_auth_bod1801_posture_audit()["score"] == 100
    db.ex(
        "INSERT INTO net_intel_domain_posture_cache(domain, dnssec_valid, dmarc_policy, bod_18_01_compliant, score, checked_at) VALUES (?,?,?,?,?,?)",
        ("example.org", 0, "none", 0, 40, "2026-12-25T00:00:00Z"),
    )
    res = audit_server_domain_email_auth_bod1801_posture_audit()
    assert res["score"] < 80
    assert res["summary"]["non_bod1801_domains"] == 1
    assert res["summary"]["no_dnssec_domains"] == 1


def test_pillar_300_http_headers_owasp_audit(isolated_db):
    db.ex("DELETE FROM net_intel_http_headers_cache")
    assert audit_server_http_security_headers_owasp_baseline_audit()["score"] == 100
    db.ex(
        "INSERT INTO net_intel_http_headers_cache(host, hsts, csp_present, x_content_type_options, owasp_baseline_pass, checked_at) VALUES (?,?,?,?,?,?)",
        ("app.example.org", "", 0, "", 0, "2026-12-25T00:00:00Z"),
    )
    res = audit_server_http_security_headers_owasp_baseline_audit()
    assert res["score"] < 80
    assert res["summary"]["owasp_failed_hosts"] == 1
    assert res["summary"]["missing_hsts_hosts"] == 1


def test_enterprise_server_posture_300_pillars_and_endpoints(isolated_db, monkeypatch):
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 300

    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    client = TestClient(app)
    for path in [
        "/api/v1/compliance/server-cmdb-sync-run-errors-and-drift-audit",
        "/api/v1/compliance/server-evidence-event-hash-chain-integrity-audit",
        "/api/v1/compliance/server-evidence-vault-artifact-verification-audit",
        "/api/v1/compliance/server-fim-host-silent-and-baseline-coverage-audit",
        "/api/v1/compliance/server-host-fw-rule-expiry-and-any-source-audit",
        "/api/v1/compliance/server-host-fw-sync-drift-and-hash-mismatch-audit",
        "/api/v1/compliance/server-host-listening-ports-wildcard-exposure-audit",
        "/api/v1/compliance/server-log-detection-rule-coverage-and-hygiene-audit",
        "/api/v1/compliance/server-domain-email-auth-bod1801-posture-audit",
        "/api/v1/compliance/server-http-security-headers-owasp-baseline-audit",
    ]:
        r_json = client.get(path)
        assert r_json.status_code == 200
        assert "score" in r_json.json()
        r_md = client.get(path + "?format=md")
        assert r_md.status_code == 200
        assert "#" in r_md.text
