"""Tests for 235-Pillar Enterprise Server Posture Milestone (Pillars 231-235)."""
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_235p.db"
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


def test_v1330_server_posture_235p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)

    # Pillar 231
    db.ex("INSERT INTO agents (id, asset_id, hostname, version, rotate_pending, last_seen, revoked) VALUES (931, NULL, 'edge-agent-931', '', 1, '', 0)")

    # Pillar 232
    db.ex("INSERT INTO patch_jobs (id, asset_id, kind, status, change_id, exit_code) VALUES (932, 1, 'apt-upgrade', 'failed', NULL, 100)")

    # Pillar 233
    db.ex("INSERT INTO sbom_osv_findings (id, org_id, asset_id, pkg_manager, ecosystem, pkg_name, pkg_version, osv_ids_json, vuln_count, scanned_at, max_epss, kev_hits) VALUES (933, 1, 1, 'pip', 'PyPI', 'demo-lib', '1.0.0', '[]', 2, '2026-12-25T00:00:00Z', 0.85, 1)")

    # Pillar 234
    db.ex("INSERT INTO container_findings (id, tenant_id, workload_id, rule_id, severity, title, remediation, status, detected_at) VALUES (934, 1, 1, 'CIS-5.1', 'Critical', 'Privileged container', '', 'open', '2026-12-25T00:00:00Z')")

    # Pillar 235
    db.ex("INSERT INTO dr_exercises (id, org_id, target_id, exercise_type, executed_at, actual_rto_minutes, actual_rpo_minutes, sla_status, outcome, evidence_sha256, created_at) VALUES (935, 1, 1, 'failover', '2026-12-25T00:00:00Z', 180, 45, 'breached', 'failed', '', '2026-12-25T00:00:00Z')")

    endpoints = [
        ("/api/v1/compliance/server-agent-fleet-enrollment-and-key-rotation-audit", "AGENT_KEY_ROTATION_PENDING"),
        ("/api/v1/compliance/server-patch-job-failure-and-change-link-audit", "PATCH_JOB_EXECUTION_FAILED"),
        ("/api/v1/compliance/server-sbom-osv-kev-and-high-epss-audit", "SBOM_PACKAGE_CISA_KEV_HIT"),
        ("/api/v1/compliance/server-container-finding-critical-remediation-audit", "CONTAINER_OPEN_HIGH_SEVERITY_FINDING"),
        ("/api/v1/compliance/server-dr-exercise-rto-rpo-sla-and-evidence-audit", "DR_EXERCISE_SLA_OR_OUTCOME_FAILED"),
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
    assert len(data["pillars"]) == 235
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_agent_fleet_enrollment_and_key_rotation_audit",
        "server_patch_job_failure_and_change_link_audit",
        "server_sbom_osv_kev_and_high_epss_audit",
        "server_container_finding_critical_remediation_audit",
        "server_dr_exercise_rto_rpo_sla_and_evidence_audit",
    ):
        assert k in keys
