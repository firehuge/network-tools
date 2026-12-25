"""Tests for 250-Pillar Enterprise Server Posture Milestone (Pillars 246-250)."""
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_250p.db"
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


def test_server_posture_250p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)

    db.ex(
        "INSERT INTO agent_listeners (id, org_id, asset_id, proto, bind_addr, port, process_name, state, collected_ts) "
        "VALUES (946, 1, 946, 'tcp', '0.0.0.0', 6379, 'redis-server', 'LISTEN', '2026-12-25T00:00:00Z')"
    )
    db.ex(
        "INSERT INTO agent_hygiene (id, org_id, asset_id, kind, principal, detail, severity, collected_ts) "
        "VALUES (947, 1, 947, 'uid0_shadow', 'svc-ops', 'Unexpected extra UID 0 account', 'Critical', '2026-12-25T00:00:00Z')"
    )
    db.ex(
        "INSERT INTO ssp_control_narratives (id, org_id, control_id, framework, implementation_status, narrative_text, linked_evidence_ids, linked_poam_ids, updated_at) "
        "VALUES (948, 1, 'AC-2', 'nist-800-53', 'implemented', '', '[]', '[]', '2026-12-25T00:00:00Z')"
    )
    db.ex(
        "INSERT INTO ad_dirs (id, org_id, name, url, bind_dn, ous, ca_file) "
        "VALUES (949, 1, 'corp-ad', 'ldap://192.0.2.10:389', 'cn=svc-ops,dc=example,dc=invalid', 'ou=Users', '')"
    )
    db.ex(
        "INSERT INTO aws_posture_findings (id, run_id, target_id, org_id, service, check_id, title, resource_id, status, severity, remediation) "
        "VALUES (950, 1, 1, 1, 's3', 'S3-PUB-01', 'Public S3 bucket ACL', 'arn:aws:s3:::example-bucket', 'fail', 'critical', 'Enable Block Public Access')"
    )

    from app.p4 import grc
    data = grc.audit_enterprise_server_posture()
    assert len(data["pillars"]) == 250

    paths = [
        ("/api/v1/compliance/server-agent-exposed-wildcard-listeners-audit", "AGENT_RISKY_WILDCARD_LISTENER"),
        ("/api/v1/compliance/server-agent-endpoint-hygiene-critical-findings-audit", "AGENT_HYGIENE_CRITICAL_FINDING"),
        ("/api/v1/compliance/server-ssp-control-narrative-evidence-and-poam-audit", "SSP_IMPLEMENTED_MISSING_NARRATIVE"),
        ("/api/v1/compliance/server-ad-directory-ldaps-tls-and-ca-pinning-audit", "AD_DIRECTORY_CLEARTEXT_LDAP"),
        ("/api/v1/compliance/server-aws-cloud-posture-critical-findings-audit", "AWS_POSTURE_CRITICAL_FAIL"),
    ]
    for path, expected_code in paths:
        jr = client.get(path)
        assert jr.status_code == 200, f"{path} failed: {jr.text}"
        body = jr.json()
        codes = [f["code"] for f in body["findings"]]
        assert expected_code in codes, f"{path} missing {expected_code}: {codes}"
        mr = client.get(f"{path}?format=md")
        assert mr.status_code == 200
        assert "# " in mr.text
