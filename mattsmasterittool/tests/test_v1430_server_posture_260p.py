"""Tests for 260-Pillar Enterprise Server Posture Milestone (Pillars 256-260)."""
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_260p.db"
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


def test_server_posture_260p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)

    db.ex(
        "INSERT INTO asset_ports (asset_id, port, proto, service, product, version) "
        "VALUES (956, 23, 'tcp', 'telnet', 'telnetd', '1.0')"
    )
    db.ex(
        "INSERT INTO asset_property (asset_id, property_tag, custodian, capitalized, disposition, last_inventory) "
        "VALUES (957, '', '', 1, 'active', '2024-01-01')"
    )
    db.ex(
        "INSERT INTO ad_audit (id, ts, actor, org_id, dir_id, action, target, result) "
        "VALUES (958, '2026-12-25T00:00:00Z', '', 1, 1, 'add_group_member', 'CN=Domain Admins', 'error:access_denied')"
    )
    db.ex(
        "INSERT INTO sn_log (id, ts, conn_id, org_id, who, action, ref, ok, status, message) "
        "VALUES (959, '2026-12-25T00:00:00Z', 1, 1, 'svc-ops', 'sync_cmdb', 'CI-959', 0, 503, 'ServiceNow upstream timeout')"
    )
    db.ex(
        "INSERT INTO activity_jobs (id, kind, title, status, started, finished, who, org_id, detail) "
        "VALUES (960, 'backup', 'Nightly DB Export', 'failed', '2026-12-25T00:00:00Z', '2026-12-25T00:02:00Z', 'svc-ops', 1, 'disk quota exceeded')"
    )

    from app.p4 import grc
    data = grc.audit_enterprise_server_posture()
    assert len(data["pillars"]) == 260

    paths = [
        ("/api/v1/compliance/server-asset-exposed-cleartext-ports-audit", "ASSET_CRITICAL_CLEARTEXT_PORT_EXPOSED"),
        ("/api/v1/compliance/server-asset-property-custodian-and-inventory-audit", "CAPITALIZED_ASSET_MISSING_TAG_OR_CUSTODIAN"),
        ("/api/v1/compliance/server-ad-directory-audit-failures-and-mutations-audit", "AD_DIRECTORY_ACTION_FAILED"),
        ("/api/v1/compliance/server-servicenow-sync-failure-and-error-audit", "SERVICENOW_SYNC_FAILURE"),
        ("/api/v1/compliance/server-background-activity-job-failure-and-stall-audit", "ACTIVITY_JOB_FAILED"),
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
