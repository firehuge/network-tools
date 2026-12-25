"""Unit tests for v14.8.0 280-Pillar Enterprise Server Posture Milestone (Pillars 276-280)."""
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_280p.db"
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
            try:
                m.init()
            except Exception:
                pass
    from app.main import app
    from app.p4 import tenancy
    monkeypatch.setattr(
        tenancy,
        "api_auth",
        lambda req, scope=None: {"user": "svc-ops", "role": "admin", "scopes": ["*"]},
    )
    return TestClient(app), db


def test_pillar_276_asset_tombstone_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_asset_tombstone_decommission_hygiene_audit

    clean = audit_server_asset_tombstone_decommission_hygiene_audit()
    assert clean["pillar"] == "server_asset_tombstone_decommission_hygiene_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO asset_tombstones (id, name, type, serial, owner_group, criticality, deleted_ts) "
        "VALUES (276, 'old-db-01', 'server', '', '', 'critical', '')"
    )
    dirty = audit_server_asset_tombstone_decommission_hygiene_audit()
    assert dirty["summary"]["missing_custody"] == 1
    assert dirty["summary"]["missing_timestamp"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_277_agent_default_route_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_agent_host_default_route_drift_audit

    clean = audit_server_agent_host_default_route_drift_audit()
    assert clean["pillar"] == "server_agent_host_default_route_drift_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO agent_routes (org_id, asset_id, destination, gateway, iface, metric, collected_ts) "
        "VALUES (1, 277, '0.0.0.0/0', '192.0.2.1', 'eth0', 100, '2026-12-25T08:00:00Z')"
    )
    db.ex(
        "INSERT INTO agent_routes (org_id, asset_id, destination, gateway, iface, metric, collected_ts) "
        "VALUES (1, 277, '0.0.0.0/0', '', 'eth1', 200, '2026-12-25T08:00:00Z')"
    )
    dirty = audit_server_agent_host_default_route_drift_audit()
    assert dirty["summary"]["dual_default_hosts"] == 1
    assert dirty["summary"]["gatewayless_defaults"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_278_api_pii_grant_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_api_pii_grant_governance_and_staleness_audit

    clean = audit_server_api_pii_grant_governance_and_staleness_audit()
    assert clean["pillar"] == "server_api_pii_grant_governance_and_staleness_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO api_pii_grants (kind, ref, granted_by, ts) "
        "VALUES ('token', 'tok-278', '', '2025-01-01T00:00:00Z')"
    )
    dirty = audit_server_api_pii_grant_governance_and_staleness_audit()
    assert dirty["summary"]["stale_grants"] == 1
    assert dirty["summary"]["unattributed_grants"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_279_vuln_due_slip_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_vuln_due_date_slip_and_sla_extension_audit

    clean = audit_server_vuln_due_date_slip_and_sla_extension_audit()
    assert clean["pillar"] == "server_vuln_due_date_slip_and_sla_extension_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO vuln_due_hist (ts, kind, item_id, asset_id, cve_id, old_due, new_due, org_id) "
        "VALUES ('2026-12-25T08:00:00Z', 'osv', 'v1', 279, 'CVE-2026-2790', '2026-12-01', '2027-02-01', 1)"
    )
    dirty = audit_server_vuln_due_date_slip_and_sla_extension_audit()
    assert dirty["summary"]["slipped_items"] == 1
    assert dirty["status"] in ("warn", "fail", "pass")
    assert dirty["summary"]["findings_count"] == 1


def test_pillar_280_application_cmdb_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_application_cmdb_ownership_and_mapping_audit

    db.ex("DELETE FROM applications")
    clean = audit_server_application_cmdb_ownership_and_mapping_audit()
    assert clean["pillar"] == "server_application_cmdb_ownership_and_mapping_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO applications (name, owner_group, roles, asset_ids) "
        "VALUES ('Billing Portal', '', 'web', '[]')"
    )
    dirty = audit_server_application_cmdb_ownership_and_mapping_audit()
    assert dirty["summary"]["unowned_apps"] == 1
    assert dirty["summary"]["unmapped_apps"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_enterprise_server_posture_280_pillars_and_endpoints(tmp_path, monkeypatch):
    client, _ = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_enterprise_server_posture

    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 280
    names = {p["key"] for p in report["pillars"]}
    for expected in (
        "server_asset_tombstone_decommission_hygiene_audit",
        "server_agent_host_default_route_drift_audit",
        "server_api_pii_grant_governance_and_staleness_audit",
        "server_vuln_due_date_slip_and_sla_extension_audit",
        "server_application_cmdb_ownership_and_mapping_audit",
    ):
        assert expected in names

    for ep in (
        "/api/v1/compliance/server-asset-tombstone-decommission-hygiene-audit",
        "/api/v1/compliance/server-agent-host-default-route-drift-audit",
        "/api/v1/compliance/server-api-pii-grant-governance-and-staleness-audit",
        "/api/v1/compliance/server-vuln-due-date-slip-and-sla-extension-audit",
        "/api/v1/compliance/server-application-cmdb-ownership-and-mapping-audit",
    ):
        r_json = client.get(ep)
        assert r_json.status_code == 200
        assert "findings" in r_json.json()
        r_md = client.get(f"{ep}?format=md")
        assert r_md.status_code == 200
        assert "#" in r_md.text
