"""v17.6.0-beta.1: 390-Pillar Enterprise Server Posture Milestone (Pillars 381-390)."""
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
    db_file = tmp_path / "test_390p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_381_390 = [
    "/api/v1/compliance/server-dcim-pdu-poll-snmpv3-tls-and-thermal-audit",
    "/api/v1/compliance/server-dcim-pdu-feed-and-circuit-binding-audit",
    "/api/v1/compliance/server-dcim-rack-power-budget-and-height-audit",
    "/api/v1/compliance/server-dfars-incident-72h-dibnet-and-image-audit",
    "/api/v1/compliance/server-dr-service-target-site-owner-and-cadence-audit",
    "/api/v1/compliance/server-export-control-item-regime-and-review-audit",
    "/api/v1/compliance/server-export-control-review-open-and-resolution-audit",
    "/api/v1/compliance/server-eol-catalog-expired-cycle-coverage-audit",
    "/api/v1/compliance/server-eol-feed-config-https-and-products-audit",
    "/api/v1/compliance/server-escalation-policy-steps-and-group-audit",
]


def test_enterprise_server_posture_390_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 390
    for route in ROUTES_381_390:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_381_dcim_pdu_poll(client):
    _, db = client
    db.ex("INSERT INTO dcim_pdu_poll(pdu_id, ip, vendor, enabled, error, protocol, tls_verify, alert_level, thermal_alert_level, snmp_needs_v3, snmp_had_v2c) VALUES (1, '192.0.2.10', 'apc', 1, 'timeout', 'snmpv2c', 0, 1, 1, 1, 1)")
    from app.p4.grc import audit_server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit
    codes = {f["code"] for f in audit_server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit()["findings"]}
    assert "DCIM_PDU_LEGACY_SNMP" in codes
    assert "DCIM_PDU_TLS_VERIFY_DISABLED" in codes
    assert "DCIM_PDU_POLL_ERROR" in codes
    assert "DCIM_PDU_ACTIVE_ALERT" in codes


def test_pillar_382_dcim_pdus(client):
    _, db = client
    db.ex("INSERT INTO dcim_pdus(rack_id, circuit_id, name, feed) VALUES (1, NULL, 'pdu-1', 'Z')")
    from app.p4.grc import audit_server_dcim_pdu_feed_and_circuit_binding_audit
    codes = {f["code"] for f in audit_server_dcim_pdu_feed_and_circuit_binding_audit()["findings"]}
    assert "DCIM_PDU_UNBOUND_CIRCUIT" in codes
    assert "DCIM_PDU_INVALID_FEED" in codes


def test_pillar_383_dcim_racks(client):
    _, db = client
    db.ex("INSERT INTO dcim_racks(row_id, name, u_height, power_kw) VALUES (1, 'R01', 0, 0)")
    from app.p4.grc import audit_server_dcim_rack_power_budget_and_height_audit
    codes = {f["code"] for f in audit_server_dcim_rack_power_budget_and_height_audit()["findings"]}
    assert "DCIM_RACK_MISSING_POWER_BUDGET" in codes
    assert "DCIM_RACK_INVALID_U_HEIGHT" in codes


def test_pillar_384_dfars_incidents(client):
    _, db = client
    db.ex("INSERT INTO dfars_incidents(org_id, title, report_due_ts, dibnet_report_no, reported_ts, image_preserved_until, cui_involved) VALUES (1, 'CUI Alert', '2020-01-01T00:00:00Z', '', '', '', 1)")
    from app.p4.grc import audit_server_dfars_incident_72h_dibnet_and_image_audit
    codes = {f["code"] for f in audit_server_dfars_incident_72h_dibnet_and_image_audit()["findings"]}
    assert "DFARS_72H_REPORT_OVERDUE" in codes
    assert "DFARS_MISSING_DIBNET_REPORT_NO" in codes
    assert "DFARS_MISSING_90D_IMAGE_PRESERVATION" in codes


def test_pillar_385_dr_service_targets(client):
    _, db = client
    db.ex("INSERT INTO dr_service_targets(org_id, service_name, test_cadence_days, recovery_site, owner_name, status, created_at, updated_at) VALUES (1, 'billing', 400, '', '', 'active', '2026-01-01', '2026-01-01')")
    from app.p4.grc import audit_server_dr_service_target_site_owner_and_cadence_audit
    codes = {f["code"] for f in audit_server_dr_service_target_site_owner_and_cadence_audit()["findings"]}
    assert "DR_TARGET_MISSING_RECOVERY_SITE" in codes
    assert "DR_TARGET_MISSING_OWNER" in codes
    assert "DR_TARGET_CADENCE_EXCEEDS_ANNUAL" in codes


def test_pillar_386_ec_items(client):
    _, db = client
    db.ex("INSERT INTO ec_items(org_id, ref_label, regime, tcp_ref, reviewed_ts) VALUES (1, 'doc-1', 'Unknown', '', '')")
    db.ex("INSERT INTO ec_items(org_id, ref_label, regime, tcp_ref, reviewed_ts) VALUES (1, 'doc-2', 'ITAR', '', '')")
    from app.p4.grc import audit_server_export_control_item_regime_and_review_audit
    codes = {f["code"] for f in audit_server_export_control_item_regime_and_review_audit()["findings"]}
    assert "EC_ITEM_UNKNOWN_REGIME" in codes
    assert "EC_ITEM_MISSING_TCP_REF" in codes
    assert "EC_ITEM_UNREVIEWED" in codes


def test_pillar_387_ec_reviews(client):
    _, db = client
    db.ex("INSERT INTO ec_reviews(org_id, item_id, username, status, resolved_by) VALUES (1, 1, 'user-1', 'Open', '')")
    db.ex("INSERT INTO ec_reviews(org_id, item_id, username, status, resolved_by) VALUES (1, 2, 'user-2', 'Closed', '')")
    from app.p4.grc import audit_server_export_control_review_open_and_resolution_audit
    codes = {f["code"] for f in audit_server_export_control_review_open_and_resolution_audit()["findings"]}
    assert "EC_REVIEW_STILL_OPEN" in codes
    assert "EC_REVIEW_MISSING_RESOLVER" in codes


def test_pillar_388_eol_catalog(client):
    _, db = client
    db.ex("INSERT INTO eol_catalog_entries(product, cycle, eol_date, latest_version, imported_at) VALUES ('ubuntu', '18.04', '2023-05-31', '', '2026-01-01')")
    db.ex("INSERT INTO eol_catalog_entries(product, cycle, eol_date, latest_version, imported_at) VALUES ('python', '3.14', '', '', '2026-01-01')")
    from app.p4.grc import audit_server_eol_catalog_expired_cycle_coverage_audit
    codes = {f["code"] for f in audit_server_eol_catalog_expired_cycle_coverage_audit()["findings"]}
    assert "EOL_CATALOG_MISSING_EOL_DATE" in codes
    assert "EOL_CATALOG_EXPIRED_NO_LATEST" in codes


def test_pillar_389_eol_feed_config(client):
    _, db = client
    db.ex("INSERT INTO eol_feed_config(org_id, live_feed_enabled, products_csv, feed_base_url, updated_at) VALUES (1, 1, '', 'http://endoflife.date/api', '2026-01-01')")
    from app.p4.grc import audit_server_eol_feed_config_https_and_products_audit
    codes = {f["code"] for f in audit_server_eol_feed_config_https_and_products_audit()["findings"]}
    assert "EOL_FEED_NON_HTTPS_URL" in codes
    assert "EOL_FEED_EMPTY_PRODUCTS" in codes


def test_pillar_390_esc_policies(client):
    _, db = client
    db.ex("INSERT INTO esc_policies(name, group_name, steps, org_id) VALUES ('P1-Esc', '', '[]', 1)")
    from app.p4.grc import audit_server_escalation_policy_steps_and_group_audit
    codes = {f["code"] for f in audit_server_escalation_policy_steps_and_group_audit()["findings"]}
    assert "ESC_POLICY_EMPTY_STEPS" in codes
    assert "ESC_POLICY_MISSING_GROUP" in codes
