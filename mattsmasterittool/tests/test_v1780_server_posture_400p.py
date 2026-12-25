"""v18.0.0-beta.1: 400-Pillar Enterprise Server Posture Landmark (500 Combined, Pillars 381-400)."""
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
    db_file = tmp_path / "test_400p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_381_400 = [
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
    "/api/v1/compliance/server-esign-chain-hash-and-signature-integrity-audit",
    "/api/v1/compliance/server-evidence-package-sha256-and-manifest-audit",
    "/api/v1/compliance/server-exec-board-pack-sha256-and-payload-audit",
    "/api/v1/compliance/server-falcon-connector-https-secret-and-sync-audit",
    "/api/v1/compliance/server-fim-baseline-sha256-and-ownership-audit",
    "/api/v1/compliance/server-fin-approval-pending-and-esign-audit",
    "/api/v1/compliance/server-fin-customer-contract-pop-and-cui-owner-audit",
    "/api/v1/compliance/server-fin-delegation-self-and-ceiling-audit",
    "/api/v1/compliance/server-fin-invoice-match-flags-and-payment-audit",
    "/api/v1/compliance/server-fin-request-supply-chain-and-justification-audit",
]


def test_enterprise_server_posture_400_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 400
    for route in ROUTES_381_400:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillars_381_390_findings(client):
    _, db = client
    from app.p4 import grc
    db.ex("INSERT INTO dcim_pdu_poll(pdu_id, ip, vendor, enabled, error, protocol, tls_verify, alert_level, thermal_alert_level, snmp_needs_v3, snmp_had_v2c) VALUES (1, '192.0.2.10', 'apc', 1, 'timeout', 'snmpv2c', 0, 1, 1, 1, 1)")
    db.ex("INSERT INTO dcim_pdus(rack_id, circuit_id, name, feed) VALUES (1, NULL, 'pdu-1', 'Z')")
    db.ex("INSERT INTO dcim_racks(row_id, name, u_height, power_kw) VALUES (1, 'R01', 0, 0)")
    db.ex("INSERT INTO dfars_incidents(org_id, title, report_due_ts, dibnet_report_no, reported_ts, image_preserved_until, cui_involved) VALUES (1, 'CUI Alert', '2020-01-01T00:00:00Z', '', '', '', 1)")
    db.ex("INSERT INTO dr_service_targets(org_id, service_name, test_cadence_days, recovery_site, owner_name, status, created_at, updated_at) VALUES (1, 'billing', 400, '', '', 'active', '2026-01-01', '2026-01-01')")
    db.ex("INSERT INTO ec_items(org_id, ref_label, regime, tcp_ref, reviewed_ts) VALUES (1, 'doc-1', 'Unknown', '', '')")
    db.ex("INSERT INTO ec_reviews(org_id, item_id, username, status, resolved_by) VALUES (1, 1, 'user-1', 'Open', '')")
    db.ex("INSERT INTO eol_catalog_entries(product, cycle, eol_date, latest_version, imported_at) VALUES ('ubuntu', '18.04', '2023-05-31', '', '2026-01-01')")
    db.ex("INSERT INTO eol_feed_config(org_id, live_feed_enabled, products_csv, feed_base_url, updated_at) VALUES (1, 1, '', 'http://endoflife.date/api', '2026-01-01')")
    db.ex("INSERT INTO esc_policies(name, group_name, steps, org_id) VALUES ('P1-Esc', '', '[]', 1)")
    assert "DCIM_PDU_LEGACY_SNMP" in {f["code"] for f in grc.audit_server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit()["findings"]}
    assert "DCIM_PDU_UNBOUND_CIRCUIT" in {f["code"] for f in grc.audit_server_dcim_pdu_feed_and_circuit_binding_audit()["findings"]}
    assert "DCIM_RACK_MISSING_POWER_BUDGET" in {f["code"] for f in grc.audit_server_dcim_rack_power_budget_and_height_audit()["findings"]}
    assert "DFARS_72H_REPORT_OVERDUE" in {f["code"] for f in grc.audit_server_dfars_incident_72h_dibnet_and_image_audit()["findings"]}
    assert "DR_TARGET_MISSING_RECOVERY_SITE" in {f["code"] for f in grc.audit_server_dr_service_target_site_owner_and_cadence_audit()["findings"]}
    assert "EC_ITEM_UNKNOWN_REGIME" in {f["code"] for f in grc.audit_server_export_control_item_regime_and_review_audit()["findings"]}
    assert "EC_REVIEW_STILL_OPEN" in {f["code"] for f in grc.audit_server_export_control_review_open_and_resolution_audit()["findings"]}
    assert "EOL_CATALOG_EXPIRED_NO_LATEST" in {f["code"] for f in grc.audit_server_eol_catalog_expired_cycle_coverage_audit()["findings"]}
    assert "EOL_FEED_NON_HTTPS_URL" in {f["code"] for f in grc.audit_server_eol_feed_config_https_and_products_audit()["findings"]}
    assert "ESC_POLICY_EMPTY_STEPS" in {f["code"] for f in grc.audit_server_escalation_policy_steps_and_group_audit()["findings"]}


def test_pillars_391_400_findings(client):
    _, db = client
    from app.p4 import grc
    db.ex("INSERT INTO esign(signer, kind, ref, obj_hash, hash, sig, alg) VALUES ('svc-ops', 'ar', '1', '', '', '', 'sha1')")
    db.ex("INSERT INTO evidence_packages(org_id, fname, sha256, manifest_sha256, files) VALUES (1, 'pkg.zip', '', '', 0)")
    db.ex("INSERT INTO exec_board_packs(org_id, quarter, title, payload_json, sha256, created_by, created_ts) VALUES (1, '2026Q4', 'Q4', '{}', '', 'svc-ops', '2026-12-01')")
    db.ex("INSERT INTO falcon_connectors(org_id, enabled, base_url, client_id, secret_enc, last_status) VALUES (1, 1, 'http://api.example.test', '', '', 'error')")
    db.ex("INSERT INTO fim_baseline(host_id, path, sha256, mode, owner) VALUES (1, '/etc/shadow', '', '0666', '')")
    db.ex("INSERT INTO fin_approvals(org_id, subject_kind, subject_id, decision, approver, esign_id) VALUES (1, 'req', 1, 'Approved', '', NULL)")
    db.ex("INSERT INTO fin_customer_contracts(org_id, name, contract_no, status, pop_end, cui_flag, pm_owner) VALUES (1, 'Contract-A', 'C-01', 'Active', '2020-01-01', 1, '')")
    db.ex("INSERT INTO fin_delegations(from_user, to_user, start, end, max_amount) VALUES ('svc-ops', 'svc-ops', '2026-01-01', '2026-12-31', NULL)")
    db.ex("INSERT INTO fin_invoices(org_id, order_id, invoice_no, amount, status, match_flags, paid_date) VALUES (1, NULL, 'INV-1', 100.0, 'Paid', 'price_mismatch', '2026-01-15')")
    db.ex("INSERT INTO fin_requests(org_id, number, title, justification, status, supply_chain_status) VALUES (1, 'REQ-1', 'Servers', '', 'Approved', 'Not checked')")
    assert "ESIGN_MISSING_HASH_CHAIN" in {f["code"] for f in grc.audit_server_esign_chain_hash_and_signature_integrity_audit()["findings"]}
    assert "EVIDENCE_PKG_MISSING_HASH" in {f["code"] for f in grc.audit_server_evidence_package_sha256_and_manifest_audit()["findings"]}
    assert "EXEC_BOARD_PACK_MISSING_SHA" in {f["code"] for f in grc.audit_server_exec_board_pack_sha256_and_payload_audit()["findings"]}
    assert "FALCON_CONN_NON_HTTPS" in {f["code"] for f in grc.audit_server_falcon_connector_https_secret_and_sync_audit()["findings"]}
    assert "FIM_BASELINE_WORLD_WRITABLE" in {f["code"] for f in grc.audit_server_fim_baseline_sha256_and_ownership_audit()["findings"]}
    assert "FIN_APPROVAL_MISSING_ESIGN" in {f["code"] for f in grc.audit_server_fin_approval_pending_and_esign_audit()["findings"]}
    assert "FIN_CONTRACT_POP_EXPIRED" in {f["code"] for f in grc.audit_server_fin_customer_contract_pop_and_cui_owner_audit()["findings"]}
    assert "FIN_DELEGATION_SELF_ASSIGNED" in {f["code"] for f in grc.audit_server_fin_delegation_self_and_ceiling_audit()["findings"]}
    assert "FIN_INVOICE_THREE_WAY_MATCH_EXCEPTION" in {f["code"] for f in grc.audit_server_fin_invoice_match_flags_and_payment_audit()["findings"]}
    assert "FIN_REQUEST_UNVETTED_SUPPLY_CHAIN" in {f["code"] for f in grc.audit_server_fin_request_supply_chain_and_justification_audit()["findings"]}
