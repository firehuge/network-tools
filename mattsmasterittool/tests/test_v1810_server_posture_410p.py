"""v18.1.0-beta.1: 410-Pillar Enterprise Server Posture Milestone (510 Combined, Pillars 401-410)."""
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
    db_file = tmp_path / "test_410p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_401_410 = [
    "/api/v1/compliance/server-fin-order-vendor-and-charge-code-audit",
    "/api/v1/compliance/server-fin-quote-expiry-and-selection-audit",
    "/api/v1/compliance/server-fin-request-line-coo-and-support-end-audit",
    "/api/v1/compliance/server-flow-exporter-asset-binding-and-activity-audit",
    "/api/v1/compliance/server-fortigate-patch-exec-tls-and-error-audit",
    "/api/v1/compliance/server-framework-catalog-sha256-and-source-audit",
    "/api/v1/compliance/server-fw-analysis-change-ticket-and-findings-audit",
    "/api/v1/compliance/server-fw-control-nist-mapping-and-digest-audit",
    "/api/v1/compliance/server-fw-retrieval-failure-and-sha-audit",
    "/api/v1/compliance/server-grc-impl-narrative-and-na-justification-audit",
]


def test_enterprise_server_posture_410_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 410
    for route in ROUTES_401_410:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillars_401_410_findings(client):
    _, db = client
    from app.p4 import grc
    db.ex("INSERT INTO fin_orders(org_id, po_number, vendor_id, issued_by, charge_code_id, total) VALUES (1, 'PO-1', NULL, '', NULL, 500.0)")
    db.ex("INSERT INTO fin_quotes(request_id, quote_no, valid_until, status, selected_by) VALUES (1, 'Q-1', '2020-01-01', 'selected', '')")
    db.ex("INSERT INTO fin_request_lines(request_id, description, country_of_origin, support_end, networked) VALUES (1, 'Switch', '', '2020-01-01', 1)")
    db.ex("INSERT INTO flow_exporters(ip, kind, packets, asset_id) VALUES ('192.0.2.20', 'ipfix', 0, NULL)")
    db.ex("INSERT INTO fortigate_patch_exec(plan_id, org_id, target_version, status, tls_verify, error) VALUES (1, 1, '7.4.5', 'failed', 0, 'timeout')")
    db.ex("INSERT INTO frameworks(key, name, version, content_sha256, n) VALUES ('fw-test', 'Test', '1.0', '', 0)")
    db.ex("INSERT INTO fw_analyses(asset_id, fmt, nrules, who) VALUES (1, 'panos', 0, '')")
    db.ex("INSERT INTO fw_controls(framework_id, ctrl_id, nist, check_digest) VALUES (1, 'C-1', '', '')")
    db.ex("INSERT INTO fw_retrievals(asset_id, vendor, status, error, sha) VALUES (1, 'panos', 'failed', 'ssh err', '')")
    db.ex("INSERT INTO grc_impl(system_id, control_id, status, narrative, responsible, na_just) VALUES (1, 'AC-2', 'Implemented', '', '', '')")
    db.ex("INSERT INTO grc_impl(system_id, control_id, status, narrative, responsible, na_just) VALUES (1, 'PE-1', 'N/A', '', 'svc-ops', '')")
    assert "FIN_ORDER_MISSING_VENDOR" in {f["code"] for f in grc.audit_server_fin_order_vendor_and_charge_code_audit()["findings"]}
    assert "FIN_QUOTE_SELECTED_WITHOUT_ACTOR" in {f["code"] for f in grc.audit_server_fin_quote_expiry_and_selection_audit()["findings"]}
    assert "FIN_LINE_NETWORKED_MISSING_COO" in {f["code"] for f in grc.audit_server_fin_request_line_coo_and_support_end_audit()["findings"]}
    assert "FLOW_EXPORTER_UNBOUND_ASSET" in {f["code"] for f in grc.audit_server_flow_exporter_asset_binding_and_activity_audit()["findings"]}
    assert "FG_PATCH_TLS_VERIFY_DISABLED" in {f["code"] for f in grc.audit_server_fortigate_patch_exec_tls_and_error_audit()["findings"]}
    assert "FRAMEWORK_MISSING_CONTENT_SHA256" in {f["code"] for f in grc.audit_server_framework_catalog_sha256_and_source_audit()["findings"]}
    assert "FW_ANALYSIS_ZERO_RULES" in {f["code"] for f in grc.audit_server_fw_analysis_change_ticket_and_findings_audit()["findings"]}
    assert "FW_CONTROL_UNMAPPED_NIST" in {f["code"] for f in grc.audit_server_fw_control_nist_mapping_and_digest_audit()["findings"]}
    assert "FW_RETRIEVAL_FAILED" in {f["code"] for f in grc.audit_server_fw_retrieval_failure_and_sha_audit()["findings"]}
    grc_codes = {f["code"] for f in grc.audit_server_grc_impl_narrative_and_na_justification_audit()["findings"]}
    assert "GRC_IMPL_MISSING_NARRATIVE" in grc_codes
    assert "GRC_IMPL_NA_MISSING_JUSTIFICATION" in grc_codes
