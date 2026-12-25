"""Tests for 1,225-Pillar Server / 1,325-Combined Service-Restart, Vendor-Risk, GovCon-Contract & DCIM Wave (Pillars 1201-1225)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1225p.db")
    os.environ["ITOPS_DB"] = db_path
    os.environ["DATA_DIR"] = td.name
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    os.environ["ITOPS_P4"] = "1"
    import app.db as db_mod
    import app.main as main_mod
    importlib.reload(db_mod)
    importlib.reload(main_mod)
    client = TestClient(main_mod.app)
    return td, db_path, client


NEW_SLUGS = [
    "server-ops-svc-restart-unapproved-or-unsigned-audit",
    "server-ops-svc-restart-no-ticket-or-failed-audit",
    "server-ops-svc-restart-allow-critical-no-notes-audit",
    "server-ops-asset-service-stopped-auto-audit",
    "server-ops-service-dep-critical-no-notes-audit",
    "server-ops-vendor-attestation-no-sha256-or-expiry-audit",
    "server-ops-vendor-risk-profile-no-owner-or-review-audit",
    "server-ops-vendor-risk-review-high-score-no-ev-audit",
    "server-ops-vendor-case-open-no-ticket-or-case-no-audit",
    "server-ops-vendor-case-diag-no-sha256-audit",
    "server-ops-vendor-review-sla-missed-audit",
    "server-ops-fin-cust-contract-cui-no-pm-or-co-audit",
    "server-ops-fin-cust-contract-missing-pop-or-ceiling-audit",
    "server-ops-fin-invoice-match-flag-anomaly-audit",
    "server-ops-fin-budget-line-no-owner-or-cc-audit",
    "server-ops-contract-missing-tbm-or-renewal-audit",
    "server-ops-circuit-missing-contract-or-support-audit",
    "server-ops-dcim-rack-invalid-height-or-power-audit",
    "server-ops-dcim-circuit-invalid-volts-or-amps-audit",
    "server-ops-dcim-site-missing-address-audit",
    "server-ops-catalog-fulfill-failed-or-no-idem-audit",
    "server-ops-catalog-sensitive-no-change-gate-audit",
    "server-ops-netbox-site-missing-region-or-facility-audit",
    "server-ops-vendor-csl-hit-or-unapproved-audit",
    "server-ops-1225p-1325-combined-servicedesk-finops-rollup-audit",
]


def test_v2400_1225p_finops_vendor_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1400
            assert len(rollup["pillars"]) == 1400

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO service_restart_jobs (org_id, asset_id, service_name, platform, reason, ticket_ref, status, requested_by, requested_ts, approved_by, exit_code, signature) "
                "VALUES (1, 1, 'nginx', 'linux', 'hung worker', '', 'completed', 'svc-ops', '2026-12-25T00:00:00Z', '', 1, '')"
            )
            con.execute(
                "INSERT INTO vendors (name, org_id, approved, holds_cui, csl_hit) "
                "VALUES ('Test Vendor', 1, 0, 1, 1)"
            )
            con.execute(
                "INSERT INTO fin_customer_contracts (org_id, name, status, contract_no, ceiling, pop_end, co_name, cui_flag, pm_owner) "
                "VALUES (1, 'GovCon-1', 'active', 'W912-01', 0, '', '', 1, '')"
            )
            con.execute(
                "INSERT INTO dcim_racks (row_id, name, u_height, power_kw, org_id) "
                "VALUES (1, 'R-01', 0, 0, 1)"
            )
            con.execute(
                "INSERT INTO catalog (name, enabled, security_sensitive, needs_change) "
                "VALUES ('Firewall Rule Push', 1, 1, 0)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_svc_restart_unapproved_or_unsigned()["findings"]) >= 1
            assert len(grc.audit_server_ops_svc_restart_no_ticket_or_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_vendor_csl_hit_or_unapproved()["findings"]) >= 1
            assert len(grc.audit_server_ops_fin_cust_contract_cui_no_pm_or_co()["findings"]) >= 1
            assert len(grc.audit_server_ops_fin_cust_contract_missing_pop_or_ceiling()["findings"]) >= 1
            assert len(grc.audit_server_ops_dcim_rack_invalid_height_or_power()["findings"]) >= 1
            assert len(grc.audit_server_ops_catalog_sensitive_no_change_gate()["findings"]) >= 1
            assert len(grc.audit_server_ops_1225p_1325_combined_servicedesk_finops_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
