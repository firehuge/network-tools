"""Tests for 1,250-Pillar Server / 1,350-Combined Host-FW, GRC ATO, SSP & Threat-Intel Wave (Pillars 1226-1250)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1250p.db")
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
    "server-ops-host-fw-drift-detected-audit",
    "server-ops-host-fw-rule-unapproved-or-any-cidr-audit",
    "server-ops-host-fw-sync-run-drift-or-fail-audit",
    "server-ops-grc-system-missing-isso-or-ao-audit",
    "server-ops-grc-impl-missing-narrative-or-na-just-audit",
    "server-ops-ssp-narrative-empty-or-no-roles-audit",
    "server-ops-ssp-inherited-no-provider-ref-audit",
    "server-ops-control-eval-decided-no-esign-audit",
    "server-ops-control-class-unreviewed-audit",
    "server-ops-conmon-dr-unapproved-or-no-just-audit",
    "server-ops-agency-checklist-no-sha256-audit",
    "server-ops-agency-checklist-item-open-crit-audit",
    "server-ops-threat-intel-provider-no-key-audit",
    "server-ops-threat-intel-high-risk-ip-audit",
    "server-ops-intel-feed-run-failed-or-no-sha-audit",
    "server-ops-integrations-hub-unhealthy-audit",
    "server-ops-fw-retrieval-failed-or-no-sha-audit",
    "server-ops-fw-analysis-no-change-id-audit",
    "server-ops-mon-threshold-inverted-warn-crit-audit",
    "server-ops-people-terminated-no-offboard-tkt-audit",
    "server-ops-people-sync-queue-failed-audit",
    "server-ops-vrisk-org-missing-cert-or-due-audit",
    "server-ops-bd-feed-run-failed-or-no-sha-audit",
    "server-ops-meraki-org-api-disabled-audit",
    "server-ops-1250p-1350-combined-grc-hostfw-secops-rollup-audit",
]


def test_v2410_1250p_grc_hostfw_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1525
            assert len(rollup["pillars"]) == 1525

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO host_fw_hosts (asset_id, org_id, mode, backend, last_status, drift) "
                "VALUES (1, 1, 'enforce', 'nftables', 'failed', 1)"
            )
            con.execute(
                "INSERT INTO grc_systems (name, acronym, isso, ao, ato_exp, state, org_id) "
                "VALUES ('Core App', 'CORE', '', '', '', 'active', 1)"
            )
            con.execute(
                "INSERT INTO ssp_control_narratives (org_id, control_id, framework, origination, responsible_roles, inherited_provider, narrative_text, updated_at) "
                "VALUES (1, 'AC-2', '800-53', 'inherited', '', '', '', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO threat_intel_providers (org_id, provider, enabled, api_key_enc, max_age_days, updated_at) "
                "VALUES (1, 'abuseipdb', 1, '', 0, '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO people (org_id, username, full_name, status, it_offboard_ticket_id) "
                "VALUES (1, 'former-user', 'Former User', 'terminated', NULL)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_host_fw_drift_detected()["findings"]) >= 1
            assert len(grc.audit_server_ops_grc_system_missing_isso_or_ao()["findings"]) >= 1
            assert len(grc.audit_server_ops_ssp_narrative_empty_or_no_roles()["findings"]) >= 1
            assert len(grc.audit_server_ops_ssp_inherited_no_provider_ref()["findings"]) >= 1
            assert len(grc.audit_server_ops_threat_intel_provider_no_key()["findings"]) >= 1
            assert len(grc.audit_server_ops_people_terminated_no_offboard_tkt()["findings"]) >= 1
            assert len(grc.audit_server_ops_1250p_1350_combined_grc_hostfw_secops_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
