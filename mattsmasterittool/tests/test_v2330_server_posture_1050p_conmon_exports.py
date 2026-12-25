"""Tests for 1,050-Pillar Server / 1,150-Combined ConMon, Ansible & Export Wave (Pillars 1026-1050)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1050p.db")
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
    "server-ops-cfg-export-include-secrets-audit",
    "server-ops-cfg-export-tls-unverified-audit",
    "server-ops-cfg-export-test-failed-audit",
    "server-ops-cfg-export-sched-disabled-audit",
    "server-ops-cfg-export-run-errors-audit",
    "server-ops-ansible-runner-unbounded-timeout-audit",
    "server-ops-ansible-runner-no-playbook-root-audit",
    "server-ops-conmon-sla-critical-over-15d-audit",
    "server-ops-conmon-sla-high-over-30d-audit",
    "server-ops-conmon-sla-autopromote-off-audit",
    "server-ops-evidence-policy-stale-age-audit",
    "server-ops-evidence-policy-no-kinds-audit",
    "server-ops-change-policy-no-cust-approval-audit",
    "server-ops-cmp-policy-no-effective-date-audit",
    "server-ops-cmp-policy-no-required-groups-audit",
    "server-ops-cmp-policy-renewal-over-365d-audit",
    "server-ops-custom-report-public-vis-audit",
    "server-ops-asset-snmp-community-default-audit",
    "server-ops-cert-short-renew-window-audit",
    "server-ops-user-no-totp-recovery-codes-audit",
    "server-ops-finding-open-missing-first-seen-audit",
    "server-ops-ticket-open-missing-due-date-audit",
    "server-ops-change-unapproved-actual-start-audit",
    "server-ops-vendor-cui-no-csl-check-audit",
    "server-ops-1050p-1150-combined-conmon-export-rollup-audit",
]


def test_v2330_1050p_conmon_exports_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1150
            assert len(rollup["pillars"]) == 1150

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO cfg_export_dests (label, kind, enabled, host, tls_verify, host_fp, sched_enabled, last_test, last_test_ok, include_secrets, ts) "
                "VALUES ('sftp-backup', 'sftp', 1, '192.0.2.77', 0, '', 0, '2026-12-25T00:00:00Z', 0, 1, '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO ansible_runner_configs (org_id, enabled, playbook_root, default_timeout_sec, max_output_bytes, updated_by, updated_at) "
                "VALUES (1, 1, '', 7200, 0, 'svc-ops', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT OR REPLACE INTO conmon_sla_policies (org_id, critical_days, high_days, medium_days, auto_promote_enabled, updated_by, updated_at) "
                "VALUES (99, 45, 90, 180, 0, 'svc-ops', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO cmp_policies (org_id, name, kind, version, effective_date, renewal_days, required_groups, active, created, who) "
                "VALUES (1, 'acceptable-use', 'security', '', '', 730, '[]', 1, '2026-12-25T00:00:00Z', 'svc-ops')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_cfg_export_include_secrets()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_export_tls_unverified()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_export_test_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_export_sched_disabled()["findings"]) >= 1
            assert len(grc.audit_server_ops_ansible_runner_unbounded_timeout()["findings"]) >= 1
            assert len(grc.audit_server_ops_ansible_runner_no_playbook_root()["findings"]) >= 1
            assert len(grc.audit_server_ops_conmon_sla_critical_over_15d()["findings"]) >= 1
            assert len(grc.audit_server_ops_conmon_sla_high_over_30d()["findings"]) >= 1
            assert len(grc.audit_server_ops_conmon_sla_autopromote_off()["findings"]) >= 1
            assert len(grc.audit_server_ops_cmp_policy_no_effective_date()["findings"]) >= 1
            assert len(grc.audit_server_ops_cmp_policy_no_required_groups()["findings"]) >= 1
            assert len(grc.audit_server_ops_cmp_policy_renewal_over_365d()["findings"]) >= 1
            assert len(grc.audit_server_ops_1050p_1150_combined_conmon_export_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
