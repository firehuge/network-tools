"""Tests for 975-Pillar Server / 1,075-Combined Compliance-Automation Wave (Pillars 951-975)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_975p.db")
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
    "server-ops-backup-job-failed-no-ticket-audit",
    "server-ops-backup-job-no-last-success-audit",
    "server-ops-backup-job-rpo-over-24h-audit",
    "server-ops-backup-job-orphan-asset-audit",
    "server-ops-scan-job-failed-or-canceled-audit",
    "server-ops-scan-job-no-credentials-audit",
    "server-ops-scan-job-stuck-running-audit",
    "server-ops-control-high-no-ansible-hook-audit",
    "server-ops-control-missing-check-text-audit",
    "server-ops-subnet-missing-vrf-or-site-audit",
    "server-ops-subnet-missing-gateway-or-vlan-audit",
    "server-ops-asset-snmp-v3-missing-cred-audit",
    "server-ops-asset-trap-v3-missing-cred-audit",
    "server-ops-asset-no-site-or-ip-audit",
    "server-ops-asset-no-tbm-tower-audit",
    "server-ops-agent-no-caps-or-version-audit",
    "server-ops-cert-missing-sans-or-issuer-audit",
    "server-ops-cert-missing-asset-link-audit",
    "server-ops-finding-missing-solution-or-remed-audit",
    "server-ops-finding-missing-evidence-audit",
    "server-ops-ticket-unassigned-high-audit",
    "server-ops-ticket-sla-paused-open-audit",
    "server-ops-change-approved-no-impl-plan-audit",
    "server-ops-user-auditor-admin-sod-conflict-audit",
    "server-ops-975p-1075-combined-automation-rollup-audit",
]


def test_v2300_975p_automation_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1600
            assert len(rollup["pillars"]) == 1600

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO backup_jobs (name, target, status, rpo_hours, failing_since) "
                "VALUES ('nightly-db-backup', '192.0.2.80', 'failed', 48, '2026-12-24T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO scan_jobs (name, status, cred_ids, cancel) "
                "VALUES ('cis-bench-scan', 'failed', '', 1)"
            )
            con.execute(
                "INSERT INTO controls (framework, control_id, title, device_type, severity, check_text, ansible_hook) "
                "VALUES ('NIST-800-53', 'CM-6', 'Baseline Hardening', 'linux', 'high', '', '')"
            )
            con.execute(
                "INSERT INTO subnets (cidr, site, vrf, gateway) "
                "VALUES ('203.0.113.0/24', '', '', '')"
            )
            con.execute(
                "INSERT INTO users (username, pw_hash, active, platform_admin, auditor) "
                "VALUES ('svc-sod-conflict', 'x', 1, 1, 1)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_backup_job_failed_no_ticket()["findings"]) >= 1
            assert len(grc.audit_server_ops_backup_job_no_last_success()["findings"]) >= 1
            assert len(grc.audit_server_ops_backup_job_rpo_over_24h()["findings"]) >= 1
            assert len(grc.audit_server_ops_backup_job_orphan_asset()["findings"]) >= 1
            assert len(grc.audit_server_ops_scan_job_failed_or_canceled()["findings"]) >= 1
            assert len(grc.audit_server_ops_scan_job_no_credentials()["findings"]) >= 1
            assert len(grc.audit_server_ops_control_high_no_ansible_hook()["findings"]) >= 1
            assert len(grc.audit_server_ops_control_missing_check_text()["findings"]) >= 1
            assert len(grc.audit_server_ops_subnet_missing_vrf_or_site()["findings"]) >= 1
            assert len(grc.audit_server_ops_subnet_missing_gateway_or_vlan()["findings"]) >= 1
            assert len(grc.audit_server_ops_user_auditor_admin_sod_conflict()["findings"]) >= 1
            assert len(grc.audit_server_ops_975p_1075_combined_automation_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
