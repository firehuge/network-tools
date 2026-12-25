"""Tests for 1,075-Pillar Server / 1,175-Combined IaC Baseline, Target-TLS & DR Wave (Pillars 1051-1075)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1075p.db")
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
    "server-ops-cfg-target-tls-unverified-audit",
    "server-ops-cfg-target-legacy-sha1-kex-audit",
    "server-ops-cfg-target-pull-failed-audit",
    "server-ops-cfg-target-interval-over-24h-audit",
    "server-ops-cfg-target-no-drift-protect-audit",
    "server-ops-cfg-target-no-cred-audit",
    "server-ops-cfg-dest-tls-unverified-audit",
    "server-ops-cfg-dest-test-failed-audit",
    "server-ops-cfg-dest-missing-creds-audit",
    "server-ops-baseline-check-unacked-drift-audit",
    "server-ops-baseline-check-missing-sha-audit",
    "server-ops-cfg-change-check-undecided-audit",
    "server-ops-cfg-change-check-missing-sha-audit",
    "server-ops-cfg-version-baseline-unattributed-audit",
    "server-ops-policy-ack-missing-esign-audit",
    "server-ops-watch-services-empty-audit",
    "server-ops-catfulfill-missing-cred-audit",
    "server-ops-asset-uptime-zero-active-audit",
    "server-ops-agent-no-key-hash-audit",
    "server-ops-cert-missing-chain-or-pem-audit",
    "server-ops-ticket-major-no-resolved-or-due-audit",
    "server-ops-change-high-risk-no-maint-win-audit",
    "server-ops-user-no-pw-changed-ts-audit",
    "server-ops-vendor-no-portal-or-contact-audit",
    "server-ops-1075p-1175-combined-iac-secrets-rollup-audit",
]


def test_v2340_1075p_iac_secrets_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1150
            assert len(rollup["pillars"]) == 1150

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO cfg_targets (asset_id, vendor, method, host, port, verify_tls, interval_hours, enabled, last_status, legacy_sha1_kex, protect_closed_drift) "
                "VALUES (101, 'linux', 'ssh', '192.0.2.101', 22, 0, 72, 1, 'failed', 1, 0)"
            )
            con.execute(
                "INSERT INTO cfg_destinations (org_id, label, kind, endpoint, bucket, tls_verify, enabled, last_test, last_test_ok, ts) "
                "VALUES (1, 's3-archive', 's3', 'https://198.51.100.5:9000', 'cfg-bak', 0, 1, '2026-12-25T00:00:00Z', 0, '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO config_baseline_checks (org_id, baseline_id, observed_sha256, source, source_ref, drift_status, checked_at) "
                "VALUES (1, 1, '', 'agent', 'srv-101', 'drifted', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO cmp_policy_acks (policy_id, username, version, ts, esign_id) "
                "VALUES (1, 'svc-ops', '1.0', '2026-12-25T00:00:00Z', '')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_cfg_target_tls_unverified()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_target_legacy_sha1_kex()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_target_pull_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_target_interval_over_24h()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_target_no_drift_protect()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_target_no_cred()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_dest_tls_unverified()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_dest_test_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_dest_missing_creds()["findings"]) >= 1
            assert len(grc.audit_server_ops_baseline_check_unacked_drift()["findings"]) >= 1
            assert len(grc.audit_server_ops_baseline_check_missing_sha()["findings"]) >= 1
            assert len(grc.audit_server_ops_policy_ack_missing_esign()["findings"]) >= 1
            assert len(grc.audit_server_ops_1075p_1175_combined_iac_secrets_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
