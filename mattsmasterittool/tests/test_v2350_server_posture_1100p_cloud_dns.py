"""Tests for 1,100-Pillar Server / 1,200-Combined Multi-Cloud & DNS Landmark Wave (Pillars 1076-1100)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1100p.db")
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
    "server-ops-cloud-acct-no-owner-or-tbm-audit",
    "server-ops-cloud-acct-sync-failed-or-stale-audit",
    "server-ops-cloud-acct-missing-creds-audit",
    "server-ops-cloud-cost-unallocated-team-audit",
    "server-ops-cloud-conn-sync-error-audit",
    "server-ops-cloud-conn-missing-secret-audit",
    "server-ops-cloud-conn-missing-partition-audit",
    "server-ops-cloud-posture-crit-failed-audit",
    "server-ops-cloud-posture-no-evidence-hash-audit",
    "server-ops-cloud-posture-no-nist-cis-map-audit",
    "server-ops-cloud-posture-run-crit-breach-audit",
    "server-ops-cloud-posture-run-no-sha256-audit",
    "server-ops-cloud-resource-untagged-audit",
    "server-ops-cloud-resource-unnamed-or-no-region-audit",
    "server-ops-dns-zone-unverified-audit",
    "server-ops-dns-zone-writable-missing-cred-audit",
    "server-ops-dns-zone-dc-writable-guard-audit",
    "server-ops-dns-record-zero-or-excessive-ttl-audit",
    "server-ops-dns-record-empty-value-audit",
    "server-ops-asset-hw-eol-unverified-audit",
    "server-ops-cert-missing-key-type-or-alg-audit",
    "server-ops-finding-open-no-last-seen-audit",
    "server-ops-ticket-major-no-commander-or-sla-audit",
    "server-ops-user-scim-missing-ext-id-audit",
    "server-ops-1100p-1200-combined-landmark-meta-audit",
]


def test_v2350_1100p_cloud_dns_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1575
            assert len(rollup["pillars"]) == 1575

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO cloud_accounts (provider, name, status, owner_group, tbm_solution, creds_enc) "
                "VALUES ('aws', 'prod-gov', 'active', '', '', '')"
            )
            con.execute(
                "INSERT INTO cloud_inv_connectors (org_id, provider, label, enabled, auth_mode, region, partition, secret_enc, last_status, updated_at) "
                "VALUES (1, 'aws', 'aws-gov-conn', 1, '', '', '', '', 'failed', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO cloud_inv_posture_findings (org_id, run_id, provider, account_or_project, region, resource_id, resource_type, rule_id, domain, severity, status, nist_controls, cis_benchmark_id, summary, evidence_hash, evaluated_at) "
                "VALUES (1, 1, 'aws', '111122223333', 'us-gov-west-1', 's3-bucket-01', 's3', 'S3-PUB-01', 'storage', 'critical', 'failed', '', '', 'public bucket', '', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO catfulfill_dns_zones (org_id, provider, scope, zone, verified, read_only, is_dc, cred_enc, ts) "
                "VALUES (1, 'internal', 'corp', 'example.internal', 0, 0, 1, '', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO catfulfill_dns_internal (zone_row_id, name, rtype, value, ttl, ts) "
                "VALUES (1, 'bad-rec', '', '', 0, '2026-12-25T00:00:00Z')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_cloud_acct_no_owner_or_tbm()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_acct_sync_failed_or_stale()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_acct_missing_creds()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_conn_sync_error()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_conn_missing_secret()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_conn_missing_partition()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_posture_crit_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_posture_no_evidence_hash()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_posture_no_nist_cis_map()["findings"]) >= 1
            assert len(grc.audit_server_ops_dns_zone_unverified()["findings"]) >= 1
            assert len(grc.audit_server_ops_dns_zone_writable_missing_cred()["findings"]) >= 1
            assert len(grc.audit_server_ops_dns_zone_dc_writable_guard()["findings"]) >= 1
            assert len(grc.audit_server_ops_dns_record_zero_or_excessive_ttl()["findings"]) >= 1
            assert len(grc.audit_server_ops_dns_record_empty_value()["findings"]) >= 1
            assert len(grc.audit_server_ops_1100p_1200_combined_landmark_meta_audit()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
