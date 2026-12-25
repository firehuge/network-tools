"""Tests for 1,350-Pillar Server / 1,450-Combined IAM, PQC-CA, Container-Runtime & Evidence-Vault Wave (Pillars 1326-1350)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1350p.db")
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
    "server-ops-access-review-completed-no-sha256-audit",
    "server-ops-access-review-open-no-due-date-audit",
    "server-ops-agent-local-cert-expiring-14d-audit",
    "server-ops-application-missing-owner-or-assets-audit",
    "server-ops-asset-scan-low-score-or-no-profile-audit",
    "server-ops-capture-task-required-open-no-assignee-audit",
    "server-ops-catalog-sensitive-no-change-gate-audit",
    "server-ops-catalog-fulfillment-failed-or-no-actor-audit",
    "server-ops-catfulfill-access-grant-no-expiry-audit",
    "server-ops-catfulfill-ca-profile-http-or-no-cred-audit",
    "server-ops-catfulfill-dns-zone-unverified-or-no-cred-audit",
    "server-ops-catfulfill-pqc-ca-no-tls-verify-audit",
    "server-ops-catfulfill-pqc-ca-missing-chain-or-auth-audit",
    "server-ops-class-c-capture-missing-owner-or-cadence-audit",
    "server-ops-cmp-ar-campaign-completed-no-esign-audit",
    "server-ops-cmp-capa-open-no-root-cause-or-owner-audit",
    "server-ops-cmp-capa-closed-unverified-audit",
    "server-ops-container-workload-privileged-or-root-audit",
    "server-ops-container-workload-unpinned-image-digest-audit",
    "server-ops-container-workload-host-network-mode-audit",
    "server-ops-container-finding-open-crit-high-audit",
    "server-ops-evidence-vault-unverified-or-no-sha256-audit",
    "server-ops-evidence-vault-ocr-failed-audit",
    "server-ops-dcim-cable-missing-label-or-ports-audit",
    "server-ops-1350p-1450-combined-iam-pki-container-rollup-audit",
]


def test_v2450_1350p_iam_pki_k8s_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1500
            assert len(rollup["pillars"]) == 1500

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO container_workloads (tenant_id, host_asset_id, agent_id, cluster_name, mode, runtime, namespace, pod_name, container_name, image, image_digest, state, restart_count, network_mode, privileged, run_as_root, findings_count, last_seen, updated_at) "
                "VALUES (1, 1, 1, 'prod-k8s', 'k8s', 'containerd', 'default', 'api-pod', 'api', 'nginx:latest', '', 'running', 8, 'host', 1, 1, 2, '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO catfulfill_pqc_ca (org_id, name, host, port, use_https, username, password_enc, ca_dir, openssl_bin, ca_config, verify_tls, enabled, chain, created_by, ts) "
                "VALUES (1, 'lab-pqc-ca', '192.0.2.60', 8443, 0, 'svc-ops', '', '/etc/ca', '/usr/bin/openssl', '/etc/ca/openssl.cnf', 0, 1, '', 'svc-ops', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO evidence_vault_artifacts (org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, ocr_status, uploaded_by, uploaded_ts, verified_ok) "
                "VALUES (1, 'SOC2 Evid', 'evid.pdf', 'application/pdf', 'pdf', 1024, '', 'evid.pdf', 'failed', 'svc-ops', '2026-12-25T00:00:00Z', 0)"
            )
            con.execute(
                "INSERT INTO access_review_campaigns (org_id, title, cadence, scope_types, due_date, status, created_by, created_at, completed_by, report_sha256) "
                "VALUES (1, 'Q4 Access Review', 'quarterly', 'users', '2026-12-31', 'completed', 'svc-ops', '2026-12-01', '', '')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_container_workload_privileged_or_root()["findings"]) >= 1
            assert len(grc.audit_server_ops_container_workload_unpinned_image_digest()["findings"]) >= 1
            assert len(grc.audit_server_ops_container_workload_host_network_mode()["findings"]) >= 1
            assert len(grc.audit_server_ops_catfulfill_pqc_ca_no_tls_verify()["findings"]) >= 1
            assert len(grc.audit_server_ops_catfulfill_pqc_ca_missing_chain_or_auth()["findings"]) >= 1
            assert len(grc.audit_server_ops_evidence_vault_unverified_or_no_sha256()["findings"]) >= 1
            assert len(grc.audit_server_ops_evidence_vault_ocr_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_access_review_completed_no_sha256()["findings"]) >= 1
            assert len(grc.audit_server_ops_1350p_1450_combined_iam_pki_container_rollup()["findings"]) >= 3

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
