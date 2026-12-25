"""Tests for HISTORIC 1,200-Pillar Server / 1,300-Combined Enterprise Posture Landmark Wave (Pillars 1176-1200)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1200p.db")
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
    "server-ops-cert-ct-untracked-in-cmdb-audit",
    "server-ops-cert-ct-missing-sha256-or-issuer-audit",
    "server-ops-esign-missing-sig-or-hash-audit",
    "server-ops-esign-missing-meaning-or-obj-hash-audit",
    "server-ops-policy-diff-new-exposures-audit",
    "server-ops-policy-diff-positive-risk-delta-audit",
    "server-ops-seg-matrix-any-allow-no-ports-audit",
    "server-ops-host-port-wildcard-bind-unattributed-audit",
    "server-ops-asset-port-insecure-cleartext-audit",
    "server-ops-bgp-origin-hijack-risk-or-not-manrs-audit",
    "server-ops-flow-exporter-unlinked-asset-audit",
    "server-ops-cmdb-sync-run-errors-audit",
    "server-ops-cmdb-sync-result-failed-audit",
    "server-ops-change-model-unapproved-or-no-backout-audit",
    "server-ops-change-approval-missing-comment-on-reject-audit",
    "server-ops-fin-approval-missing-esign-audit",
    "server-ops-fin-policy-invalid-amount-bounds-audit",
    "server-ops-esc-policy-empty-steps-audit",
    "server-ops-problem-action-overdue-no-owner-audit",
    "server-ops-scan-policy-enabled-no-schedule-audit",
    "server-ops-switch-port-up-no-desc-or-vlan-audit",
    "server-ops-eol-import-no-sha256-audit",
    "server-ops-training-import-no-sha256-audit",
    "server-ops-csf-import-no-sha256-audit",
    "server-ops-1200p-1300-combined-landmark-meta-audit",
]


def test_v2390_1200p_landmark_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1275
            assert len(rollup["pillars"]) == 1275

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO cert_ct_discoveries (org_id, domain, cert_sha256, common_name, issuer, tracked_in_cmdb, discovered_at) "
                "VALUES (1, 'example.org', '', 'shadow.example.org', '', 0, '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO esign (ts, signer, kind, ref, decision, meaning, obj_hash, hash, sig, org_id) "
                "VALUES ('2026-12-25T00:00:00Z', 'svc-ops', 'change', 'CHG-1', 'approve', '', '', '', '', 1)"
            )
            con.execute(
                "INSERT INTO policy_diff_runs (run_id, org_id, device_name, vendor, verdict, new_exposures_count, new_regressions_count, risk_delta, candidate_sha256, created_at) "
                "VALUES ('pdiff-1', 1, 'fw-edge', 'panos', 'fail', 2, 1, 15, '', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO seg_matrix_policies (org_id, src_zone, dst_zone, action, allowed_ports, rationale, enabled, updated_at) "
                "VALUES (1, 'dmz', 'corp', 'allow', '', '', 1, '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO host_listening_ports (org_id, asset_id, proto, port, bind_addr, process, last_seen) "
                "VALUES (1, 1, 'tcp', 8081, '0.0.0.0', '', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO asset_ports (asset_id, port, proto, service, last_seen) "
                "VALUES (1, 23, 'tcp', 'telnet', '2026-12-25T00:00:00Z')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_cert_ct_untracked_in_cmdb()["findings"]) >= 1
            assert len(grc.audit_server_ops_cert_ct_missing_sha256_or_issuer()["findings"]) >= 1
            assert len(grc.audit_server_ops_esign_missing_sig_or_hash()["findings"]) >= 1
            assert len(grc.audit_server_ops_esign_missing_meaning_or_obj_hash()["findings"]) >= 1
            assert len(grc.audit_server_ops_policy_diff_new_exposures()["findings"]) >= 1
            assert len(grc.audit_server_ops_policy_diff_positive_risk_delta()["findings"]) >= 1
            assert len(grc.audit_server_ops_seg_matrix_any_allow_no_ports()["findings"]) >= 1
            assert len(grc.audit_server_ops_host_port_wildcard_bind_unattributed()["findings"]) >= 1
            assert len(grc.audit_server_ops_asset_port_insecure_cleartext()["findings"]) >= 1
            assert len(grc.audit_server_ops_1200p_1300_combined_landmark_meta_audit()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
