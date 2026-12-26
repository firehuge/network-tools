"""Tests for 1,325-Pillar Server / 1,425-Combined Zero-Trust AD, Audit-Chain, CMMC & DR-SLA Wave (Pillars 1301-1325)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1325p.db")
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
    "server-ops-ad-dir-plaintext-ldap-or-no-ca-audit",
    "server-ops-ad-audit-failed-ops-audit",
    "server-ops-audit-chain-missing-hash-or-prev-audit",
    "server-ops-audit-anchor-unsigned-or-weak-alg-audit",
    "server-ops-audit-bundle-unsigned-or-no-manifest-audit",
    "server-ops-audit-pbc-item-open-no-evidence-sha-audit",
    "server-ops-audit-window-no-auditors-or-inverted-audit",
    "server-ops-cfg-drift-unexpected-unresolved-audit",
    "server-ops-cmmc-affirmation-no-esign-or-sprs-audit",
    "server-ops-cmp-cdrl-accepted-no-esign-audit",
    "server-ops-cmp-cdrl-open-no-owner-or-due-audit",
    "server-ops-cmp-dr-plan-no-failover-or-review-audit",
    "server-ops-cmp-dr-test-failed-no-poam-or-witness-audit",
    "server-ops-cmp-poam-open-no-owner-or-completion-audit",
    "server-ops-conmon-poam-link-open-orphan-audit",
    "server-ops-dr-exercise-sla-breach-or-no-sha-audit",
    "server-ops-dr-service-target-no-recovery-site-audit",
    "server-ops-agent-sbom-snapshot-zero-pkgs-audit",
    "server-ops-ip-addr-assigned-no-hostname-or-mac-audit",
    "server-ops-ipam-dhcp-lease-conflict-or-no-mac-audit",
    "server-ops-ipam-dhcp-scope-no-server-or-bounds-audit",
    "server-ops-ipam-dns-audit-mismatch-audit",
    "server-ops-dcim-circuit-invalid-power-spec-audit",
    "server-ops-bd-requirement-amended-no-note-audit",
    "server-ops-1325p-1425-combined-zt-compliance-rollup-audit",
]


def test_v2440_1325p_zt_audit_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1600
            assert len(rollup["pillars"]) == 1600

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO ad_dirs (org_id, name, url, bind_dn, bind_pw_enc, ous, ca_file, created, by_user) "
                "VALUES (1, 'corp-ad', 'ldap://192.0.2.50:389', 'cn=svc-ops', '', 'OU=Users', '', '2026-12-25T00:00:00Z', 'svc-ops')"
            )
            con.execute(
                "INSERT INTO audit_bundle_runs (org_id, bundle_id, filename, sections_json, artifact_count, size_bytes, bundle_sha256, manifest_sha256, signed, actor, source, created_at) "
                "VALUES (1, 'bnd-1', 'audit.zip', '[]', 1, 100, '', '', 0, 'svc-ops', 'manual', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO cmp_poam (org_id, poam_key, title, weakness, status, owner, scheduled_completion, mitigation, created, updated, who) "
                "VALUES (1, 'POAM-1', 'Missing MFA', 'Admin lacks MFA', 'open', '', '', '', '2026-12-25', '2026-12-25', 'svc-ops')"
            )
            con.execute(
                "INSERT INTO cfg_drift (asset_id, ts, status, expected, resolved_ts, change_id) "
                "VALUES (1, '2026-12-25T00:00:00Z', 'open', 0, '', NULL)"
            )
            con.execute(
                "INSERT INTO cmmc_affirmations (assessment_id, affirming_official, date, next_due, sprs_entry_ref, esign_id) "
                "VALUES (1, '', '2026-12-25', '2027-12-25', '', NULL)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_ad_dir_plaintext_ldap_or_no_ca()["findings"]) >= 1
            assert len(grc.audit_server_ops_audit_bundle_unsigned_or_no_manifest()["findings"]) >= 1
            assert len(grc.audit_server_ops_cmp_poam_open_no_owner_or_completion()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_drift_unexpected_unresolved()["findings"]) >= 1
            assert len(grc.audit_server_ops_cmmc_affirmation_no_esign_or_sprs()["findings"]) >= 1
            assert len(grc.audit_server_ops_1325p_1425_combined_zt_compliance_rollup()["findings"]) >= 3

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
