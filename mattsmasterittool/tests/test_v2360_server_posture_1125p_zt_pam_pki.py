"""Tests for 1,125-Pillar Server / 1,225-Combined Zero-Trust PAM, PKI & Evidence-Vault Wave (Pillars 1101-1125)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1125p.db")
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
    "server-ops-vault-cred-no-rotation-policy-audit",
    "server-ops-vault-cred-sudo-no-checkout-audit",
    "server-ops-vault-cred-no-rotate-on-checkin-audit",
    "server-ops-vault-cred-missing-owner-group-audit",
    "server-ops-vault-cred-excessive-checkout-ttl-audit",
    "server-ops-pam-checkout-no-ticket-or-reason-audit",
    "server-ops-pam-checkout-high-reveals-audit",
    "server-ops-ca-profile-http-or-no-cred-audit",
    "server-ops-junos-pki-cert-expiring-or-expired-audit",
    "server-ops-mcp-token-no-expiry-audit",
    "server-ops-mcp-token-wildcard-scope-audit",
    "server-ops-oidc-mtls-missing-subject-or-upn-audit",
    "server-ops-rbac-template-admin-and-auditor-sod-audit",
    "server-ops-rbac-assign-missing-actor-or-scope-audit",
    "server-ops-rbac-idp-map-missing-scope-audit",
    "server-ops-evidence-vault-unverified-or-no-sha256-audit",
    "server-ops-evidence-vault-unmapped-control-audit",
    "server-ops-evidence-vault-ocr-failed-audit",
    "server-ops-user-session-active-no-ip-or-ua-audit",
    "server-ops-pw-reset-token-unattributed-audit",
    "server-ops-ssh-hostkey-legacy-dsa-or-rsa-audit",
    "server-ops-ipam-dns-audit-mismatch-audit",
    "server-ops-rpki-cache-invalid-prefix-audit",
    "server-ops-api-token-active-no-allow-ips-audit",
    "server-ops-1125p-1225-combined-zt-pam-pki-rollup-audit",
]


def test_v2360_1125p_zt_pam_pki_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1600
            assert len(rollup["pillars"]) == 1600

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO vault_creds (name, kind, username, secret_enc, sudo, rotate_days, checkout_required, rotate_on_checkin, max_checkout_min, owner_group, created, who) "
                "VALUES ('root-ssh', 'ssh', 'svc-ops', 'enc', 1, 0, 0, 0, 0, '', '2026-12-25T00:00:00Z', 'admin')"
            )
            con.execute(
                "INSERT INTO pam_checkouts (cred_id, who, reason, ticket_id, out_ts, due_ts, status, reveals) "
                "VALUES (1, 'svc-ops', '', NULL, '2026-12-25T00:00:00Z', '2026-12-25T01:00:00Z', 'open', 5)"
            )
            con.execute(
                "INSERT INTO catfulfill_ca_profiles (org_id, name, kind, endpoint, cred_enc, enabled, created_by, ts) "
                "VALUES (1, 'lab-ca', 'adcs', 'http://192.0.2.20/ca', '', 1, 'admin', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO mcp_inbound_tokens (org_id, label, token_prefix, token_hash, scopes, revoked, expires_at, created_by, created_at) "
                "VALUES (1, 'mcp-ci', 'mmit_', 'hash1', '*', 0, '', 'admin', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO evidence_vault_artifacts (org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, ocr_status, framework_key, control_id, uploaded_by, uploaded_ts, verified_ok) "
                "VALUES (1, 'ssp-ev', 'ssp.pdf', 'application/pdf', 'pdf', 100, '', 'ev/ssp.pdf', 'failed', '', '', 'admin', '2026-12-25T00:00:00Z', 0)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_vault_cred_no_rotation_policy()["findings"]) >= 1
            assert len(grc.audit_server_ops_vault_cred_sudo_no_checkout()["findings"]) >= 1
            assert len(grc.audit_server_ops_vault_cred_no_rotate_on_checkin()["findings"]) >= 1
            assert len(grc.audit_server_ops_vault_cred_missing_owner_group()["findings"]) >= 1
            assert len(grc.audit_server_ops_vault_cred_excessive_checkout_ttl()["findings"]) >= 1
            assert len(grc.audit_server_ops_pam_checkout_no_ticket_or_reason()["findings"]) >= 1
            assert len(grc.audit_server_ops_pam_checkout_high_reveals()["findings"]) >= 1
            assert len(grc.audit_server_ops_ca_profile_http_or_no_cred()["findings"]) >= 1
            assert len(grc.audit_server_ops_mcp_token_no_expiry()["findings"]) >= 1
            assert len(grc.audit_server_ops_mcp_token_wildcard_scope()["findings"]) >= 1
            assert len(grc.audit_server_ops_evidence_vault_unverified_or_no_sha256()["findings"]) >= 1
            assert len(grc.audit_server_ops_evidence_vault_unmapped_control()["findings"]) >= 1
            assert len(grc.audit_server_ops_evidence_vault_ocr_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_1125p_1225_combined_zt_pam_pki_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
