"""Tests for HISTORIC 1,000-Pillar Server / 1,100-Combined Landmark Wave (Pillars 976-1000)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1000p.db")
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
    "server-ops-audit-hash-chain-gap-audit",
    "server-ops-audit-failed-auth-or-deny-audit",
    "server-ops-audit-unattributed-action-audit",
    "server-ops-problem-high-no-root-cause-audit",
    "server-ops-problem-no-workaround-or-kb-audit",
    "server-ops-problem-no-fix-change-audit",
    "server-ops-problem-unowned-audit",
    "server-ops-asset-no-owner-group-audit",
    "server-ops-asset-missing-po-or-tag-audit",
    "server-ops-asset-renewal-unlinked-audit",
    "server-ops-agent-enrollment-missing-audit",
    "server-ops-cert-missing-fingerprint-or-serial-audit",
    "server-ops-cert-unowned-prod-audit",
    "server-ops-cert-mon-quiet-critical-audit",
    "server-ops-finding-disposition-no-just-audit",
    "server-ops-finding-no-cve-critical-audit",
    "server-ops-ticket-vendor-no-case-no-audit",
    "server-ops-change-emergency-no-ticket-audit",
    "server-ops-change-closed-no-close-code-audit",
    "server-ops-user-expired-still-active-audit",
    "server-ops-user-mfa-optout-no-reason-audit",
    "server-ops-api-token-unused-active-audit",
    "server-ops-vendor-no-24x7-support-high-audit",
    "server-ops-contract-no-charge-code-audit",
    "server-ops-1000p-1100-combined-landmark-meta-audit",
]


def test_v2310_1000p_landmark_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1575
            assert len(rollup["pillars"]) == 1575

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO audit (ts, who, action, prev_hash, hash, event_type, outcome, src_ip) "
                "VALUES ('2026-12-25T00:00:00Z', '', 'login', '', '', '', 'denied', '')"
            )
            con.execute(
                "INSERT INTO problems (problem_key, title, status, priority, owner, root_cause, workaround) "
                "VALUES ('PRB-1000', 'Storage latency spike', 'open', 'critical', '', '', '')"
            )
            con.execute(
                "INSERT INTO users (username, pw_hash, active, expires_at, mfa_optout_ack_at, mfa_optout_reason) "
                "VALUES ('svc-expired-ops', 'x', 1, '2020-01-01', '2026-01-01T00:00:00Z', '')"
            )
            con.execute(
                "INSERT INTO contracts (name, vendor, cost) "
                "VALUES ('enterprise-support', 'example-vendor', 25000)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_audit_hash_chain_gap()["findings"]) >= 1
            assert len(grc.audit_server_ops_audit_failed_auth_or_deny()["findings"]) >= 1
            assert len(grc.audit_server_ops_audit_unattributed_action()["findings"]) >= 1
            assert len(grc.audit_server_ops_problem_high_no_root_cause()["findings"]) >= 1
            assert len(grc.audit_server_ops_problem_no_workaround_or_kb()["findings"]) >= 1
            assert len(grc.audit_server_ops_problem_unowned()["findings"]) >= 1
            assert len(grc.audit_server_ops_user_expired_still_active()["findings"]) >= 1
            assert len(grc.audit_server_ops_user_mfa_optout_no_reason()["findings"]) >= 1
            assert len(grc.audit_server_ops_contract_no_charge_code()["findings"]) >= 1
            assert len(grc.audit_server_ops_1000p_1100_combined_landmark_meta_audit()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
