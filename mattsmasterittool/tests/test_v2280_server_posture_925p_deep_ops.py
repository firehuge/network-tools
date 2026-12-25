"""Tests for 925-Pillar Server / 1,025-Combined Live-Ops Hardening Wave (Pillars 901-925)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_925p.db")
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
    "server-ops-public-exposed-no-note-audit",
    "server-ops-snmp-v2c-downgrade-audit",
    "server-ops-hw-os-eol-breach-audit",
    "server-ops-resource-saturation-90pct-audit",
    "server-ops-export-controlled-untagged-audit",
    "server-ops-warranty-support-lapsed-audit",
    "server-ops-agent-revoked-or-rotate-pending-audit",
    "server-ops-agent-stale-checkin-audit",
    "server-ops-cert-weak-key-or-sha1-audit",
    "server-ops-cert-auto-renew-disabled-audit",
    "server-ops-cert-check-error-audit",
    "server-ops-finding-critical-no-owner-audit",
    "server-ops-finding-bod-due-overdue-audit",
    "server-ops-finding-unverified-fix-audit",
    "server-ops-ticket-major-no-ic-audit",
    "server-ops-ticket-sla-response-breach-audit",
    "server-ops-change-missing-backout-plan-audit",
    "server-ops-change-retro-unreviewed-audit",
    "server-ops-user-admin-no-mfa-audit",
    "server-ops-user-breakglass-active-login-audit",
    "server-ops-user-must-change-pw-stale-audit",
    "server-ops-api-token-no-allow-ip-audit",
    "server-ops-api-token-wildcard-scope-audit",
    "server-ops-webhook-plaintext-http-audit",
    "server-ops-cmdb-critical-asset-drift-audit",
]


def test_v2280_925p_live_ops_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1350
            assert len(rollup["pillars"]) == 1350

            # Seed realistic live-ops violations using RFC 5737 test IPs
            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO assets (name, type, ip, status, cpu, public_exposed, snmp_had_v2c, hw_eol_date, export_controlled, criticality, warranty_end) "
                "VALUES ('srv-ops-01', 'server', '192.0.2.10', 'active', 96, 1, 1, '2020-01-01', 1, 'critical', '2021-01-01')"
            )
            con.execute(
                "INSERT INTO certs (name, host, port, key_type, key_size, sig_alg, auto_renew, status, check_error) "
                "VALUES ('legacy-tls', '192.0.2.10', 443, 'rsa', 1024, 'sha1WithRSAEncryption', 0, 'active', 'handshake timeout')"
            )
            con.execute(
                "INSERT INTO webhooks (org_id, url, secret_enc, events, active, created_by, ts) "
                "VALUES (1, 'http://198.51.100.20/hook', '', 'alert', 1, 'svc-ops', '2026-12-25T00:00:00Z')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_public_exposed_no_note()["findings"]) >= 1
            assert len(grc.audit_server_ops_snmp_v2c_downgrade()["findings"]) >= 1
            assert len(grc.audit_server_ops_hw_os_eol_breach()["findings"]) >= 1
            assert len(grc.audit_server_ops_resource_saturation_90pct()["findings"]) >= 1
            assert len(grc.audit_server_ops_export_controlled_untagged()["findings"]) >= 1
            assert len(grc.audit_server_ops_warranty_support_lapsed()["findings"]) >= 1
            assert len(grc.audit_server_ops_cert_weak_key_or_sha1()["findings"]) >= 1
            assert len(grc.audit_server_ops_cert_auto_renew_disabled()["findings"]) >= 1
            assert len(grc.audit_server_ops_cert_check_error()["findings"]) >= 1
            assert len(grc.audit_server_ops_webhook_plaintext_http()["findings"]) >= 1
            assert len(grc.audit_server_ops_cmdb_critical_asset_drift()["findings"]) >= 1

            # Verify all 25 routes are registered in FastAPI
            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
