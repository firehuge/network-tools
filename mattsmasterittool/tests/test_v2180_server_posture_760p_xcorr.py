"""Tests for 760-Pillar / 860-Combined Deep Cross-Table Server Posture Correlation Milestone (Pillars 748-760)."""
import os
import sqlite3
from fastapi.testclient import TestClient


XCORR_PILLARS = [
    ("server_xcorr_agent_telemetry_coverage", "/api/v1/compliance/server-xcorr-agent-telemetry-coverage-audit"),
    ("server_xcorr_patch_kev_exposure", "/api/v1/compliance/server-xcorr-patch-kev-exposure-audit"),
    ("server_xcorr_cert_pqc_expiry_blast", "/api/v1/compliance/server-xcorr-cert-pqc-expiry-blast-audit"),
    ("server_xcorr_backup_dr_rpo_assurance", "/api/v1/compliance/server-xcorr-backup-dr-rpo-assurance-audit"),
    ("server_xcorr_container_workload_risk", "/api/v1/compliance/server-xcorr-container-workload-risk-audit"),
    ("server_xcorr_sbom_supply_chain_vuln", "/api/v1/compliance/server-xcorr-sbom-supply-chain-vuln-audit"),
    ("server_xcorr_pam_webauthn_mfa_gap", "/api/v1/compliance/server-xcorr-pam-webauthn-mfa-gap-audit"),
    ("server_xcorr_rbac_sod_session_drift", "/api/v1/compliance/server-xcorr-rbac-sod-session-drift-audit"),
    ("server_xcorr_stig_scap_evidence_gap", "/api/v1/compliance/server-xcorr-stig-scap-evidence-gap-audit"),
    ("server_xcorr_ad_stepup_identity_risk", "/api/v1/compliance/server-xcorr-ad-stepup-identity-risk-audit"),
    ("server_xcorr_vs_epss_prioritization", "/api/v1/compliance/server-xcorr-vs-epss-prioritization-audit"),
    ("server_xcorr_warroom_sla_ticket_breach", "/api/v1/compliance/server-xcorr-warroom-sla-ticket-breach-audit"),
    ("server_xcorr_audit_chain_bundle_integrity", "/api/v1/compliance/server-xcorr-audit-chain-bundle-integrity-audit"),
]


def test_v2180_server_posture_760p_xcorr(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_760p.db"

    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        # 1. Clean baseline check (JSON + Markdown)
        for key, path in XCORR_PILLARS:
            r = client.get(path)
            assert r.status_code == 200, f"{path}: {r.status_code} {r.text}"
            body = r.json()
            assert body["pillar"] == key
            assert 0 <= body["score"] <= 100
            assert "findings_count" in body["summary"]
            rm = client.get(f"{path}?format=md")
            assert rm.status_code == 200
            assert "#" in rm.text

        # 2. Seed real cross-table findings across all 13 correlation pillars
        c = sqlite3.connect(str(db_file))
        c.execute("INSERT INTO assets(name, type, ip) VALUES ('srv-unmonitored', 'server', '192.0.2.40')")
        aid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute("INSERT INTO kev_catalog_entries(cve_id, vendor_project, product, vulnerability_name, date_added, short_description, required_action, due_date) VALUES ('CVE-2026-0001', 'example', 'srv', 'test', '2026-01-01', 'd', 'patch', '2026-01-15')")
        c.execute("INSERT INTO asset_cves(asset_id, cve_id, status) VALUES (?, 'CVE-2026-0001', 'open')", (aid,))
        c.execute("INSERT INTO agent_local_certs(org_id, asset_id, path, subject, days_left, collected_ts) VALUES (1, ?, '/etc/ssl/app.pem', 'CN=app', 3, '2026-12-25T00:00:00Z')", (aid,))
        c.execute("INSERT INTO backup_jobs(name, asset_id, status) VALUES ('nightly-db', ?, 'failed')", (aid,))
        c.execute("INSERT INTO container_findings(tenant_id, workload_id, rule_id, severity, title, remediation, status, detected_at) VALUES (1, 1, 'CIS-5.1', 'critical', 'Privileged pod', 'Drop privileged', 'open', '2026-12-25T00:00:00Z')")
        c.execute("INSERT INTO sbom_osv_findings(org_id, asset_id, ecosystem, pkg_name, pkg_version, vuln_count, scanned_at) VALUES (1, ?, 'PyPI', 'demo-pkg', '1.0', 4, '2026-12-25T00:00:00Z')", (aid,))
        c.execute("INSERT INTO users(username, pw_hash, platform_admin, active) VALUES ('svc-ops-admin', 'x', 1, 1)")
        c.execute("INSERT INTO users(username, pw_hash, platform_admin, active) VALUES ('svc-ops-inactive', 'x', 0, 0)")
        c.execute("INSERT INTO rbac_assign(username, template_key) VALUES ('svc-ops-inactive', 'admin')")
        c.execute("INSERT INTO stig_reviews(asset_id, org_id, rule_ver, check_digest, status) VALUES (?, 1, 'RHEL-09-100', 'sha256:abc', 'open')", (aid,))
        c.execute("INSERT INTO ad_dirs(org_id, name, url, bind_dn, ous, ca_file) VALUES (1, 'corp-lab', 'ldap://192.0.2.50', 'cn=svc,dc=example,dc=com', 'ou=users', '')")
        c.execute("INSERT INTO vs_findings(target_id, asset_id, cve, pkg, cvss, epss) VALUES (1, ?, 'CVE-2026-9999', 'openssl', 9.8, 0.91)", (aid,))
        c.execute("INSERT INTO alerts(ts, kind, severity, message, org_id, asset_id) VALUES ('2026-12-25T00:00:00Z', 'cpu', 'critical', 'spike', 1, ?)", (aid,))
        c.execute("INSERT INTO audit_bundle_runs(org_id, bundle_id, filename, signed, created_at) VALUES (1, 1, 'bundle.zip', 0, '2026-12-25T00:00:00Z')")
        c.commit()
        c.close()

        for _, path in XCORR_PILLARS:
            r = client.get(path)
            assert r.status_code == 200
            body = r.json()
            assert body["summary"]["findings_count"] >= 1, f"expected finding on {path}"
            assert body["score"] < 100

        # 3. Verify Enterprise Server Posture rollup hits 760 pillars
        rep = grc.audit_enterprise_server_posture(top_n=10)
        assert len(rep["pillars"]) == 760
        pkeys = {p["key"] for p in rep["pillars"]}
        for key, _ in XCORR_PILLARS:
            assert key in pkeys
