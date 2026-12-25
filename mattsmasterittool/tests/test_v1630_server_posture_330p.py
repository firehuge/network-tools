"""v16.3.0-beta.1: 330-Pillar Enterprise Server Posture Milestone (Pillars 321-330)."""
import os
import time
os.environ.setdefault("ITOPS_POLLER", "0")
os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
os.environ.setdefault("ITOPS_P4", "0")
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app import db
from app.p4 import tenancy


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_330p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_321_330 = [
    "/api/v1/compliance/server-mcp-pull-record-integrity-and-url-audit",
    "/api/v1/compliance/server-auth-fail-bruteforce-burst-audit",
    "/api/v1/compliance/server-bod2602-eos-list-freshness-audit",
    "/api/v1/compliance/server-bod2602-remediation-plan-overdue-audit",
    "/api/v1/compliance/server-catfulfill-access-grant-expiry-and-priv-audit",
    "/api/v1/compliance/server-catfulfill-ca-profile-tls-and-cred-audit",
    "/api/v1/compliance/server-catfulfill-dns-internal-ttl-and-wildcard-audit",
    "/api/v1/compliance/server-catfulfill-dns-zone-verification-and-cred-audit",
    "/api/v1/compliance/server-catfulfill-pqc-ca-winrm-tls-and-auth-audit",
    "/api/v1/compliance/server-catfulfill-server-cred-binding-hygiene-audit",
]


def test_enterprise_server_posture_330_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 330
    for route in ROUTES_321_330:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_321_mcp_pull_record_integrity(client):
    _, db = client
    db.ex(
        "INSERT INTO mcp_pull_records(org_id, server_id, run_id, external_id, title, url, raw_json, created_at) "
        "VALUES (1, 1, 1, '', '', 'http://192.0.2.10/feed', '{}', '2026-01-01T00:00:00Z')"
    )
    from app.p4.grc import audit_server_mcp_pull_record_integrity_and_url_audit
    codes = {f["code"] for f in audit_server_mcp_pull_record_integrity_and_url_audit()["findings"]}
    assert "MCP_PULL_RECORD_INSECURE_HTTP_URL" in codes
    assert "MCP_PULL_RECORD_MISSING_IDENTITY" in codes
    assert "MCP_PULL_RECORD_EMPTY_RAW_JSON" in codes


def test_pillar_322_auth_fail_bruteforce_burst(client):
    _, db = client
    now = time.time()
    for _ in range(6):
        db.ex("INSERT INTO auth_fail(scope, k, ts) VALUES (?, ?, ?)", ("login", "192.0.2.44", now))
    from app.p4.grc import audit_server_auth_fail_bruteforce_burst_audit
    codes = {f["code"] for f in audit_server_auth_fail_bruteforce_burst_audit()["findings"]}
    assert "AUTH_FAIL_ELEVATED_BURST" in codes


def test_pillar_323_bod2602_eos_list_freshness(client):
    _, db = client
    db.ex(
        "INSERT INTO bod2602_list(vendor, product, version, eos_date, src, imported_ts, imported_by) "
        "VALUES ('ExampleVendor', 'EdgeGW', '1.0', '2024-01-01', '', '', 'svc-ops')"
    )
    from app.p4.grc import audit_server_bod2602_eos_list_freshness_audit
    codes = {f["code"] for f in audit_server_bod2602_eos_list_freshness_audit()["findings"]}
    assert "BOD2602_PAST_EOS_DATE" in codes
    assert "BOD2602_MISSING_PROVENANCE" in codes


def test_pillar_324_bod2602_remediation_plan_overdue(client):
    _, db = client
    db.ex(
        "INSERT INTO bod2602_plan(asset_id, status, plan_date, note, done_date, reported_ts, updated_by, updated_ts) "
        "VALUES (101, 'open', '2024-06-01', '', '', '', 'svc-ops', '2026-01-01T00:00:00Z')"
    )
    from app.p4.grc import audit_server_bod2602_remediation_plan_overdue_audit
    codes = {f["code"] for f in audit_server_bod2602_remediation_plan_overdue_audit()["findings"]}
    assert "BOD2602_PLAN_OVERDUE" in codes


def test_pillar_325_catfulfill_access_grant_expiry(client):
    _, db = client
    db.ex(
        "INSERT INTO catfulfill_access_grants(org_id, username, system, role, until, granted_by, ts) "
        "VALUES (1, 'svc-ops', 'core-srv', 'domain-admin', '', '', '2026-01-01T00:00:00Z')"
    )
    from app.p4.grc import audit_server_catfulfill_access_grant_expiry_and_priv_audit
    codes = {f["code"] for f in audit_server_catfulfill_access_grant_expiry_and_priv_audit()["findings"]}
    assert "CATFULFILL_PRIV_GRANT_NO_EXPIRY" in codes
    assert "CATFULFILL_GRANT_MISSING_APPROVER" in codes


def test_pillar_326_catfulfill_ca_profile_tls(client):
    _, db = client
    db.ex(
        "INSERT INTO catfulfill_ca_profiles(org_id, name, kind, endpoint, cred_enc, enabled, created_by, ts) "
        "VALUES (1, 'lab-ca', 'acme', 'http://198.51.100.5/ca', '', 1, 'svc-ops', '2026-01-01T00:00:00Z')"
    )
    from app.p4.grc import audit_server_catfulfill_ca_profile_tls_and_cred_audit
    codes = {f["code"] for f in audit_server_catfulfill_ca_profile_tls_and_cred_audit()["findings"]}
    assert "CA_PROFILE_CLEARTEXT_HTTP_ENDPOINT" in codes
    assert "CA_PROFILE_MISSING_CREDENTIAL" in codes


def test_pillar_327_catfulfill_dns_internal_ttl_wildcard(client):
    _, db = client
    db.ex(
        "INSERT INTO catfulfill_dns_internal(zone_row_id, name, rtype, value, ttl, ts) "
        "VALUES (1, '*.app.example.invalid', 'A', '', 999999, '2026-01-01T00:00:00Z')"
    )
    from app.p4.grc import audit_server_catfulfill_dns_internal_ttl_and_wildcard_audit
    codes = {f["code"] for f in audit_server_catfulfill_dns_internal_ttl_and_wildcard_audit()["findings"]}
    assert "DNS_INTERNAL_WILDCARD_RECORD" in codes
    assert "DNS_INTERNAL_EMPTY_VALUE" in codes
    assert "DNS_INTERNAL_ABNORMAL_TTL" in codes


def test_pillar_328_catfulfill_dns_zone_verification(client):
    _, db = client
    db.ex(
        "INSERT INTO catfulfill_dns_zones(org_id, provider, scope, zone, verified, read_only, is_dc, cred_enc, created_by, ts) "
        "VALUES (1, 'route53', 'public', 'example.invalid', 0, 0, 1, '', 'svc-ops', '2026-01-01T00:00:00Z')"
    )
    from app.p4.grc import audit_server_catfulfill_dns_zone_verification_and_cred_audit
    codes = {f["code"] for f in audit_server_catfulfill_dns_zone_verification_and_cred_audit()["findings"]}
    assert "DNS_ZONE_UNVERIFIED" in codes
    assert "DNS_ZONE_WRITABLE_NO_CRED" in codes
    assert "DNS_ZONE_DC_WRITABLE" in codes


def test_pillar_329_catfulfill_pqc_ca_winrm_tls(client):
    _, db = client
    db.ex(
        "INSERT INTO catfulfill_pqc_ca(org_id, name, host, port, use_https, ca_dir, verify_tls, enabled, created_by, ts) "
        "VALUES (1, 'pqc-ca-01', '203.0.113.10', 5985, 0, '/opt/ca', 0, 1, 'svc-ops', '2026-01-01T00:00:00Z')"
    )
    from app.p4.grc import audit_server_catfulfill_pqc_ca_winrm_tls_and_auth_audit
    codes = {f["code"] for f in audit_server_catfulfill_pqc_ca_winrm_tls_and_auth_audit()["findings"]}
    assert "PQC_CA_CLEARTEXT_WINRM" in codes
    assert "PQC_CA_TLS_VERIFY_DISABLED" in codes
    assert "PQC_CA_MISSING_AUTH" in codes


def test_pillar_330_catfulfill_server_cred_binding(client):
    _, db = client
    db.ex(
        "INSERT INTO catfulfill_server_creds(asset_id, cred_id, org_id, ts) "
        "VALUES (0, 0, 1, '')"
    )
    from app.p4.grc import audit_server_catfulfill_server_cred_binding_hygiene_audit
    codes = {f["code"] for f in audit_server_catfulfill_server_cred_binding_hygiene_audit()["findings"]}
    assert "SERVER_CRED_INVALID_CRED_ID" in codes
    assert "SERVER_CRED_ORPHAN_ASSET" in codes
    assert "SERVER_CRED_MISSING_TIMESTAMP" in codes
