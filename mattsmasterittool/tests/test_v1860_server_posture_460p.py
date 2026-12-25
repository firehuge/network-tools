"""v18.6.0-beta.1: 460-Pillar Enterprise Server Posture Milestone (560 Combined, Pillars 451-460)."""
import os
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
    db_file = tmp_path / "test_460p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_451_460 = [
    "/api/v1/compliance/server-net-intel-asn-unannounced-and-holder-audit",
    "/api/v1/compliance/server-net-intel-perimeter-bod1801-and-nist80052-audit",
    "/api/v1/compliance/server-net-intel-rpki-invalid-and-unknown-roa-audit",
    "/api/v1/compliance/server-net-intel-tls-nist80052-and-cert-expiry-audit",
    "/api/v1/compliance/server-net-intel-github-release-prerelease-audit",
    "/api/v1/compliance/server-net-intel-mitre-catalog-stix-url-audit",
    "/api/v1/compliance/server-netbox-connection-tls-and-health-audit",
    "/api/v1/compliance/server-netbox-device-cmdb-mapping-and-status-audit",
    "/api/v1/compliance/server-netbox-ip-address-dns-and-ipam-mapping-audit",
    "/api/v1/compliance/server-netbox-prefix-subnet-mapping-and-status-audit",
]


def test_enterprise_server_posture_460_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 460
    for route in ROUTES_451_460:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillars_451_460_findings(client):
    _, db = client
    from app.p4 import grc
    db.ex("INSERT INTO net_intel_asn_cache(asn, holder, announced, checked_at) VALUES (64512, '', 0, '2026-01-01')")
    db.ex("INSERT INTO net_intel_perimeter_audit_cache(domain, bod_18_01_compliant, nist_800_52_compliant, owasp_baseline_pass, checked_at) VALUES ('app.example.test', 0, 0, 0, '2026-01-01')")
    db.ex("INSERT INTO net_intel_rpki_cache(asn, prefix, status, checked_at) VALUES (64512, '192.0.2.0/24', 'invalid_asn', '2026-01-01')")
    db.ex("INSERT INTO net_intel_tls_audit_cache(host, port, tls_version, days_remaining, nist_800_52_compliant, checked_at) VALUES ('app.example.test', 443, 'TLSv1.0', -2, 0, '2026-01-01')")
    db.ex("INSERT INTO net_intel_github_release_cache(repo, tag_name, prerelease, checked_at) VALUES ('org/app', '', 1, '2026-01-01')")
    db.ex("INSERT INTO net_intel_mitre_catalog_cache(collection_id, name, version, stix_url, checked_at) VALUES ('c1', 'Enterprise', '', 'http://stix.example.test', '2026-01-01')")
    db.ex("INSERT INTO netbox_connections(scope_key, enabled, base_url, secret_enc, verify_tls, last_test_ok) VALUES ('org1', 1, 'http://nb.example.test', '', 0, 0)")
    db.ex("INSERT INTO netbox_devices(conn_id, remote_id, asset_id, name, status, present) VALUES (1, 'd1', NULL, 'sw-1', 'failed', 1)")
    db.ex("INSERT INTO netbox_ip_addresses(conn_id, remote_id, ip_addr_id, address, dns_name, status, present) VALUES (1, 'ip1', NULL, '192.0.2.10/24', '', 'active', 1)")
    db.ex("INSERT INTO netbox_prefixes(conn_id, remote_id, subnet_id, prefix, status, present) VALUES (1, 'p1', NULL, '192.0.2.0/24', 'deprecated', 1)")
    assert "ASN_NOT_ANNOUNCED" in {f["code"] for f in grc.audit_server_net_intel_asn_unannounced_and_holder_audit()["findings"]}
    assert "PERIMETER_BOD_18_01_FAIL" in {f["code"] for f in grc.audit_server_net_intel_perimeter_bod1801_and_nist80052_audit()["findings"]}
    assert "RPKI_ROA_INVALID" in {f["code"] for f in grc.audit_server_net_intel_rpki_invalid_and_unknown_roa_audit()["findings"]}
    assert "TLS_ENDPOINT_NIST_800_52_FAIL" in {f["code"] for f in grc.audit_server_net_intel_tls_nist80052_and_cert_expiry_audit()["findings"]}
    assert "GH_RELEASE_MISSING_TAG" in {f["code"] for f in grc.audit_server_net_intel_github_release_prerelease_audit()["findings"]}
    assert "MITRE_STIX_NON_HTTPS" in {f["code"] for f in grc.audit_server_net_intel_mitre_catalog_stix_url_audit()["findings"]}
    assert "NETBOX_CONN_NON_HTTPS" in {f["code"] for f in grc.audit_server_netbox_connection_tls_and_health_audit()["findings"]}
    assert "NETBOX_DEVICE_FAILED_STATUS" in {f["code"] for f in grc.audit_server_netbox_device_cmdb_mapping_and_status_audit()["findings"]}
    assert "NETBOX_IP_UNMAPPED_IPAM" in {f["code"] for f in grc.audit_server_netbox_ip_address_dns_and_ipam_mapping_audit()["findings"]}
    assert "NETBOX_PREFIX_UNMAPPED_SUBNET" in {f["code"] for f in grc.audit_server_netbox_prefix_subnet_mapping_and_status_audit()["findings"]}
