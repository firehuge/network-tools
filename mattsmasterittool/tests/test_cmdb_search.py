"""Tests for Unified CMDB 360-degree Deep Search (/cmdb/search & /api/v1/cmdb/search)."""
from __future__ import annotations

import os
import re
import tempfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope='module')
def cmdb_client():
    td = tempfile.mkdtemp(prefix="mmit-cmdb-search-")
    db_path = os.path.join(td, "itops.db")
    os.environ["ITOPS_DB"] = db_path
    os.environ["ITOPS_SECRET"] = "test-secret-cmdb-search-0123456789"

    import importlib
    import app.db as db_mod
    import app.main as main_mod
    importlib.reload(db_mod)
    db_mod.init()
    from app.p4 import init13
    init13()

    from app.db import ex, q
    # Seed realistic RFC 5737 test records across all 10 searchable categories
    ex(
        "INSERT INTO assets(id, name, type, vendor, model, os_version, serial, ip, site, owner_group, status) "
        "VALUES(101, 'edge-core-01', 'Firewall', 'ExampleNet', 'EN-440', '11.1.4', 'SN-EX-99441', '192.0.2.10', 'DC-East', 'Network', 'up')"
    )
    ex(
        "INSERT INTO agent_nics(asset_id, iface, mac, state, cidrs_json, collected_ts) "
        "VALUES(101, 'eth0', 'aa:bb:cc:dd:ee:01', 'UP', '[\"192.0.2.10/24\"]', '2026-12-23T12:00:00Z')"
    )
    ex(
        "INSERT INTO asset_packages(asset_id, name, version, kind, last_seen) "
        "VALUES(101, 'openssl-fips', '3.2.2', 'rpm', '2026-12-23')"
    )
    ex(
        "INSERT INTO cves(cve_id, summary, cvss, severity, kev, source) "
        "VALUES('CVE-2024-99999', 'Example TLS buffer flaw', 9.8, 'Critical', 1, 'NVD')"
    )
    ex(
        "INSERT INTO asset_cves(asset_id, cve_id, status) VALUES(101, 'CVE-2024-99999', 'Open')"
    )
    ex(
        "INSERT INTO certs(id, name, host, port, subject, sans, issuer, serial, not_after, status, asset_id) "
        "VALUES(201, 'portal-tls', 'portal.example.invalid', 443, 'CN=portal.example.invalid', 'DNS:portal.example.invalid', 'Example CA', 'AB:CD:EF:12:34', '2027-06-01', 'Valid', 101)"
    )
    ex(
        "INSERT INTO agent_local_certs(asset_id, path, subject, issuer, not_after, days_left, sans_json, sha256, collected_ts) "
        "VALUES(101, '/etc/ssl/portal.pem', 'CN=portal.example.invalid', 'Example CA', '2027-06-01', 160, '[\"portal.example.invalid\"]', 'deadbeef1234567890abcdef12345678', '2026-12-23T12:00:00Z')"
    )
    ex(
        "INSERT INTO agent_listeners(asset_id, proto, bind_addr, port, pid, process_name, unit_name, state, collected_ts) "
        "VALUES(101, 'tcp', '0.0.0.0', 8443, 1234, 'envoy', 'envoy.service', 'LISTEN', '2026-12-23T12:00:00Z')"
    )
    ex(
        "INSERT INTO subnets(id, site, vlan_id, vlan_name, cidr, gateway, description) "
        "VALUES(301, 'DC-East', 50, 'Prod-DMZ', '198.51.100.0/24', '198.51.100.1', 'External DMZ segment')"
    )
    ex(
        "INSERT INTO tickets(id, title, description, requester, group_name, assignee, priority, status, created) "
        "VALUES(401, 'Rotate portal.example.invalid cert', 'Renew expiring TLS cert on edge-core-01', 'alice', 'Network', 'bob', 'High', 'Open', '2026-12-23')"
    )
    ex(
        "INSERT INTO changes(id, title, description, change_type, risk, requester, start, status) "
        "VALUES(501, 'Upgrade edge-core-01 firmware', 'Planned maintenance window', 'Normal', 'Medium', 'alice', '2026-12-24', 'Approved')"
    )
    ex(
        "INSERT INTO cfg_versions(id, asset_id, ts, sha, size, body, source, who, note) "
        "VALUES(601, 101, '2026-12-23T12:00:00Z', 'cafebabe12345678', 120, "
        "'hostname edge-core-01\nsnmp-server community TopSecretComm99 RO\ninterface eth0\n', 'ssh', 'admin', 'pre-upgrade')"
    )

    client = TestClient(main_mod.app)
    yield client, db_path
    import shutil
    shutil.rmtree(td, ignore_errors=True)


def test_deep_search_all_categories_and_secret_redaction(cmdb_client):
    from app.p4.cmdb_search import deep_search

    # 1. Hostname hits assets, tickets, changes, configs
    res = deep_search("edge-core-01")
    assert res["counts"]["assets"] == 1
    assert res["counts"]["tickets"] == 1
    assert res["counts"]["changes"] == 1
    assert res["counts"]["configs"] == 1

    # 2. MAC normalization (Cisco dot notation matches colon-delimited stored MAC)
    mac_res = deep_search("aabb.ccdd.ee01")
    assert mac_res["counts"]["macs"] == 1
    assert mac_res["results"]["macs"][0]["mac"] == "aa:bb:cc:dd:ee:01"

    # 3. Package & CVE
    assert deep_search("openssl-fips")["counts"]["packages"] == 1
    cve_res = deep_search("CVE-2024-99999")
    assert cve_res["counts"]["cves"] == 1
    assert cve_res["results"]["cves"][0]["kev"] is True

    # 4. Cert CN & SHA-256 thumbprint
    assert deep_search("portal.example.invalid")["counts"]["certs"] == 2
    assert deep_search("deadbeef12345678")["counts"]["certs"] == 1

    # 5. Port & VLAN prefixes
    port_res = deep_search("port:8443")
    assert port_res["counts"]["ports"] == 1
    assert port_res["results"]["ports"][0]["service"] == "envoy"
    vlan_res = deep_search("vlan:50")
    assert vlan_res["counts"]["subnets"] == 1
    assert vlan_res["results"]["subnets"][0]["cidr"] == "198.51.100.0/24"

    # 6. Secret-bearing config backup line is redacted
    sec_res = deep_search("TopSecretComm99", category="configs")
    assert sec_res["counts"]["configs"] == 1
    snippet = sec_res["results"]["configs"][0]["snippet"]
    assert "TopSecretComm99" not in snippet
    assert "[REDACTED SECRET LINE]" in snippet


def test_cmdb_search_http_routes_and_template_hygiene(cmdb_client):
    client, _ = cmdb_client

    # Unauthenticated API call returns 401
    r_unauth = client.get("/api/v1/cmdb/search?q=edge-core-01")
    assert r_unauth.status_code == 401

    # Log in as seeded test admin
    from app.db import ex, q
    import app.main as main_mod
    if not q("SELECT 1 FROM users WHERE username='cmdbadmin'"):
        ex(
            "INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,1)",
            ("cmdbadmin", main_mod.hashpw("CmdbTestPass!2026#Safe"), "CMDB Admin", "cmdbadmin@example.test", "Admin,Server"),
        )
    gl = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', gl.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', gl.text)
    csrf = m.group(1) if m else ""
    r_login = client.post("/login", data={"username": "cmdbadmin", "password": "CmdbTestPass!2026#Safe", "csrf_token": csrf}, follow_redirects=False)
    assert r_login.status_code in (302, 303)

    # /cmdb/search must NOT be swallowed by /cmdb/{aid}
    r_page = client.get("/cmdb/search?q=edge-core-01")
    assert r_page.status_code == 200
    html = r_page.text
    assert "CMDB 360° Deep Search" in html
    assert "SN-EX-99441" in html
    # Strict-CSP & WCAG checks on our rendered template
    tpl = open("/workspace/srv-cmdb-search/app/templates/cmdb_search.html").read()
    assert "<script" not in tpl.lower()
    assert 'style="' not in tpl.lower()
    for th in re.findall(r"<th\b[^>]*>", tpl, flags=re.IGNORECASE):
        assert 'scope="col"' in th.lower()

    # Session-authenticated JSON API returns structured payload
    r_api = client.get("/api/v1/cmdb/search?q=198.51.100.0/24&category=subnets")
    assert r_api.status_code == 200
    body = r_api.json()
    assert body["counts"]["subnets"] == 1
    assert body["results"]["subnets"][0]["vlan_id"] == 50
