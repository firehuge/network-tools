"""Tests for N-13: Routing-Protocol & Control-Plane Hardening Auditor (NIST SC-5 / SC-7)."""
from __future__ import annotations

import hashlib
import json
import re
import secrets

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def n13_app(tmp_path, monkeypatch):
    monkeypatch.setenv("ITAPP_DB", str(tmp_path / "n13.db"))
    monkeypatch.setenv("ITAPP_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("ITAPP_MASTER_KEY", secrets.token_hex(32))
    monkeypatch.setenv("MMIT_TESTING", "1")
    from app import db as db_mod
    from app import main as main_mod
    from app.p4 import routing_audit as ra
    db_mod.init()
    db_mod.init2()
    return main_mod.app, db_mod, ra


ALL_SEVEN = {
    "bgp_missing_ttl_security",
    "bgp_missing_max_prefix",
    "bgp_missing_prefix_or_rpki_filter",
    "bgp_missing_peer_auth",
    "ospf_missing_passive_or_auth",
    "missing_copp",
    "missing_edge_urpf",
}


def test_six_vendor_routing_and_control_plane_findings(n13_app):
    _, _, ra = n13_app

    # 1. Cisco IOS-XE
    cisco_cfg = """
    router bgp 65001
     neighbor 192.0.2.2 remote-as 65002
    !
    router ospf 1
     network 10.0.0.0 0.0.0.255 area 0
    !
    """
    assert ALL_SEVEN.issubset({x["finding_type"] for x in ra.analyze_routing_hardening(cisco_cfg, vendor_hint="Cisco", device_name="c8kv-01")})

    # 2. Juniper Junos
    junos_cfg = """
    set protocols bgp group ebgp-isp peer-as 65002
    set protocols bgp group ebgp-isp neighbor 198.51.100.2
    set protocols ospf area 0.0.0.0 interface ge-0/0/0.0
    """
    assert ALL_SEVEN.issubset({x["finding_type"] for x in ra.analyze_routing_hardening(junos_cfg, vendor_hint="Juniper", device_name="vsrx-01")})

    # 3. PAN-OS XML (+ XXE rejection)
    panos_xml = """
    <config><devices><entry name="localhost.localdomain"><network><virtual-router><entry name="vr1">
      <protocol>
        <bgp><peer-group><entry name="isp-peers"><peer><entry name="p1"/></peer></entry></peer-group></bgp>
        <ospf><enable>yes</enable><area><entry name="0.0.0.0"/></area></ospf>
      </protocol>
    </entry></virtual-router></network></entry></devices></config>
    """
    assert ALL_SEVEN.issubset({x["finding_type"] for x in ra.analyze_routing_hardening(panos_xml, vendor_hint="Palo Alto", device_name="pa-edge-01")})
    assert ra.analyze_routing_hardening('<!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><config/>', vendor_hint="panos") == []

    # 4. FortiGate CLI
    fgt_cfg = """
    config router bgp
        set as 65001
        config neighbor
            edit "192.0.2.10"
                set remote-as 65002
            next
        end
    end
    config router ospf
        set router-id 192.0.2.1
    end
    """
    assert ALL_SEVEN.issubset({x["finding_type"] for x in ra.analyze_routing_hardening(fgt_cfg, vendor_hint="Fortinet", device_name="fgt-01")})

    # 5. VyOS
    vyos_cfg = """
    set protocols bgp 65001 neighbor 203.0.113.2 remote-as 65002
    set protocols ospf area 0 network 10.10.0.0/24
    """
    assert ALL_SEVEN.issubset({x["finding_type"] for x in ra.analyze_routing_hardening(vyos_cfg, vendor_hint="VyOS", device_name="vyos-01")})

    # 6. MikroTik RouterOS
    mt_cfg = """
    /routing bgp connection
    add name=isp-peer remote.address=192.0.2.99 remote.as=65002
    /routing ospf instance
    add name=default-v2 router-id=192.0.2.1
    """
    assert ALL_SEVEN.issubset({x["finding_type"] for x in ra.analyze_routing_hardening(mt_cfg, vendor_hint="MikroTik", device_name="chr-01")})


def _login(client: TestClient, username: str, password: str) -> None:
    client.cookies.clear()
    g = client.get("/login")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text)
    tok = m.group(1) if m else ""
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303)


def test_ui_csp_exports_and_api_tenancy(n13_app):
    app, db_mod, _ = n13_app
    from app import main as main_mod

    vyos_org1 = "set protocols bgp 65001 neighbor =SUM(1,1)-peer remote-as 65002\n"
    with db_mod.conn() as c:
        c.execute("DELETE FROM cfg_versions")
        c.execute("DELETE FROM assets")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (1, 'Org One')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (2, 'Org Two')")
        for uname, grp in (("net1", "Network"), ("hd1", "Help Desk")):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES (?, ?, ?, ?, ?, 'local', 0, 0, 0, 1)",
                (uname, main_mod.hashpw("Pass1234!"), uname, f"{uname}@example.org", grp),
            )
            c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES (1, ?, 'member')", (uname,))

        cur1 = c.execute("INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (1, 'vyos-org1', 'Router', 'VyOS', '192.0.2.1')")
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (cur1.lastrowid, vyos_org1))

        cur2 = c.execute("INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (2, 'vyos-org2-secret', 'Router', 'VyOS', '192.0.2.2')")
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (cur2.lastrowid, vyos_org1))

    client = TestClient(app)

    _login(client, "hd1", "Pass1234!")
    assert client.get("/network/routing-audit").status_code == 403

    _login(client, "net1", "Pass1234!")
    r = client.get("/network/routing-audit")
    assert r.status_code == 200
    assert "vyos-org1" in r.text
    assert "=SUM(1,1)-peer" in r.text
    assert "vyos-org2-secret" not in r.text
    assert 'style="' not in r.text
    assert not re.search(r"<script(?![^>]*(?:\bsrc=|\bnonce=))[^>]*>", r.text, re.I)
    assert not re.search(r"\son[a-z]+\s*=", r.text, re.I)

    r_csv = client.get("/network/routing-audit/export.csv")
    assert r_csv.status_code == 200
    assert "'=SUM(1,1)-peer" in r_csv.text
    assert "vyos-org2-secret" not in r_csv.text

    r_json = client.get("/network/routing-audit/export.json")
    assert r_json.status_code == 200
    jdata = r_json.json()
    digest = jdata.pop("report_sha256")
    expected = hashlib.sha256(json.dumps(jdata, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert digest == expected
    assert jdata["summary"]["total_findings"] == 6

    cid = f"cli_n13_{secrets.token_hex(4)}"
    sec = f"sec_{secrets.token_hex(12)}"
    with db_mod.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (1, "n13-org1", cid, db_mod.hashpw(sec), "compliance:read", "n13-test", db_mod.now()),
        )
    tok = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"}).json()["access_token"]
    r_api = client.get("/api/v1/network/routing-audit", headers={"Authorization": f"Bearer {tok}"})
    assert r_api.status_code == 200
    adata = r_api.json()
    assert adata["summary"]["total_findings"] == 6
    assert all(x["org_id"] == 1 for x in adata["items"])
    assert client.get("/api/v1/network/routing-audit?org_id=2", headers={"Authorization": f"Bearer {tok}"}).status_code == 403
