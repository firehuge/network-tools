"""Tests for N-11: Cross-Vendor NAT, Static Route & Asymmetric Routing Audit."""
from __future__ import annotations

import hashlib
import json
import re
import secrets

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def n11_app(tmp_path, monkeypatch):
    monkeypatch.setenv("ITAPP_DB", str(tmp_path / "n11.db"))
    monkeypatch.setenv("ITAPP_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("ITAPP_MASTER_KEY", secrets.token_hex(32))
    monkeypatch.setenv("MMIT_TESTING", "1")
    from app import db as db_mod
    from app import main as main_mod
    from app.p4 import nat_route_audit as nr
    db_mod.init()
    db_mod.init2()
    return main_mod.app, db_mod, nr


# ------------------------------------------------------------------ 1. All 5 vendors & finding categories

def test_five_vendor_nat_and_route_audit_findings(n11_app):
    _, _, nr = n11_app

    # 1. PAN-OS XML: conflicting default routes + overlapping static routes + broad RDP DNAT + missing return route
    panos_xml = """
    <config><devices><entry name="localhost.localdomain">
      <network><virtual-router><entry name="vr1"><routing-table><ip><static-route>
        <entry name="def-isp1"><destination>0.0.0.0/0</destination><nexthop><ip-address>192.0.2.1</ip-address></nexthop><metric>10</metric></entry>
        <entry name="def-isp2"><destination>0.0.0.0/0</destination><nexthop><ip-address>198.51.100.1</ip-address></nexthop><metric>10</metric></entry>
        <entry name="corp-16"><destination>10.10.0.0/16</destination><nexthop><ip-address>10.0.0.1</ip-address></nexthop></entry>
        <entry name="corp-24"><destination>10.10.5.0/24</destination><nexthop><ip-address>10.0.0.2</ip-address></nexthop></entry>
      </static-route></ip></routing-table></entry></virtual-router></network>
      <vsys><entry name="vsys1"><rulebase><nat><rules>
        <entry name="expose-rdp">
          <from><member>untrust</member></from>
          <source><member>any</member></source>
          <destination-translation><translated-address>10.99.1.5</translated-address><translated-port>3389</translated-port></destination-translation>
        </entry>
      </rules></nat></rulebase></entry></vsys>
    </entry></devices></config>
    """
    p_f = nr.analyze_nat_and_routes(panos_xml, vendor_hint="Palo Alto", device_name="pa-edge-01")
    p_types = {x["finding_type"] for x in p_f}
    assert {"default_route_leak", "overlapping_static_route", "broad_dnat_exposed_port", "asymmetric_return_route"}.issubset(p_types)

    # PAN-OS XXE/DTD rejected safely
    xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><config/>'
    assert nr.analyze_nat_and_routes(xxe, vendor_hint="panos", device_name="pa-xxe") == []

    # 2. FortiGate CLI: default route via internal LAN + VIP exposing Postgres 5432
    fgt_cfg = """
    config router static
        edit 1
            set dst 0.0.0.0 0.0.0.0
            set gateway 10.0.0.254
            set device "lan-internal"
        next
    end
    config firewall vip
        edit "db-vip"
            set extintf "wan1"
            set mappedip "10.50.1.20"
            set extport 5432
            set mappedport 5432
        next
    end
    """
    f_f = nr.analyze_nat_and_routes(fgt_cfg, vendor_hint="Fortinet", device_name="fgt-01")
    f_types = {x["finding_type"] for x in f_f}
    assert "default_route_leak" in f_types
    assert "broad_dnat_exposed_port" in f_types

    # 3. Juniper Junos: conflicting static routes + broad SSH DNAT
    junos_cfg = """
    set routing-options static route 10.20.0.0/16 next-hop 10.0.1.1
    set routing-options static route 10.20.0.0/16 next-hop 10.0.1.2
    set security nat destination pool ssh-srv address 10.88.0.5/32 port 22
    set security nat destination rule-set rs1 rule r1 then destination-nat pool ssh-srv
    """
    j_f = nr.analyze_nat_and_routes(junos_cfg, vendor_hint="Juniper", device_name="srx-01")
    j_types = {x["finding_type"] for x in j_f}
    assert "conflicting_static_route" in j_types
    assert "broad_dnat_exposed_port" in j_types
    assert "asymmetric_return_route" in j_types

    # 4. pfSense XML: broad SMB 445 DNAT
    pf_xml = """
    <pfsense>
      <nat><rule>
        <interface>wan</interface><descr>bad-smb-forward</descr>
        <source><any/></source><target>10.1.1.50</target><local-port>445</local-port>
      </rule></nat>
    </pfsense>
    """
    pf_f = nr.analyze_nat_and_routes(pf_xml, vendor_hint="pfSense", device_name="pfsense-01")
    assert any(x["finding_type"] == "broad_dnat_exposed_port" and "445/SMB" in x["detail"] for x in pf_f)

    # 5. Cisco IOS-XE / FTD: conflicting static routes + broad MySQL 3306 static NAT
    cisco_cfg = """
    ip route 10.30.0.0 255.255.0.0 192.0.2.10
    ip route 10.30.0.0 255.255.0.0 192.0.2.20
    ip nat inside source static tcp 10.40.0.5 3306 interface GigabitEthernet0/0 3306
    """
    c_f = nr.analyze_nat_and_routes(cisco_cfg, vendor_hint="Cisco", device_name="csr-01")
    c_types = {x["finding_type"] for x in c_f}
    assert "conflicting_static_route" in c_types
    assert "broad_dnat_exposed_port" in c_types


# ------------------------------------------------------------------ 2. UI, CSP, exports & API tenancy

def _login(client: TestClient, username: str, password: str) -> None:
    client.cookies.clear()
    g = client.get("/login")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text)
    tok = m.group(1) if m else ""
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303)


def test_ui_csp_exports_and_api_tenancy(n11_app):
    app, db_mod, _ = n11_app
    from app import main as main_mod

    fgt_org1 = """
    config firewall vip
        edit "=SUM(1,1)-vip"
            set extintf "wan1"
            set mappedip "10.1.2.3"
            set extport 22
            set mappedport 22
        next
    end
    """
    with db_mod.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (1, 'Org One')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (2, 'Org Two')")
        for uname, grp, is_aud in (("net1", "Network", 0), ("hd1", "Help Desk", 0)):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES (?, ?, ?, ?, ?, 'local', 0, 0, ?, 1)",
                (uname, main_mod.hashpw("Pass1234!"), uname, f"{uname}@example.org", grp, is_aud),
            )
            c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES (1, ?, 'member')", (uname,))

        cur1 = c.execute("INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (1, 'fgt-org1', 'Firewall', 'Fortinet', '192.0.2.1')")
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (cur1.lastrowid, fgt_org1))

        cur2 = c.execute("INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (2, 'fgt-org2-secret', 'Firewall', 'Fortinet', '192.0.2.2')")
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (cur2.lastrowid, fgt_org1))

    client = TestClient(app)

    # RBAC: Help Desk blocked
    _login(client, "hd1", "Pass1234!")
    assert client.get("/network/nat-route-audit").status_code == 403

    # Network user strict-CSP UI
    _login(client, "net1", "Pass1234!")
    r = client.get("/network/nat-route-audit")
    assert r.status_code == 200
    assert "fgt-org1" in r.text
    assert "=SUM(1,1)-vip" in r.text
    assert "fgt-org2-secret" not in r.text
    assert 'style="' not in r.text
    assert not re.search(r"<script(?![^>]*(?:\bsrc=|\bnonce=))[^>]*>", r.text, re.I)
    assert not re.search(r"\son[a-z]+\s*=", r.text, re.I)

    # Formula-safe CSV & SHA-256 JSON exports
    r_csv = client.get("/network/nat-route-audit/export.csv")
    assert r_csv.status_code == 200
    assert "'=SUM(1,1)-vip" in r_csv.text
    assert "fgt-org2-secret" not in r_csv.text

    r_json = client.get("/network/nat-route-audit/export.json")
    assert r_json.status_code == 200
    jdata = r_json.json()
    digest = jdata.pop("report_sha256")
    expected = hashlib.sha256(json.dumps(jdata, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert digest == expected
    assert jdata["summary"]["total_findings"] == 1

    # REST API v1 + cross-tenant isolation
    cid = f"cli_n11_{secrets.token_hex(4)}"
    sec = f"sec_{secrets.token_hex(12)}"
    with db_mod.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (1, "n11-org1", cid, db_mod.hashpw(sec), "compliance:read", "n11-test", db_mod.now()),
        )
    tok = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"}).json()["access_token"]
    r_api = client.get("/api/v1/network/nat-route-audit", headers={"Authorization": f"Bearer {tok}"})
    assert r_api.status_code == 200
    adata = r_api.json()
    assert adata["summary"]["total_findings"] == 1
    assert all(x["org_id"] == 1 for x in adata["items"])
    assert client.get("/api/v1/network/nat-route-audit?org_id=2", headers={"Authorization": f"Bearer {tok}"}).status_code == 403
