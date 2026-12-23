"""Tests for N-12: Cross-Vendor VPN / IPsec & Remote-Access Posture Auditor (NIST SC-8 / AC-17)."""
from __future__ import annotations

import hashlib
import json
import re
import secrets

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def n12_app(tmp_path, monkeypatch):
    monkeypatch.setenv("ITAPP_DB", str(tmp_path / "n12.db"))
    monkeypatch.setenv("ITAPP_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("ITAPP_MASTER_KEY", secrets.token_hex(32))
    monkeypatch.setenv("MMIT_TESTING", "1")
    from app import db as db_mod
    from app import main as main_mod
    from app.p4 import vpn_audit as va
    db_mod.init()
    db_mod.init2()
    return main_mod.app, db_mod, va


def test_five_vendor_vpn_posture_findings(n12_app):
    _, _, va = n12_app

    # 1. PAN-OS XML: weak IKE DH/crypto + IPsec no-pfs + IKEv1 aggressive + PSK + GlobalProtect MFA-less split tunnel
    panos_xml = """
    <config><devices><entry name="localhost.localdomain">
      <network><ike><crypto-profiles>
        <ike-crypto-profiles><entry name="legacy-ike">
          <dh-group><member>group2</member></dh-group>
          <encryption><member>3des</member></encryption>
          <hash><member>sha1</member></hash>
        </entry></ike-crypto-profiles>
        <ipsec-crypto-profiles><entry name="legacy-ipsec">
          <dh-group>no-pfs</dh-group>
          <esp><encryption><member>des</member></encryption><authentication><member>md5</member></authentication></esp>
        </entry></ipsec-crypto-profiles>
      </crypto-profiles>
      <gateway><entry name="branch-gw">
        <protocol><version>ikev1</version><ikev1><exchange-mode>aggressive</exchange-mode></ikev1></protocol>
        <authentication><pre-shared-key><key>dummy</key></pre-shared-key></authentication>
      </entry></gateway></ike></network>
      <vsys><entry name="vsys1"><global-protect><global-protect-gateway><entry name="gp-corp">
        <remote-user-tunnel-configs><entry name="t1">
          <split-tunneling><access-route><member>10.10.0.0/16</member></access-route></split-tunneling>
        </entry></remote-user-tunnel-configs>
      </entry></global-protect-gateway></global-protect></entry></vsys>
    </entry></devices></config>
    """
    p_f = va.analyze_vpn_posture(panos_xml, vendor_hint="Palo Alto", device_name="pa-vpn-01")
    p_types = {x["finding_type"] for x in p_f}
    assert {
        "ikev1_or_aggressive_mode",
        "weak_dh_group",
        "weak_crypto_suite",
        "missing_pfs",
        "psk_auth_posture",
        "remote_access_mfa_or_split_tunnel",
    }.issubset(p_types)

    # PAN-OS XXE/DTD rejected safely
    xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><config/>'
    assert va.analyze_vpn_posture(xxe, vendor_hint="panos", device_name="pa-xxe") == []

    # 2. FortiGate CLI: IPsec IKEv1/DH2/3DES/PSK + phase2 pfs disable + SSL-VPN split tunneling
    fgt_cfg = """
    config vpn ipsec phase1-interface
        edit "hq-tunnel"
            set ike-version 1
            set mode aggressive
            set proposal 3des-md5
            set dhgrp 2 5
            set psksecret ENC dummy
        next
    end
    config vpn ipsec phase2-interface
        edit "hq-p2"
            set pfs disable
            set proposal 3des-sha1
        next
    end
    config vpn ssl web portal
        edit "remote-users"
            set split-tunneling enable
        next
    end
    """
    f_f = va.analyze_vpn_posture(fgt_cfg, vendor_hint="Fortinet", device_name="fgt-vpn-01")
    assert {
        "ikev1_or_aggressive_mode",
        "weak_dh_group",
        "weak_crypto_suite",
        "missing_pfs",
        "psk_auth_posture",
        "remote_access_mfa_or_split_tunnel",
    }.issubset({x["finding_type"] for x in f_f})

    # 3. Juniper Junos
    junos_cfg = """
    set security ike proposal leg-prop authentication-method pre-shared-keys
    set security ike proposal leg-prop dh-group group2
    set security ike proposal leg-prop authentication-algorithm sha1
    set security ike proposal leg-prop encryption-algorithm 3des-cbc
    set security ike gateway branch-gw version v1-only
    set security ipsec proposal leg-ipsec encryption-algorithm des-cbc
    set security ipsec policy no-pfs-pol proposals leg-ipsec
    """
    j_f = va.analyze_vpn_posture(junos_cfg, vendor_hint="Juniper", device_name="srx-vpn-01")
    assert {
        "ikev1_or_aggressive_mode",
        "weak_dh_group",
        "weak_crypto_suite",
        "missing_pfs",
        "psk_auth_posture",
    }.issubset({x["finding_type"] for x in j_f})

    # 4. pfSense XML (IPsec + OpenVPN split tunnel)
    pf_xml = """
    <pfsense>
      <ipsec>
        <phase1>
          <descr>site-p1</descr><iketype>ikev1</iketype><authentication_method>pre_shared_key</authentication_method>
          <encryption><item><encryption-algorithm><name>3des</name></encryption-algorithm><hash-algorithm>sha1</hash-algorithm><dhgroup>2</dhgroup></item></encryption>
        </phase1>
        <phase2><descr>site-p2</descr><pfsgroup>0</pfsgroup></phase2>
      </ipsec>
      <openvpn><openvpn-server><description>corp-ovpn</description><mode>server_tls_user</mode></openvpn-server></openvpn>
    </pfsense>
    """
    pf_f = va.analyze_vpn_posture(pf_xml, vendor_hint="pfSense", device_name="pf-vpn-01")
    assert {
        "ikev1_or_aggressive_mode",
        "weak_dh_group",
        "weak_crypto_suite",
        "missing_pfs",
        "psk_auth_posture",
        "remote_access_mfa_or_split_tunnel",
    }.issubset({x["finding_type"] for x in pf_f})

    # 5. Cisco IOS-XE / FTD
    cisco_cfg = """
    crypto isakmp policy 10
     encr 3des
     hash md5
     authentication pre-share
     group 2
    crypto ipsec transform-set LEGACY esp-3des esp-sha-hmac
    crypto map OUTSIDE_MAP 10 ipsec-isakmp
     set transform-set LEGACY
    group-policy REMOTE_USERS attributes
     split-tunnel-policy tunnelspecified
    """
    c_f = va.analyze_vpn_posture(cisco_cfg, vendor_hint="Cisco", device_name="csr-vpn-01")
    assert {
        "ikev1_or_aggressive_mode",
        "weak_dh_group",
        "weak_crypto_suite",
        "missing_pfs",
        "psk_auth_posture",
        "remote_access_mfa_or_split_tunnel",
    }.issubset({x["finding_type"] for x in c_f})


def _login(client: TestClient, username: str, password: str) -> None:
    client.cookies.clear()
    g = client.get("/login")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text)
    tok = m.group(1) if m else ""
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303)


def test_ui_csp_exports_and_api_tenancy(n12_app):
    app, db_mod, _ = n12_app
    from app import main as main_mod

    fgt_org1 = """
    config vpn ssl web portal
        edit "=HYPERLINK(1)-portal"
            set split-tunneling enable
        next
    end
    """
    with db_mod.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (1, 'Org One')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (2, 'Org Two')")
        for uname, grp in (("net1", "Network"), ("hd1", "Help Desk")):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES (?, ?, ?, ?, ?, 'local', 0, 0, 0, 1)",
                (uname, main_mod.hashpw("Pass1234!"), uname, f"{uname}@example.org", grp),
            )
            c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES (1, ?, 'member')", (uname,))

        cur1 = c.execute("INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (1, 'fgt-org1', 'Firewall', 'Fortinet', '192.0.2.1')")
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (cur1.lastrowid, fgt_org1))

        cur2 = c.execute("INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (2, 'fgt-org2-secret', 'Firewall', 'Fortinet', '192.0.2.2')")
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (cur2.lastrowid, fgt_org1))

    client = TestClient(app)

    _login(client, "hd1", "Pass1234!")
    assert client.get("/network/vpn-audit").status_code == 403

    _login(client, "net1", "Pass1234!")
    r = client.get("/network/vpn-audit")
    assert r.status_code == 200
    assert "fgt-org1" in r.text
    assert "=HYPERLINK(1)-portal" in r.text
    assert "fgt-org2-secret" not in r.text
    assert 'style="' not in r.text
    assert not re.search(r"<script(?![^>]*(?:\bsrc=|\bnonce=))[^>]*>", r.text, re.I)
    assert not re.search(r"\son[a-z]+\s*=", r.text, re.I)

    r_csv = client.get("/network/vpn-audit/export.csv")
    assert r_csv.status_code == 200
    assert "'=HYPERLINK(1)-portal" in r_csv.text
    assert "fgt-org2-secret" not in r_csv.text

    r_json = client.get("/network/vpn-audit/export.json")
    assert r_json.status_code == 200
    jdata = r_json.json()
    digest = jdata.pop("report_sha256")
    expected = hashlib.sha256(json.dumps(jdata, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert digest == expected
    assert jdata["summary"]["total_findings"] == 1

    cid = f"cli_n12_{secrets.token_hex(4)}"
    sec = f"sec_{secrets.token_hex(12)}"
    with db_mod.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (1, "n12-org1", cid, db_mod.hashpw(sec), "compliance:read", "n12-test", db_mod.now()),
        )
    tok = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"}).json()["access_token"]
    r_api = client.get("/api/v1/network/vpn-audit", headers={"Authorization": f"Bearer {tok}"})
    assert r_api.status_code == 200
    adata = r_api.json()
    assert adata["summary"]["total_findings"] == 1
    assert all(x["org_id"] == 1 for x in adata["items"])
    assert client.get("/api/v1/network/vpn-audit?org_id=2", headers={"Authorization": f"Bearer {tok}"}).status_code == 403


def test_cisco_ios_xe_ikev2_profile_psk_and_proposal():
    """Live Cisco C8kv regression: IOS-XE `crypto ikev2 profile` local/remote pre-share."""
    from app.p4 import vpn_audit as VA

    cfg = """crypto ikev2 proposal LAB-IKE-PROP
 encryption 3des
 prf sha1
 group 2
!
crypto ikev2 profile LAB-IKE-PROF
 match identity remote address 203.0.113.10 255.255.255.255
 authentication local pre-share
 authentication remote pre-share
 keyring local LAB-KR
!
"""
    findings = VA.analyze_vpn_posture(cfg, vendor_hint="cisco_ios_xe", device_name="lab-c8kv")
    ftypes = {f["finding_type"] for f in findings}
    assert "psk_auth_posture" in ftypes
    assert "weak_dh_group" in ftypes
    assert "weak_crypto_suite" in ftypes
