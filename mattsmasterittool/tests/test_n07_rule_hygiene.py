"""Mixed-fixture unit and integration tests for N-07 Cross-Vendor Firewall Rule Hygiene Analyzer."""
from __future__ import annotations

import atexit
import csv
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
from types import SimpleNamespace

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


# ------------------------------------------------------------------ mixed vendor fixtures (RFC 5737 docs IPs only)

PANOS_XML_FIXTURE = """<config version="11.1.0">
  <devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
    <address>
      <entry name="NET-CORP"><ip-netmask>198.51.100.0/24</ip-netmask></entry>
      <entry name="HOST-APP"><ip-netmask>203.0.113.10/32</ip-netmask></entry>
      <entry name="NET-APP"><ip-netmask>203.0.113.0/24</ip-netmask></entry>
    </address>
    <service>
      <entry name="SVC-HTTPS"><protocol><tcp><port>443</port></tcp></protocol></entry>
      <entry name="SVC-SSH"><protocol><tcp><port>22</port></tcp></protocol></entry>
    </service>
    <rulebase><security><rules>
      <entry name="deny-app-net">
        <from><member>untrust</member></from><to><member>trust</member></to>
        <source><member>NET-CORP</member></source><destination><member>NET-APP</member></destination>
        <service><member>SVC-HTTPS</member></service><action>deny</action>
        <log-end>yes</log-end><description>Block untrust to app subnet</description>
      </entry>
      <entry name="allow-app-host-shadowed">
        <from><member>untrust</member></from><to><member>trust</member></to>
        <source><member>NET-CORP</member></source><destination><member>HOST-APP</member></destination>
        <service><member>SVC-HTTPS</member></service><action>allow</action>
        <log-end>yes</log-end><description>Shadowed by deny-app-net</description>
      </entry>
      <entry name="allow-web-clean">
        <from><member>trust</member></from><to><member>dmz</member></to>
        <source><member>NET-CORP</member></source><destination><member>HOST-APP</member></destination>
        <service><member>SVC-HTTPS</member></service><action>allow</action>
        <log-end>yes</log-end><description>CHG-1001 HTTPS to app</description>
      </entry>
      <entry name="allow-web-dup">
        <from><member>trust</member></from><to><member>dmz</member></to>
        <source><member>NET-CORP</member></source><destination><member>HOST-APP</member></destination>
        <service><member>SVC-HTTPS</member></service><action>allow</action>
        <log-end>yes</log-end><description>Duplicate HTTPS rule</description>
      </entry>
      <entry name="legacy-disabled">
        <from><member>trust</member></from><to><member>dmz</member></to>
        <source><member>NET-CORP</member></source><destination><member>HOST-APP</member></destination>
        <service><member>SVC-HTTPS</member></service><action>allow</action>
        <disabled>yes</disabled><log-end>yes</log-end><description>Old rule</description>
      </entry>
      <entry name="expose-ssh-any">
        <from><member>untrust</member></from><to><member>dmz</member></to>
        <source><member>any</member></source><destination><member>HOST-APP</member></destination>
        <service><member>SVC-SSH</member></service><action>allow</action>
        <log-end>no</log-end>
      </entry>
      <entry name="=cmd|any-any">
        <from><member>any</member></from><to><member>any</member></to>
        <source><member>any</member></source><destination><member>any</member></destination>
        <service><member>any</member></service><action>allow</action>
        <log-end>yes</log-end><description>Temp migration allow</description>
      </entry>
    </rules></security></rulebase>
  </entry></vsys></entry></devices>
</config>
"""

PANOS_SET_FIXTURE = """
set address SRV-1 ip-netmask 192.0.2.20/32
set rulebase security rules clean-https from trust
set rulebase security rules clean-https to dmz
set rulebase security rules clean-https source 198.51.100.0/24
set rulebase security rules clean-https destination SRV-1
set rulebase security rules clean-https service https
set rulebase security rules clean-https action allow
set rulebase security rules clean-https log-end yes
set rulebase security rules clean-https description "Approved HTTPS"
set rulebase security rules expose-rdp from untrust
set rulebase security rules expose-rdp to dmz
set rulebase security rules expose-rdp source any
set rulebase security rules expose-rdp destination SRV-1
set rulebase security rules expose-rdp service rdp
set rulebase security rules expose-rdp action allow
"""

FORTIGATE_FIXTURE = """
config firewall address
  edit "CORP_NET"
    set subnet 198.51.100.0 255.255.255.0
  next
  edit "WEB_VIP"
    set subnet 203.0.113.50 255.255.255.255
  next
end
config firewall policy
  edit 10
    set name "allow-https"
    set srcintf "port1"
    set dstintf "port2"
    set srcaddr "CORP_NET"
    set dstaddr "WEB_VIP"
    set service "HTTPS"
    set action accept
    set logtraffic all
    set comments "CHG-2001"
  next
  edit 11
    set name "deny-https-shadowed"
    set srcintf "port1"
    set dstintf "port2"
    set srcaddr "CORP_NET"
    set dstaddr "WEB_VIP"
    set service "HTTPS"
    set action deny
    set logtraffic all
    set comments "Shadowed by allow-https"
  next
  edit 12
    set name "expose-http-any"
    set srcintf "wan1"
    set dstintf "dmz"
    set srcaddr "all"
    set dstaddr "WEB_VIP"
    set service "HTTP"
    set action accept
    set logtraffic disable
  next
  edit 13
    set name "old-disabled"
    set srcintf "port1"
    set dstintf "port2"
    set srcaddr "CORP_NET"
    set dstaddr "WEB_VIP"
    set service "HTTPS"
    set action accept
    set status disable
    set logtraffic all
    set comments "Retired"
  next
end
"""

JUNOS_SET_FIXTURE = """
set security address-book global address CORP 198.51.100.0/24
set security address-book global address APP 203.0.113.10/32
set security policies from-zone trust to-zone dmz policy allow-https match source-address CORP
set security policies from-zone trust to-zone dmz policy allow-https match destination-address APP
set security policies from-zone trust to-zone dmz policy allow-https match application junos-https
set security policies from-zone trust to-zone dmz policy allow-https then permit
set security policies from-zone trust to-zone dmz policy allow-https then log session-close
set security policies from-zone trust to-zone dmz policy allow-https description "Approved app traffic"
set security policies from-zone trust to-zone dmz policy dup-https match source-address CORP
set security policies from-zone trust to-zone dmz policy dup-https match destination-address APP
set security policies from-zone trust to-zone dmz policy dup-https match application junos-https
set security policies from-zone trust to-zone dmz policy dup-https then permit
set security policies from-zone trust to-zone dmz policy dup-https then log session-close
set security policies from-zone trust to-zone dmz policy dup-https description "Redundant copy"
set security policies from-zone untrust to-zone dmz policy open-telnet match source-address any
set security policies from-zone untrust to-zone dmz policy open-telnet match destination-address APP
set security policies from-zone untrust to-zone dmz policy open-telnet match application junos-telnet
set security policies from-zone untrust to-zone dmz policy open-telnet then permit
set security policies from-zone trust to-zone untrust policy disabled-pol match source-address CORP
set security policies from-zone trust to-zone untrust policy disabled-pol match destination-address any
set security policies from-zone trust to-zone untrust policy disabled-pol match application junos-https
set security policies from-zone trust to-zone untrust policy disabled-pol then permit
deactivate security policies from-zone trust to-zone untrust policy disabled-pol
"""

PFSENSE_XML_FIXTURE = """<pfsense>
  <aliases>
    <alias><name>CORP_LAN</name><type>network</type><address>198.51.100.0/24</address></alias>
    <alias><name>APP_HOST</name><type>host</type><address>203.0.113.40/32</address></alias>
  </aliases>
  <filter>
    <rule>
      <tracker>100</tracker><interface>wan</interface><type>block</type><protocol>tcp</protocol>
      <source><any/></source><destination><address>APP_HOST</address><port>443</port></destination>
      <log/><descr>Block WAN to APP_HOST 443</descr>
    </rule>
    <rule>
      <tracker>101</tracker><interface>wan</interface><type>pass</type><protocol>tcp</protocol>
      <source><address>CORP_LAN</address></source><destination><address>APP_HOST</address><port>443</port></destination>
      <log/><descr>Shadowed pass rule</descr>
    </rule>
    <rule>
      <tracker>102</tracker><interface>wan</interface><type>pass</type><protocol>tcp</protocol>
      <source><any/></source><destination><address>APP_HOST</address><port>3389</port></destination>
    </rule>
    <rule>
      <tracker>103</tracker><interface>lan</interface><type>pass</type><protocol>tcp</protocol>
      <source><address>CORP_LAN</address></source><destination><address>APP_HOST</address><port>443</port></destination>
      <disabled/><log/><descr>Disabled LAN rule</descr>
    </rule>
  </filter>
</pfsense>
"""

FTD_JSON_FIXTURE = json.dumps({
    "access_rules": [
        {
            "name": "clean-https",
            "sourceZones": [{"name": "INSIDE"}],
            "destinationZones": [{"name": "DMZ"}],
            "sourceNetworks": {"literals": [{"value": "198.51.100.0/24"}]},
            "destinationNetworks": {"literals": [{"value": "203.0.113.30/32"}]},
            "destinationPorts": {"literals": [{"protocol": "6", "port": "443"}]},
            "action": "ALLOW",
            "enabled": True,
            "logEnd": True,
            "comment": "CHG-5001 clean rule",
            "hitCount": 42,
            "lastHitDays": 2,
        },
        {
            "name": "zero-hit-stale",
            "sourceZones": [{"name": "INSIDE"}],
            "destinationZones": [{"name": "DMZ"}],
            "sourceNetworks": {"literals": [{"value": "198.51.100.0/24"}]},
            "destinationNetworks": {"literals": [{"value": "203.0.113.31/32"}]},
            "destinationPorts": {"literals": [{"protocol": "6", "port": "8443"}]},
            "action": "ALLOW",
            "enabled": True,
            "logEnd": True,
            "comment": "Unused staging rule",
            "hitCount": 0,
        },
        {
            "name": "any-any-trust",
            "sourceZones": [{"name": "OUTSIDE"}],
            "destinationZones": [{"name": "DMZ"}],
            "sourceNetworks": {"literals": [{"value": "any"}]},
            "destinationNetworks": {"literals": [{"value": "any"}]},
            "destinationPorts": {"literals": [{"value": "any"}]},
            "action": "TRUST",
            "enabled": True,
            "eventLogAction": "LOG_NONE",
        },
        {
            "name": "disabled-ftd",
            "sourceZones": [{"name": "INSIDE"}],
            "destinationZones": [{"name": "OUTSIDE"}],
            "sourceNetworks": {"literals": [{"value": "198.51.100.0/24"}]},
            "destinationNetworks": {"literals": [{"value": "203.0.113.0/24"}]},
            "destinationPorts": {"literals": [{"protocol": "6", "port": "443"}]},
            "action": "ALLOW",
            "enabled": False,
            "logEnd": True,
            "comment": "Retired",
        },
    ]
})


# ------------------------------------------------------------------ pure engine unit tests

def test_panos_xml_and_set_hygiene(env):
    from app.p4 import rule_hygiene as rh

    res = rh.analyze_config(PANOS_XML_FIXTURE, device_name="pa-edge-01")
    assert res["vendor"] == "panos"
    assert len(res["rules"]) == 7
    by_rule = {}
    for f in res["findings"]:
        by_rule.setdefault(f["rule_name"], set()).add(f["finding_type"])

    assert by_rule.get("deny-app-net", set()) == set()
    assert by_rule.get("allow-web-clean", set()) == set()
    assert "shadowed" in by_rule["allow-app-host-shadowed"]
    assert "redundant" in by_rule["allow-web-dup"]
    assert by_rule["legacy-disabled"] == {"disabled_stale"}
    assert {"exposed_admin_port", "missing_logging", "missing_description"} <= by_rule["expose-ssh-any"]
    assert "overly_permissive" in by_rule["=cmd|any-any"]

    res_set = rh.analyze_config(PANOS_SET_FIXTURE, device_name="pa-set-01")
    assert res_set["vendor"] == "panos"
    set_by_rule = {}
    for f in res_set["findings"]:
        set_by_rule.setdefault(f["rule_name"], set()).add(f["finding_type"])
    assert set_by_rule.get("clean-https", set()) == set()
    assert {"exposed_admin_port", "missing_logging", "missing_description"} <= set_by_rule["expose-rdp"]


def test_fortigate_hygiene(env):
    from app.p4 import rule_hygiene as rh

    res = rh.analyze_config(FORTIGATE_FIXTURE, device_name="fgt-edge-01")
    assert res["vendor"] == "fortigate"
    assert len(res["rules"]) == 4
    by_rule = {}
    for f in res["findings"]:
        by_rule.setdefault(f["rule_name"], set()).add(f["finding_type"])

    assert by_rule.get("allow-https (id 10)", set()) == set()
    assert "shadowed" in by_rule["deny-https-shadowed (id 11)"]
    assert {"exposed_admin_port", "missing_logging", "missing_description"} <= by_rule["expose-http-any (id 12)"]
    assert by_rule["old-disabled (id 13)"] == {"disabled_stale"}


def test_junos_hygiene(env):
    from app.p4 import rule_hygiene as rh

    res = rh.analyze_config(JUNOS_SET_FIXTURE, device_name="srx-edge-01")
    assert res["vendor"] == "junos"
    assert len(res["rules"]) == 4
    by_rule = {}
    for f in res["findings"]:
        by_rule.setdefault(f["rule_name"], set()).add(f["finding_type"])

    assert by_rule.get("allow-https (trust to dmz)", set()) == set()
    assert "redundant" in by_rule["dup-https (trust to dmz)"]
    assert {"exposed_admin_port", "missing_logging", "missing_description"} <= by_rule["open-telnet (untrust to dmz)"]
    assert by_rule["disabled-pol (trust to untrust)"] == {"disabled_stale"}


def test_pfsense_xml_hygiene(env):
    from app.p4 import rule_hygiene as rh

    res = rh.analyze_config(PFSENSE_XML_FIXTURE, device_name="pf-edge-01")
    assert res["vendor"] == "pfsense"
    assert len(res["rules"]) == 4
    by_rule = {}
    for f in res["findings"]:
        by_rule.setdefault(f["rule_name"], set()).add(f["finding_type"])

    assert by_rule.get("Block WAN to APP_HOST 443", set()) == set()
    assert "shadowed" in by_rule["Shadowed pass rule"]
    assert {"exposed_admin_port", "missing_logging", "missing_description"} <= by_rule["wan-rule-102"]
    assert by_rule["Disabled LAN rule"] == {"disabled_stale"}


def test_ftd_json_hygiene(env):
    from app.p4 import rule_hygiene as rh

    res = rh.analyze_config(FTD_JSON_FIXTURE, device_name="ftd-edge-01")
    assert res["vendor"] == "ftd"
    assert len(res["rules"]) == 4
    by_rule = {}
    for f in res["findings"]:
        by_rule.setdefault(f["rule_name"], set()).add(f["finding_type"])

    assert by_rule.get("clean-https", set()) == set()
    assert "disabled_stale" in by_rule["zero-hit-stale"]
    assert {"overly_permissive", "missing_logging", "missing_description"} <= by_rule["any-any-trust"]
    assert by_rule["disabled-ftd"] == {"disabled_stale"}


# ------------------------------------------------------------------ end-to-end UI, exports, RBAC, tenancy, REST API

def _make_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "n07-test", db.now()),
        )
    r = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _login_client(app, username: str, password: str):
    from fastapi.testclient import TestClient

    cl = TestClient(app)
    r = cl.get("/login")
    m = re.search(r'name="csrf-token" content="([^"]+)"', r.text)
    csrf = m.group(1) if m else ""
    resp = cl.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303), f"Login failed for {username}: {resp.status_code}"
    return cl


def _assert_strict_csp_and_wcag(html: str) -> None:
    assert "style=" not in html.lower(), "Inline style= attribute forbidden under strict CSP"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)[^>]*>", html, re.I), "Un-nonced inline <script> forbidden"
    main_m = re.search(r"<main\b[^>]*>(.*?)</main>", html, flags=re.S | re.I)
    assert main_m, "Missing <main> landmark"
    assert not re.search(r"\bon[a-z]+\s*=", main_m.group(1), re.I), "Inline event handlers forbidden in template"
    ths = re.findall(r"<th\b[^>]*>", html, re.I)
    assert ths, "Expected at least one <th> table header"
    for th in ths:
        assert 'scope="col"' in th or "scope='col'" in th, f"Missing scope='col' on {th}"


@pytest.fixture(scope="module")
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-n07-hygiene-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    org_a = 81
    org_b = 82
    now_iso = db.now()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'Org Alpha FW')", (org_a,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'Org Beta FW')", (org_b,))

        # Org A: PAN-OS, FortiGate, Junos, pfSense, FTD
        fixtures_a = [
            ("pa-alpha-01", "Palo Alto", PANOS_XML_FIXTURE),
            ("fgt-alpha-01", "Fortinet", FORTIGATE_FIXTURE),
            ("srx-alpha-01", "Juniper", JUNOS_SET_FIXTURE),
            ("pf-alpha-01", "pfSense", PFSENSE_XML_FIXTURE),
            ("ftd-alpha-01", "Cisco FTD", FTD_JSON_FIXTURE),
        ]
        for nm, vnd, body in fixtures_a:
            cur = c.execute(
                "INSERT INTO assets(org_id, name, type, vendor, ip, status) VALUES(?, ?, 'Firewall', ?, '198.51.100.1', 'Active')",
                (org_a, nm, vnd),
            )
            aid = cur.lastrowid
            c.execute(
                "INSERT INTO cfg_versions(asset_id, ts, sha, size, body) VALUES(?, ?, ?, ?, ?)",
                (aid, now_iso, hashlib.sha256(body.encode()).hexdigest(), len(body), body),
            )

        # Org B: single FTD device to prove tenant isolation
        cur_b = c.execute(
            "INSERT INTO assets(org_id, name, type, vendor, ip, status) VALUES(?, 'ftd-beta-only', 'Firewall', 'Cisco FTD', '203.0.113.99', 'Active')",
            (org_b,),
        )
        aid_b = cur_b.lastrowid
        c.execute(
            "INSERT INTO cfg_versions(asset_id, ts, sha, size, body) VALUES(?, ?, ?, ?, ?)",
            (aid_b, now_iso, hashlib.sha256(FTD_JSON_FIXTURE.encode()).hexdigest(), len(FTD_JSON_FIXTURE), FTD_JSON_FIXTURE),
        )

        # Users: Network in Org A, Help Desk in Org A, Network in Org B
        pw = "TestPass!2026#N07"
        for uname, groups, oid in [
            ("n07_net_a", "Network", org_a),
            ("n07_hd_a", "Help Desk", org_a),
            ("n07_net_b", "Network", org_b),
        ]:
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',0,0,0,1)",
                (uname, db.hashpw(pw), uname, f"{uname}@example.test", groups),
            )
            c.execute("DELETE FROM org_members WHERE username=?", (uname,))
            c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?, ?, 'member')", (oid, uname))

    tok_a = _make_token(client, db, "n07_a", org_a, "compliance:read")
    tok_b = _make_token(client, db, "n07_b", org_b, "compliance:read")

    net_a = _login_client(main_mod.app, "n07_net_a", "TestPass!2026#N07")
    hd_a = _login_client(main_mod.app, "n07_hd_a", "TestPass!2026#N07")
    net_b = _login_client(main_mod.app, "n07_net_b", "TestPass!2026#N07")

    yield SimpleNamespace(
        client=client,
        org_a=org_a,
        org_b=org_b,
        tok_a=tok_a,
        tok_b=tok_b,
        net_a=net_a,
        hd_a=hd_a,
        net_b=net_b,
    )
    client.__exit__(None, None, None)


def test_ui_csp_rbac_tenancy_and_exports(env):
    # Network role -> 200, strict CSP & WCAG, sees all 5 Org A devices, never Org B
    r = env.net_a.get("/network/rule-hygiene")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    for dev in ("pa-alpha-01", "fgt-alpha-01", "srx-alpha-01", "pf-alpha-01", "ftd-alpha-01"):
        assert dev in r.text
    assert "ftd-beta-only" not in r.text

    # Helpdesk role -> 403
    assert env.hd_a.get("/network/rule-hygiene").status_code == 403
    assert env.hd_a.get("/network/rule-hygiene/export.csv").status_code == 403
    assert env.hd_a.get("/network/rule-hygiene/export.json").status_code == 403

    # Org B user -> only sees Org B
    rb = env.net_b.get("/network/rule-hygiene")
    assert rb.status_code == 200
    assert "ftd-beta-only" in rb.text
    assert "pa-alpha-01" not in rb.text

    # Formula-safe CSV export neutralizes leading '=' on '=cmd|any-any'
    rcsv = env.net_a.get("/network/rule-hygiene/export.csv")
    assert rcsv.status_code == 200
    assert "text/csv" in rcsv.headers["content-type"]
    rows = list(csv.DictReader(io.StringIO(rcsv.text)))
    assert rows, "CSV should contain findings"
    rule_names = [row["rule_name"] for row in rows]
    assert "'=cmd|any-any" in rule_names, f"Formula cell was not neutralized: {rule_names}"
    assert "=cmd|any-any" not in rule_names

    # JSON export includes deterministic summary + SHA-256
    rjson = env.net_a.get("/network/rule-hygiene/export.json")
    assert rjson.status_code == 200
    data = rjson.json()
    assert data["summary"]["devices_analyzed"] == 5
    assert len(data["report_sha256"]) == 64


def test_api_v1_rule_hygiene_contract_and_tenancy(env):
    hdr_a = {"Authorization": f"Bearer {env.tok_a}"}
    hdr_b = {"Authorization": f"Bearer {env.tok_b}"}

    r = env.client.get("/api/v1/network/rule-hygiene", headers=hdr_a)
    assert r.status_code == 200, r.text
    assert r.headers.get("X-API-Version") == "1"
    assert r.headers.get("X-Request-Id")
    body = r.json()
    assert body["summary"]["org_id"] == env.org_a
    assert body["summary"]["devices_analyzed"] == 5
    assert body["total"] > 0
    assert all(it["org_id"] == env.org_a for it in body["items"])

    # Filter by vendor and finding_type
    rf = env.client.get("/api/v1/network/rule-hygiene?vendor=pfsense&finding_type=shadowed", headers=hdr_a)
    assert rf.status_code == 200
    fb = rf.json()
    assert fb["total"] == 1
    assert fb["items"][0]["vendor"] == "pfsense"
    assert fb["items"][0]["finding_type"] == "shadowed"

    # Cross-tenant org_id -> 403
    assert env.client.get(f"/api/v1/network/rule-hygiene?org_id={env.org_b}", headers=hdr_a).status_code == 403
    assert env.client.get(f"/api/v1/network/rule-hygiene?org_id={env.org_a}", headers=hdr_b).status_code == 403

    # Invalid filter values -> 400
    assert env.client.get("/api/v1/network/rule-hygiene?vendor=bogus", headers=hdr_a).status_code == 400
    assert env.client.get("/api/v1/network/rule-hygiene?finding_type=bogus", headers=hdr_a).status_code == 400
    assert env.client.get("/api/v1/network/rule-hygiene?severity=bogus", headers=hdr_a).status_code == 400


def test_eight_vendors_registered_alphabetically():
    from app.p4.rule_hygiene import VENDORS
    keys = list(VENDORS.keys())
    assert keys == sorted(keys)
    assert {"fortigate", "ftd", "iosxe", "junos", "mikrotik", "panos", "pfsense", "vyos"} <= set(keys)


def test_iosxe_vyos_mikrotik_rule_hygiene():
    from app.p4.rule_hygiene import analyze_rules, parse_vendor_config

    iosxe_cfg = """ip access-list extended OUTSIDE-IN
 10 permit ip any any
 20 deny tcp any host 198.51.100.10 eq 22 log
 30 permit tcp any any eq 3389
"""
    v, rules = parse_vendor_config(iosxe_cfg)
    assert v == "iosxe"
    assert len(rules) == 3
    f = analyze_rules(rules, vendor="iosxe", device_name="c8kv-edge")
    ftypes = {x["finding_type"] for x in f}
    assert {"overly_permissive", "shadowed", "exposed_admin_port", "missing_logging"} <= ftypes

    vyos_cfg = """set firewall ipv4 forward filter rule 10 action accept
set firewall ipv4 forward filter rule 10 source address 0.0.0.0/0
set firewall ipv4 forward filter rule 10 destination address 0.0.0.0/0
set firewall ipv4 forward filter rule 20 action drop
set firewall ipv4 forward filter rule 20 destination address 198.51.100.20/32
set firewall ipv4 forward filter rule 30 action accept
set firewall ipv4 forward filter rule 30 disable
"""
    v2, rules2 = parse_vendor_config(vyos_cfg)
    assert v2 == "vyos"
    assert len(rules2) == 3
    f2 = analyze_rules(rules2, vendor="vyos", device_name="vyos-edge")
    ftypes2 = {x["finding_type"] for x in f2}
    assert {"overly_permissive", "shadowed", "disabled_stale"} <= ftypes2

    mk_cfg = """/ip firewall filter
add chain=forward action=accept
add chain=forward action=drop dst-address=203.0.113.10/32 protocol=tcp dst-port=22
add chain=forward action=accept protocol=tcp dst-port=3389 disabled=yes
"""
    v3, rules3 = parse_vendor_config(mk_cfg)
    assert v3 == "mikrotik"
    assert len(rules3) == 3
    f3 = analyze_rules(rules3, vendor="mikrotik", device_name="chr-edge")
    ftypes3 = {x["finding_type"] for x in f3}
    assert {"overly_permissive", "shadowed", "disabled_stale"} <= ftypes3


def test_nist_800_41_scorecard_and_markdown_export():
    from app.p4 import rule_hygiene as R

    rep = {
        "summary": {"devices_analyzed": 2, "rules_analyzed": 24},
        "items": [
            {"device_name": "fw-edge-1", "vendor": "panos", "finding_type": "overly_permissive", "severity": "critical"},
            {"device_name": "fw-edge-1", "vendor": "panos", "finding_type": "shadowed", "severity": "medium"},
            {"device_name": "fw-branch-2", "vendor": "fortigate", "finding_type": "missing_logging", "severity": "low"},
        ],
    }
    sc = R.compute_nist_800_41_scorecard(rep, org_id=1)
    assert sc["devices_evaluated"] == 2 and sc["rules_evaluated"] == 24 and sc["total_findings"] == 3
    assert sc["overall_score"] < 80 and sc["nist_800_41_ready"] is False
    assert sc["devices"][0]["device_name"] == "fw-edge-1"
    assert len(sc["controls"]) == 5
    md = R.render_nist_800_41_markdown(sc)
    assert "NIST SP 800-41 Rev 1" in md and "fw-edge-1" in md and "SC-7(5)" in md

    clean = R.compute_nist_800_41_scorecard({"summary": {"devices_analyzed": 1, "rules_analyzed": 10}, "items": []}, org_id=1)
    assert clean["overall_score"] == 100 and clean["overall_grade"] == "A" and clean["nist_800_41_ready"] is True
