"""Tests for N-08: Firewall Policy Diff & Pre-Flight Change Impact Simulator.

Covers:
  - Deterministic baseline-vs-candidate rule diff (added/removed/modified) across
    PAN-OS (XML + set), FortiGate CLI, Juniper Junos, pfSense XML, and Cisco FTD JSON
  - Newly exposed internet/admin ports (22/23/80/3389, high-risk ports, any->any)
  - Newly introduced and resolved N-07 rule-hygiene regressions
  - Deterministic risk delta and pre-flight verdict (block / warn / pass)
  - Strict-CSP & WCAG /network/policy-diff UI, CSRF, RBAC, org tenancy, and
    formula-safe CSV / SHA-256 JSON exports
  - POST & GET /api/v1/network/policy-diff (including Idempotency-Key & stored cfg_versions)
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


# ---------------- Vendor fixtures (RFC 5737 test-net IPs only) ----------------

PANOS_XML_BASE = """\
<config version="11.1.0">
  <devices><entry name="localhost.localdomain">
    <vsys><entry name="vsys1">
      <rulebase><security><rules>
        <entry name="allow-web-https">
          <from><member>untrust</member></from>
          <to><member>dmz</member></to>
          <source><member>198.51.100.0/24</member></source>
          <destination><member>192.0.2.10/32</member></destination>
          <application><member>ssl</member></application>
          <service><member>service-https</member></service>
          <action>allow</action>
          <log-end>yes</log-end>
          <description>HTTPS to DMZ web tier</description>
        </entry>
        <entry name="legacy-dns">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>192.0.2.0/24</member></source>
          <destination><member>203.0.113.53/32</member></destination>
          <application><member>dns</member></application>
          <service><member>dns</member></service>
          <action>allow</action>
          <log-end>yes</log-end>
          <description>Outbound DNS</description>
        </entry>
      </rules></security></rulebase>
    </entry></vsys>
  </entry></devices>
</config>
"""

PANOS_XML_CAND_RISKY = """\
<config version="11.1.0">
  <devices><entry name="localhost.localdomain">
    <vsys><entry name="vsys1">
      <rulebase><security><rules>
        <entry name="allow-web-https">
          <from><member>untrust</member></from>
          <to><member>dmz</member></to>
          <source><member>any</member></source>
          <destination><member>192.0.2.10/32</member></destination>
          <application><member>ssl</member></application>
          <service><member>service-https</member></service>
          <action>allow</action>
          <log-end>yes</log-end>
          <description>Widened HTTPS to DMZ web tier</description>
        </entry>
        <entry name="=SUM(1,2)-temp-rdp">
          <from><member>untrust</member></from>
          <to><member>dmz</member></to>
          <source><member>any</member></source>
          <destination><member>192.0.2.20/32</member></destination>
          <application><member>ms-rdp</member></application>
          <service><member>ms-rdp</member></service>
          <action>allow</action>
          <log-end>no</log-end>
        </entry>
        <entry name="emergency-any-any">
          <from><member>any</member></from>
          <to><member>any</member></to>
          <source><member>any</member></source>
          <destination><member>any</member></destination>
          <application><member>any</member></application>
          <service><member>any</member></service>
          <action>allow</action>
          <log-end>no</log-end>
        </entry>
        <entry name="shadowed-deny-rdp">
          <from><member>untrust</member></from>
          <to><member>dmz</member></to>
          <source><member>198.51.100.5/32</member></source>
          <destination><member>192.0.2.20/32</member></destination>
          <application><member>ms-rdp</member></application>
          <service><member>ms-rdp</member></service>
          <action>deny</action>
          <log-end>yes</log-end>
          <description>Shadowed deny below any-any</description>
        </entry>
      </rules></security></rulebase>
    </entry></vsys>
  </entry></devices>
</config>
"""

FORTIGATE_BASE = """\
config firewall policy
    edit 1
        set name "Allow-SSH-Any"
        set srcintf "wan1"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "192.0.2.15/32"
        set action accept
        set service "SSH"
        set logtraffic disable
    next
    edit 2
        set name "Allow-HTTPS"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "192.0.2.0/24"
        set dstaddr "203.0.113.0/24"
        set action accept
        set service "HTTPS"
        set logtraffic all
        set comments "Outbound HTTPS"
    next
end
"""

FORTIGATE_CAND_CLEAN = """\
config firewall policy
    edit 2
        set name "Allow-HTTPS"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "192.0.2.0/24"
        set dstaddr "203.0.113.0/24"
        set action accept
        set service "HTTPS"
        set logtraffic all
        set comments "Outbound HTTPS"
    next
end
"""

JUNOS_BASE = """\
set security policies from-zone trust to-zone untrust policy allow-https match source-address 192.0.2.0/24
set security policies from-zone trust to-zone untrust policy allow-https match destination-address 203.0.113.0/24
set security policies from-zone trust to-zone untrust policy allow-https match application junos-https
set security policies from-zone trust to-zone untrust policy allow-https then permit
set security policies from-zone trust to-zone untrust policy allow-https then log session-close
set security policies from-zone trust to-zone untrust policy allow-https description "Outbound HTTPS"
"""

JUNOS_CAND_WARN = """\
set security policies from-zone trust to-zone untrust policy allow-https match source-address 192.0.2.0/24
set security policies from-zone trust to-zone untrust policy allow-https match destination-address 203.0.113.0/24
set security policies from-zone trust to-zone untrust policy allow-https match application junos-https
set security policies from-zone trust to-zone untrust policy allow-https then permit
set security policies from-zone trust to-zone untrust policy allow-https then log session-close
set security policies from-zone trust to-zone untrust policy allow-https description "Outbound HTTPS"
set security policies from-zone trust to-zone untrust policy allow-dns-nolog match source-address 192.0.2.0/24
set security policies from-zone trust to-zone untrust policy allow-dns-nolog match destination-address 203.0.113.53/32
set security policies from-zone trust to-zone untrust policy allow-dns-nolog match application junos-dns-udp
set security policies from-zone trust to-zone untrust policy allow-dns-nolog then permit
"""

PFSENSE_BASE = """\
<pfsense>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <protocol>tcp</protocol>
      <source><network>192.0.2.0/24</network></source>
      <destination><address>203.0.113.10</address><port>443</port></destination>
      <log/>
      <descr>LAN HTTPS out</descr>
    </rule>
  </filter>
</pfsense>
"""

PFSENSE_CAND_RISKY = """\
<pfsense>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <protocol>tcp</protocol>
      <source><network>192.0.2.0/24</network></source>
      <destination><address>203.0.113.10</address><port>443</port></destination>
      <log/>
      <descr>LAN HTTPS out</descr>
    </rule>
    <rule>
      <type>pass</type>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><any/></source>
      <destination><address>192.0.2.50</address><port>22</port></destination>
      <descr>Temp WAN SSH</descr>
    </rule>
  </filter>
</pfsense>
"""

FTD_BASE = json.dumps({
    "items": [
        {
            "name": "Permit-App-HTTPS",
            "action": "ALLOW",
            "enabled": True,
            "sourceZones": {"objects": [{"name": "inside"}]},
            "destinationZones": {"objects": [{"name": "outside"}]},
            "sourceNetworks": {"literals": [{"value": "192.0.2.0/24"}]},
            "destinationNetworks": {"literals": [{"value": "203.0.113.0/24"}]},
            "destinationPorts": {"literals": [{"protocol": "6", "port": "443"}]},
            "logEnd": True,
            "comment": "App HTTPS egress",
        }
    ]
})

FTD_CAND_RISKY = json.dumps({
    "items": [
        {
            "name": "Permit-App-HTTPS",
            "action": "ALLOW",
            "enabled": True,
            "sourceZones": {"objects": [{"name": "inside"}]},
            "destinationZones": {"objects": [{"name": "outside"}]},
            "sourceNetworks": {"literals": [{"value": "192.0.2.0/24"}]},
            "destinationNetworks": {"literals": [{"value": "203.0.113.0/24"}]},
            "destinationPorts": {"literals": [{"protocol": "6", "port": "443"}]},
            "logEnd": True,
            "comment": "App HTTPS egress",
        },
        {
            "name": "Expose-Telnet-WAN",
            "action": "ALLOW",
            "enabled": True,
            "sourceZones": {"objects": [{"name": "outside"}]},
            "destinationZones": {"objects": [{"name": "inside"}]},
            "sourceNetworks": {"literals": [{"value": "any"}]},
            "destinationNetworks": {"literals": [{"value": "192.0.2.99/32"}]},
            "destinationPorts": {"literals": [{"protocol": "6", "port": "23"}]},
            "logEnd": False,
        },
    ]
})


import atexit
import shutil


def _make_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "n08-test", db.now()),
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


@pytest.fixture(scope="module")
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-n08-pdiff-")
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

    org_a = 91
    org_b = 92
    now_iso = db.now()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'Org Alpha N08')", (org_a,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'Org Beta N08')", (org_b,))

        cur_a = c.execute(
            "INSERT INTO assets(org_id, name, type, vendor, ip, status) VALUES(?, 'pa-edge-a', 'Firewall', 'Palo Alto', '192.0.2.1', 'Active')",
            (org_a,),
        )
        asset_a = int(cur_a.lastrowid)
        for body in (PANOS_XML_BASE, PANOS_XML_CAND_RISKY):
            c.execute(
                "INSERT INTO cfg_versions(asset_id, ts, sha, size, body) VALUES(?, ?, ?, ?, ?)",
                (asset_a, now_iso, hashlib.sha256(body.encode()).hexdigest(), len(body), body),
            )

        cur_b = c.execute(
            "INSERT INTO assets(org_id, name, type, vendor, ip, status) VALUES(?, 'fgt-edge-b', 'Firewall', 'Fortinet', '198.51.100.1', 'Active')",
            (org_b,),
        )
        asset_b = int(cur_b.lastrowid)
        for body in (FORTIGATE_BASE, FORTIGATE_CAND_CLEAN):
            c.execute(
                "INSERT INTO cfg_versions(asset_id, ts, sha, size, body) VALUES(?, ?, ?, ?, ?)",
                (asset_b, now_iso, hashlib.sha256(body.encode()).hexdigest(), len(body), body),
            )

        pw = "TestPass!2026#N08"
        for uname, groups, oid in [
            ("n08_net_a", "Network", org_a),
            ("n08_aud_a", "Auditor", org_a),
            ("n08_net_b", "Network", org_b),
        ]:
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',0,0,0,1)",
                (uname, db.hashpw(pw), uname, f"{uname}@example.test", groups),
            )
            c.execute("DELETE FROM org_members WHERE username=?", (uname,))
            c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?, ?, 'member')", (oid, uname))

    tok_a = _make_token(client, db, "n08_a", org_a, "compliance:read compliance:write")
    tok_b = _make_token(client, db, "n08_b", org_b, "compliance:read compliance:write")
    tok_ro = _make_token(client, db, "n08_ro", org_a, "compliance:read")

    net_a = _login_client(main_mod.app, "n08_net_a", "TestPass!2026#N08")
    aud_a = _login_client(main_mod.app, "n08_aud_a", "TestPass!2026#N08")
    net_b = _login_client(main_mod.app, "n08_net_b", "TestPass!2026#N08")

    yield SimpleNamespace(
        client=client,
        org_a=org_a,
        org_b=org_b,
        asset_a=asset_a,
        asset_b=asset_b,
        net_a=net_a,
        net_b=net_b,
        aud_a=aud_a,
        tok_a=tok_a,
        tok_b=tok_b,
        tok_ro=tok_ro,
    )
    client.__exit__(None, None, None)


def _assert_strict_csp_and_wcag(html: str) -> None:
    assert "style=" not in html.lower(), "Inline style= attribute forbidden under strict CSP"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)[^>]*>", html, re.I), "Un-nonced inline <script> forbidden"
    main_m = re.search(r"<main\b[^>]*>(.*?)</main>", html, flags=re.S | re.I)
    assert main_m, "Missing <main> landmark"
    assert not re.search(r"\bon[a-z]+\s*=", main_m.group(1), re.I), "Inline event handlers forbidden in template"
    for th in re.findall(r"<th\b[^>]*>", main_m.group(1), re.I):
        assert 'scope="col"' in th.lower(), f"Missing scope='col' on {th}"


# ---------------- 1. Pure cross-vendor diff & simulation tests ----------------

def test_panos_risky_change_blocks_with_exposures_and_regressions(env):
    from app.p4 import policy_diff as PD

    res = PD.simulate_policy_diff(
        PANOS_XML_BASE,
        PANOS_XML_CAND_RISKY,
        vendor="panos",
        device_name="pa-edge-01",
        label="CHG-101",
    )
    sm = res["summary"]
    assert res["vendor"] == "panos"
    assert res["verdict"] == "block"
    assert sm["added_count"] == 3
    assert sm["removed_count"] == 1
    assert sm["modified_count"] == 1
    assert sm["risk_delta"] > 0

    # Modified rule captured src_addrs widening
    mod = res["rule_diff"]["modified"][0]
    assert mod["rule_name"] == "allow-web-https"
    assert any(ch["field"] == "src_addrs" for ch in mod["changes"])

    # Newly exposed ports include RDP (3389) and internet any->any
    exp_types = {(e["exposure_type"], e["port"]) for e in res["newly_exposed_ports"]}
    assert ("admin_port", 3389) in exp_types
    assert ("internet_any_any", 0) in exp_types

    # N-07 hygiene regressions include shadowed, overly_permissive, exposed_admin_port, missing_logging
    reg_types = {f["finding_type"] for f in res["hygiene_regressions"]}
    assert {"shadowed", "overly_permissive", "exposed_admin_port", "missing_logging"} <= reg_types


def test_fortigate_cleanup_passes_with_negative_risk_delta(env):
    from app.p4 import policy_diff as PD

    res = PD.simulate_policy_diff(
        FORTIGATE_BASE,
        FORTIGATE_CAND_CLEAN,
        vendor="",  # verify auto-detection
        device_name="fgt-edge-01",
    )
    sm = res["summary"]
    assert res["vendor"] == "fortigate"
    assert res["verdict"] == "pass"
    assert sm["removed_count"] == 1
    assert sm["new_exposures_count"] == 0
    assert sm["resolved_exposures_count"] >= 1
    assert sm["new_regressions_count"] == 0
    assert sm["resolved_regressions_count"] >= 1
    assert sm["risk_delta"] < 0


def test_junos_medium_regression_warns(env):
    from app.p4 import policy_diff as PD

    res = PD.simulate_policy_diff(
        JUNOS_BASE,
        JUNOS_CAND_WARN,
        vendor="junos",
        device_name="vsrx-01",
    )
    assert res["vendor"] == "junos"
    assert res["verdict"] == "warn"
    assert res["summary"]["added_count"] == 1
    assert res["summary"]["new_exposures_count"] == 0
    reg_types = {f["finding_type"] for f in res["hygiene_regressions"]}
    assert "missing_logging" in reg_types
    assert res["summary"]["risk_delta"] > 0


def test_pfsense_and_ftd_exposed_admin_ports_block(env):
    from app.p4 import policy_diff as PD

    pf = PD.simulate_policy_diff(PFSENSE_BASE, PFSENSE_CAND_RISKY, vendor="pfsense", device_name="pf-01")
    assert pf["verdict"] == "block"
    assert any(e["exposure_type"] == "admin_port" and e["port"] == 22 for e in pf["newly_exposed_ports"])

    ftd = PD.simulate_policy_diff(FTD_BASE, FTD_CAND_RISKY, vendor="ftd", device_name="ftd-01")
    assert ftd["verdict"] == "block"
    assert any(e["exposure_type"] == "admin_port" and e["port"] == 23 for e in ftd["newly_exposed_ports"])


# ---------------- 2. UI, strict CSP, WCAG, CSRF, RBAC, tenancy & exports ----------------

def test_ui_csp_rbac_tenancy_and_formula_safe_exports(env):
    # Network role -> 200 & strict CSP/WCAG
    r = env.net_a.get("/network/policy-diff")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    assert "pa-edge-a" in r.text
    assert "fgt-edge-b" not in r.text  # Org B asset must never leak

    # Extract CSRF token from form and POST a risky PAN-OS diff (with formula-prefixed rule name)
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r.text)
    assert m, "Missing CSRF hidden input"
    csrf = m.group(1)

    post_r = env.net_a.post(
        "/network/policy-diff",
        data={
            "csrf_token": csrf,
            "vendor": "panos",
            "device_name": "=CMD|' /C calc'!A0",
            "label": "CHG-N08-UI",
            "baseline_config": PANOS_XML_BASE,
            "candidate_config": PANOS_XML_CAND_RISKY,
        },
        follow_redirects=True,
    )
    assert post_r.status_code == 200
    _assert_strict_csp_and_wcag(post_r.text)
    assert "BLOCK" in post_r.text

    run_m = re.search(r"pd-[0-9a-f]{12}", post_r.text)
    assert run_m, "Expected persisted run_id in rendered report"
    run_id = run_m.group(0)

    # Auditor can read the page and export, but cannot POST a new run (403)
    assert env.aud_a.get("/network/policy-diff").status_code == 200
    aud_post = env.aud_a.post(
        "/network/policy-diff",
        data={"csrf_token": csrf, "baseline_config": PANOS_XML_BASE, "candidate_config": PANOS_XML_CAND_RISKY},
    )
    assert aud_post.status_code in (401, 403)

    # Formula-safe CSV export
    csv_r = env.net_a.get(f"/network/policy-diff/export.csv?run_id={run_id}")
    assert csv_r.status_code == 200
    rows = list(csv.reader(io.StringIO(csv_r.text)))
    assert len(rows) > 2
    for row in rows[1:]:
        for cell in row:
            if cell:
                assert not cell.startswith(("=", "+", "-", "@")), f"Formula injection cell not escaped: {cell!r}"

    # SHA-256 stamped JSON export
    js_r = env.net_a.get(f"/network/policy-diff/export.json?run_id={run_id}")
    assert js_r.status_code == 200
    js = js_r.json()
    assert len(js["report_sha256"]) == 64
    assert js["run"]["run_id"] == run_id

    # Cross-tenant isolation: Org B user cannot view or export Org A's run
    r_b = env.net_b.get(f"/network/policy-diff?run_id={run_id}")
    assert r_b.status_code == 200
    assert run_id not in r_b.text
    assert env.net_b.get(f"/network/policy-diff/export.json?run_id={run_id}").status_code == 404


# ---------------- 3. REST API v1 contract, Idempotency-Key & tenancy ----------------

def test_api_v1_policy_diff_post_get_idempotency_and_tenancy(env):
    hdr_a = {"Authorization": f"Bearer {env.tok_a}", "Idempotency-Key": "n08-idem-1"}
    hdr_b = {"Authorization": f"Bearer {env.tok_b}"}
    hdr_ro = {"Authorization": f"Bearer {env.tok_ro}", "Idempotency-Key": "n08-idem-ro"}

    # Read-only token denied on POST (needs compliance:write)
    ro_r = env.client.post(
        "/api/v1/network/policy-diff",
        headers=hdr_ro,
        json={"asset_id": env.asset_a},
    )
    assert ro_r.status_code == 403

    # POST using stored cfg_versions of Org A's asset
    r1 = env.client.post(
        "/api/v1/network/policy-diff",
        headers=hdr_a,
        json={"asset_id": env.asset_a, "label": "API-STORED-VERSIONS"},
    )
    assert r1.status_code == 201, r1.text
    d1 = r1.json()
    assert d1["verdict"] == "block"
    assert d1["asset_id"] == env.asset_a
    assert d1["org_id"] == env.org_a
    assert d1["idempotent_replay"] is False

    # Same Idempotency-Key replays exact same run_id with 200
    r2 = env.client.post(
        "/api/v1/network/policy-diff",
        headers=hdr_a,
        json={"asset_id": env.asset_a, "label": "API-STORED-VERSIONS"},
    )
    assert r2.status_code == 200
    assert r2.json()["run_id"] == d1["run_id"]
    assert r2.json()["idempotent_replay"] is True

    # Cross-tenant POST referencing Org A's asset with Org B token must fail
    r_cross_asset = env.client.post(
        "/api/v1/network/policy-diff",
        headers=hdr_b,
        json={"asset_id": env.asset_a},
    )
    assert r_cross_asset.status_code == 422

    # Cross-tenant org_id query param denied (403)
    assert env.client.get(f"/api/v1/network/policy-diff?org_id={env.org_a}", headers=hdr_b).status_code == 403

    # GET list for Org A returns the run + summary rollup
    g_a = env.client.get("/api/v1/network/policy-diff?verdict=block", headers=hdr_a)
    assert g_a.status_code == 200
    body_a = g_a.json()
    assert "items" in body_a and "summary" in body_a
    assert any(it["run_id"] == d1["run_id"] for it in body_a["items"])
    assert all(it["org_id"] == env.org_a for it in body_a["items"])

    # GET list for Org B never sees Org A's runs
    g_b = env.client.get("/api/v1/network/policy-diff", headers=hdr_b)
    assert g_b.status_code == 200
    assert all(it["org_id"] == env.org_b for it in g_b.json()["items"])
    assert all(it["run_id"] != d1["run_id"] for it in g_b.json()["items"])


def test_panos_named_custom_service_does_not_crash_diff():
    """Live PA-440 regression: named custom/app services emit 2-tuple ('?', name) ranges."""
    from app.p4 import policy_diff as PD

    xml_cfg = """<config version="11.1.0"><devices><entry name="localhost.localdomain">
      <vsys><entry name="vsys1"><rulebase><security><rules>
        <entry name="GP-to-Webex">
          <from><member>untrust</member></from>
          <to><member>trust</member></to>
          <source><member>any</member></source>
          <destination><member>198.51.100.10/32</member></destination>
          <service><member>webex</member><member>webex-connect</member></service>
          <action>allow</action>
        </entry>
      </rules></security></rulebase></entry></vsys>
    </entry></devices></config>"""
    res = PD.simulate_policy_diff(xml_cfg, xml_cfg, vendor="panos", device_name="lab-panos")
    assert res["verdict"] == "pass"
    assert res["summary"]["baseline_rule_count"] == 1
    assert res["summary"]["risk_delta"] == 0
