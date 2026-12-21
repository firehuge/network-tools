"""Tests for N-10: Network Segmentation & Zero-Trust Matrix (NIST SC-7)."""
from __future__ import annotations

import hashlib
import json
import re
import secrets

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def n10_app(tmp_path, monkeypatch):
    monkeypatch.setenv("ITAPP_DB", str(tmp_path / "n10.db"))
    monkeypatch.setenv("ITAPP_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("ITAPP_MASTER_KEY", secrets.token_hex(32))
    monkeypatch.setenv("MMIT_TESTING", "1")
    from app import db as db_mod
    from app import main as main_mod
    from app.p4 import segmentation_matrix as sm
    db_mod.init()
    db_mod.init2()
    sm.migrate()
    return main_mod.app, db_mod, sm


# ------------------------------------------------------------------ 1. Cross-vendor rulebase engine

def test_five_vendor_segmentation_violations_and_restrict(n10_app):
    _, _, sm = n10_app
    from app.p4 import rule_hygiene as RHYG

    policies = [
        {"id": 1, "src_zone": "untrust", "dst_zone": "mgmt", "action": "forbid", "allowed_ports": "", "severity": "critical"},
        {"id": 2, "src_zone": "dmz", "dst_zone": "internal", "action": "restrict", "allowed_ports": "443", "severity": "high"},
        {"id": 3, "src_zone": "guest", "dst_zone": "prod", "action": "forbid", "allowed_ports": "", "severity": "critical"},
        {"id": 4, "src_zone": "corp", "dst_zone": "dmz", "action": "allow", "allowed_ports": "", "severity": "low"},
    ]

    # 1. PAN-OS XML: offending untrust->mgmt allow + allowed dmz->internal 443 + offending dmz->internal ssh
    panos_xml = """
    <config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
      <rulebase><security><rules>
        <entry name="bad-untrust-mgmt">
          <from><member>untrust</member></from><to><member>mgmt</member></to>
          <source><member>any</member></source><destination><member>192.0.2.5</member></destination>
          <service><member>service-https</member></service><action>allow</action>
        </entry>
        <entry name="ok-dmz-internal-443">
          <from><member>dmz</member></from><to><member>internal</member></to>
          <source><member>198.51.100.10</member></source><destination><member>203.0.113.10</member></destination>
          <service><member>tcp/443</member></service><action>allow</action>
        </entry>
        <entry name="bad-dmz-internal-ssh">
          <from><member>dmz</member></from><to><member>internal</member></to>
          <source><member>198.51.100.10</member></source><destination><member>203.0.113.10</member></destination>
          <service><member>tcp/22</member></service><action>allow</action>
        </entry>
        <entry name="disabled-violation">
          <from><member>guest</member></from><to><member>prod</member></to>
          <source><member>any</member></source><destination><member>any</member></destination>
          <service><member>any</member></service><action>allow</action><disabled>yes</disabled>
        </entry>
      </rules></security></rulebase>
    </entry></vsys></entry></devices></config>
    """
    _, p_rules = RHYG.parse_vendor_config(panos_xml, "panos")
    p_viols = sm.evaluate_rules_against_policies(p_rules, policies, org_id=1, device_name="pa-edge-01", vendor="panos")
    p_ids = {v["rule_id"] for v in p_viols}
    assert "bad-untrust-mgmt" in p_ids
    assert "bad-dmz-internal-ssh" in p_ids
    assert "ok-dmz-internal-443" not in p_ids
    assert "disabled-violation" not in p_ids

    # 2. FortiGate CLI: guest -> prod violation
    fgt_cfg = """
    config firewall policy
        edit 101
            set name "guest-to-prod-leak"
            set srcintf "guest"
            set dstintf "prod"
            set srcaddr "all"
            set dstaddr "all"
            set action accept
            set service "ALL"
        next
        edit 102
            set name "corp-to-dmz-ok"
            set srcintf "corp"
            set dstintf "dmz"
            set srcaddr "all"
            set dstaddr "all"
            set action accept
            set service "HTTPS"
        next
    end
    """
    _, f_rules = RHYG.parse_vendor_config(fgt_cfg, "fortigate")
    f_viols = sm.evaluate_rules_against_policies(f_rules, policies, org_id=1, device_name="fgt-01", vendor="fortigate")
    assert len(f_viols) == 1
    assert "guest-to-prod-leak" in f_viols[0]["rule_id"]
    assert f_viols[0]["policy_pair"] == "guest -> prod"

    # 3. Juniper Junos set format: untrust -> mgmt violation
    junos_cfg = """
    set security policies from-zone untrust to-zone mgmt policy permit-mgmt-ssh match source-address any
    set security policies from-zone untrust to-zone mgmt policy permit-mgmt-ssh match destination-address any
    set security policies from-zone untrust to-zone mgmt policy permit-mgmt-ssh match application junos-ssh
    set security policies from-zone untrust to-zone mgmt policy permit-mgmt-ssh then permit
    """
    _, j_rules = RHYG.parse_vendor_config(junos_cfg, "junos")
    j_viols = sm.evaluate_rules_against_policies(j_rules, policies, org_id=1, device_name="srx-01", vendor="junos")
    assert len(j_viols) == 1
    assert "permit-mgmt-ssh" in j_viols[0]["rule_id"]

    # 4. pfSense XML: guest -> any violation (wildcard destination hits guest -> prod)
    pf_xml = """
    <pfsense><filter>
      <rule>
        <type>pass</type><interface>guest</interface><descr>guest-wide-open</descr>
        <source><any/></source><destination><any/></destination>
      </rule>
    </filter></pfsense>
    """
    _, pf_rules = RHYG.parse_vendor_config(pf_xml, "pfsense")
    pf_viols = sm.evaluate_rules_against_policies(pf_rules, policies, org_id=1, device_name="pfsense-01", vendor="pfsense")
    assert any(v["policy_pair"] == "guest -> prod" for v in pf_viols)

    # 5. Cisco FTD JSON: untrust -> mgmt violation
    ftd_json = json.dumps({
        "items": [
            {
                "name": "ftd-bad-mgmt",
                "action": "ALLOW",
                "enabled": True,
                "sourceZones": {"objects": [{"name": "untrust"}]},
                "destinationZones": {"objects": [{"name": "mgmt"}]},
                "sourceNetworks": {"objects": [{"name": "any"}]},
                "destinationNetworks": {"objects": [{"name": "any"}]},
            }
        ]
    })
    _, ftd_rules = RHYG.parse_vendor_config(ftd_json, "ftd")
    ftd_viols = sm.evaluate_rules_against_policies(ftd_rules, policies, org_id=1, device_name="ftd-01", vendor="ftd")
    assert len(ftd_viols) == 1
    assert ftd_viols[0]["rule_id"] == "ftd-bad-mgmt"


# ------------------------------------------------------------------ 2. UI, CSP, SC-7 evidence, exports & API tenancy

def _login(client: TestClient, username: str, password: str) -> None:
    client.cookies.clear()
    g = client.get("/login")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text)
    tok = m.group(1) if m else ""
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303)


def _make_token(client: TestClient, db_mod, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{secrets.token_hex(4)}"
    sec = f"sec_{secrets.token_hex(12)}"
    with db_mod.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db_mod.hashpw(sec), scopes, "n10-test", db_mod.now()),
        )
    r = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_ui_csp_sc7_evidence_exports_and_api_tenancy(n10_app):
    app, db_mod, sm = n10_app
    from app import main as main_mod

    panos_org1 = """
    <config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
      <rulebase><security><rules>
        <entry name="=SUM(1,1)-leak">
          <from><member>untrust</member></from><to><member>mgmt</member></to>
          <source><member>any</member></source><destination><member>192.0.2.9</member></destination>
          <service><member>any</member></service><action>allow</action>
        </entry>
      </rules></security></rulebase>
    </entry></vsys></entry></devices></config>
    """
    with db_mod.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (1, 'Org One')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (2, 'Org Two')")
        for uname, grp, is_aud in (("net1", "Network", 0), ("aud1", "Auditor", 1), ("hd1", "Help Desk", 0)):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES (?, ?, ?, ?, ?, 'local', 0, 0, ?, 1)",
                (uname, main_mod.hashpw("Pass1234!"), uname, f"{uname}@example.org", grp, is_aud),
            )
            c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES (1, ?, 'member')", (uname,))

        cur1 = c.execute(
            "INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (1, 'pa-org1', 'Firewall', 'Palo Alto', '192.0.2.1')"
        )
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (cur1.lastrowid, panos_org1))

        cur2 = c.execute(
            "INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (2, 'pa-org2-secret', 'Firewall', 'Palo Alto', '192.0.2.2')"
        )
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (cur2.lastrowid, panos_org1))

    sm.upsert_policy(2, src_zone="untrust", dst_zone="mgmt", action="forbid", severity="critical")

    client = TestClient(app)

    # RBAC: Help Desk blocked
    _login(client, "hd1", "Pass1234!")
    assert client.get("/network/segmentation-matrix").status_code == 403

    # Network user loads UI and seeds starter policies
    _login(client, "net1", "Pass1234!")
    r0 = client.get("/network/segmentation-matrix")
    assert r0.status_code == 200
    assert 'style="' not in r0.text
    assert not re.search(r"<script(?![^>]*(?:\bsrc=|\bnonce=))[^>]*>", r0.text, re.I)
    assert not re.search(r"\son[a-z]+\s*=", r0.text, re.I)

    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', r0.text).group(1)
    r_seed = client.post("/network/segmentation-matrix/seed", data={"csrf_token": csrf}, follow_redirects=False)
    assert r_seed.status_code == 303

    # Reload UI: violation visible, Org 2 device NOT leaked
    r1 = client.get("/network/segmentation-matrix")
    assert "=SUM(1,1)-leak" in r1.text
    assert "pa-org1" in r1.text
    assert "pa-org2-secret" not in r1.text

    # Emit SC-7 evidence into evidence_vault_artifacts
    r_ev = client.post("/network/segmentation-matrix/emit-evidence", data={"csrf_token": csrf}, follow_redirects=False)
    assert r_ev.status_code == 303
    with db_mod.conn() as c:
        art = c.execute("SELECT id, sha256 FROM evidence_vault_artifacts WHERE org_id=1 ORDER BY id DESC LIMIT 1").fetchone()
        assert art is not None and len(art["sha256"]) == 64

    # Auditor read-only check
    _login(client, "aud1", "Pass1234!")
    assert client.get("/network/segmentation-matrix").status_code == 200
    assert client.post("/network/segmentation-matrix/seed", data={"csrf_token": csrf}).status_code == 403

    # Formula-safe CSV & SHA-256 JSON exports
    _login(client, "net1", "Pass1234!")
    r_csv = client.get("/network/segmentation-matrix/export.csv")
    assert r_csv.status_code == 200
    assert "'=SUM(1,1)-leak" in r_csv.text
    assert "pa-org2-secret" not in r_csv.text

    r_json = client.get("/network/segmentation-matrix/export.json")
    assert r_json.status_code == 200
    jdata = r_json.json()
    digest = jdata.pop("report_sha256")
    expected = hashlib.sha256(json.dumps(jdata, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert digest == expected
    assert jdata["summary"]["verdict"] == "fail"
    assert jdata["summary"]["violations_count"] == 1

    # REST API v1: GET + POST (policy & audit with Idempotency-Key) + cross-tenant 403
    tok_rw = _make_token(client, db_mod, "n10_rw", 1, "compliance:read compliance:write")
    r_get = client.get("/api/v1/network/segmentation-matrix", headers={"Authorization": f"Bearer {tok_rw}"})
    assert r_get.status_code == 200
    gdata = r_get.json()
    assert gdata["summary"]["violations_count"] == 1
    assert all(v["org_id"] == 1 for v in gdata["items"])

    # Cross-tenant denied
    assert client.get("/api/v1/network/segmentation-matrix?org_id=2", headers={"Authorization": f"Bearer {tok_rw}"}).status_code == 403

    # POST policy
    r_pol = client.post(
        "/api/v1/network/segmentation-matrix",
        headers={"Authorization": f"Bearer {tok_rw}"},
        json={"mode": "policy", "src_zone": "iot", "dst_zone": "corp", "action": "forbid", "severity": "high"},
    )
    assert r_pol.status_code == 201
    assert r_pol.json()["policy"]["src_zone"] == "iot"

    # POST audit with Idempotency-Key replay
    idem = f"n10-idem-{secrets.token_hex(4)}"
    r_a1 = client.post(
        "/api/v1/network/segmentation-matrix",
        headers={"Authorization": f"Bearer {tok_rw}", "Idempotency-Key": idem},
        json={"mode": "audit", "emit_evidence": True},
    )
    assert r_a1.status_code == 201
    assert r_a1.json()["evidence_artifact_id"] is not None

    r_a2 = client.post(
        "/api/v1/network/segmentation-matrix",
        headers={"Authorization": f"Bearer {tok_rw}", "Idempotency-Key": idem},
        json={"mode": "audit", "emit_evidence": True},
    )
    assert r_a2.status_code in (200, 201)
    assert r_a2.json()["audit_id"] == r_a1.json()["audit_id"]
