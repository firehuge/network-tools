"""B-95 End-to-End Application Path Tracing & SPOF Change Impact tests.

Covers:
1. Synthetic end-to-end fixture: DNS -> PAN-OS DNAT+Allow (HA pair) -> F5 VIP 2-member pool -> Linux agent_listeners.
2. Single-firewall / single-member pool SPOF detection, B-34 service_dependencies linking, and Change Request
   SPOF ("High Outage Risk (Single-Threaded Hop)") vs HA ("Reduced Redundancy (HA Available)") banners.
3. Denied firewall rule halting cleanly at the firewall hop with matched rule name.
4. Formula-safe CSV export and offline SVG diagram export (zero inline style=, zero external URLs).
5. Cross-tenant isolation across UI, exports, and /api/v1/pathtrace/* endpoints.
6. Graceful operation when B-91/B-92 tables are absent, plus B-91 host_fw_rules deny behavior when present.
7. CSP / static security hygiene (zero inline style=, zero <script>, zero # nosec, plain-English UI copy).
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import sys
import tempfile
import time

D = tempfile.mkdtemp()
os.environ["ITOPS_DB"] = os.path.join(D, "b95.db")
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402
import app.main as M  # noqa: E402
from app import db as _db  # noqa: E402
from app.db import ex, hashpw, now, q  # noqa: E402
from app.p4 import init13 as _init13  # noqa: E402
_db.init()
_init13()
from app.p4 import apiq, pathtrace as PT, servicedep as SD, tenancy as ten  # noqa: E402


def _make_org(name: str) -> int:
    return int(ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (name, None, now())))


def _make_user(username: str, org_id: int, groups: str = "Network,ISSO", role: str = "user"):
    pw = hashpw("B95-Test-Pass-2026!")
    ex(
        "INSERT OR REPLACE INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
        (username, pw, username, f"{username}@example.com", groups),
    )
    ex(
        "INSERT OR REPLACE INTO org_members(org_id,username,role) VALUES(?,?,?)",
        (org_id, username, "admin"),
    )


def _make_token(org_id: int, client_id: str, scopes: str) -> str:
    ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, client_id, client_id, hashpw("client-secret-test"), scopes, "firehuge", now()),
    )
    tok = apiq.PAT_PREFIX + f"{client_id}-token-test"
    ex(
        """INSERT INTO api_tokens
           (token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked)
           VALUES(?,?,?,?,?,?,?,?,?,0,0)""",
        (apiq._hash(tok), client_id, org_id, scopes, time.time() + 3600, "pat", client_id, "firehuge", now()),
    )
    return tok


def _login(client: TestClient, username: str):
    r0 = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r0.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r0.text)
    csrf = m.group(1) if m else ""
    r = client.post(
        "/login",
        data={"username": username, "password": "B95-Test-Pass-2026!", "csrf_token": csrf},
        headers={"x-csrf-token": csrf},
        follow_redirects=False,
    )
    assert r.status_code in (302, 303), f"login failed for {username}: {r.status_code}"


def _create_b92_b91_tables():
    ex(
        """CREATE TABLE IF NOT EXISTS agent_listeners(
           id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER,
           proto TEXT, bind_addr TEXT, port INTEGER, pid INTEGER,
           process_name TEXT, unit_name TEXT, state TEXT DEFAULT 'LISTEN', collected_ts TEXT)"""
    )
    ex(
        """CREATE TABLE IF NOT EXISTS agent_nics(
           id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER,
           iface TEXT, ip TEXT, mac TEXT, collected_ts TEXT)"""
    )
    ex(
        """CREATE TABLE IF NOT EXISTS host_fw_rules(
           id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER,
           name TEXT, direction TEXT, proto TEXT, port TEXT, remote_cidr TEXT, action TEXT)"""
    )
    ex(
        """CREATE TABLE IF NOT EXISTS host_fw_hosts(
           id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER, mode TEXT)"""
    )


def _drop_b92_b91_tables():
    for tbl in ("agent_listeners", "agent_nics", "host_fw_rules", "host_fw_hosts"):
        ex(f"DROP TABLE IF EXISTS {tbl}")


def test_graceful_without_b91_b92_tables():
    """Solver runs cleanly when optional B-91/B-92 tables are absent."""
    _drop_b92_b91_tables()
    org_id = _make_org("Graceful Org")
    fw_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("fw-graceful-01", "Firewall", "Palo Alto", "192.0.2.1", "DC1", "High", "ha:active-standby", org_id),
    )
    srv_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("app-graceful-01", "Server", "Linux", "198.51.100.50", "DC1", "Medium", "ha:active-active", org_id),
    )
    ex(
        "INSERT INTO fw_analyses(asset_id,ts,fmt,source,nrules,rules,findings,who) VALUES(?,?,?,?,?,?,?,?)",
        (
            fw_id, now(), "pan-xml", "upload", 1,
            json.dumps([{"name": "allow-https", "src": ["203.0.113.0/24"], "dst": ["198.51.100.50/32"], "svc": ["tcp/443"], "action": "allow", "enabled": True}]),
            "[]", "firehuge",
        ),
    )
    ex("INSERT INTO asset_ports(asset_id,proto,port,service) VALUES(?,?,?,?)", (srv_id, "tcp", 443, "https"))

    res = PT.run_trace(
        source_cidr="203.0.113.10/32",
        dest_ip="198.51.100.50",
        dest_port=443,
        protocol="tcp",
        org_id=org_id,
        save=False,
        actor="firehuge",
    )
    assert res["status"] == "allow"
    assert res["spof_count"] == 0
    assert res["has_ha"] is True
    stages = [h["stage"] for h in res["hops"]]
    assert stages == ["firewall", "host_network", "listener"]


def test_end_to_end_ha_path_with_panos_f5_and_agent_listeners():
    """DNS -> PAN-OS DNAT+Allow (HA pair) -> F5 VIP 2-member pool -> Linux agent_listeners."""
    _create_b92_b91_tables()
    org_id = _make_org("Alpha HA Org")

    fw_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("pan-edge-ha", "Firewall", "Palo Alto", "192.0.2.2", "DC1", "Critical", "ha:active-standby", org_id),
    )
    lb_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("f5-ltm-ha", "Load Balancer", "F5", "192.0.2.3", "DC1", "Critical", "ha:active-standby", org_id),
    )
    web1_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("web-node-01", "Server", "Linux", "198.51.100.21", "DC1", "High", "", org_id),
    )
    web2_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("web-node-02", "Server", "Linux", "198.51.100.22", "DC1", "High", "", org_id),
    )

    ex(
        "INSERT INTO pathtrace_dns_records(org_id,fqdn,record_type,value,provider,created_at) VALUES(?,?,?,?,?,?)",
        (org_id, "portal.example.org", "A", "203.0.113.100", "cloudflare", now()),
    )
    ex(
        """INSERT INTO pathtrace_nat_rules
           (org_id,asset_id,rule_name,orig_dst,orig_port,trans_dst,trans_port,protocol,enabled)
           VALUES(?,?,?,?,?,?,?,?,1)""",
        (org_id, fw_id, "dnat-portal-vip", "203.0.113.100/32", "tcp/443", "198.51.100.10", "443", "tcp"),
    )
    ex(
        "INSERT INTO fw_analyses(asset_id,ts,fmt,source,nrules,rules,findings,who) VALUES(?,?,?,?,?,?,?,?)",
        (
            fw_id, now(), "pan-xml", "api", 2,
            json.dumps([
                {"name": "allow-portal-https", "src": ["192.0.2.0/24"], "dst": ["203.0.113.100/32"], "svc": ["tcp/443"], "action": "allow", "enabled": True},
                {"name": "deny-all", "src": ["any"], "dst": ["any"], "svc": ["any"], "action": "deny", "enabled": True},
            ]),
            "[]", "firehuge",
        ),
    )
    ex(
        """INSERT INTO pathtrace_lb_vips
           (org_id,asset_id,vip_name,vip_ip,vip_port,protocol,pool_name,members_json,enabled)
           VALUES(?,?,?,?,?,?,?,?,1)""",
        (
            org_id, lb_id, "vip-portal-443", "198.51.100.10", 443, "tcp", "pool-portal-web",
            json.dumps([
                {"ip": "198.51.100.21", "port": 8443, "status": "up", "asset_id": web1_id},
                {"ip": "198.51.100.22", "port": 8443, "status": "up", "asset_id": web2_id},
            ]),
        ),
    )
    ex(
        """INSERT INTO agent_listeners
           (org_id,asset_id,proto,bind_addr,port,pid,process_name,unit_name,state,collected_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (org_id, web1_id, "tcp", "0.0.0.0", 8443, 4120, "nginx", "nginx.service", "LISTEN", now()),
    )

    res = PT.run_trace(
        source_cidr="192.0.2.55/32",
        dest_fqdn="portal.example.org",
        dest_port=443,
        protocol="tcp",
        name="Portal HTTPS HA Flow",
        org_id=org_id,
        save=True,
        actor="firehuge",
    )
    assert res["status"] == "allow"
    assert res["has_ha"] is True
    assert res["spof_count"] == 0
    stages = [h["stage"] for h in res["hops"]]
    assert stages == ["dns", "firewall", "load_balancer", "host_network", "listener"]
    assert res["hops"][1]["redundancy"] == "ha_active_standby"
    assert "dnat-portal-vip" in res["hops"][1]["matched_rule"]
    assert res["hops"][2]["redundancy"] == "pool_multi"
    assert res["hops"][4]["verdict"] == "listening"
    assert "nginx" in res["hops"][4]["matched_rule"]

    # Link to service map and verify HA change banner ("Reduced Redundancy (HA Available)")
    link_res = PT.link_trace_to_service_map(res["id"], org_id=org_id, actor="firehuge")
    assert link_res["created_edges"] >= 2

    cid = ex(
        "INSERT INTO changes(title,status,risk,org_id,created) VALUES(?,?,?,?,?)",
        ("Upgrade HA Firewall Firmware", "Draft", "Medium", org_id, "firehuge"),
    )
    ex("INSERT INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (cid, "asset", fw_id))
    blast = SD.change_blast_radius(cid, org_id=org_id)
    assert blast["spof_level"] == "ha"
    assert blast["spof_banner"] == "Reduced Redundancy (HA Available)"


def test_spof_detection_and_change_request_warning_banner():
    """Single firewall + single pool member triggers spof_count >= 1 and CR High Outage Risk banner."""
    _create_b92_b91_tables()
    org_id = _make_org("Beta SPOF Org")
    _make_user("beta_net", org_id, groups="Network,ISSO")

    fw_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("single-fw-01", "Firewall", "Fortinet", "192.0.2.11", "DC2", "High", "", org_id),
    )
    lb_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("f5-single-pool", "Load Balancer", "F5", "192.0.2.12", "DC2", "High", "", org_id),
    )
    app_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("solo-app-01", "Server", "Linux", "198.51.100.77", "DC2", "High", "", org_id),
    )

    ex(
        "INSERT INTO fw_analyses(asset_id,ts,fmt,source,nrules,rules,findings,who) VALUES(?,?,?,?,?,?,?,?)",
        (
            fw_id, now(), "fortigate", "upload", 1,
            json.dumps([{"name": "allow-api", "src": ["any"], "dst": ["203.0.113.77/32"], "svc": ["tcp/443"], "action": "allow", "enabled": True}]),
            "[]", "firehuge",
        ),
    )
    ex(
        """INSERT INTO pathtrace_lb_vips
           (org_id,asset_id,vip_name,vip_ip,vip_port,protocol,pool_name,members_json,enabled)
           VALUES(?,?,?,?,?,?,?,?,1)""",
        (
            org_id, lb_id, "vip-api-443", "203.0.113.77", 443, "tcp", "pool-solo",
            json.dumps([
                {"ip": "198.51.100.77", "port": 443, "status": "up", "asset_id": app_id},
                {"ip": "198.51.100.78", "port": 443, "status": "down"},
            ]),
        ),
    )
    ex(
        """INSERT INTO agent_listeners
           (org_id,asset_id,proto,bind_addr,port,pid,process_name,unit_name,state,collected_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (org_id, app_id, "tcp", "0.0.0.0", 443, 901, "uvicorn", "api.service", "LISTEN", now()),
    )

    res = PT.run_trace(
        source_cidr="192.0.2.99/32",
        dest_ip="203.0.113.77",
        dest_port=443,
        protocol="tcp",
        name="=FORMULA_INJECTION_TEST",
        org_id=org_id,
        save=True,
        actor="beta_net",
    )
    assert res["status"] == "allow"
    assert res["spof_count"] >= 2  # single-fw-01 (spof) + pool_single + solo-app-01 (spof)

    PT.link_trace_to_service_map(res["id"], org_id=org_id, actor="beta_net")

    cid = ex(
        "INSERT INTO changes(title,status,risk,org_id,created) VALUES(?,?,?,?,?)",
        ("Reboot Single Firewall", "Draft", "High", org_id, "beta_net"),
    )
    ex("INSERT INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (cid, "asset", fw_id))

    blast = SD.change_blast_radius(cid, org_id=org_id)
    assert blast["spof_level"] == "high"
    assert blast["spof_banner"] == "High Outage Risk (Single-Threaded Hop)"

    # Verify change.html renders the SPOF banner & exports work
    client = TestClient(M.app)
    _login(client, "beta_net")

    r_chg = client.get(f"/changes/{cid}")
    assert r_chg.status_code == 200
    assert "High Outage Risk (Single-Threaded Hop)" in r_chg.text

    # CSV export is formula-safe
    r_csv = client.get(f"/pathtrace/{res['id']}/export.csv")
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers["content-type"]
    assert "Hop,Stage,Device" in r_csv.text

    # SVG export is valid offline SVG with zero inline style=
    r_svg = client.get(f"/pathtrace/{res['id']}/diagram.svg")
    assert r_svg.status_code == 200
    assert "image/svg+xml" in r_svg.headers["content-type"]
    assert "<svg " in r_svg.text and "</svg>" in r_svg.text
    assert "style=" not in r_svg.text
    assert "https://" not in r_svg.text and "href=\"http" not in r_svg.text and "<script" not in r_svg.text.lower()

    # Formula-safe CSV check directly
    fake_trace = {"status": "allow", "hops": [{"hop_order": 1, "stage": "dns", "stage_label": "DNS", "device_name": "=CMD()", "input_tuple": "+1+1", "translated_tuple": "", "verdict": "forward", "matched_rule": "@sum(A1)", "redundancy": "spof", "redundancy_label": "SPOF"}]}
    csv_out = PT.build_trace_csv(fake_trace)
    assert "'=CMD()" in csv_out
    assert "'+1+1" in csv_out
    assert "'@sum(A1)" in csv_out


def test_denied_firewall_rule_and_host_firewall_deny():
    """Denied perimeter firewall rule halts cleanly at firewall hop; B-91 host_fw_rules deny halts at host_firewall."""
    _create_b92_b91_tables()
    org_id = _make_org("Deny Test Org")
    fw_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("junos-edge-01", "Firewall", "Juniper", "192.0.2.31", "DC3", "High", "ha:active-standby", org_id),
    )
    ex(
        "INSERT INTO fw_analyses(asset_id,ts,fmt,source,nrules,rules,findings,who) VALUES(?,?,?,?,?,?,?,?)",
        (
            fw_id, now(), "junos", "upload", 2,
            json.dumps([
                {"name": "block-rdp-from-dmz", "src": ["203.0.113.0/24"], "dst": ["198.51.100.90/32"], "svc": ["tcp/3389"], "action": "deny", "enabled": True},
                {"name": "allow-https", "src": ["203.0.113.0/24"], "dst": ["198.51.100.90/32"], "svc": ["tcp/443"], "action": "allow", "enabled": True},
            ]),
            "[]", "firehuge",
        ),
    )
    res_deny = PT.run_trace(
        source_cidr="203.0.113.5/32",
        dest_ip="198.51.100.90",
        dest_port=3389,
        protocol="tcp",
        org_id=org_id,
        save=False,
        actor="firehuge",
    )
    assert res_deny["status"] == "deny"
    assert len(res_deny["hops"]) == 1
    assert res_deny["hops"][0]["stage"] == "firewall"
    assert res_deny["hops"][0]["verdict"] == "deny"
    assert res_deny["hops"][0]["matched_rule"] == "block-rdp-from-dmz"

    # Now test B-91 host_fw_rules deny on TCP/443
    srv_id = ex(
        "INSERT INTO assets(name,type,vendor,ip,site,criticality,tags,org_id,demo) VALUES(?,?,?,?,?,?,?,?,0)",
        ("hostfw-srv-01", "Server", "Linux", "198.51.100.90", "DC3", "Medium", "", org_id),
    )
    ex(
        "INSERT INTO host_fw_rules(org_id,asset_id,name,direction,proto,port,remote_cidr,action) VALUES(?,?,?,?,?,?,?,?)",
        (org_id, srv_id, "drop-dmz-443", "inbound", "tcp", "443", "203.0.113.0/24", "deny"),
    )
    res_hfw = PT.run_trace(
        source_cidr="203.0.113.5/32",
        dest_ip="198.51.100.90",
        dest_port=443,
        protocol="tcp",
        org_id=org_id,
        save=False,
        actor="firehuge",
    )
    assert res_hfw["status"] == "deny"
    assert res_hfw["hops"][-1]["stage"] == "host_firewall"
    assert res_hfw["hops"][-1]["matched_rule"] == "drop-dmz-443"


def test_cross_tenant_isolation_ui_and_api_v1():
    """Org B cannot read, export, link, or simulate against Org A traces."""
    org_a = _make_org("Tenant A Path")
    org_b = _make_org("Tenant B Path")
    _make_user("user_a_pt", org_a, groups="Network,ISSO")
    _make_user("user_b_pt", org_b, groups="Network,ISSO")

    tok_a = _make_token(org_a, "pt_client_a", "assets:read assets:write")
    tok_b = _make_token(org_b, "pt_client_b", "assets:read assets:write")

    tr_a = PT.run_trace(
        source_cidr="192.0.2.10/32",
        dest_ip="203.0.113.10",
        dest_port=443,
        protocol="tcp",
        name="Tenant A Secret Flow",
        org_id=org_a,
        save=True,
        actor="user_a_pt",
    )
    tid = tr_a["id"]

    client = TestClient(M.app)
    # API v1: Org A can list, get, run, link
    r_list_a = client.get("/api/v1/pathtrace", headers={"Authorization": f"Bearer {tok_a}"})
    assert r_list_a.status_code == 200
    assert any(item["id"] == tid for item in r_list_a.json()["items"])

    r_get_a = client.get(f"/api/v1/pathtrace/{tid}", headers={"Authorization": f"Bearer {tok_a}"})
    assert r_get_a.status_code == 200
    assert r_get_a.json()["id"] == tid

    r_run_a = client.post(
        "/api/v1/pathtrace/run",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"source_cidr": "192.0.2.10/32", "dest_ip": "203.0.113.10", "dest_port": 443, "protocol": "tcp", "save": False},
    )
    assert r_run_a.status_code == 200
    assert r_run_a.json()["id"] is None

    r_link_a = client.post(f"/api/v1/pathtrace/{tid}/link-service", headers={"Authorization": f"Bearer {tok_a}"})
    assert r_link_a.status_code == 200

    # API v1: Org B is blocked from Org A's trace and org_id
    r_list_b = client.get("/api/v1/pathtrace", headers={"Authorization": f"Bearer {tok_b}"})
    assert r_list_b.status_code == 200
    assert all(item["id"] != tid for item in r_list_b.json()["items"])

    assert client.get(f"/api/v1/pathtrace/{tid}", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 404
    assert client.post(f"/api/v1/pathtrace/{tid}/link-service", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 404
    assert client.post(
        "/api/v1/pathtrace/run",
        headers={"Authorization": f"Bearer {tok_b}"},
        json={"source_cidr": "192.0.2.10/32", "dest_ip": "203.0.113.10", "dest_port": 443, "protocol": "tcp", "org_id": org_a},
    ).status_code == 403

    # UI exports: Org B gets 404 on Org A's CSV and SVG
    _login(client, "user_b_pt")
    assert client.get(f"/pathtrace/{tid}/export.csv").status_code == 404
    assert client.get(f"/pathtrace/{tid}/diagram.svg").status_code == 404
    r_ui_b = client.get(f"/pathtrace?trace_id={tid}")
    assert r_ui_b.status_code == 200
    assert "Tenant A Secret Flow" not in r_ui_b.text


def test_static_csp_security_and_plain_english_hygiene():
    """Zero inline style=, zero <script>, zero # nosec, zero shell=True, zero internal IDs in UI copy."""
    py_src = (ROOT / "app" / "p4" / "pathtrace.py").read_text(encoding="utf-8")
    tmpl_src = (ROOT / "app" / "templates" / "pathtrace.html").read_text(encoding="utf-8")

    assert "nosec" not in py_src
    assert "shell=True" not in py_src
    assert "style=" not in tmpl_src
    assert "<script" not in tmpl_src.lower()
    assert not re.search(r"\b(B-\d+|E-\d+|RS-\d+)\b", tmpl_src)
    assert not re.search(r"192\.168\.\d+\.\d+", py_src + tmpl_src)
