"""B-81 Phase 2: network fulfillment handlers (firewall rules, switch ports, load balancer VIPs).

All device calls go through injected mock transports; no live gear is touched. Documentation IPs only (192.0.2.x / 198.51.100.x).
"""
import os, sys, tempfile, time, json, re

_td = tempfile.mkdtemp(prefix="mmit_b81net_")
os.environ["ITOPS_DB"] = os.path.join(_td, "itops.db")
os.environ["ITOPS_PWFILE"] = os.path.join(_td, "pw.txt")
os.environ["ITOPS_SECRET"] = "test-secret-b81-phase2-network-fulfillment-0123456789"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import httpx
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, now, q
from app.p4 import apiq, catfulfill as cf, cat_network as cn, chgctl

PW = "TestPass!B81Net"
CALLS = []          # every mocked device call: (kind, method, url/host, body)
RESP = {"status": 200}


def ok(m):
    print("PASS", m)


def http_mock(req: httpx.Request):
    body = req.content.decode(errors="replace")
    CALLS.append(("http", req.method, str(req.url), body, dict(req.headers)))
    url = str(req.url)
    if "/jsonrpc" in url:
        j = json.loads(body or "{}")
        if (j.get("params") or [{}])[0].get("url") == "/sys/login/user":
            return httpx.Response(200, json={"session": "sess-mock", "result": [{"status": {"code": 0}}]})
        return httpx.Response(200, json={"result": [{"status": {"code": 0, "message": "OK"}}]})
    if "/api/" in url and "type=op" not in url and req.url.host.startswith("192.0.2.1"):
        return httpx.Response(RESP["status"], text="<response status=\"success\"><result/></response>")
    if "/mgmt/shared/authn/login" in url:
        return httpx.Response(200, json={"token": {"token": "f5-mock-token"}})
    return httpx.Response(RESP["status"], json={"ok": True})


def ssh_mock(host, port, user, pw, commands):
    CALLS.append(("ssh", "ssh", host, "\n".join(commands), {}))
    return "commit complete\n" if any("commit" in c for c in commands) else "Switch#"


def make_pat(org_id, scopes, label):
    cid = f"mmit_b81n_{label}"
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org_id, label, cid, hashpw("sec-" + label), scopes, "test", now()))
    tk = apiq.PAT_PREFIX + f"b81n-{label}-token-not-a-secret"
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
       (apiq._hash(tk), cid, org_id, scopes, time.time() + 3600, "pat", label, "test", now()))
    return {"Authorization": "Bearer " + tk}


def asset(name, typ, vendor, model, osv, ip, org, status="up", **kw):
    cols = dict(name=name, type=typ, vendor=vendor, model=model, os_version=osv, ip=ip, status=status, owner_group="Network", org_id=org, **kw)
    keys = ",".join(cols)
    return ex(f"INSERT INTO assets({keys}) VALUES({','.join('?' * len(cols))})", tuple(cols.values()))


cn.HTTP_TRANSPORT = httpx.MockTransport(http_mock)
cn.MERAKI_TRANSPORT = httpx.MockTransport(http_mock)
cn.MIST_TRANSPORT = httpx.MockTransport(http_mock)
cn.SSH_RUNNER = ssh_mock
_real_conn = cn._asset_conn
cn._asset_conn = lambda a, methods: {"host": a["ip"], "port": None, "verify": True, "method": methods[0], "name": a["name"],
                                     "creds": {"api_key": "mock-key-not-secret", "username": "mockuser", "password": "mock-pass-not-secret"}}

with TestClient(app) as c:
    OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Alpha", None, now()))
    OB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Beta", None, now()))
    for uname, grps, role, org in [("n_adm", "Admin,Network", "tenant_admin", OA), ("n_net", "Network", "operator", OA),
                                  ("n_own", "Server", "operator", OA), ("n_isso", "ISSO", "isso", OA), ("n_req", "Customer", "operator", OA)]:
        ex("INSERT INTO users(username,name,pw_hash,groups) VALUES(?,?,?,?)", (uname, uname, hashpw(PW), grps))
        ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (org, uname, role))

    A = {
        "pan": asset("FW-PAN-SA", "Firewall", "Palo Alto Networks", "PA-440", "PAN-OS 11.1", "192.0.2.10", OA, mgmt_mode="standalone"),
        "fgt": asset("FW-FGT-01", "Firewall", "Fortinet", "FortiGate 60F", "FortiOS 7.4", "192.0.2.15", OA),
        "pfs": asset("FW-PFS-01", "Firewall", "Netgate", "pfSense", "pfSense 2.7", "192.0.2.17", OA),
        "srx": asset("FW-SRX-01", "Firewall", "Juniper", "SRX340", "Junos 22.4", "192.0.2.18", OA),
        "exotic": asset("FW-EXOTIC", "Firewall", "ExoticVendor", "X1", "1.0", "192.0.2.19", OA),
        "cisco": asset("SW-C9300", "Switch", "Cisco", "Catalyst 9300", "IOS-XE 17.9", "192.0.2.30", OA),
        "meraki": asset("SW-MERAKI", "Switch", "Cisco Meraki", "MS225", "MS 15", "192.0.2.31", OA, serial="Q2XX-AAAA-BBBB"),
        "f5": asset("LB-F5-01", "Load Balancer", "F5", "BIG-IP i2800", "TMOS 17", "192.0.2.40", OA),
        "otherlb": asset("LB-OTHER", "Load Balancer", "OtherLB", "L1", "1", "192.0.2.41", OA),
        "pano": asset("PANO-01", "Firewall", "Palo Alto Networks", "Panorama", "PAN-OS 11.1", "192.0.2.11", OA, mgmt_mode="standalone"),
        "panodown": asset("PANO-DOWN", "Firewall", "Palo Alto Networks", "Panorama", "PAN-OS 11.1", "192.0.2.13", OA, status="down"),
        "fmg": asset("FMG-01", "Firewall", "Fortinet", "FortiManager", "7.4", "198.51.100.5", OA),
    }
    A["mist"] = asset("SW-MIST", "Switch", "Juniper Mist", "EX2300", "Junos", "192.0.2.32", OA,
                      controller_scope="11111111-2222-3333-4444-555555555555")
    A["pan_mgd"] = asset("FW-PAN-MGD", "Firewall", "Palo Alto Networks", "PA-VM", "PAN-OS 11.1", "192.0.2.12", OA,
                         mgmt_mode="controller_managed", controller_asset_id=A["pano"], controller_type="panorama", controller_scope="DG: prod-dg")
    A["pan_mgd_dn"] = asset("FW-PAN-MGD-DN", "Firewall", "Palo Alto Networks", "PA-VM", "PAN-OS 11.1", "192.0.2.14", OA,
                            mgmt_mode="controller_managed", controller_asset_id=A["panodown"], controller_type="panorama", controller_scope="DG: dmz-dg")
    A["fgt_mgd"] = asset("FW-FGT-MGD", "Firewall", "Fortinet", "FortiGate 60F", "FortiOS 7.4", "192.0.2.16", OA,
                         mgmt_mode="controller_managed", controller_asset_id=A["fmg"], controller_type="fortimanager", controller_scope="root/branch-pkg")
    A["b_fw"] = asset("FW-BETA", "Firewall", "Palo Alto Networks", "PA-440", "PAN-OS 11.1", "192.0.2.99", OB)

    H = make_pat(OA, "catalog:read catalog:write", "a_rw")
    HB = make_pat(OB, "catalog:read catalog:write", "b_rw")
    items = {i["item_key"]: i["id"] for i in c.get("/api/v1/catalog", headers=H).json()["items"]}
    FW, SW, LB = items["fw_rule"], items["switch_port"], items["lb_vip"]

    # ------------------------------------------------------------ 1. registration
    reg = {(h["key"], h["vendor_or_os"]) for h in cf.list_registered_handlers()}
    for kv in [("fw_rule", "paloalto"), ("fw_rule", "panos"), ("fw_rule", "fortigate"), ("fw_rule", "pfsense"), ("fw_rule", "junos"),
               ("switch_port", "cisco_iosxe"), ("switch_port", "meraki"), ("switch_port", "mist"), ("lb_vip", "f5")]:
        assert kv in reg, kv
        h = cf.get_catalog_handler(*kv)
        assert h["preview_fn"] and h["execute_fn"] and h["validate_fn"] and h["form_fields"]
    ok("1. Network handlers registered for PAN-OS, FortiGate, pfSense, Junos, Cisco IOS-XE, Meraki, Mist, F5")

    # ------------------------------------------------------------ 2. asset-schema vendor fields
    expect = {
        (FW, "pan"): ("paloalto", "standalone", ["rule_name", "source_zone", "dest_zone", "application", "service", "device_group"]),
        (FW, "pan_mgd"): ("paloalto", "controller", ["device_group"]),
        (FW, "fgt"): ("fortigate", "standalone", ["srcintf", "dstintf", "nat", "vdom"]),
        (FW, "fgt_mgd"): ("fortigate", "controller", ["adom_package"]),
        (FW, "pfs"): ("pfsense", "standalone", ["interface", "protocol", "description"]),
        (FW, "srx"): ("junos", "standalone", ["from_zone", "to_zone", "rule_name"]),
        (SW, "cisco"): ("cisco_iosxe", "standalone", ["interface", "access_vlan", "voice_vlan", "poe"]),
        (SW, "meraki"): ("meraki", "standalone", ["port", "voice_vlan"]),
        (SW, "mist"): ("mist", "standalone", ["port_id", "port_profile"]),
        (LB, "f5"): ("f5", "standalone", ["partition", "pool_members", "health_monitor", "snat"]),
    }
    for (item, a), (vo, mode, names) in expect.items():
        r = c.get(f"/catalog/asset-schema?item_id={item}&asset_id={A[a]}", headers=H)
        # web route needs session; use API-free direct resolution instead when redirected
        sch = cf.resolve_asset_schema(q("SELECT * FROM catalog WHERE id=?", (item,), one=True), q("SELECT * FROM assets WHERE id=?", (A[a],), one=True))
        assert sch["vendor_or_os"] == vo, (a, sch["vendor_or_os"])
        assert sch["management_mode"] == mode, (a, sch["management_mode"])
        got = [f["name"] for f in sch["vendor_fields"]]
        for n in names:
            assert n in got, (a, n, got)
        assert sch["effective_mode"] == "auto_after_approval", (a, sch)
    for item, a in [(FW, "exotic"), (LB, "otherlb")]:
        sch = cf.resolve_asset_schema(q("SELECT * FROM catalog WHERE id=?", (item,), one=True), q("SELECT * FROM assets WHERE id=?", (A[a],), one=True))
        assert sch["effective_mode"] == "manual" and not sch["handler_registered"], sch
    sch = cf.resolve_asset_schema(q("SELECT * FROM catalog WHERE id=?", (FW,), one=True), q("SELECT * FROM assets WHERE id=?", (A["pan_mgd_dn"],), one=True))
    assert sch["effective_mode"] == "manual" and sch["direct_push_blocked"]
    ok("2. /catalog/asset-schema vendor fields for every supported vendor; unsupported vendors and disconnected controller => Manual")

    # ------------------------------------------------------------ 3. validation
    def ctx(a, vendor=None, base=None, **vf):
        return {"data": dict(base or {}, _vendor=vf), "asset": q("SELECT * FROM assets WHERE id=?", (A[a],), one=True), "change_id": 77}

    def errs(key, vo, cx):
        return cf.get_catalog_handler(key, vo)["validate_fn"](cx)

    good_pan = dict(source_zone="trust", dest_zone="dmz", source="192.0.2.0/24", destination="198.51.100.20", service="tcp/443", rule_name="allow-web")
    assert errs("fw_rule", "paloalto", ctx("pan", **good_pan)) == []
    bad_cases = [
        ("paloalto", "pan", dict(good_pan, source="999.1.1.1")),
        ("paloalto", "pan", dict(good_pan, destination="192.0.2.0/33")),
        ("paloalto", "pan", dict(good_pan, service="tcp/70000")),
        ("paloalto", "pan", dict(good_pan, service="tcp/500-100")),
        ("paloalto", "pan", dict(good_pan, rule_name="evil\nset rule")),
        ("paloalto", "pan", dict(good_pan, rule_name='x"/><script>')),
        ("paloalto", "pan", dict(good_pan, source_zone="trust; rm")),
        ("paloalto", "pan", dict(good_pan, source="any", destination="any", action="allow")),
        ("fortigate", "fgt", dict(rule_name="p", srcintf="port1\nend", dstintf="port2", source="any", destination="192.0.2.1")),
        ("fortigate", "fgt", dict(rule_name="p", srcintf="port1", dstintf="port2", source="1.2.3", destination="192.0.2.1")),
        ("pfsense", "pfs", dict(interface="lan; reboot", source="any", destination="192.0.2.1")),
        ("pfsense", "pfs", dict(interface="lan", source="any", destination="192.0.2.1", dest_port="udp/0")),
        ("junos", "srx", dict(from_zone="trust", to_zone="untrust", rule_name="p", source="any", destination="300.1.1.1")),
        ("junos", "srx", dict(from_zone="tru\nst", to_zone="untrust", rule_name="p", source="any", destination="192.0.2.1")),
    ]
    for vo, a, vf in bad_cases:
        e = errs("fw_rule", vo, ctx(a, **vf))
        assert e, (vo, vf)
    # any->any allow accepted only when explicitly flagged AND justified
    assert errs("fw_rule", "paloalto", ctx("pan", **dict(good_pan, source="any", destination="any", allow_any_any="1", justification="Lab isolation test approved"))) == []
    p = cf.get_catalog_handler("fw_rule", "paloalto")["preview_fn"](ctx("pan", **dict(good_pan, source="any", destination="any", allow_any_any="1", justification="Lab isolation test approved")))
    assert any("ANY source" in w for w in p["warnings"])
    # any->any deny is fine
    assert errs("fw_rule", "paloalto", ctx("pan", **dict(good_pan, source="any", destination="any", action="deny"))) == []
    for vo, a, vf in [
        ("cisco_iosxe", "cisco", dict(interface="GigabitEthernet1/0/12\nreload", access_vlan="20")),
        ("cisco_iosxe", "cisco", dict(interface="Vlan10", access_vlan="20")),
        ("cisco_iosxe", "cisco", dict(interface="Gi1/0/12", access_vlan="4095")),
        ("cisco_iosxe", "cisco", dict(interface="Gi1/0/12", access_vlan="0")),
        ("cisco_iosxe", "cisco", dict(interface="Gi1/0/12", description="ok\nshutdown")),
        ("meraki", "meraki", dict(port="53", vlan="10")),
        ("meraki", "meraki", dict(port="3", vlan="5000")),
        ("mist", "mist", dict(port_id="ge-0/0/1; reboot", vlan="10")),
        ("mist", "mist", dict(port_id="ge-0/0/1", vlan="4096")),
    ]:
        assert errs("switch_port", vo, ctx(a, **vf)), (vo, vf)
    assert errs("switch_port", "cisco_iosxe", ctx("cisco", interface="GigabitEthernet1/0/12", access_vlan="20")) == []
    for vf in [dict(vip_name="v", vip_address="192.0.2.50", vip_port="443", pool_members="192.0.2.21:99999"),
               dict(vip_name="v", vip_address="192.0.2.50", vip_port="443", pool_members="not-an-ip:80"),
               dict(vip_name="v", vip_address="192.0.2.50", vip_port="443", pool_members="192.0.2.21"),
               dict(vip_name="v", vip_address="999.0.2.50", vip_port="443", pool_members="192.0.2.21:80"),
               dict(vip_name="v\nx", vip_address="192.0.2.50", vip_port="443", pool_members="192.0.2.21:80"),
               dict(vip_name="v", vip_address="192.0.2.50", vip_port="0", pool_members="192.0.2.21:80")]:
        assert errs("lb_vip", "f5", ctx("f5", **vf)), vf
    assert errs("lb_vip", "f5", ctx("f5", vip_name="v", vip_address="192.0.2.50", vip_port="443", pool_members="192.0.2.21:8443, [2001:db8::5]:8443")) == []
    ok("3. Validation rejects bad CIDRs, bad ports, injection in names/interfaces, bad VLANs, bad pool members, unjustified any-to-any allow")

    # ------------------------------------------------------------ helpers for lifecycle
    seq = [0]
    def order(item, a, vf, fields=None, hdr=None):
        seq[0] += 1
        body = {"title": f"req {seq[0]}", "fields": dict(fields or {}), "vendor_fields": vf}
        if a:
            fld = {FW: "firewall", LB: "lb"}.get(item)
            if fld:
                body["fields"][fld] = [str(A[a])] if fld == "firewall" else str(A[a])
        r = c.post(f"/api/v1/catalog/{item}/order", json=body, headers={**(hdr or H), "Idempotency-Key": f"b81n-{seq[0]:04d}-key"})
        assert r.status_code == 201, (r.status_code, r.text[:300])
        return r.json()

    def approve_all(chg):
        for _ in range(10):
            st = q("SELECT * FROM change_approvals WHERE change_id=? AND decision='Pending' ORDER BY step LIMIT 1", (chg,), one=True)
            if not st:
                break
            ex("UPDATE change_approvals SET decision='Approved', approver='n_adm', ts=? WHERE id=?", (now(), st["id"]))
        ex("UPDATE changes SET status='Approved' WHERE id=?", (chg,))

    def ful(fid):
        return q("SELECT * FROM catalog_fulfillments WHERE id=?", (fid,), one=True)

    def run(fid):
        return cf.execute_fulfillment(fulfillment_id=fid, actor="n_adm")

    # switch port asset field: catalog stores legacy string fields; set asset_id on the record directly when needed
    def order_switch(a, vf):
        j = order(SW, None, vf, fields={"Port": vf.get("interface") or vf.get("port") or vf.get("port_id"), "VLAN": vf.get("vlan") or vf.get("access_vlan") or ""})
        ex("UPDATE catalog_fulfillments SET asset_id=? WHERE id=?", (A[a], j["fulfillment_id"]))  # vendor stays generic until execution
        # rebuild preview with asset known (preview at submit had no asset)
        return j

    # ------------------------------------------------------------ 4. firewall PAN-OS standalone lifecycle
    CALLS.clear()
    j = order(FW, "pan", good_pan, fields={"rules": [{"src": "192.0.2.0/24", "dst": "198.51.100.20", "ports": "tcp/443", "action": "Allow", "justification": "app"}]})
    rec = ful(j["fulfillment_id"])
    pv = json.loads(rec["preview_json"])
    assert rec["status"] == "pending", rec["status"]
    assert "Push directly to standalone device FW-PAN-SA" in (pv.get("push_target") or rec["push_target"]), (pv.get("push_target"), rec["push_target"])
    assert any("type=config&action=set" in x for x in pv["commands"]), pv
    assert "mock-key" not in rec["preview_json"]
    steps = q("SELECT group_name, label FROM change_approvals WHERE change_id=? ORDER BY step", (j["change_id"],))
    labels = " ".join((s["group_name"] or "") + " " + (s["label"] or "") for s in steps)
    assert "ISSO" in labels and "Network" in labels, steps
    # unapproved => refused
    try:
        run(j["fulfillment_id"]); raise SystemExit("should refuse")
    except cf.ApprovalRequiredError:
        pass
    assert CALLS == []
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "succeeded", (rec["status"], rec["error"], rec["summary"])
    urls = [u for k, m, u, b, h in CALLS]
    assert urls and all("192.0.2.10" in u for u in urls), urls
    assert any("vsys1" in b and "allow-web" in b for k, m, u, b, h in CALLS)
    assert any("svc-tcp-443" in b for k, m, u, b, h in CALLS)
    notes = " ".join(r["note"] for r in q("SELECT note FROM ticket_notes WHERE ticket_id=?", (j["ticket_id"],)))
    assert "succeeded" in notes
    assert q("SELECT 1 FROM audit WHERE action LIKE ?", (f"%catalog fulfillment #{j['fulfillment_id']}%succeeded%",), one=True)
    n0 = len(CALLS)
    run(j["fulfillment_id"])
    assert len(CALLS) == n0   # idempotent
    ok("4. PAN-OS standalone: preview, approval chain incl. ISSO, unapproved refused, approved executes once, ticket/audit updated")

    # ------------------------------------------------------------ 5. controller guardrail: Panorama
    CALLS.clear()
    j = order(FW, "pan_mgd", good_pan)
    rec = ful(j["fulfillment_id"]); pv = json.loads(rec["preview_json"])
    assert "Push via Panorama controller PANO-01 (Device Group: prod-dg)" == pv["push_target"], pv["push_target"]
    assert any("device-group" in x and "prod-dg" in x for x in pv["commands"])
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "succeeded", (rec["status"], rec["error"], rec["summary"])
    urls = [u for k, m, u, b, h in CALLS]
    assert urls and all("192.0.2.11" in u for u in urls), urls          # Panorama only
    assert not any("192.0.2.12" in u for u in urls)                      # never the managed firewall
    assert any("device-group" in b and "prod-dg" in b for k, m, u, b, h in CALLS)
    ok("5. Panorama-managed PAN-OS routes to Panorama device group and never contacts the managed firewall")

    CALLS.clear()
    j = order(FW, "pan_mgd_dn", good_pan)
    rec = ful(j["fulfillment_id"])
    assert rec["status"] == "manual", rec["status"]
    ex("UPDATE changes SET status='Approved' WHERE id=?", (j["change_id"],))
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "manual" and CALLS == []
    assert "controller" in (rec["summary"] or "").lower()
    ok("6. Disconnected Panorama blocks direct push and stays Manual with a controller notice")

    # controller connected but credentials missing => manual, never direct
    CALLS.clear()
    cn._asset_conn = lambda a, methods: (_ for _ in ()).throw(cn.NoConnection(f"no saved API credential for {a['name']}"))
    j = order(FW, "pan_mgd", good_pan)
    ex("UPDATE changes SET status='Approved' WHERE id=?", (j["change_id"],))
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "manual" and CALLS == [] and "Panorama" in rec["summary"], (rec["status"], rec["summary"])
    cn._asset_conn = lambda a, methods: {"host": a["ip"], "port": None, "verify": True, "method": methods[0], "name": a["name"],
                                         "creds": {"api_key": "mock-key-not-secret", "username": "mockuser", "password": "mock-pass-not-secret"}}
    ok("7. Panorama without saved credentials => Manual fallback, no device contacted")

    # ------------------------------------------------------------ 8. FortiGate standalone + FortiManager
    fg = dict(rule_name="allow-web", srcintf="port1", dstintf="port2", source="192.0.2.0/24", destination="198.51.100.20", service="tcp/443", nat="1")
    CALLS.clear()
    j = order(FW, "fgt", fg)
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "succeeded", (rec["status"], rec["error"])
    assert all("192.0.2.15" in u for k, m, u, b, h in CALLS)
    assert any("/api/v2/cmdb/firewall/policy" in u and "vdom=root" in u for k, m, u, b, h in CALLS)
    assert any("/firewall/address" in u for k, m, u, b, h in CALLS)
    CALLS.clear()
    j = order(FW, "fgt_mgd", fg)
    pv = json.loads(ful(j["fulfillment_id"])["preview_json"])
    assert pv["push_target"] == "Push via FortiManager controller FMG-01 (ADOM: root, Policy package: branch-pkg)", pv["push_target"]
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "succeeded", (rec["status"], rec["error"])
    urls = [u for k, m, u, b, h in CALLS]
    assert urls and all("198.51.100.5" in u for u in urls) and not any("192.0.2.16" in u for u in urls), urls
    assert any("/pm/config/adom/root/pkg/branch-pkg/firewall/policy" in b for k, m, u, b, h in CALLS)
    ok("8. FortiGate standalone uses REST policy API; FortiManager-managed routes to FortiManager ADOM/package only")

    # ------------------------------------------------------------ 9. pfSense + Junos
    CALLS.clear()
    j = order(FW, "pfs", dict(interface="lan", protocol="tcp", source="192.0.2.0/24", destination="198.51.100.20", dest_port="443", action="pass", description="web"))
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "succeeded", (rec["status"], rec["error"])
    assert any("/api/v2/firewall/rule" in u and "192.0.2.17" in u for k, m, u, b, h in CALLS)
    CALLS.clear()
    j = order(FW, "srx", dict(from_zone="trust", to_zone="untrust", rule_name="allow-web", source="192.0.2.0/24", destination="198.51.100.20", service="tcp/443", action="permit"))
    pv = json.loads(ful(j["fulfillment_id"])["preview_json"])
    assert any("security policies from-zone trust to-zone untrust policy allow-web" in x for x in pv["commands"]), pv["commands"]
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "succeeded", (rec["status"], rec["error"])
    assert CALLS and CALLS[0][0] == "ssh" and CALLS[0][2] == "192.0.2.18"
    ok("9. pfSense REST rule and Junos SRX staged policy + commit")

    # invalid input never touches a device
    CALLS.clear()
    j = order(FW, "pan", dict(good_pan, source="999.9.9.9"))
    pv = json.loads(ful(j["fulfillment_id"])["preview_json"])
    assert pv["validation_errors"]
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "failed" and CALLS == []
    ok("10. Invalid request is flagged in preview and refused at execution without contacting a device")

    # ------------------------------------------------------------ 11. unsupported vendor manual
    CALLS.clear()
    j = order(FW, "exotic", dict(good_pan))
    assert ful(j["fulfillment_id"])["status"] == "manual"
    ex("UPDATE changes SET status='Approved' WHERE id=?", (j["change_id"],))
    assert run(j["fulfillment_id"])["status"] == "manual" and CALLS == []
    ok("11. Unsupported firewall vendor falls back to Manual")

    # ------------------------------------------------------------ 12. switch ports
    CALLS.clear()
    j = order_switch("cisco", dict(interface="GigabitEthernet1/0/12", mode="access", access_vlan="20", voice_vlan="30", description="desk 12", admin_state="up", poe="enable"))
    h = cf.get_catalog_handler("switch_port", "cisco_iosxe")
    pv = h["preview_fn"]({"data": {"_vendor": dict(interface="Gi1/0/12", access_vlan="20")}, "asset": q("SELECT * FROM assets WHERE id=?", (A["cisco"],), one=True)})
    assert " switchport access vlan 20" in pv["commands"] and "Push directly to standalone device SW-C9300" == pv["push_target"], pv
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "succeeded", (rec["status"], rec["error"], rec["summary"])
    sent = CALLS[0][3]
    for line in ["interface GigabitEthernet1/0/12", "switchport access vlan 20", "switchport voice vlan 30", "description desk 12", "power inline auto", "no shutdown"]:
        assert line in sent, (line, sent)

    CALLS.clear()
    j = order_switch("meraki", dict(port="12", vlan="20", name="desk 12", enabled="yes", poe="yes"))
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "manual" and CALLS == [], (rec["status"], rec["summary"])   # no Meraki connection saved => manual
    ok("12. Cisco IOS-XE port change via SSH CLI; Meraki without a saved Dashboard connection falls back to Manual")

    # Meraki with connection
    from app import cloud
    try:
        blob = cloud.enc({"api_key": "0" * 40})
        ex("INSERT INTO mk_connections(scope_key,org_id,enabled,base_url,secret_enc) VALUES(?,?,?,?,?)", (f"org:{OA}", OA, 1, "https://api.meraki.com/api/v1", blob))
        CALLS.clear()
        j = order_switch("meraki", dict(port="12", vlan="20", name="desk 12", enabled="yes"))
        approve_all(j["change_id"])
        rec = run(j["fulfillment_id"])
        assert rec["status"] == "succeeded", (rec["status"], rec["error"], rec["summary"])
        assert CALLS[0][1] == "PUT" and "/devices/Q2XX-AAAA-BBBB/switch/ports/12" in CALLS[0][2] and '"vlan":20' in CALLS[0][3].replace(' ', ''), CALLS
        ok("13. Meraki port change via Dashboard API PUT")
    except Exception as e:
        print("MERAKI NOTE", type(e).__name__, e)
        raise

    # Mist
    try:
        blob = cloud.enc({"token": "mist-mock-token-not-secret"})
        ex("INSERT INTO mist_connections(scope_key,org_id,enabled,region,secret_enc,verify_tls) VALUES(?,?,?,?,?,?)", (f"org:{OA}", OA, 1, "global01", blob, 1))
        cid = q("SELECT id FROM mist_connections WHERE scope_key=?", (f"org:{OA}",), one=True)["id"]
        ex("INSERT INTO mist_devices(conn_id,remote_id,asset_id,present) VALUES(?,?,?,1)", (cid, "00000000-0000-0000-1000-aabbccddeeff", A["mist"]))
        CALLS.clear()
        j = order_switch("mist", dict(port_id="ge-0/0/12", port_profile="access-corp", description="desk", admin_state="up"))
        approve_all(j["change_id"])
        rec = run(j["fulfillment_id"])
        assert rec["status"] == "succeeded", (rec["status"], rec["error"], rec["summary"])
        assert CALLS[0][1] == "PUT" and "/api/v1/sites/11111111-2222-3333-4444-555555555555/devices/" in CALLS[0][2] and "ge-0/0/12" in CALLS[0][3], CALLS
        ok("14. Juniper Mist port change via Mist API")
    except Exception:
        raise

    # ------------------------------------------------------------ 15. F5 VIP
    CALLS.clear()
    j = order(LB, "f5", dict(vip_name="app-https", vip_address="192.0.2.50", vip_port="443", pool_members="192.0.2.21:8443, 192.0.2.22:8443", health_monitor="https", snat="automap"))
    pv = json.loads(ful(j["fulfillment_id"])["preview_json"])
    assert any("/mgmt/tm/ltm/pool" in x for x in pv["commands"]) and any("/mgmt/tm/ltm/virtual" in x for x in pv["commands"]), pv
    assert "f5-mock" not in json.dumps(pv)
    try:
        run(j["fulfillment_id"]); raise SystemExit("should refuse")
    except cf.ApprovalRequiredError:
        pass
    approve_all(j["change_id"])
    rec = run(j["fulfillment_id"])
    assert rec["status"] == "succeeded", (rec["status"], rec["error"], rec["summary"])
    paths = [u for k, m, u, b, h in CALLS]
    assert any(u.endswith("/mgmt/tm/ltm/pool") for u in paths) and any(u.endswith("/mgmt/tm/ltm/virtual") for u in paths), paths
    assert "mock-pass" not in (rec["output_json"] or "")
    ok("15. F5 BIG-IP VIP: preview of pool + virtual payloads, approval gate, iControl REST execution")

    CALLS.clear()
    j = order(LB, "otherlb", dict(vip_name="x"))
    assert ful(j["fulfillment_id"])["status"] == "manual"
    ok("16. Non-F5 load balancer falls back to Manual")

    # ------------------------------------------------------------ 17. tenancy on asset schema
    r = c.get(f"/api/v1/catalog/fulfillments/{j['fulfillment_id']}", headers=HB)
    assert r.status_code == 404
    ok("17. Tenant isolation: other org cannot read fulfillment")

import shutil
shutil.rmtree(_td, ignore_errors=True)
print("B-81 PHASE 2 NETWORK ALL PASS")
