"""Perimeter vs. host exposure cross-check tests.

Documentation addresses only (192.0.2.x, 198.51.100.x, 203.0.113.x).
"""
import json, os, sys, tempfile, shutil, atexit, re, pathlib

_td = tempfile.mkdtemp(prefix="mmit-exposure-")
atexit.register(shutil.rmtree, _td, True)
os.environ["ITOPS_DB"] = os.path.join(_td, "itops.db")
os.environ["DATA_DIR"] = _td
os.environ["ITOPS_PWFILE"] = os.path.join(_td, "pw.txt")
os.environ["ITOPS_SECRET"] = "test-secret-exposure-crosscheck-0123456789"
os.environ.setdefault("ITOPS_POLLER", "0"); os.environ.setdefault("ITOPS_SCANNER", "0"); os.environ.setdefault("ITOPS_RUNNER", "0")
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, now, q
from app.p4 import exposure as E, tenancy as ten, apiq, fwrules

PASSED = 0
def ok(m):
    global PASSED
    PASSED += 1
    print("PASS", m)

def login(client, username, password):
    g0 = client.get("/login")
    m0 = re.search(r'name="csrf_token"\s+value="([^"]+)"', g0.text) or re.search(r'name="csrf-token"\s+content="([^"]+)"', g0.text)
    tok0 = m0.group(1) if m0 else client.cookies.get("csrf_token", "")
    client.post("/login", data={"username": username, "password": password, "csrf_token": tok0}, follow_redirects=False)

def make_pat(org_id, scopes, label):
    cid = "cli-" + label
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org_id, label, cid, hashpw("sec-" + label), scopes, "test", now()))
    tk = apiq.PAT_PREFIX + "exp-" + label + "-token-not-a-secret"
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
       (apiq._hash(tk), cid, org_id, scopes, __import__("time").time() + 3600, "pat", label, "test", now()))
    return {"Authorization": "Bearer " + tk}

def analysis(aid, text, fmt):
    return fwrules.run(aid, text, fmt, "test", "firehuge")

PAN = """set rulebase security rules allow-web from any
set rulebase security rules allow-web to any
set rulebase security rules allow-web source any
set rulebase security rules allow-web destination web1
set rulebase security rules allow-web service svc-8443
set rulebase security rules allow-web action allow
set rulebase security rules old-app from any
set rulebase security rules old-app source 198.51.100.0/24
set rulebase security rules old-app destination web1
set rulebase security rules old-app service svc-9090
set rulebase security rules old-app action allow
set rulebase security rules scoped-ssh from any
set rulebase security rules scoped-ssh source 198.51.100.0/24
set rulebase security rules scoped-ssh destination web1
set rulebase security rules scoped-ssh service svc-ssh
set rulebase security rules scoped-ssh action allow
set rulebase security rules off-rule from any
set rulebase security rules off-rule source any
set rulebase security rules off-rule destination web1
set rulebase security rules off-rule service svc-ssh
set rulebase security rules off-rule action allow
set rulebase security rules off-rule disabled yes
set address web1 ip-netmask 192.0.2.10
set service svc-8443 protocol tcp port 8443
set service svc-9090 protocol tcp port 9090
set service svc-ssh protocol tcp port 22
"""

FGT = """config firewall address
    edit "app1"
        set subnet 192.0.2.20 255.255.255.255
    next
end
config firewall service custom
    edit "RDP-RANGE"
        set tcp-portrange 3389
    next
    edit "DB-RANGE"
        set tcp-portrange 5400-5500
    next
end
config firewall policy
    edit 1
        set name "wide-rdp"
        set srcintf "wan"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "app1"
        set action accept
        set service "RDP-RANGE"
    next
    edit 2
        set name "db-range"
        set srcintf "wan"
        set dstintf "lan"
        set srcaddr "mgmt"
        set dstaddr "app1"
        set action accept
        set service "DB-RANGE"
    next
    edit 3
        set name "disabled-one"
        set srcaddr "all"
        set dstaddr "app1"
        set action accept
        set service "ALL"
        set status disable
    next
end
"""

JUNOS_SET = """set security address-book global address db1 192.0.2.30/32
set security address-book global address partners 198.51.100.0/24
set security policies from-zone untrust to-zone trust policy allow-db match source-address any
set security policies from-zone untrust to-zone trust policy allow-db match destination-address db1
set security policies from-zone untrust to-zone trust policy allow-db match application db-app
set security policies from-zone untrust to-zone trust policy allow-db then permit
set security policies from-zone untrust to-zone trust policy old-cache match source-address partners
set security policies from-zone untrust to-zone trust policy old-cache match destination-address db1
set security policies from-zone untrust to-zone trust policy old-cache match application cache-app
set security policies from-zone untrust to-zone trust policy old-cache then permit
set security policies from-zone untrust to-zone trust policy deny-all match source-address any
set security policies from-zone untrust to-zone trust policy deny-all match destination-address any
set security policies from-zone untrust to-zone trust policy deny-all match application any
set security policies from-zone untrust to-zone trust policy deny-all then deny
set applications application db-app protocol tcp
set applications application db-app destination-port 3306
set applications application cache-app protocol tcp
set applications application cache-app destination-port 6379
"""

JUNOS_BRACE = """security {
    address-book {
        global {
            address db1 192.0.2.30/32;
        }
    }
    policies {
        from-zone untrust to-zone trust {
            policy allow-https {
                match {
                    source-address any;
                    destination-address db1;
                    application junos-https;
                }
                then {
                    permit;
                }
            }
        }
    }
}
"""

def hostfw_tables():
    with __import__("app.db", fromlist=["conn"]).conn() as c:
        c.executescript("""CREATE TABLE IF NOT EXISTS host_fw_rules(id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL, org_id INTEGER, direction TEXT NOT NULL,
          action TEXT NOT NULL, protocol TEXT NOT NULL, port TEXT NOT NULL, remote_cidr TEXT NOT NULL, description TEXT, status TEXT NOT NULL DEFAULT 'pending_approval',
          change_id INTEGER, ticket_id INTEGER, expires_at TEXT, requested_by TEXT, approved_by TEXT, applied_at TEXT, applied_output TEXT, ruleset_hash TEXT, created_ts TEXT, updated_ts TEXT);
        CREATE TABLE IF NOT EXISTS host_fw_hosts(asset_id INTEGER PRIMARY KEY, org_id INTEGER, mode TEXT NOT NULL DEFAULT 'monitor_only', mode_by TEXT, mode_ts TEXT,
          backend TEXT, inventory_json TEXT, inventory_ts TEXT, last_sync_ts TEXT, last_status TEXT, ruleset_hash TEXT, drift INTEGER NOT NULL DEFAULT 0);""")

def listen(aid, org, port, proto="tcp", bind="0.0.0.0"):
    ex("INSERT OR REPLACE INTO host_listening_ports(org_id,asset_id,proto,port,bind_addr,process,source,last_seen) VALUES(?,?,?,?,?,?,?,?)",
       (org, aid, proto, port, bind, "", "test", now()))

def pick(rows, **kw):
    return [r for r in rows if all(r.get(k) == v for k, v in kw.items())]

with TestClient(app) as c:
    pw = "TestPass!Exp1"
    ex("INSERT INTO users(username,name,pw_hash,groups,platform_admin) VALUES(?,?,?,?,1)", ("exp_admin", "Exposure admin", hashpw(pw), "Admin"))
    login(c, "exp_admin", pw)
    OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Alpha", None, now()))
    OB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Beta", None, now()))
    def asset(name, typ, ip, org):
        return ex("INSERT INTO assets(name,type,ip,status,org_id) VALUES(?,?,?,?,?)", (name, typ, ip, "up", org))
    FWP = asset("PAN-EDGE", "Firewall", "192.0.2.1", OA)
    FWF = asset("FGT-EDGE", "Firewall", "192.0.2.2", OA)
    FWJ = asset("SRX-EDGE", "Firewall", "192.0.2.3", OA)
    WEB = asset("WEB1", "Server", "192.0.2.10", OA)
    APP = asset("APP1", "Server", "192.0.2.20", OA)
    DBH = asset("DB1", "Server", "192.0.2.30", OA)
    INT = asset("INT1", "Server", "192.0.2.40", OA)
    LO = asset("LOCAL1", "Server", "192.0.2.41", OA)
    FWB = asset("BETA-EDGE", "Firewall", "203.0.113.1", OB)
    BH = asset("BETA-WEB", "Server", "203.0.113.10", OB)

    # The host firewall controller is installed on this tree, so simulate "not installed" by dropping its (empty) tables;
    # hostfw_tables() below recreates them for the host firewall interaction checks.
    with __import__("app.db", fromlist=["conn"]).conn() as c0:
        for t0 in ("host_fw_rules", "host_fw_hosts") + tuple(E.B92_LISTENER_TABLES):
            if c0.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", (t0,)).fetchone()[0]:
                assert c0.execute("SELECT COUNT(*) FROM %s" % t0).fetchone()[0] == 0, t0
                c0.execute("DROP TABLE %s" % t0)
    tables = {r["name"] for r in ten.q_raw("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "host_fw_rules" not in tables and not (set(E.B92_LISTENER_TABLES) & tables)
    analysis(FWP, PAN, "pan-set")
    analysis(FWF, FGT, "fortigate")
    jr, ja, jg, js = E.parse_junos(JUNOS_SET)
    assert [r["name"] for r in jr][:1] == ["allow-db (untrust to trust)"], jr
    ex("INSERT INTO fw_analyses(asset_id,ts,fmt,source,nrules,rules,findings,who) VALUES(?,?,?,?,?,?,?,?)",
       (FWJ, now(), "junos", "test", len(jr), json.dumps({"rules": jr, "addrs": ja, "groups": jg, "svcs": js}), "[]", "firehuge"))
    # FortiGate mgmt source object is not defined -> stays a name; give it a definition through a second analysis is unnecessary.

    listen(WEB, OA, 8443); listen(WEB, OA, 22)
    listen(APP, OA, 3389); listen(APP, OA, 5432)
    listen(DBH, OA, 3306)
    listen(INT, OA, 6379)
    listen(LO, OA, 9200, bind="127.0.0.1")
    listen(BH, OB, 22)
    ex("INSERT INTO asset_ports(asset_id,port,proto,service,last_seen) VALUES(?,?,?,?,?)", (WEB, 8081, "tcp", "http-alt", now()))

    res = E.correlate()
    F = res["findings"]
    assert not res["host_fw_available"]
    ok("runs cleanly when host firewall and agent telemetry tables do not exist")

    st = pick(F, finding_type="stale_perimeter_allow", asset_id=WEB, port=9090)
    assert st and st[0]["vendor"] == "panos" and st[0]["rule"] == "old-app", st
    ok("PAN-OS stale perimeter allow: rule allows 9090 to web1 but nothing listens there")
    assert not pick(F, rule="off-rule"), "disabled rule counted"
    ok("disabled perimeter rules are ignored")

    br = pick(F, finding_type="broad_perimeter_exposure", asset_id=APP, port=3389)
    assert br and br[0]["severity"] == "critical" and br[0]["vendor"] == "fortigate", br
    ok("FortiGate broad 0.0.0.0/0 (srcaddr all) to listening RDP 3389 is critical")
    bd = pick(F, finding_type="broad_perimeter_exposure", asset_id=DBH, port=3306)
    assert bd and bd[0]["severity"] == "high" and bd[0]["vendor"] == "junos", bd
    ok("Junos set-format broad allow from any to listening MySQL 3306 is high")
    bw = pick(F, asset_id=WEB, port=8443)
    assert bw and bw[0]["finding_type"] == "broad_perimeter_exposure" and bw[0]["severity"] == "medium", bw
    ok("broad allow to a normal listening port is medium")

    dr = pick(F, asset_id=APP, port=5432)
    assert dr and dr[0]["rule"].startswith("db-range") and dr[0]["finding_type"] != "stale_perimeter_allow", dr
    ok("FortiGate port-range 5400-5500 matches the listening port 5432 inside the range")

    vs = pick(F, finding_type="verified_exposure", asset_id=WEB, port=22)
    assert vs and vs[0]["severity"] == "info" and vs[0]["source"] == "198.51.100.0/24", vs
    ok("scoped-source PAN-OS allow to listening SSH is verified aligned (info)")

    ew = pick(F, finding_type="east_west_exposure", asset_id=INT, port=6379)
    assert ew and ew[0]["severity"] == "high", ew
    ew2 = pick(F, finding_type="east_west_exposure", asset_id=WEB, port=8081)
    assert ew2, "scan-discovered port not reported as east-west"
    assert not pick(F, finding_type="east_west_exposure", asset_id=LO), "localhost-only listener flagged"
    assert not pick(F, finding_type="east_west_exposure", asset_id=WEB, port=8443), "perimeter-explained listener flagged east-west"
    ok("east-west exposure for non-loopback listeners without a perimeter rule; localhost-only and perimeter-explained ports are not flagged; port scans count as listeners")

    brc = E.parse_junos(JUNOS_BRACE)
    assert brc[0] and brc[0][0]["dst"] == ["db1"] and brc[1].get("db1") == ["192.0.2.30/32"], brc
    ok("Junos curly-brace configuration parses to the same rule shape")

    # ---- page
    r = c.get("/firewall/exposure-audit")
    assert r.status_code == 200, r.status_code
    for label in ("Stale perimeter allows", "Broad perimeter exposures", "East-west exposures", "Verified aligned", "Suggested action"):
        assert label in r.text, label
    assert "BETA-WEB" in r.text
    r2 = c.get("/firewall/exposure-audit?finding_type=east_west_exposure")
    assert "East-west exposure" in r2.text and "Verified aligned</td>" not in r2.text
    r3 = c.get("/firewall/exposure-audit?vendor=junos&severity=high")
    assert r3.status_code == 200
    assert 'href="/firewall/exposure-audit"' in c.get("/fwrules").text
    rc = c.get("/firewall/exposure-audit.csv")
    assert rc.status_code == 200 and rc.headers["content-type"].startswith("text/csv") and "Suggested action" in rc.text
    ok("exposure page, filters, link from Firewall rules, and CSV export render")

    tpl = (ROOT / "app/templates/exposure_audit.html").read_text()
    src = (ROOT / "app/p4/exposure.py").read_text()
    assert 'style="' not in tpl and "<script" not in tpl and "style=" not in (ROOT / "app/templates/fwrules.html").read_text().split("Exposure cross-check")[0][-200:]
    assert not re.search(r"#\s*nosec", src) and "shell=True" not in src
    assert not re.search(r"\bB-\d+|\bE-\d\d\b|RS-\d+", tpl)
    ok("template is CSP-clean (no inline style or script), no nosec, plain-English copy without internal IDs")

    # ---- host firewall (B-91 tables) interaction
    hostfw_tables()
    ex("INSERT INTO host_fw_hosts(asset_id,org_id,mode) VALUES(?,?,?)", (WEB, OA, "managed"))
    ex("INSERT INTO host_fw_rules(asset_id,org_id,direction,action,protocol,port,remote_cidr,status) VALUES(?,?,?,?,?,?,?,?)",
       (WEB, OA, "inbound", "deny", "tcp", "8443", "any", "applied"))
    ex("INSERT INTO host_fw_hosts(asset_id,org_id,mode) VALUES(?,?,?)", (INT, OA, "managed"))
    ex("INSERT INTO host_fw_rules(asset_id,org_id,direction,action,protocol,port,remote_cidr,status) VALUES(?,?,?,?,?,?,?,?)",
       (INT, OA, "inbound", "deny", "tcp", "6379", "any", "applied"))
    F = E.correlate()["findings"]
    hb = pick(F, asset_id=WEB, port=8443)
    assert hb and hb[0]["finding_type"] == "stale_perimeter_allow" and "blocks" in hb[0]["explanation"], hb
    assert not pick(F, finding_type="east_west_exposure", asset_id=INT, port=6379)
    ok("managed host firewall deny turns a perimeter allow into a stale allow and removes the east-west finding")
    ex("UPDATE host_fw_hosts SET mode='monitor_only' WHERE asset_id=?", (INT,))
    F = E.correlate()["findings"]
    assert pick(F, finding_type="east_west_exposure", asset_id=INT, port=6379), "monitor-only deny counted as restriction"
    ok("host firewall deny in monitor-only mode is not treated as a restriction")

    # ---- B-92 style listener table picked up when present
    with __import__("app.db", fromlist=["conn"]).conn() as c2:
        c2.execute("CREATE TABLE agent_listeners(id INTEGER PRIMARY KEY, asset_id INTEGER, proto TEXT, port INTEGER, bind_addr TEXT, process TEXT)")
        c2.execute("INSERT INTO agent_listeners(asset_id,proto,port,bind_addr,process) VALUES(?,?,?,?,?)", (LO, "tcp", 11211, "0.0.0.0", "memcached"))
    F = E.correlate()["findings"]
    assert pick(F, finding_type="east_west_exposure", asset_id=LO, port=11211)
    ok("agent telemetry listener table is used when it exists")

    # ---- tenant isolation
    ex("INSERT INTO users(username,name,pw_hash,groups) VALUES(?,?,?,?)", ("exp_beta", "Beta user", hashpw(pw), "ISSO"))
    ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (OB, "exp_beta", "operator"))
    cb = TestClient(app)
    login(cb, "exp_beta", pw)
    rb = cb.get("/firewall/exposure-audit")
    assert rb.status_code == 200, rb.status_code
    assert "BETA-WEB" in rb.text and "WEB1" not in rb.text and "APP1" not in rb.text and "INT1" not in rb.text, "tenant leak in UI"
    csvb = cb.get("/firewall/exposure-audit.csv").text
    assert "WEB1" not in csvb and "APP1" not in csvb
    hA = make_pat(OA, "compliance:read", "alpha")
    hB = make_pat(OB, "compliance:read", "beta")
    ja_ = c.get("/api/v1/firewall/exposure-audit?limit=1000", headers=hA).json()
    jb_ = c.get("/api/v1/firewall/exposure-audit?limit=1000", headers=hB).json()
    assert ja_["items"] and all(x["org_id"] == OA for x in ja_["items"]) and not any(x["host"] == "BETA-WEB" for x in ja_["items"]), ja_
    assert jb_["items"] and all(x["org_id"] == OB for x in jb_["items"]) and all(x["host"] == "BETA-WEB" for x in jb_["items"]), jb_
    assert c.get("/api/v1/firewall/exposure-audit").status_code == 401
    assert c.get("/api/v1/firewall/exposure-audit", headers=make_pat(OA, "assets:read", "noscope")).status_code == 403
    jf = c.get("/api/v1/firewall/exposure-audit?finding_type=broad_perimeter_exposure&vendor=fortigate", headers=hA).json()
    assert jf["items"] and all(x["finding_type"] == "broad_perimeter_exposure" and x["vendor"] == "fortigate" for x in jf["items"]), jf
    jg = c.get(f"/api/v1/firewall/exposure-audit?asset_id={APP}", headers=hA).json()
    assert jg["items"] and all(x["asset_id"] == APP for x in jg["items"]), jg
    assert c.get("/api/v1/firewall/exposure-audit?severity=bogus", headers=hA).status_code == 400
    ok("tenant isolation: org B cannot see org A findings in the page, CSV or API; API needs compliance:read; filters work")

    import app.p4 as p4
    assert p4.MODULES[-1] == "servicenow" and "exposure" in p4.MODULES[:-1]
    ok("exposure module registered right before servicenow")

print(f"ALL {PASSED} CHECKS PASSED")
