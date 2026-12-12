"""Monitoring list over HTTP: rendering, sort/filter, CSV parity, tenant A/B/global/readonly scope, no secrets. Sends nothing. Usage: BASE."""
import os, re, sys, csv, io, sqlite3, httpx, datetime as dt
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=False, timeout=60); s.post("/login", data={"username": n, "password": p}); return s
plat = S("admin", pw); P = "Mon-List-Pass-7!"
db.execute("DELETE FROM device_creds WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'MLV-%')"); db.execute("DELETE FROM agents WHERE hostname LIKE 'mlv-%'")
db.execute("DELETE FROM assets WHERE name LIKE 'MLV-%'"); db.execute("DELETE FROM org_members WHERE username LIKE 'ml_%'"); db.execute("DELETE FROM users WHERE username LIKE 'ml_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'MLV %'"); db.commit()
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"MLV {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"MLV {n}",)).fetchone()[0] for n in ("A", "B")}
for un, org, role in (("ml_a", "A", "tenant_admin"), ("ml_ro", "A", "readonly"), ("ml_b", "B", "tenant_admin")):
    plat.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); plat.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
def A(name, ip, typ, st, org, snmp=None):
    blob = None
    if snmp:
        from app.snmpv3 import encrypt
        blob = encrypt({"user":"mmit","auth_proto":"SHA256","auth_key":"authpass1","priv_proto":"AES","priv_key":"privpass1"})
    return db.execute("INSERT INTO assets(name,ip,type,status,last_seen,org_id,snmp_v3,demo) VALUES(?,?,?,?,?,?,?,0)", (name, ip, typ, st, now, org, blob)).lastrowid
a1 = A("MLV-A-fw", "10.9.0.10", "firewall", "up", O["A"]); a2 = A("MLV-A-srv", "10.9.0.9", "Server", "down", O["A"])
a3 = A("MLV-A-sw", "10.9.0.100", "", "warn", O["A"], "v3"); b1 = A("MLV-B-only", "10.9.0.11", "Router", "up", O["B"])
db.execute("INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,enabled) VALUES(?,?,?,?,?,?,1)", (a1, "api", "paloalto", "10.9.0.10", 443, "MLV-CRED-SECRET"))
db.execute("INSERT INTO agents(asset_id,hostname,key_hash,revoked) VALUES(?,?,?,0)", (a2, "mlv-srv01.corp", "mlvhash")); db.commit()
ga, ra, rb, ro = plat, S("ml_a", P), S("ml_b", P), S("ml_ro", P)
t = ra.get("/monitoring", params={"q": "MLV-"}).text
assert "<table" in t and 'aria-sort="ascending"' in t and "Add Agent" in t and "Add Device" in t and "SNMP discovery" in t; ok("list renders, add controls kept")
assert "mlv-srv01.corp" in t and "MLV-B-only" not in t and "Firewall" in t and "<td>Unknown</td>" in t and "<td>Multiple" not in t; ok("agent hostname, type normalized, tenant A scope")
assert "<td>Agent</td>" in t and "<td>API</td>" in t and "<td>SNMP</td>" in t and "<td>Not configured</td>" not in t; ok("collection labels from evidence")
assert t.index("mlv-srv01") < t.index("MLV-A-sw") < t.index("MLV-A-fw"); ok("default worst-first")
s = ra.get("/monitoring", params={"q": "MLV-", "sort": "ip"}).text; assert s.index("10.9.0.9<") < s.index("10.9.0.10<") < s.index("10.9.0.100<"); ok("numeric IP sort")
f = ra.get("/monitoring", params={"q": "MLV-", "type": "Firewall", "status": "Up", "coll": "API"}).text
assert "MLV-A-fw" in f and "MLV-A-sw" not in f and "Clear filters" in f and "of 1" in f; ok("combined filters + count + clear")
assert "Showing 1–3 of 3" in ra.get("/monitoring", params={"q": "MLV-", "sort": "x;DROP", "coll": "Evil"}).text; ok("bad params ignored")
c = ra.get("/monitoring/export.csv", params={"q": "MLV-", "sort": "ip"}); assert c.status_code == 200 and c.text.startswith("\ufeff")
rows = list(csv.reader(io.StringIO(c.text.lstrip("\ufeff")))); assert [r[3] for r in rows[1:]] == ["10.9.0.9", "10.9.0.10", "10.9.0.100"]; ok("CSV parity with list sort")
for who, cl, see, hide in (("tenant A", ra, "MLV-A-fw", "MLV-B-only"), ("tenant B", rb, "MLV-B-only", "MLV-A-fw"), ("readonly A", ro, "MLV-A-fw", "MLV-B-only")):
    x = cl.get("/monitoring/export.csv", params={"q": "MLV-"}).text + cl.get("/monitoring", params={"q": "MLV-"}).text
    assert see in x and hide not in x, who; ok(f"{who} scoped (list + CSV)")
nb = rb.get("/monitoring", params={"q": "MLV-B"}).text; assert "Not monitored<br><small>saved: Up" in nb; ok("saved Up with no collection shows Not monitored (saved separately)")
g = ga.get("/monitoring/export.csv", params={"q": "MLV-"}).text; assert "MLV-A-fw" in g and "MLV-B-only" in g; ok("global admin sees all tenants")
for cl in (ga, ra, rb, ro):
    x = cl.get("/monitoring/export.csv").text + cl.get("/monitoring").text
    assert "MLV-SNMP-SECRET" not in x and "MLV-CRED-SECRET" not in x and "mlvhash" not in x
ok("no credential/community/hash in page or CSV")
assert httpx.get(B + "/monitoring/export.csv", follow_redirects=False).status_code in (302, 303, 401, 403); ok("export needs login")
db.execute("DELETE FROM device_creds WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'MLV-%')"); db.execute("DELETE FROM agents WHERE hostname LIKE 'mlv-%'"); db.execute("DELETE FROM assets WHERE name LIKE 'MLV-%'"); db.commit()
print("ALL MONLIST E2E PASS")
