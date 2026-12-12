"""CMDB EOL dashboard: status buckets, tenant CSV, empty-state guidance.
Usage: BASE (MMIT_PWFILE, E2E_DB)"""
import os, re, sys, sqlite3, httpx
from datetime import date, timedelta
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
    assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s

plat = S("admin", pw)
db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
P = "Eol-Dash-Pass-3!"
db.execute("DELETE FROM asset_lifecycle WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'EOLDASH-%')")
db.execute("DELETE FROM assets WHERE name LIKE 'EOLDASH-%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'eold_%'")
db.execute("DELETE FROM users WHERE username LIKE 'eold_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'EOLDASH %'")
db.commit()

plat.post("/orgs/new", data={"name": "EOLDASH Acme"})
plat.post("/orgs/new", data={"name": "EOLDASH Globex"})
acme = db.execute("SELECT id FROM orgs WHERE name='EOLDASH Acme'").fetchone()[0]
glob = db.execute("SELECT id FROM orgs WHERE name='EOLDASH Globex'").fetchone()[0]
plat.post("/users/save", data={"username": "eold_a", "password": P, "name": "Eold A", "email": "ea@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{acme}/member", data={"username": "eold_a", "role": "tenant_admin"})
plat.post("/users/save", data={"username": "eold_b", "password": P, "name": "Eold B", "email": "eb@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{glob}/member", data={"username": "eold_b", "role": "tenant_admin"})
A, Buser = S("eold_a", P), S("eold_b", P)

# Empty-ish: tenant with no dated assets sees guidance
r = A.get("/assets/lifecycle/eol")
assert r.status_code == 200
assert "No lifecycle dates" in r.text or "Look up lifecycle" in r.text
assert "/assets" in r.text
ok("empty state guides to lifecycle lookup")

today = date.today()
def add(name, oid, st_dates):
    db.execute("INSERT INTO assets(name,type,vendor,model,status,org_id,ip) VALUES(?,?,?,?,?,?,?)",
               (name, "Firewall", "Palo Alto Networks", "PA-440", "unknown", oid, "10.0.0.1"))
    aid = db.execute("SELECT id FROM assets WHERE name=?", (name,)).fetchone()[0]
    for field, d in st_dates.items():
        db.execute("""INSERT INTO asset_lifecycle(asset_id,org_id,scope,field,date,vendor_term,source,accepted_ts,accepted_by)
                      VALUES(?,?,?,?,?,?,?,?,?)""",
                   (aid, oid, "hardware", field, d.isoformat(), field, "e2e", "now", "e2e"))
    db.commit(); return aid

aid_ok = add("EOLDASH-OK", acme, {"eol": today + timedelta(days=400)})
aid_near = add("EOLDASH-NEAR", acme, {"eosale": today + timedelta(days=60), "eol": today + timedelta(days=400)})
aid_past = add("EOLDASH-PAST", acme, {"eol": today - timedelta(days=5)})
aid_other = add("EOLDASH-OTHER", glob, {"eol": today - timedelta(days=1)})

# Seed one undated in acme
db.execute("INSERT INTO assets(name,type,vendor,model,status,org_id) VALUES('EOLDASH-UNDATED','Server','Dell','R740','unknown',?)", (acme,))
db.commit()

page = A.get("/assets/lifecycle/eol").text
assert "EOLDASH-OK" in page and "EOLDASH-NEAR" in page and "EOLDASH-PAST" in page
assert "EOLDASH-OTHER" not in page; ok("tenant list hides other org")
assert "supported" in page and "nearing" in page; ok("status tiles present")

past = A.get("/assets/lifecycle/eol?status=past_eol").text
assert "EOLDASH-PAST" in past and "EOLDASH-OK" not in past; ok("past_eol filter")

near = A.get("/assets/lifecycle/eol?status=nearing").text
assert "EOLDASH-NEAR" in near; ok("nearing filter")

unk = A.get("/assets/lifecycle/eol?status=unknown").text
assert "EOLDASH-UNDATED" in unk; ok("unknown filter")

# CSV tenant scope
csv = A.get("/assets/lifecycle/eol.csv")
assert csv.status_code == 200
assert "text/csv" in csv.headers.get("content-type", "")
body = csv.text
assert "EOLDASH-OK" in body and "EOLDASH-OTHER" not in body; ok("CSV tenant-scoped")
assert "life_status" in body.splitlines()[0]; ok("CSV has life_status header")

# Cross-tenant cannot see other's asset via filter alone (already checked)
assert "EOLDASH-PAST" not in Buser.get("/assets/lifecycle/eol").text; ok("other tenant cannot see acme assets")

# cleanup
db.execute("DELETE FROM asset_lifecycle WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'EOLDASH-%')")
db.execute("DELETE FROM assets WHERE name LIKE 'EOLDASH-%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'eold_%'")
db.execute("DELETE FROM users WHERE username LIKE 'eold_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'EOLDASH %'")
db.commit()
print("ALL EOL DASHBOARD PASS")
