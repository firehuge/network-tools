"""Per-customer report: tenant isolation, admin-only, HTML+XLSX on-demand (no email).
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
P = "Cust-Rpt-Pass-3!"
for tbl, col in (("findings", "asset_id"), ("cfg_versions", "asset_id"), ("asset_lifecycle", "asset_id"),
                 ("poam_items", "org_id"), ("poam_plans", "org_id"), ("tickets", "org_id"), ("changes", "org_id"),
                 ("certs", "org_id"), ("assets", "id"), ("org_members", "username"), ("users", "username"), ("orgs", "name")):
    pass
db.execute("DELETE FROM findings WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CRPT-%')")
db.execute("DELETE FROM cfg_versions WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CRPT-%')")
db.execute("DELETE FROM asset_lifecycle WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CRPT-%')")
db.execute("DELETE FROM poam_items WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CRPT %')")
db.execute("DELETE FROM poam_plans WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CRPT %')")
db.execute("DELETE FROM tickets WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CRPT %') OR title LIKE 'CRPT-%'")
db.execute("DELETE FROM changes WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CRPT %') OR title LIKE 'CRPT-%'")
db.execute("DELETE FROM certs WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CRPT %') OR name LIKE 'CRPT-%'")
db.execute("DELETE FROM assets WHERE name LIKE 'CRPT-%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'crpt_%'")
db.execute("DELETE FROM users WHERE username LIKE 'crpt_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'CRPT %'")
db.commit()

plat.post("/orgs/new", data={"name": "CRPT Acme"})
plat.post("/orgs/new", data={"name": "CRPT Globex"})
acme = db.execute("SELECT id FROM orgs WHERE name='CRPT Acme'").fetchone()[0]
glob = db.execute("SELECT id FROM orgs WHERE name='CRPT Globex'").fetchone()[0]
plat.post("/users/save", data={"username": "crpt_a", "password": P, "name": "Crpt A", "email": "ca@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{acme}/member", data={"username": "crpt_a", "role": "tenant_admin"})
plat.post("/users/save", data={"username": "crpt_b", "password": P, "name": "Crpt B", "email": "cb@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{glob}/member", data={"username": "crpt_b", "role": "tenant_admin"})
plat.post("/users/save", data={"username": "crpt_op", "password": P, "name": "Crpt Op", "email": "cop@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{acme}/member", data={"username": "crpt_op", "role": "operator"})
A, Buser, Op = S("crpt_a", P), S("crpt_b", P), S("crpt_op", P)

today = date.today()
fr = (today - timedelta(days=30)).isoformat()
to = today.isoformat()

def add_asset(name, oid, status="up"):
    db.execute("INSERT INTO assets(name,type,vendor,model,status,org_id,ip,last_seen) VALUES(?,?,?,?,?,?,?,?)",
               (name, "Firewall", "Palo Alto Networks", "PA-440", status, oid, "10.9.9.1", today.isoformat()))
    return db.execute("SELECT id FROM assets WHERE name=?", (name,)).fetchone()[0]

aid_a = add_asset("CRPT-A-FW", acme, "up")
aid_b = add_asset("CRPT-B-FW", glob, "down")
db.execute("INSERT INTO asset_lifecycle(asset_id,org_id,scope,field,date,vendor_term,source,accepted_ts,accepted_by) VALUES(?,?,?,?,?,?,?,?,?)",
           (aid_a, acme, "hardware", "eol", (today + timedelta(days=40)).isoformat(), "eol", "e2e", "now", "e2e"))
db.execute("""INSERT INTO findings(asset_id,source,ref,title,severity,status,ts,kind,first_seen)
              VALUES(?,?,?,?,?,?,?,?,?)""",
           (aid_a, "e2e", "CRPT-1", "CRPT open finding", "High", "Open", today.isoformat(), "vuln", today.isoformat()))
db.execute("""INSERT INTO findings(asset_id,source,ref,title,severity,status,ts,kind,first_seen,fixed_ts)
              VALUES(?,?,?,?,?,?,?,?,?,?)""",
           (aid_b, "e2e", "CRPT-2", "CRPT other-tenant finding", "Critical", "Open", today.isoformat(), "vuln", today.isoformat(), None))
db.execute("""INSERT INTO certs(name,host,port,not_after,status,org_id) VALUES(?,?,?,?,?,?)""",
           ("CRPT-A-cert", "acme.example", 443, (today + timedelta(days=10)).isoformat(), "ok", acme))
db.execute("""INSERT INTO certs(name,host,port,not_after,status,org_id) VALUES(?,?,?,?,?,?)""",
           ("CRPT-B-cert", "globex.example", 443, (today + timedelta(days=5)).isoformat(), "ok", glob))
db.execute("""INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id)
              VALUES(?,?,?,?,?,?,?,?)""",
           ("CRPT-A-tix", "demo", "crpt_a", "Network", "Medium", "Open", today.isoformat(), acme))
db.execute("""INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id)
              VALUES(?,?,?,?,?,?,?,?)""",
           ("CRPT-B-tix", "demo", "crpt_b", "Network", "High", "Open", today.isoformat(), glob))
db.execute("""INSERT INTO changes(title,description,change_type,risk,requester,status,start,end,org_id)
              VALUES(?,?,?,?,?,?,?,?,?)""",
           ("CRPT-A-chg", "demo", "Standard", "Low", "crpt_a", "Scheduled", today.isoformat(), today.isoformat(), acme))
db.execute("""INSERT INTO poam_plans(org_id,system_name,org_display,date_this,created,updated,created_by)
              VALUES(?,?,?,?,?,?,?)""",
           (acme, "CRPT Acme Sys", "CRPT Acme", today.isoformat(), today.isoformat(), today.isoformat(), "e2e"))
pid = db.execute("SELECT id FROM poam_plans WHERE system_name='CRPT Acme Sys'").fetchone()[0]
db.execute("""INSERT INTO poam_items(plan_id,org_id,item_key,weakness,status,risk_level,scheduled_completion,updated)
              VALUES(?,?,?,?,?,?,?,?)""",
           (pid, acme, "CRPT-1", "CRPT weakness", "Ongoing", "High", (today + timedelta(days=90)).isoformat(), today.isoformat()))
db.execute("""INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,?,?,?,?,?,?)""",
           (aid_a, today.isoformat(), "abc", 12, "set foo", "e2e", "e2e"))
db.commit()

# Form loads for platform + tenant admin
r = plat.get("/reports/customer")
assert r.status_code == 200 and "Customer report" in r.text
assert "CRPT Acme" in r.text and "CRPT Globex" in r.text
ok("platform form lists customers")

r = A.get("/reports/customer")
assert r.status_code == 200 and "CRPT Acme" in r.text
assert "CRPT Globex" not in r.text
ok("tenant admin sees only own customer")

# Operator denied
r = Op.get("/reports/customer")
assert r.status_code in (403, 401) or "Tenant admin" in r.text or "administrator" in r.text.lower() or "Forbidden" in r.text
ok("operator blocked from customer report")

# Generate for Acme — tenant A
r = A.post("/reports/customer", data={"org_id": str(acme), "date_from": fr, "date_to": to})
assert r.status_code == 200
assert "Report ready" in r.text or "CRPT-A-FW" in r.text
page = A.get(f"/reports/customer?org={acme}&date_from={fr}&date_to={to}").text
assert "CRPT-A-FW" in page
assert "CRPT-B-FW" not in page
assert "CRPT open finding" in page
assert "CRPT other-tenant finding" not in page
assert "CRPT-A-cert" in page and "CRPT-B-cert" not in page
assert "CRPT-A-tix" in page and "CRPT-B-tix" not in page
assert "CRPT weakness" in page
assert "CRPT-A-chg" in page
ok("HTML report tenant-isolated")

# Cross-tenant blocked
r = A.get(f"/reports/customer?org={glob}&date_from={fr}&date_to={to}")
assert r.status_code in (403, 404) or "Tenant admin" in r.text or "Forbidden" in r.text or "CRPT-B-FW" not in r.text
ok("cannot pull other customer report")

# XLSX
xlsx = A.get(f"/reports/customer.xlsx?org={acme}&date_from={fr}&date_to={to}")
assert xlsx.status_code == 200
ct = xlsx.headers.get("content-type", "")
assert "spreadsheet" in ct or "octet-stream" in ct
assert xlsx.content[:2] == b"PK"
assert "CRPT-B" not in xlsx.content.decode("latin-1", errors="ignore")
ok("XLSX download on-demand")

# Platform can generate either
page = plat.get(f"/reports/customer?org={glob}&date_from={fr}&date_to={to}").text
assert "CRPT-B-FW" in page and "CRPT-A-FW" not in page
ok("platform admin can report any customer")

print("ALL customer report OK")
