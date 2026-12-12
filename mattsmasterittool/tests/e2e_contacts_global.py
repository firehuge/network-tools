"""Contacts for a global administrator with no customer selected (TEST had zero customers: GET /contacts/update
returned raw {"detail":"No customer is in your scope"}). Global (internal) contacts, tenant scoping, and friendly
HTML errors for browser requests while API/JSON clients keep JSON. Fixtures CG-* / cg_*; no notifications."""
import os, re, sys, sqlite3, httpx
from tests.isolation import require_isolated; require_isolated()
B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ.get("E2E_DB") or os.environ["ITOPS_DB"], timeout=30); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
HTML = {"Accept": "text/html,application/xhtml+xml"}
P2 = "Cg-Tenant-Pass-9!"
def C(un, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B, **HTML}); c.post("/login", data={"username": un, "password": p}); return c
def clean():
    for r in db.execute("SELECT id FROM customer_contacts WHERE name LIKE 'CG-%'"): db.execute("DELETE FROM customer_contact_roles WHERE contact_id=?", (r[0],))
    db.execute("DELETE FROM customer_contacts WHERE name LIKE 'CG-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'cg_%'"); db.execute("DELETE FROM users WHERE username LIKE 'cg_%'")
    db.execute("DELETE FROM orgs WHERE name LIKE 'CG %'"); db.commit()
clean()
adm = C("admin", pw)
# 1) the reported page: global admin, browser GET -> HTML page, never raw JSON
r = adm.get("/contacts/update")
assert r.status_code == 200 and '"detail"' not in r.text and "Update our contacts" in r.text, (r.status_code, r.text[:200]); ok("global admin GET /contacts/update renders (no raw JSON)")
assert 'value="global"' in r.text or "global (internal / MSP) contacts" in r.text.lower(); ok("Global (internal / MSP) choice offered to the global admin")
# 2) create + update a global contact through the browser form
r = adm.post("/contacts/update", data={"org_id": "global", "name": "CG-Global-NOC", "email": "noc@example.invalid", "active": "1"})
assert r.status_code == 303 and "org=global" in r.headers["location"], (r.status_code, r.text[:200])
row = db.execute("SELECT id, org_id FROM customer_contacts WHERE name='CG-Global-NOC'").fetchone(); assert row and row["org_id"] is None; ok("global admin created a global contact (org_id NULL)")
r = adm.post("/contacts/update", data={"org_id": "global", "contact_id": str(row["id"]), "name": "CG-Global-NOC", "title": "Night shift", "active": "1"})
assert r.status_code == 303 and db.execute("SELECT title FROM customer_contacts WHERE id=?", (row["id"],)).fetchone()[0] == "Night shift"; ok("global admin updated the global contact")
assert "CG-Global-NOC" in adm.get("/contacts?org=global").text and "CG-Global-NOC" in adm.get("/contacts").text; ok("global contact listed (Global filter and all-in-scope)")
assert "CG-Global-NOC" in adm.get(f"/contacts/{row['id']}").text; ok("global contact edit page opens")
r = adm.post("/contacts/new", data={"org_id": "global", "name": "CG-Global-2", "active": "1"}); assert r.status_code == 303; ok("global contact via /contacts/new")
# 3) customer contact still works for the global admin
adm.post("/orgs/new", data={"name": "CG Acme"}); oid = db.execute("SELECT id FROM orgs WHERE name='CG Acme'").fetchone()[0]
r = adm.post("/contacts/update", data={"org_id": str(oid), "name": "CG-Acme-PM", "active": "1"}); assert r.status_code == 303
assert db.execute("SELECT org_id FROM customer_contacts WHERE name='CG-Acme-PM'").fetchone()[0] == oid; ok("global admin created a customer contact")
# 4) tenant users: scoped, cannot see or write global contacts, friendly HTML errors
for un, groups in (("cg_t", "Network"), ("cg_none", "Network")):
    adm.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": groups})
adm.post(f"/orgs/{oid}/member", data={"username": "cg_t", "role": "tenant_admin"})
t = C("cg_t", P2)
txt = t.get("/contacts").text; assert "CG-Acme-PM" in txt and "CG-Global-NOC" not in txt; ok("tenant sees own customer contacts, not global ones")
r = t.post("/contacts/update", data={"org_id": "global", "name": "CG-Sneaky", "active": "1"})
assert r.status_code == 403 and "text/html" in r.headers.get("content-type", "") and "Only a global administrator" in r.text and '"detail"' not in r.text, (r.status_code, r.text[:200])
assert not db.execute("SELECT 1 FROM customer_contacts WHERE name='CG-Sneaky'").fetchone(); ok("tenant blocked from global contacts with a readable HTML page")
r = t.get("/contacts?org=global"); assert r.status_code == 403, (r.status_code, r.text[:300]); ok("tenant cannot list global contacts")
r = t.post(f"/contacts/{row['id']}", data={"org_id": str(oid), "name": "CG-Moved"}); assert r.status_code in (400, 403, 404) and db.execute("SELECT org_id FROM customer_contacts WHERE id=?", (row["id"],)).fetchone()[0] is None, (r.status_code, r.text[:300]); ok("tenant cannot pull a global contact into its customer")
r = t.post("/contacts/update", data={"org_id": str(oid), "name": "CG-Acme-Fin", "active": "1"}); assert r.status_code == 303; ok("tenant admin saves own customer contact")
n = C("cg_none", P2); r = n.get("/contacts/update")
assert r.status_code == 200 and "No customer is assigned" in r.text and '"detail"' not in r.text; ok("user with no customer gets a friendly page")
# 5) machine clients keep JSON
r = httpx.get(B + "/api/v1/assets", headers={"Accept": "application/json"}); assert r.status_code == 401 and r.json().get("detail"); ok("API errors stay JSON")
r = adm.get("/contacts/999999"); assert r.status_code == 404 and "text/html" in r.headers["content-type"] and "Contact not found" in r.text; ok("browser 404 is an HTML page with the reason")
clean()
print("ALL CONTACTS GLOBAL PASS")
