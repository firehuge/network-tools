"""Customer setup + legacy assign (stacked on PR #12). Global-admin only; dry-run/confirm/undo; tenants denied.
Usage: BASE. Uses fixture rows only — never remaps existing demo ownership permanently (undo at end)."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P2 = "Setup-Tenant-Pass-9!"
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    c.post("/login", data={"username": u, "password": p}); return c
def clean():
    db.execute("DELETE FROM org_assign_items"); db.execute("DELETE FROM org_assign_batches")
    db.execute("DELETE FROM customer_setup WHERE org_name LIKE 'SETUP %' OR actor LIKE 'setup_%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'setup_%'")
    db.execute("DELETE FROM users WHERE username LIKE 'setup_%'")
    # remove fixture assets we stamped
    db.execute("DELETE FROM assets WHERE name LIKE 'SETUP-FIX-%'")
    db.execute("DELETE FROM contracts WHERE name LIKE 'SETUP-FIX-%'")
    db.execute("DELETE FROM orgs WHERE name LIKE 'SETUP %'")
    db.commit()
clean()
plat = C("admin", pw)
# --- tenant denied ---
plat.post("/orgs/new", data={"name": "SETUP DenyOrg"})
oid_deny = db.execute("SELECT id FROM orgs WHERE name='SETUP DenyOrg'").fetchone()[0]
plat.post("/users/save", data={"username": "setup_ten", "password": P2, "name": "t", "email": "t@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{oid_deny}/member", data={"username": "setup_ten", "role": "tenant_admin"})
ten = C("setup_ten", P2)
assert ten.get("/setup/customer").status_code == 403; ok("tenant 403 on /setup/customer")
assert ten.get("/setup/assign").status_code == 403; ok("tenant 403 on /setup/assign")
assert ten.post("/setup/assign/preview", data={"org_id": str(oid_deny), "module": "assets"}).status_code == 403; ok("tenant 403 preview")
assert httpx.get(B + "/setup/customer", follow_redirects=False).status_code in (302, 303, 401, 403); ok("logged out denied")
# --- guided setup ---
r = plat.post("/setup/customer/name", data={"name": "SETUP Acme", "notes": "e2e"})
assert r.status_code == 303 and "setup/customer" in (r.headers.get("location") or ""); ok("step1 creates org")
org = db.execute("SELECT id FROM orgs WHERE name='SETUP Acme'").fetchone()[0]
draft = db.execute("SELECT * FROM customer_setup WHERE org_id=? ORDER BY id DESC", (org,)).fetchone()
assert draft["step"] == "admin"; ok("draft at admin step")
# idempotent rename resume
r2 = plat.post("/setup/customer/name", data={"name": "SETUP Acme"})
assert r2.status_code == 303; ok("idempotent resume existing name")
# create tenant admin
r = plat.post("/setup/customer/admin", data={"setup_id": str(draft["id"]), "mode": "create", "username": "setup_adm",
    "password": P2, "full_name": "Setup Admin", "email": "a@e2e.local", "groups": "Finance,Network"})
assert r.status_code == 303
assert db.execute("SELECT role FROM org_members WHERE username='setup_adm' AND org_id=?", (org,)).fetchone()[0] == "tenant_admin"
ok("tenant admin created")
draft = db.execute("SELECT * FROM customer_setup WHERE id=?", (draft["id"],)).fetchone()
r = plat.post("/setup/customer/settings", data={"setup_id": str(draft["id"]), "starter_groups": "Network", "skip": "1"})
assert r.status_code == 303
assert db.execute("SELECT step FROM customer_setup WHERE id=?", (draft["id"],)).fetchone()[0] == "done"; ok("setup complete")
# page loads
assert "Customer setup" in plat.get("/setup/customer").text; ok("setup page renders")
# --- assignment dry-run / confirm / undo ---
# fixture NULL rows
a1 = db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('SETUP-FIX-A1','server','unknown',NULL)").lastrowid
a2 = db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('SETUP-FIX-A2','server','unknown',NULL)").lastrowid
c1 = db.execute("INSERT INTO contracts(name,vendor,kind,category,cost,renewal_date,org_id) VALUES('SETUP-FIX-C1','V','Support','Network',1,'2027-01-01',NULL)").lastrowid
db.commit()
# dry-run
r = plat.post("/setup/assign/preview", data={"org_id": str(org), "module": "assets", "note": "e2e dry", "row": [str(a1), str(a2)]})
assert r.status_code == 303
assert db.execute("SELECT org_id FROM assets WHERE id=?", (a1,)).fetchone()[0] is None; ok("dry-run changed nothing")
batch = db.execute("SELECT * FROM org_assign_batches ORDER BY id DESC LIMIT 1").fetchone()
assert batch["dry_run"] == 1 and batch["org_id"] == org
nitems = db.execute("SELECT COUNT(*) FROM org_assign_items WHERE batch_id=?", (batch["id"],)).fetchone()[0]
assert nitems == 2; ok("dry-run ledger has exact rows")
# confirm
r = plat.post("/setup/assign/confirm", data={"batch_id": str(batch["id"])})
assert r.status_code == 303
assert db.execute("SELECT org_id FROM assets WHERE id=?", (a1,)).fetchone()[0] == org
assert db.execute("SELECT org_id FROM assets WHERE id=?", (a2,)).fetchone()[0] == org; ok("confirm assigned previewed rows")
# contract not in batch stays NULL
assert db.execute("SELECT org_id FROM contracts WHERE id=?", (c1,)).fetchone()[0] is None; ok("unselected rows untouched")
conf = db.execute("SELECT * FROM org_assign_batches WHERE dry_run=0 ORDER BY id DESC LIMIT 1").fetchone()
assert conf["org_id"] == org
# audit
aud = db.execute("SELECT action FROM audit WHERE action LIKE 'org_assign%' ORDER BY id DESC LIMIT 5").fetchall()
assert any("confirm" in a[0] for a in aud) and any("dry-run" in a[0] for a in aud); ok("audit entries present")
# tenant still cannot see assign
assert ten.get("/setup/assign").status_code == 403
# undo
r = plat.post("/setup/assign/undo", data={"batch_id": str(conf["id"])})
assert r.status_code == 303
assert db.execute("SELECT org_id FROM assets WHERE id=?", (a1,)).fetchone()[0] is None
assert db.execute("SELECT org_id FROM assets WHERE id=?", (a2,)).fetchone()[0] is None; ok("undo restored NULL")
# page shows counts
pg = plat.get("/setup/assign").text
assert "Assign existing records" in pg and "Assets" in pg; ok("assign page shows modules")
# readonly platform? skip — global admin path covered; non-admin covered
clean(); print("ALL SETUP/ASSIGN PASS")
