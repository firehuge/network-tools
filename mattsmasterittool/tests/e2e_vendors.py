"""Vendor records tenancy e2e (PR #6): org-owned vendor contacts/accounts, entitlements + vendor cases scoped through
assets, no cross-tenant references, legacy rows global-admin-only, API hook admin-only, duplicate org 409. Usage: BASE.
Refuses to run with alert sinks / active webhooks (no external sends). Never sets a vendor api_hook."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
sinks = [r[0] for r in db.execute("SELECT k FROM settings WHERE k IN ('webhook_url','splunk_hec_url','smtp_host','alert_emails') AND COALESCE(v,'')!=''")]
assert not sinks and not db.execute("SELECT COUNT(*) FROM webhooks WHERE active=1").fetchone()[0], "refusing: alert sinks configured (no external sends)"
P2 = "Vendor-Tenant-Pass-9!"
def clean():
    db.execute("DELETE FROM vendor_cases WHERE summary LIKE 'VT-%'"); db.execute("DELETE FROM entitlements WHERE contract_id LIKE 'VT-%'")
    db.execute("DELETE FROM tickets WHERE description LIKE 'VT-%'"); db.execute("DELETE FROM vendors WHERE name LIKE 'VT %'"); db.execute("DELETE FROM assets WHERE name LIKE 'vt-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'vt_%'"); db.execute("DELETE FROM users WHERE username LIKE 'vt_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'VT %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
a = C("admin", pw)
for n in ("A", "B", "C"): assert a.post("/orgs/new", data={"name": f"VT {n}"}).status_code == 303
assert a.post("/orgs/new", data={"name": "VT A"}).status_code == 409; ok("duplicate org name -> 409 (was 500)")
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"VT {n}",)).fetchone()[0] for n in ("A", "B", "C")}
for un, grp, mem in (("vt_a", "Server", [("A", "tenant_admin")]), ("vt_aro", "Auditor", [("A", "readonly")]), ("vt_aro2", "Server", [("A", "readonly")]),
                     ("vt_b", "Server", [("B", "operator")]), ("vt_c", "Server", [("C", "tenant_admin")]), ("vt_isso", "ISSO", [("A", "isso"), ("B", "isso")])):
    a.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": grp})
    for o, role in mem: a.post(f"/orgs/{O[o]}/member", data={"username": un, "role": role})
A, ARO, ARO2, Bc, Cc, IS = (C(x, P2) for x in ("vt_a", "vt_aro", "vt_aro2", "vt_b", "vt_c", "vt_isso"))
for nm, o in (("vt-a-srv", "A"), ("vt-b-srv", "B")): db.execute("INSERT INTO assets(name,type,serial,org_id) VALUES(?,?,?,?)", (nm, "Server", f"SN-{nm}", O[o]))
db.commit(); AS = {r["name"]: r["id"] for r in db.execute("SELECT id,name FROM assets WHERE name LIKE 'vt-%'")}
# legacy (unowned) vendor with private contact data, created by global admin with no org
assert a.post("/vendors/save", data={"name": "VT Legacy", "phone": "LEGACY-PHONE-555", "account_id": "LEGACY-ACCT"}).status_code == 303
leg = db.execute("SELECT id, org_id FROM vendors WHERE name='VT Legacy'").fetchone(); assert leg["org_id"] is None; ok("global admin creates unowned (global-admin-only) vendor")
assert A.post("/vendors/save", data={"name": "VT Acme", "phone": "A-PHONE"}).status_code == 400; ok("tenant create without org rejected")
assert A.post("/vendors/save", data={"name": "VT Acme", "org_id": O["B"]}).status_code == 403; ok("A cannot create in B")
assert ARO2.post("/vendors/save", data={"name": "VT Acme", "org_id": O["A"]}).status_code == 403 and ARO.post("/vendors/save", data={"name": "VT X", "org_id": O["A"]}).status_code == 403; ok("readonly cannot create")
assert A.post("/vendors/save", data={"name": "VT Acme", "org_id": O["A"], "api_hook": "http://127.0.0.1:9/x"}).status_code == 403; ok("tenant cannot set outbound API hook")
A.post("/vendors/save", data={"name": "VT Acme", "org_id": O["A"], "phone": "A-PHONE", "account_id": "A-ACCT-SECRET"})
Bc.post("/vendors/save", data={"name": "VT Acme", "org_id": O["B"], "phone": "B-PHONE", "account_id": "B-ACCT-SECRET"})
vA = db.execute("SELECT id FROM vendors WHERE name='VT Acme' AND org_id=?", (O["A"],)).fetchone()[0]; vB = db.execute("SELECT id FROM vendors WHERE name='VT Acme' AND org_id=?", (O["B"],)).fetchone()[0]
assert vA != vB and db.execute("SELECT phone FROM vendors WHERE id=?", (vA,)).fetchone()[0] == "A-PHONE"; ok("same name in A and B are separate records (no cross-tenant upsert overwrite)")
A.post("/vendors/save", data={"name": "VT Acme", "org_id": O["A"], "phone": "A-PHONE-2", "account_id": "A-ACCT-SECRET"})
assert db.execute("SELECT phone FROM vendors WHERE id=?", (vB,)).fetchone()[0] == "B-PHONE" and db.execute("SELECT phone FROM vendors WHERE id=?", (vA,)).fetchone()[0] == "A-PHONE-2"; ok("A re-save updates only A's row")
assert Bc.post("/vendors/save", data={"vid": vA, "name": "VT Pwn"}).status_code == 404 and A.post("/vendors/save", data={"vid": leg["id"], "name": "VT Pwn"}).status_code == 404; ok("edit of B's/legacy vendor by guessed id -> 404")
assert ARO2.post("/vendors/save", data={"vid": vA, "name": "VT Pwn"}).status_code == 403; ok("readonly edit 403")
assert db.execute("SELECT COUNT(*) FROM vendors WHERE name='VT Pwn'").fetchone()[0] == 0; ok("no tampering persisted")
# entitlements: cross refs
assert A.post("/vendors/entitlement", data={"vendor_id": vB, "asset_id": AS["vt-a-srv"], "contract_id": "VT-x"}).status_code == 404; ok("A entitlement with B's vendor 404")
assert A.post("/vendors/entitlement", data={"vendor_id": vA, "asset_id": AS["vt-b-srv"], "contract_id": "VT-x"}).status_code == 404; ok("A entitlement on B's asset 404")
assert A.post("/vendors/entitlement", data={"vendor_id": leg["id"], "asset_id": AS["vt-a-srv"], "contract_id": "VT-x"}).status_code == 404; ok("legacy vendor reference 404")
assert IS.post("/vendors/entitlement", data={"vendor_id": vA, "asset_id": AS["vt-b-srv"], "contract_id": "VT-x"}).status_code == 404; ok("multi-tenant ISSO cannot cross-link A vendor to B asset")
assert ARO2.post("/vendors/entitlement", data={"vendor_id": vA, "asset_id": AS["vt-a-srv"], "contract_id": "VT-x"}).status_code == 403; ok("readonly entitlement 403")
assert A.post("/vendors/entitlement", data={"vendor_id": vA, "asset_id": AS["vt-a-srv"], "contract_id": "VT-A-CONTRACT"}).status_code == 303
assert Bc.post("/vendors/entitlement", data={"vendor_id": vB, "asset_id": AS["vt-b-srv"], "contract_id": "VT-B-CONTRACT"}).status_code == 303; ok("own entitlements created")
assert db.execute("SELECT COUNT(*) FROM entitlements WHERE contract_id='VT-x'").fetchone()[0] == 0; ok("no cross-tenant entitlement persisted")
# cases
assert A.post("/cases/new", data={"vendor_id": vB, "asset_id": AS["vt-a-srv"], "summary": "VT-x"}).status_code == 404 and A.post("/cases/new", data={"vendor_id": vA, "asset_id": AS["vt-b-srv"], "summary": "VT-x"}).status_code == 404; ok("case with foreign vendor/asset 404")
assert A.post("/cases/new", data={"vendor_id": vA, "summary": "VT-x"}).status_code == 400; ok("tenant asset-less case refused (would be invisible/unowned)")
tB = db.execute("INSERT INTO tickets(title,description,requester,status,org_id) VALUES('VT b','VT-b','vt_b','New',?)", (O["B"],)).lastrowid; db.commit()
assert A.post("/cases/new", data={"vendor_id": vA, "asset_id": AS["vt-a-srv"], "ticket_id": tB, "summary": "VT-x"}).status_code == 404; ok("case attached to guessed foreign ticket 404")
assert ARO2.post("/cases/new", data={"vendor_id": vA, "asset_id": AS["vt-a-srv"], "summary": "VT-x"}).status_code == 403; ok("readonly case 403")
r = A.post("/cases/new", data={"vendor_id": vA, "asset_id": AS["vt-a-srv"], "summary": "VT-A-CASE"}); assert r.status_code == 303 and "/cases/" in r.headers["location"]
r = Bc.post("/cases/new", data={"vendor_id": vB, "asset_id": AS["vt-b-srv"], "summary": "VT-B-CASE"}); assert r.status_code == 303
cA = db.execute("SELECT id, ticket_id FROM vendor_cases WHERE summary='VT-A-CASE'").fetchone(); cB = db.execute("SELECT id FROM vendor_cases WHERE summary='VT-B-CASE'").fetchone()[0]
assert db.execute("SELECT org_id FROM tickets WHERE id=?", (cA["ticket_id"],)).fetchone()[0] == O["A"]; ok("case ticket owned by A")
assert db.execute("SELECT COUNT(*) FROM vendor_cases WHERE summary='VT-x'").fetchone()[0] == 0 and db.execute("SELECT COUNT(*) FROM ticket_notes WHERE ticket_id=?", (tB,)).fetchone()[0] == 0; ok("no foreign case/note persisted")
assert Bc.get(f"/cases/{cA['id']}").status_code == 404 and Cc.get(f"/cases/{cA['id']}").status_code == 404 and A.get(f"/cases/{cA['id']}").status_code == 200; ok("case view guessed id 404 cross-tenant")
assert Bc.post(f"/cases/{cA['id']}/update", data={"case_no": "PWN"}).status_code == 404 and ARO2.post(f"/cases/{cA['id']}/update", data={"case_no": "PWN"}).status_code == 403; ok("case update cross-tenant 404, readonly 403")
assert (db.execute("SELECT case_no FROM vendor_cases WHERE id=?", (cA["id"],)).fetchone()[0] or "") != "PWN"; ok("case untouched")
# reads: page, export, case_new list, filters
def page(c, org=0): r = c.get("/vendors", params={"org": org} if org else None); return r.status_code, r.text
_, pa = page(A); _, pb = page(Bc); _, pc = page(Cc); _, pi = page(IS)
assert "A-ACCT-SECRET" in pa and "B-ACCT-SECRET" not in pa and "LEGACY-ACCT" not in pa and "VT-B-CONTRACT" not in pa and "VT-B-CASE" not in pa; ok("A page: own vendor/contract/case only, no B, no legacy contacts")
assert "B-ACCT-SECRET" in pb and "A-ACCT-SECRET" not in pb and "VT Legacy" not in pb; ok("B page isolated")
assert "VT Acme" not in pc and "VT Legacy" not in pc and "vt-a-srv" not in pc; ok("C sees nothing of A/B/legacy")
assert "A-ACCT-SECRET" in pi and "B-ACCT-SECRET" in pi and "LEGACY-ACCT" not in pi; ok("multi-tenant ISSO sees A∪B, not legacy")
assert page(A, O["B"])[0] == 403 and page(IS, O["C"])[0] == 403; ok("tenant filter outside scope 403")
_, pg = page(a); _, pgA = page(a, O["A"])
assert all(x in pg for x in ("A-ACCT-SECRET", "B-ACCT-SECRET", "LEGACY-ACCT")) and "A-ACCT-SECRET" in pgA and "B-ACCT-SECRET" not in pgA and "LEGACY-ACCT" not in pgA; ok("global admin all + tenant filter")
for fmt in ("csv",):
    ea = A.get("/export/vendor_cases", params={"fmt": fmt}).text; eg = a.get("/export/vendor_cases", params={"fmt": fmt}).text
    assert "A-PHONE" not in ea and str(cB) not in [l.split(",")[0] for l in ea.splitlines()[1:]] and len(eg.splitlines()) >= len(ea.splitlines()); ok("vendor_cases export scoped")
cn = A.get("/cases/new", params={"vendor_id": vB}).text; assert "B-PHONE" not in cn and "VT Legacy" not in cn and "LEGACY-PHONE" not in cn; ok("case draft page: guessed vendor id leaks nothing")
clean(); print("ALL VENDORS PASS")
