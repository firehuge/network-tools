"""Finance tenant unlock (PR #12): contracts/budgets org_id, aggregates/export scoped, circuits note. Usage: BASE."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; P2 = "Fin-Tenant-Pass-9!"
def clean():
    db.execute("DELETE FROM contracts WHERE name LIKE 'FIN-%'"); db.execute("DELETE FROM budgets WHERE category LIKE 'FIN-%' OR category='Cloud' AND org_id IN (SELECT id FROM orgs WHERE name LIKE 'FIN %')")
    db.execute("DELETE FROM cloud_costs WHERE account_id IN (SELECT id FROM cloud_accounts WHERE name LIKE 'FIN-%')")
    db.execute("DELETE FROM cloud_accounts WHERE name LIKE 'FIN-%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'FIN-%'"); db.execute("DELETE FROM circuits WHERE circuit_id LIKE 'FIN-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'fin_t_%'"); db.execute("DELETE FROM users WHERE username LIKE 'fin_t_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'FIN %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B}); c.post("/login", data={"username": u, "password": p}); return c
plat = C("admin", pw)
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"FIN {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"FIN {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem in (("fin_t_a", ("A", "tenant_admin")), ("fin_t_aro", ("A", "readonly")), ("fin_t_b", ("B", "tenant_admin"))):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": "Finance,Network"}); plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, Bc = C("fin_t_a", P2), C("fin_t_aro", P2), C("fin_t_b", P2)
assert "Finance" in A.get("/finance").text and "temporary" not in A.get("/finance").text.lower(); ok("tenant opens /finance")
assert "Unassigned circuits" in A.get("/finance").text; ok("circuits omission note shown")
assert ARO.post("/finance/contract", data={"name": "FIN-ro", "org_id": str(O["A"]), "cost": "1", "renewal_date": "2027-01-01"}).status_code == 403; ok("readonly cannot create contract")
r = A.post("/finance/contract", data={"name": "FIN-A-Support", "vendor": "Acme", "kind": "Support", "category": "Network", "cost": "1000", "renewal_date": "2027-06-01", "org_id": str(O["A"])})
assert r.status_code == 303
cidA = db.execute("SELECT id, org_id FROM contracts WHERE name='FIN-A-Support'").fetchone()
assert cidA[1] == O["A"]; ok("contract stamps org_id")
Bc.post("/finance/contract", data={"name": "FIN-B-Support", "category": "Network", "cost": "5000", "renewal_date": "2027-06-01", "org_id": str(O["B"])})
assert "FIN-A-Support" in A.get("/finance").text and "FIN-B-Support" not in A.get("/finance").text; ok("contract list scoped")
assert "FIN-B-Support" in Bc.get("/finance").text and "FIN-A-Support" not in Bc.get("/finance").text; ok("B cannot see A contract")
assert ARO.post(f"/finance/contract/{cidA[0]}/delete").status_code == 403 and Bc.post(f"/finance/contract/{cidA[0]}/delete").status_code == 404; ok("delete: readonly 403, other 404")
# budgets
assert A.post("/finance/budget", data={"fy": "2027", "category": "Cloud", "amount": "100", "org_id": str(O["A"])}).status_code == 303
assert Bc.post("/finance/budget", data={"fy": "2027", "category": "Cloud", "amount": "99999", "org_id": str(O["B"])}).status_code == 303
# cloud cost only for A
ca = db.execute("INSERT INTO cloud_accounts(provider,partition,name,status,org_id) VALUES('aws','commercial','FIN-A-cloud','ok',?)", (O["A"],)).lastrowid
db.execute("INSERT INTO cloud_costs(account_id,day,service,cost,source) VALUES(?,?,?,?,?)", (ca, "2026-11-01", "EC2", 40.0, "test"))
cb = db.execute("INSERT INTO cloud_accounts(provider,partition,name,status,org_id) VALUES('aws','commercial','FIN-B-cloud','ok',?)", (O["B"],)).lastrowid
db.execute("INSERT INTO cloud_costs(account_id,day,service,cost,source) VALUES(?,?,?,?,?)", (cb, "2026-11-01", "EC2", 777.0, "test")); db.commit()
# unowned circuit should not inflate tenant Network
db.execute("INSERT INTO circuits(carrier,circuit_id,monthly_cost,contract_id,asset_id) VALUES('X','FIN-orphan',9999,NULL,NULL)"); db.commit()
pgA = A.get("/finance?fy=2027").text
assert "FIN-A-Support" in pgA
assert "777" not in pgA and "99999" not in pgA.replace(",",""); ok("no cross-tenant budget/spend in A page")
pgB = Bc.get("/finance?fy=2027").text
assert "777" in pgB; ok("B sees own cloud actual")
# export parity
exA = A.get("/export/contracts").text; exB = Bc.get("/export/contracts").text
assert "FIN-A-Support" in exA and "FIN-B-Support" not in exA and "FIN-B-Support" in exB; ok("contracts export scoped")
ba = A.get("/export/budget").text; assert "Cloud" in ba and "99999" not in ba.replace(",",""); ok("budget export no foreign amount")
# NULL legacy
nul = db.execute("INSERT INTO contracts(name,vendor,kind,category,cost,renewal_date,org_id) VALUES('FIN-Legacy','x','Support','Network',1,'2027-01-01',NULL)").lastrowid; db.commit()
assert "FIN-Legacy" not in A.get("/finance").text and "FIN-Legacy" in plat.get("/finance").text
assert A.post(f"/finance/contract/{nul}/delete").status_code == 404; ok("NULL org legacy global-admin only")
assert "FIN-A-Support" in plat.get("/finance").text and "FIN-B-Support" in plat.get("/finance").text; ok("global admin sees all")
assert A.post("/finance/contract/999999/delete").status_code==404; ok("wrong ID 404")
assert httpx.get(B+"/finance", follow_redirects=False).status_code in (302,303,401,403); ok("logged out denied")
# /sam redirect
r = A.get("/sam", follow_redirects=False); assert r.status_code in (302,303) and "/licenses" in (r.headers.get("location") or ""); ok("/sam redirects to /licenses")
assert A.post(f"/finance/contract/{cidA[0]}/delete").status_code == 303; ok("owner can delete")
clean(); print("ALL FINANCE TENANCY PASS")
