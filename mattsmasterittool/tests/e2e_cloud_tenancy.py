"""Cloud tenant unlock (PR #12): A/B isolation, stub sync, creds never cross-tenant, export, price. No live providers. Usage: BASE."""
import os, re, sys, sqlite3, httpx, csv, io
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
assert os.environ.get("ITOPS_CLOUD_STUB") == "1", "ITOPS_CLOUD_STUB=1 required"
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; P2 = "Cld-Tenant-Pass-9!"
def clean():
    aids = [r[0] for r in db.execute("SELECT id FROM cloud_accounts WHERE name LIKE 'CLD-%'")]
    for a in aids:
        db.execute("DELETE FROM cloud_costs WHERE account_id=?", (a,)); db.execute("DELETE FROM cloud_resources WHERE account_id=?", (a,))
    db.execute("DELETE FROM cloud_accounts WHERE name LIKE 'CLD-%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'CLD-%-vm' OR serial LIKE 'stub/%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'cld_%'"); db.execute("DELETE FROM users WHERE username LIKE 'cld_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'CLD %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B}); c.post("/login", data={"username": u, "password": p}); return c
plat = C("admin", pw)
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"CLD {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"CLD {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem in (("cld_a", ("A", "tenant_admin")), ("cld_aro", ("A", "readonly")), ("cld_b", ("B", "tenant_admin"))):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": "Finance,Network"}); plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, Bc = C("cld_a", P2), C("cld_aro", P2), C("cld_b", P2)
assert "Cloud" in A.get("/cloud").text and "temporary" not in A.get("/cloud").text.lower(); ok("tenant opens /cloud")
assert ARO.post("/cloud/account", data={"provider": "aws", "name": "CLD-ro", "org_id": str(O["A"]), "access_key": "AKIA", "secret_key": "SECRET"}).status_code == 403; ok("readonly cannot create")
r = A.post("/cloud/account", data={"provider": "aws", "partition": "commercial", "name": "CLD-A", "org_id": str(O["A"]), "access_key": "AKIAA_SECRET_A", "secret_key": "SECRETA_VALUE", "regions": "us-east-1"})
assert r.status_code == 303; aidA = db.execute("SELECT id, org_id, creds_enc FROM cloud_accounts WHERE name='CLD-A'").fetchone()
assert aidA[1] == O["A"] and "SECRETA" not in (aidA[2] or "") and "AKIAA" not in (aidA[2] or ""); ok("create stamps org; creds encrypted")
r = Bc.post("/cloud/account", data={"provider": "aws", "name": "CLD-B", "org_id": str(O["B"]), "access_key": "AKIAB", "secret_key": "SECRETB"})
aidB = db.execute("SELECT id FROM cloud_accounts WHERE name='CLD-B'").fetchone()[0]
pg = A.get("/cloud").text
assert "CLD-A" in pg and "CLD-B" not in pg and "SECRETA_VALUE" not in pg and "AKIAA_SECRET_A" not in pg; ok("list scoped; secrets absent from page")
assert Bc.get("/cloud").text.count("CLD-A") == 0; ok("B cannot see A account")
assert ARO.post(f"/cloud/{aidA[0]}/sync").status_code == 403 and Bc.post(f"/cloud/{aidA[0]}/sync").status_code == 404; ok("sync: readonly 403, other tenant 404")
assert A.post(f"/cloud/{aidA[0]}/sync").status_code == 303
st = db.execute("SELECT status FROM cloud_accounts WHERE id=?", (aidA[0],)).fetchone()[0]
assert "stub" in st.lower() and db.execute("SELECT COUNT(*) FROM cloud_resources WHERE account_id=?", (aidA[0],)).fetchone()[0] >= 1; ok("stub sync writes resources")
# ownership recheck: flip org then sync as admin simulating job with expect_org
db.execute("UPDATE cloud_accounts SET org_id=? WHERE id=?", (O["B"], aidA[0])); db.commit()
# tenant A can no longer see it
assert A.post(f"/cloud/{aidA[0]}/sync").status_code == 404
db.execute("UPDATE cloud_accounts SET org_id=? WHERE id=?", (O["A"], aidA[0])); db.commit(); ok("cross-tenant sync blocked after ownership change")
# scheduled-style sync with expect_org mismatch
sys.path.insert(0, ".")
os.environ["ITOPS_CLOUD_STUB"] = "1"
from app import cloud as cloudmod
from app.db import q as dq  # uses env ITOPS_DB from baseline
msg = cloudmod.sync(aidA[0], expect_org=O["B"])
assert "ownership" in msg.lower() or "blocked" in msg.lower(); ok("sync expect_org recheck blocks")
cloudmod.sync(aidA[0], expect_org=O["A"])  # ok
# FOCUS import scoped
csv_body = "ProviderName,SubAccountName,ChargePeriodStart,BilledCost,ServiceName,Tags\nAmazon Web Services,CLD-FOCUS,2026-01-15,9.99,EC2,\"{}\"\n"
r = A.post("/cloud/focus", files={"file": ("f.csv", csv_body, "text/csv")}, data={"org_id": str(O["A"])})
assert r.status_code == 303
assert db.execute("SELECT org_id FROM cloud_accounts WHERE name='CLD-FOCUS'").fetchone()[0] == O["A"]; ok("FOCUS new account stamped to org")
assert "CLD-FOCUS" not in Bc.get("/cloud").text; ok("FOCUS account not visible to B")
# exports
exA = A.get("/export/cloud_costs").text + A.get("/export/cloud_resources").text
exB = Bc.get("/export/cloud_costs").text + Bc.get("/export/cloud_resources").text
assert "CLD-A" in exA and "CLD-B" not in exA and "CLD-A" not in exB; ok("export parity scoped")
# price
az = A.get("/cloud/price", params={"provider": "azure", "sku": "Standard_D2s_v5", "region": "eastus"})
assert az.status_code == 200  # may be None hourly if API blocked in sandbox — still 200
aws = A.get("/cloud/price", params={"provider": "aws", "sku": "t3.micro", "region": "us-east-1"})
assert "account_id" in aws.text.lower() or aws.json().get("hourly_usd") is None; ok("AWS price refuses ambient creds")
aws2 = Bc.get("/cloud/price", params={"provider": "aws", "account_id": aidA[0], "sku": "t3.micro", "region": "us-east-1"})
assert aws2.status_code == 404; ok("AWS price other-tenant account 404")
assert "CLD-A" in plat.get("/cloud").text and "CLD-B" in plat.get("/cloud").text; ok("global admin sees all")
assert httpx.get(B+"/cloud", follow_redirects=False).status_code in (302,303,401,403); ok("logged out denied")
# delete
assert Bc.post(f"/cloud/{aidA[0]}/delete", data={"confirm": "yes"}).status_code == 404
assert A.post(f"/cloud/{aidA[0]}/delete", data={"confirm": "yes"}).status_code == 303
assert db.execute("SELECT COUNT(*) FROM cloud_accounts WHERE id=?", (aidA[0],)).fetchone()[0] == 0; ok("owner can delete; foreign cannot")
clean(); print("ALL CLOUD TENANCY PASS")
