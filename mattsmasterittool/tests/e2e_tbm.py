"""TBM 5.0.1 showback: default tags from contract kind / device type / cloud service, saved tags win, per-customer totals,
circuits x12, device cost / 5 years, cloud costs in the FY, CSV, tenant isolation, read-only roles. Fixtures TBM-* / tbm_*. Usage: BASE."""
import os, re, sys, sqlite3, datetime as dt, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    r = c.post("/login", data={"username": u, "password": p}); assert r.status_code in (302, 303), (u, r.status_code); return c
def clean():
    db.execute("DELETE FROM cloud_costs WHERE account_id IN (SELECT id FROM cloud_accounts WHERE name LIKE 'TBM-%')"); db.execute("DELETE FROM cloud_accounts WHERE name LIKE 'TBM-%'")
    db.execute("DELETE FROM circuits WHERE circuit_id LIKE 'TBM-%'"); db.execute("DELETE FROM contracts WHERE name LIKE 'TBM-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'tbm_%'"); db.execute("DELETE FROM users WHERE username LIKE 'tbm_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'TBM-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'TBM %'"); db.commit()
clean()
today = dt.date.today(); FY = today.year + 1 if today.month >= 10 else today.year; IN_FY = f"{FY}-06-30"
adm = C("admin", pw)
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"TBM {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"TBM {n}",)).fetchone()[0] for n in ("A", "B")}
def ins(sql, args): x = db.execute(sql, args).lastrowid; db.commit(); return x
FW = ins("INSERT INTO assets(name,type,cost,org_id,status) VALUES(?,?,?,?,?)", ("TBM-FW", "Firewall", 5000, O["A"], "up"))
SRV = ins("INSERT INTO assets(name,type,cost,org_id,status) VALUES(?,?,?,?,?)", ("TBM-SRV", "Server", 10000, O["A"], "up"))
ins("INSERT INTO assets(name,type,cost,org_id,status) VALUES(?,?,?,?,?)", ("TBM-OLD", "Server", 9999, O["A"], "retired"))
BFW = ins("INSERT INTO assets(name,type,cost,org_id,status) VALUES(?,?,?,?,?)", ("TBM-B-FW", "Firewall", 2500, O["B"], "up"))
LIC = ins("INSERT INTO contracts(name,vendor,kind,category,cost,renewal_date,org_id) VALUES(?,?,?,?,?,?,?)", ("TBM-EDR", "Acme", "License", "Security", 3000, IN_FY, O["A"]))
SUP = ins("INSERT INTO contracts(name,vendor,kind,category,cost,renewal_date,org_id) VALUES(?,?,?,?,?,?,?)", ("TBM-FW-support", "Acme", "Support", "Network", 1200, IN_FY, O["A"]))
ins("INSERT INTO contracts(name,vendor,kind,category,cost,renewal_date,org_id) VALUES(?,?,?,?,?,?,?)", ("TBM-NEXTYEAR", "Acme", "License", "Server", 777, f"{FY+1}-06-30", O["A"]))
BC = ins("INSERT INTO contracts(name,vendor,kind,category,cost,renewal_date,org_id) VALUES(?,?,?,?,?,?,?)", ("TBM-B-contract", "Acme", "Consulting", "Other", 400, IN_FY, O["B"]))
ins("INSERT INTO circuits(carrier,circuit_id,asset_id,monthly_cost,status) VALUES(?,?,?,?,?)", ("Acme Tel", "TBM-CKT1", FW, 100, "active"))
CA = ins("INSERT INTO cloud_accounts(provider,name,org_id,status) VALUES(?,?,?,?)", ("aws", "TBM-cloud", O["A"], "ok"))
ins("INSERT INTO cloud_costs(account_id,day,service,cost,source) VALUES(?,?,?,?,?)", (CA, IN_FY[:8] + "01", "Amazon EC2", 250, "e2e"))
ins("INSERT INTO cloud_costs(account_id,day,service,cost,source) VALUES(?,?,?,?,?)", (CA, IN_FY[:8] + "02", "Amazon S3", 50, "e2e"))
t = adm.get(f"/finance/tbm?fy={FY}").text
assert "TBM A" in t and "TBM B" in t; ok("showback page per customer")
csvt = adm.get(f"/finance/tbm.csv?fy={FY}").text; L = {l.split(",")[3]: l.split(",") for l in csvt.splitlines()[1:] if ",TBM" in l or "TBM-" in l}
assert L["TBM-EDR"][4:6] == ["Software & SaaS", "Security"] and L["TBM-FW-support"][4:6] == ["Hardware", "Network"]; ok("contract defaults: License -> Software & SaaS, Support -> Hardware; tower from category")
assert L["TBM-FW"][4:8] == ["Hardware", "Network", "", "1000.00"] and L["TBM-SRV"][5] == "Compute"; ok("device cost / 5 years; Firewall -> Network, Server -> Compute")
assert "TBM-OLD" not in L and "TBM-NEXTYEAR" not in L; ok("retired devices and contracts outside the FY are left out")
assert L["Acme Tel TBM-CKT1"][4:8] == ["Telecom", "Network", "", "1200.00"]; ok("circuit monthly x 12 -> Telecom / Network")
assert L["TBM-cloud: Amazon EC2"][4:6] == ["Cloud Services", "Compute"] and L["TBM-cloud: Amazon S3"][5] == "Storage"; ok("cloud costs -> Cloud Services, tower from service")
assert L["TBM-B-contract"][4:6] == ["Outside Services", "Not yet assigned"]; ok("unknown category shows as Not yet assigned")
P = "Tbm-Show-Pass-41!"
for un, org, role, g in (("tbm_afin", "A", "operator", "Finance"), ("tbm_aro", "A", "readonly", "Finance"), ("tbm_bfin", "B", "operator", "Finance")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": g}); adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
AF, ARO, BF = (C(x, P) for x in ("tbm_afin", "tbm_aro", "tbm_bfin"))
tb = BF.get(f"/finance/tbm?fy={FY}").text; assert "TBM-B-FW" in tb and "TBM-EDR" not in tb and "TBM A" not in tb; ok("customer B sees only its own costs")
assert "TBM-EDR" not in BF.get(f"/finance/tbm.csv?fy={FY}").text; ok("CSV is scoped too")
r = AF.post("/finance/tbm/tag", data={"source": "contract", "ref_id": LIC, "pool": "Software & SaaS", "tower": "Security", "solution": "Endpoint protection", "fy": FY}); assert r.status_code == 303, r.status_code
r = AF.post("/finance/tbm/tag", data={"source": "device", "ref_id": SRV, "tower": "Application", "solution": "Case management", "fy": FY}); assert r.status_code == 303
L2 = {l.split(",")[3]: l.split(",") for l in AF.get(f"/finance/tbm.csv?fy={FY}").text.splitlines()[1:]}
assert L2["TBM-SRV"][5:7] == ["Application", "Case management"] and L2["TBM-SRV"][8] == "set" and L2["TBM-EDR"][6] == "Endpoint protection"; ok("saved tags win over defaults")
ta = AF.get(f"/finance/tbm?fy={FY}").text; assert "Case management" in ta and "Endpoint protection" in ta; ok("showback by solution")
assert AF.post("/finance/tbm/tag", data={"source": "contract", "ref_id": LIC, "tower": "Bogus"}).status_code == 400; ok("unknown tower rejected")
assert ARO.post("/finance/tbm/tag", data={"source": "device", "ref_id": SRV, "tower": "Compute"}).status_code == 403; ok("read-only role can't change tags")
assert BF.post("/finance/tbm/tag", data={"source": "contract", "ref_id": LIC, "tower": "Compute"}).status_code in (403, 404); ok("other customer can't tag")
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'TBM tag contract #%' AND who='tbm_afin'").fetchone()[0] >= 1; ok("tag changes are audited")
clean(); print("ALL TBM PASS")
