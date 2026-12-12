"""BOD 26-02 end-of-support edge devices end to end: edge detection (type + internet exposure + manual flag), EOS date from
existing EOL data, CISA list import + Feb 5 2027 deadline, plans, CSV exports, tenant isolation, read-only roles. Usage: BASE."""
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
    db.execute("DELETE FROM bod2602_plan WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'EOS-%')")
    db.execute("DELETE FROM asset_lifecycle WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'EOS-%')")
    db.execute("DELETE FROM bod2602_list WHERE src='e2e.csv'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'eos_%'"); db.execute("DELETE FROM users WHERE username LIKE 'eos_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'EOS-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'EOS %'"); db.commit()
clean()
today = dt.date.today(); D = lambda n: (today + dt.timedelta(days=n)).isoformat()
adm = C("admin", pw)
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"EOS {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"EOS {n}",)).fetchone()[0] for n in ("A", "B")}
def asset(name, typ, org, exposed, hw=None, os_=None, vendor="Acme", model="", edge=""):
    r = adm.post("/assets/save", data={"name": name, "type": typ, "vendor": vendor, "model": model, "org_id": str(O[org]),
                                       "public_exposed": exposed, "edge_device": edge, "hw_eol_date": hw or "", "os_eol_date": os_ or "", "os_version": "1.0"})
    assert r.status_code == 303, r.text[:200]
    return db.execute("SELECT id FROM assets WHERE name=?", (name,)).fetchone()[0]
FW = asset("EOS-FW-OLD", "Firewall", "A", "1", hw=D(-30), vendor="Acme", model="AX-100")      # past EOS, exposed
RT = asset("EOS-RT-SOON", "Router", "A", "", hw=D(120))                                       # exposure unknown -> counted
SW = asset("EOS-SW-INT", "Switch", "A", "0", hw=D(-10))                                       # internal only -> not edge
SV = asset("EOS-SRV", "Server", "A", "1", hw=D(-10))                                          # not a network type
SV2 = asset("EOS-SRV-EDGE", "Server", "A", "1", os_=D(-5), edge="1")                          # marked edge by hand, OS EOS
FB = asset("EOS-FW-B", "Firewall", "B", "1", hw=D(-1))
assert db.execute("SELECT edge_device FROM assets WHERE id=?", (SV2,)).fetchone()[0] == 1; ok("asset form saves the edge device flag")
assert "Edge device (network boundary)" in adm.get(f"/assets/{FW}").text; ok("asset page shows the edge question")
t = adm.get("/assets/lifecycle/edge").text
assert all(n in t for n in ("EOS-FW-OLD", "EOS-RT-SOON", "EOS-SRV-EDGE")) and "EOS-SW-INT" not in t and ">EOS-SRV<" not in t; ok("edge = network type reachable (or maybe reachable) from internet, or set by hand")
assert "Feb 5, 2027" in t and "Aug 5, 2027" in t; ok("page shows the BOD 26-02 deadlines")
# CISA list import
csvdata = "Vendor,Product,Version,End of Support Date\nAcme,AX-100,,12/31/2026\nOther,ZZ-9,2.1,2026-01-01\n"
r = adm.post("/assets/lifecycle/edge/cisa-list", files={"file": ("e2e.csv", csvdata, "text/csv")}, data={"replace": ""}); assert r.status_code == 303, r.status_code
assert db.execute("SELECT COUNT(*) FROM bod2602_list WHERE src='e2e.csv'").fetchone()[0] == 2; ok("CISA EOS edge list CSV import (US dates parsed)")
csvt = adm.get("/assets/lifecycle/edge.csv?kind=inventory").text
line = [l for l in csvt.splitlines() if l.startswith("EOS-FW-OLD")][0]
assert ",Yes," in line and "2027-02-05" in line and "Past end of support" in line, line; ok("matched device: on CISA list, deadline Feb 5 2027, in the inventory CSV")
rt = [l for l in csvt.splitlines() if l.startswith("EOS-RT-SOON")][0]; assert "Within 12 months" in rt and "Not set" in rt, rt; ok("EOS within 12 months is in the inventory (action 5)")
assert "Update software now" in adm.get("/assets/lifecycle/edge").text; ok("supported hardware on EOS software -> update now (action 1)")
# Tenancy + roles
P = "Eos-Tenant-Pass-31!"
for un, org, role, groups in (("eos_anet", "A", "operator", "Network"), ("eos_aro", "A", "readonly", "Network"), ("eos_bnet", "B", "operator", "Network")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": groups})
    adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
AN, ARO, BN = (C(x, P) for x in ("eos_anet", "eos_aro", "eos_bnet"))
t = BN.get("/assets/lifecycle/edge").text; assert "EOS-FW-B" in t and "EOS-FW-OLD" not in t; ok("tenant B sees only its devices")
assert "EOS-FW-B" not in AN.get("/assets/lifecycle/edge.csv").text; ok("CSV is tenant scoped")
assert BN.post(f"/assets/lifecycle/edge/{FW}/plan", data={"status": "planned"}).status_code in (403, 404); ok("other tenant cannot set a plan")
assert ARO.post(f"/assets/lifecycle/edge/{FW}/plan", data={"status": "planned"}).status_code == 403; ok("read-only tenant role cannot set a plan")
assert AN.post("/assets/lifecycle/edge/cisa-list", files={"file": ("e2e.csv", csvdata, "text/csv")}).status_code == 403; ok("only ISSO/admin can import the CISA list")
r = AN.post(f"/assets/lifecycle/edge/{FW}/plan", data={"status": "planned", "plan_date": D(30), "note": "PA-440 swap"}); assert r.status_code == 303
assert AN.post(f"/assets/lifecycle/edge/{FW}/plan", data={"status": "planned", "plan_date": "soon"}).status_code == 400; ok("plan saved by tenant operator; bad dates refused")
r = AN.post(f"/assets/lifecycle/edge/{FW}/plan", data={"status": "decommissioned"}); assert r.status_code == 303
assert db.execute("SELECT done_date FROM bod2602_plan WHERE asset_id=?", (FW,)).fetchone()[0] == today.isoformat()
rem = adm.get("/assets/lifecycle/edge.csv?kind=removed").text; assert "EOS-FW-OLD" in rem and "EOS-FW-OLD" not in adm.get("/assets/lifecycle/edge.csv?kind=inventory").text
ok("removed device moves to the decommission report (actions 4/7) with today's date")
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'BOD 26-02:%'").fetchone()[0] >= 4; ok("flag, import and plan changes are audited")
db.execute("DELETE FROM bod2602_list WHERE src='e2e.csv'"); db.commit()
clean(); print("BOD 26-02 ALL OK")
