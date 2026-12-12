"""Property register: save property/funding fields, unique tags, gaps, physical inventory (seen / not found), funding totals,
book value, CSV, tenant isolation, read-only roles, audit. Fixtures PROP-* / prop_*. Usage: BASE."""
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
    db.execute("DELETE FROM asset_property WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'PROP-%')")
    db.execute("DELETE FROM org_members WHERE username LIKE 'prop_%'"); db.execute("DELETE FROM users WHERE username LIKE 'prop_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'PROP-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'PROP %'"); db.commit()
clean()
adm = C("admin", pw)
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"PROP {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"PROP {n}",)).fetchone()[0] for n in ("A", "B")}
def ins(name, org, cost): x = db.execute("INSERT INTO assets(name,type,cost,org_id,serial) VALUES(?,?,?,?,?)", (name, "Switch", cost, O[org], "SN-" + name)).lastrowid; db.commit(); return x
A1, A2, B1 = ins("PROP-SW1", "A", 4000), ins("PROP-SW2", "A", 1000), ins("PROP-B-SW", "B", 2000)
P = "Prop-Reg-Pass-52!"
for un, org, role, g in (("prop_anet", "A", "operator", "Network"), ("prop_aro", "A", "readonly", "Network"), ("prop_bnet", "B", "operator", "Network")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": g}); adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
AN, ARO, BN = (C(x, P) for x in ("prop_anet", "prop_aro", "prop_bnet"))
acq = (dt.date.today() - dt.timedelta(days=730)).isoformat()
r = AN.post(f"/assets/lifecycle/property/{A1}", data={"property_tag": "PT-0001", "acq_date": acq, "acq_cost": "$4,000", "funding_source": "Procurement / Capital",
            "fund_code": "FY25-PROC", "po_number": "PO-1", "custodian": "J. Smith", "location": "Bldg 1 Rm 101", "capitalized": "1", "useful_life_years": "5"}); assert r.status_code == 303, r.status_code
p = db.execute("SELECT * FROM asset_property WHERE asset_id=?", (A1,)).fetchone(); assert p["property_tag"] == "PT-0001" and p["acq_cost"] == 4000 and p["capitalized"] == 1 and p["updated_by"] == "prop_anet"; ok("property and funding fields saved")
r = AN.post(f"/assets/lifecycle/property/{A2}", data={"property_tag": "PT-0001"}); assert "already" in r.headers["location"]; ok("property tag must be unique")
assert AN.post(f"/assets/lifecycle/property/{A2}", data={"acq_date": "13/45/2025"}).status_code == 400 and AN.post(f"/assets/lifecycle/property/{A2}", data={"funding_source": "Bogus"}).status_code == 400; ok("bad date / unknown choice rejected")
t = AN.get("/assets/lifecycle/property").text
assert "PROP-SW1" in t and "PROP-SW2" in t and "PROP-B-SW" not in t; ok("customer A sees only its devices")
assert "not inventoried in 365 days" in t and "no property tag" in t; ok("gaps shown (no tag, no inventory)")
assert AN.post(f"/assets/lifecycle/property/{A1}/inventory", data={"location": "Bldg 1 Rm 102", "found": "1"}).status_code == 303
p = db.execute("SELECT * FROM asset_property WHERE asset_id=?", (A1,)).fetchone(); assert p["last_inventory"] == dt.date.today().isoformat() and p["location"] == "Bldg 1 Rm 102" and p["inventoried_by"] == "prop_anet"; ok("'Seen today' records who, when, where")
AN.post(f"/assets/lifecycle/property/{A2}/inventory", data={"found": "0"})
assert db.execute("SELECT disposition FROM asset_property WHERE asset_id=?", (A2,)).fetchone()[0] == "Missing"; ok("'Not found' marks the device missing")
AN.post(f"/assets/lifecycle/property/{A1}/inventory", data={"found": "0"}); AN.post(f"/assets/lifecycle/property/{A1}/inventory", data={"found": "1"})
assert db.execute("SELECT last_inventory FROM asset_property WHERE asset_id=?", (A1,)).fetchone()[0] == dt.date.today().isoformat(); ok("inventory date kept across a not-found")
csvt = AN.get("/assets/lifecycle/property.csv").text; line = [l for l in csvt.splitlines() if ",PROP-SW1," in l][0]
import csv as _c; f = next(_c.reader([line]))
assert f[4] == "PT-0001" and f[7] == "Procurement / Capital" and f[13:15] == ["yes", "5"] and 2390 < float(f[15]) < 2410, f; ok("CSV with book value (straight line)")
assert "PROP-B-SW" not in csvt and "marked missing" in csvt; ok("CSV scoped and shows gaps")
t = AN.get("/assets/lifecycle/property").text; assert "Procurement / Capital" in t and "$4,000" in t; ok("totals by funding source")
assert ARO.post(f"/assets/lifecycle/property/{A1}", data={"custodian": "x"}).status_code == 403 and ARO.post(f"/assets/lifecycle/property/{A1}/inventory", data={"found": "1"}).status_code == 403; ok("read-only role can't edit")
assert "disabled" in ARO.get(f"/assets/lifecycle/property/{A1}").text; ok("read-only sees a locked form")
assert BN.post(f"/assets/lifecycle/property/{A1}", data={"custodian": "x"}).status_code in (403, 404) and BN.get(f"/assets/lifecycle/property/{A1}").status_code == 404; ok("other customer can't see or edit")
assert db.execute("SELECT COUNT(*) FROM audit WHERE who='prop_anet' AND action LIKE 'property %'").fetchone()[0] >= 4; ok("changes and inventory are audited")
clean(); print("ALL PROPERTY PASS")
