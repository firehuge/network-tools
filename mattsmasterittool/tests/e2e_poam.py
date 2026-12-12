"""Tenant-isolated DoW POA&M tracker. Isolation, roles, XLSX template sheets/cols, completed + history.
Usage: BASE. Cleans POAM-* fixtures only."""
import os, re, sys, sqlite3, io, httpx
from openpyxl import load_workbook
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P2 = "Poam-Tenant-Pass-9!"
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    c.post("/login", data={"username": u, "password": p}); return c
def clean():
    db.execute("DELETE FROM poam_milestone_hist WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'POAM %')")
    db.execute("DELETE FROM poam_items WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'POAM %')")
    db.execute("DELETE FROM poam_plans WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'POAM %')")
    db.execute("DELETE FROM org_members WHERE username LIKE 'poam_%'")
    db.execute("DELETE FROM users WHERE username LIKE 'poam_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'POAM-%'")
    db.execute("DELETE FROM findings WHERE title LIKE 'POAM-%'")
    db.execute("DELETE FROM orgs WHERE name LIKE 'POAM %'")
    db.commit()
clean()
plat = C("admin", pw)
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"POAM {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"POAM {n}",)).fetchone()[0] for n in ("A", "B")}
# users: A isso, A readonly, A operator, B isso
for un, mem, groups in (
    ("poam_aisso", ("A", "isso"), "ISSO,Network"),
    ("poam_aro", ("A", "readonly"), "ISSO"),
    ("poam_aop", ("A", "operator"), "Network"),
    ("poam_bisso", ("B", "isso"), "ISSO"),
):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": groups})
    plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, AOP, Bc = C("poam_aisso", P2), C("poam_aro", P2), C("poam_aop", P2), C("poam_bisso", P2)
assert "POA&M" in A.get("/poam").text or "POA&amp;M" in A.get("/poam").text; ok("tenant ISSO opens /poam")
assert ARO.get("/poam").status_code == 200; ok("readonly can view list")
# create plan as operator (writable)
r = AOP.post("/poam/new", data={"org_id": str(O["A"]), "system_name": "POAM Sys A", "tech_resource": "net.ops",
    "isso_username": "poam_aisso", "org_display": "POAM Customer A"})
assert r.status_code == 303, r.text[:200]
pidA = db.execute("SELECT id, isso_username, org_id FROM poam_plans WHERE system_name='POAM Sys A'").fetchone()
assert pidA[1] == "poam_aisso" and pidA[2] == O["A"]; ok("plan stamps org + ISSO")
# B cannot see A's plan
assert Bc.get(f"/poam/{pidA[0]}").status_code == 404; ok("cross-tenant plan 404")
assert "POAM Sys A" not in Bc.get("/poam").text; ok("list scoped")
# readonly cannot create
assert ARO.post("/poam/new", data={"org_id": str(O["A"]), "system_name": "POAM Nope", "isso_username": "poam_aisso"}).status_code == 403; ok("readonly cannot create plan")
# B creates own
assert Bc.post("/poam/new", data={"org_id": str(O["B"]), "system_name": "POAM Sys B", "isso_username": "poam_bisso"}).status_code == 303
# asset + finding for optional link
aid = db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('POAM-FW','firewall','unknown',?)", (O["A"],)).lastrowid
fid = db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,ts) VALUES(?,?,?,?,?,?,datetime('now'))",
                 (aid, "oscap", "CM-6", "POAM-finding weak config", "High", "Open")).lastrowid
db.commit()
# add item manually + from finding
r = A.post(f"/poam/{pidA[0]}/items", data={"weakness": "Missing MFA on admin plane", "security_control": "IA-2",
    "poc": "NetOps", "resources": "Staff 40h", "scheduled_completion": "2027-03-01", "milestones": "Enable MFA by Feb",
    "identified_by": "Internal review", "risk_level": "High", "est_cost": "5000", "status": "Ongoing", "asset_id": str(aid)})
assert r.status_code == 303
r = A.post(f"/poam/{pidA[0]}/items", data={"weakness": "from finding", "finding_id": str(fid), "status": "Planned", "risk_level": "Med"})
assert r.status_code == 303
items = db.execute("SELECT * FROM poam_items WHERE plan_id=? ORDER BY id", (pidA[0],)).fetchall()
assert len(items) == 2 and items[0]["org_id"] == O["A"]
assert items[1]["finding_id"] == fid and items[1]["asset_id"] == aid; ok("items + finding/asset link")
# milestone history
iid = items[0]["id"]
assert A.post(f"/poam/items/{iid}/milestone", data={"kind": "change", "text": "Slip to Mar 15 — vendor delay"}).status_code == 303
assert db.execute("SELECT COUNT(*) FROM poam_milestone_hist WHERE item_id=?", (iid,)).fetchone()[0] >= 2; ok("milestone history")
# readonly cannot write item
assert ARO.post(f"/poam/items/{iid}/complete").status_code == 403; ok("readonly cannot complete")
# B cannot touch A's item
assert Bc.post(f"/poam/items/{iid}/complete").status_code == 404; ok("cross-tenant item 404")
# complete moves to completed
assert A.post(f"/poam/items/{iid}/complete").status_code == 303
assert db.execute("SELECT status FROM poam_items WHERE id=?", (iid,)).fetchone()[0] == "Completed"; ok("complete moves status")
# XLSX structure
r = A.get(f"/poam/{pidA[0]}/export.xlsx"); assert r.status_code == 200
wb = load_workbook(io.BytesIO(r.content))
assert "POA&M" in wb.sheetnames and "Completed POA&M items" in wb.sheetnames; ok("xlsx has both sheets")
ws = wb["POA&M"]
# header labels present / system filled
assert ws.cell(3, 2).value and "System" in str(ws.cell(3, 2).value)
assert ws.cell(3, 3).value and "POAM Sys A" in str(ws.cell(3, 3).value)
# column headers row 13
headers = [ws.cell(13, c).value for c in range(1, 14)]
assert headers[0] and "Item" in str(headers[0]) and headers[1] and "Weakness" in str(headers[1])
assert len([h for h in headers if h]) == 13; ok("xlsx 13 item columns")
wc = wb["Completed POA&M items"]
# completed item appears on completed sheet (data from row 6)
done_vals = [wc.cell(6, c).value for c in range(1, 14)]
assert any(done_vals) and "MFA" in str(done_vals[1] or ""); ok("completed sheet has finished item")
# open sheet should not list the completed weakness as sole open — remaining finding item still open
open_page = A.get(f"/poam/{pidA[0]}?tab=open").text
assert "POAM-finding" in open_page or "weak config" in open_page or "from finding" in open_page
done_page = A.get(f"/poam/{pidA[0]}?tab=done").text
assert "MFA" in done_page; ok("UI open/completed tabs")
# CSV
assert "Missing MFA" not in A.get(f"/poam/{pidA[0]}/export.csv").text  # completed excluded from open csv
assert "MFA" in A.get(f"/poam/{pidA[0]}/export.csv?completed=1").text; ok("csv open/completed split")
# global admin sees all
assert "POAM Sys A" in plat.get("/poam").text and "POAM Sys B" in plat.get("/poam").text; ok("global admin sees all")
assert httpx.get(B+"/poam", follow_redirects=False).status_code in (302,303,401,403); ok("logged out denied")
# B cannot export A's
assert Bc.get(f"/poam/{pidA[0]}/export.xlsx").status_code == 404; ok("export cross-tenant 404")
# reopen completed item with history
assert A.post(f"/poam/items/{iid}/reopen", data={"reason": "Finding recurred on rescan"}).status_code == 303
row = db.execute("SELECT status, completed_ts FROM poam_items WHERE id=?", (iid,)).fetchone()
assert row[0] == "Ongoing" and row[1] is None; ok("reopen moves to Ongoing, clears completed_ts")
assert db.execute("SELECT COUNT(*) FROM poam_milestone_hist WHERE item_id=? AND kind='status' AND text LIKE 'Reopened%'", (iid,)).fetchone()[0] >= 1; ok("reopen recorded in milestone history")
assert ARO.post(f"/poam/items/{iid}/complete").status_code == 403  # already tested pattern
# B cannot reopen A's (complete first then try from B)
assert A.post(f"/poam/items/{iid}/complete").status_code == 303
assert Bc.post(f"/poam/items/{iid}/reopen", data={"reason": "nope"}).status_code == 404; ok("cross-tenant reopen 404")
assert ARO.post(f"/poam/items/{iid}/reopen", data={"reason": "nope"}).status_code == 403; ok("readonly cannot reopen")
clean(); print("ALL POAM PASS")
