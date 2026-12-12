"""ISSO closed-loop remediation e2e: finding -> ticket -> change -> approval -> completion -> verification rescan -> ISSO sign-off -> evidence package/POA&M.
Usage: tests/e2e_remed.py BASE  (MMIT_PWFILE, E2E_DB = the server's sqlite file, used only to seed fixture findings)."""
import os, re, sys, time, io, zipfile, sqlite3, httpx, datetime as dt
B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=120); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB); db.row_factory = sqlite3.Row
a = db.execute("SELECT id, name, owner_group FROM assets WHERE ip='127.0.0.1' ORDER BY id LIMIT 1").fetchone()
if not a:   # self-contained: don't depend on an earlier suite having discovered the loopback host
    db.execute("INSERT INTO assets(name,type,ip,status,owner_group,demo) VALUES('E2E-LOOPBACK','Server','127.0.0.1','up','Server',0)"); db.commit()
    a = db.execute("SELECT id, name, owner_group FROM assets WHERE ip='127.0.0.1' ORDER BY id LIMIT 1").fetchone()
stamp = str(time.time()); now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"); fids = []
for src, ref, sev in (("cert-scan", "E2E-WEAKCERT-" + stamp, "High"), ("nessus", "E2E-NESSUS-" + stamp, "Medium"), ("nessus", "E2E-RISK-" + stamp, "Low")):
    cur = db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,fkey,first_seen,last_seen,ts,evidence,scan_file) VALUES(?,?,?,?,?,'Open','vuln',?,?,?,?,?,?)",
                     (a["id"], src, ref, f"E2E {ref}", sev, f"{a['id']}|vuln|{src}|{ref}|", now, now, now, f"before: {ref} present", "job #1")); fids.append(cur.lastrowid)
db.commit(); A, Bf, C = fids
r = c.post("/findings/bulk", data={"ids": [str(x) for x in fids], "status": "Open", "action": "ticket"}); tid = int(re.search(r"/tickets/(\d+)", str(r.url)).group(1))
assert "Linked findings (3)" in r.text and f"/findings/{A}" in r.text; ok(f"3 findings -> ticket #{tid}, linked panel")
assert (a["owner_group"] or "Server") in r.text; ok("ticket auto-routed to asset owner group")
assert f"#{tid}" in c.get(f"/findings/{A}").text; ok("finding page shows linked ticket")
r = c.post(f"/tickets/{tid}/remediation-change", data={}); cid = int(re.search(r"/changes/(\d+)", str(r.url)).group(1))
assert "Linked findings (3)" in r.text and a["name"] in r.text; ok(f"remediation change #{cid}: findings + affected asset carried over")
for _ in range(3): c.post(f"/changes/{cid}/decide", data={"decision": "Approved", "comment": "e2e"})
assert "Approved" in c.get(f"/changes/{cid}").text; ok("change approved")
r = c.post(f"/findings/{Bf}/disposition", data={"kind": "Manual Fix", "justification": "patched by hand on console"}); assert "Manual Fix recorded" in r.text
r = c.post(f"/isso/decide/{Bf}", data={"decision": "Verified"}); assert "not awaiting ISSO" in r.text or "needs" in r.text; ok("manual fix cannot be verified without rescan/evidence")
r = c.post(f"/findings/{Bf}/evidence", data={"note": "screenshot of fixed config"}, files={"files": ("after.txt", b"config after fix: ok")}); assert "1 evidence file" in r.text; ok("evidence uploaded -> ISSO queue")
r = c.post(f"/findings/{C}/disposition", data={"kind": "Risk Acceptance", "justification": "vendor appliance, no fix"}); assert "milestone" in r.text; ok("risk acceptance requires milestone")
c.post(f"/findings/{C}/disposition", data={"kind": "Risk Acceptance", "justification": "vendor appliance, no fix", "milestone": "2027-03-31"})
r = c.post(f"/changes/{cid}/status", data={"status": "Completed"}); jid = int(re.search(r"verification scan #(\d+)", r.text).group(1)); ok(f"change completed -> verification scan #{jid} auto-queued")
for _ in range(120):
    st = c.get(f"/scans/jobs/{jid}/status").json()
    if st.get("status") in ("Done", "Failed", "Cancelled"): break
    time.sleep(2)
assert st["status"] == "Done", st; time.sleep(1)
row = db.execute("SELECT status, verify_result, isso_status FROM findings WHERE id=?", (A,)).fetchone(); assert tuple(row) == ("Fixed", "Fixed", "Pending"), tuple(row); ok("verification rescan: finding A Fixed, awaiting ISSO")
q = c.get("/isso").text; assert all(f"/findings/{x}" in q for x in fids) and "Awaiting ISSO" in q; ok("ISSO queue shows 3 with before/after")
r = c.post(f"/isso/decide/{A}", data={"decision": "Rejected"}); assert "comment is required" in r.text; ok("reject requires comment")
for x in fids: c.post(f"/isso/decide/{x}", data={"decision": "Verified", "comment": "evidence reviewed"})
st = {r[0]: r[1:] for r in db.execute(f"SELECT id, status, isso_status FROM findings WHERE id IN ({A},{Bf},{C})")}
assert st[A] == ("Fixed", "Verified") and st[Bf] == ("Fixed", "Verified") and st[C] == ("Accepted Risk", "Risk Accepted"), st; ok("ISSO sign-off: Fixed/Fixed/Accepted Risk")
t = c.get(f"/tickets/{tid}").text; assert "Closed" in t and "All linked findings verified" in t; ok("ticket auto-closed after sign-off")
f = c.get(f"/findings/{A}").text; assert 'class="done">✅ Verified' in f; ok("finding lifecycle timeline shows Verified")
z = zipfile.ZipFile(io.BytesIO(c.get(f"/remediation/package/ticket/{tid}.zip").content)); names = z.namelist()
assert "package.pdf" in names and any(n.startswith(f"finding-{A}/verification-scan-{jid}") for n in names) and f"change-{cid}/change.json" in names and any("evidence/" in n for n in names), names
assert z.read("package.pdf")[:4] == b"%PDF"; ok(f"evidence package: {len(names)} files incl. PDF, verification scan, change+approvals, evidence")
assert c.get(f"/remediation/package/finding/{A}.pdf").content[:4] == b"%PDF"; ok("per-finding PDF")
from openpyxl import load_workbook
wb = load_workbook(io.BytesIO(c.get("/isso/poam.xlsx").content)); vals = [r[0] for r in wb.active.iter_rows(values_only=True)]; assert f"F-{C}" in vals; ok("POA&M export includes risk-accepted item")
rep = c.get("/reports/view/finding_links/export?fmt=csv").text; assert f"{tid}" in rep and str(A) in rep; ok("finding links export")
r = c.post(f"/tickets/{tid}/findings/{C}/unlink"); assert f"/findings/{C}\"" not in r.text.split("Linked findings")[1][:3000] if "Linked findings" in r.text else True; ok("unlink")
print("PHASE3 REMEDIATION LOOP OK")
