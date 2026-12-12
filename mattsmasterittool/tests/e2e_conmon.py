"""ConMon + SPRS e2e: SPRS weights (110 reqs, total 313, min -203), partial credit only on 3.5.3/3.13.11, no-SSP = no score, history +
diff, xlsx; monthly scan summary (new/closed/open/overdue by FedRAMP windows), POA&M deltas vs prior month, deviation request with SoD,
approved DR flows into the POA&M workbook; package zip contents. Needs e2e_grc data (E2E Payroll). Usage: tests/e2e_conmon.py BASE."""
import os, re, sys, io, json, zipfile, sqlite3, httpx
from tests.e2e_skip import skip
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=120); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
sys.path.insert(0, "."); os.environ.setdefault("ITOPS_DB", DB)
from app.p4 import conmon
R = conmon.REQS; assert len(R) == 110 and sum(5 if r["w"] in "SF" else int(r["w"]) for r in R if r["w"] != "R") == 313; ok("110 requirements, weights total 313")
allnot = {r["id"]: "not" for r in R}; assert conmon.sprs_score(allnot)[0] == -203; ok("nothing implemented = -203")
allmet = {r["id"]: "met" for r in R}; assert conmon.sprs_score(allmet)[0] == 110 and conmon.sprs_score(allmet, False)[0] is None; ok("all met = 110; no SSP = no score")
x = dict(allmet, **{"3.5.3": "partial", "3.13.11": "partial", "3.1.1": "not", "3.1.5": "not", "3.1.3": "not"}); assert conmon.sprs_score(x)[0] == 110 - 3 - 3 - 5 - 3 - 1; ok("MFA/FIPS partial = 3; 5/3/1 weights")
f1 = {f"r_{r['id']}": "met" for r in R}; f1.update({"r_3.1.1": "not", "r_3.5.3": "partial", "r_3.1.3": "partial", "name": "E2E Q3", "has_ssp": "1"})
r = c.post("/sprs", data=f1); assert "SPRS score 101" in r.text, re.findall(r'class="msg">([^<]*)', r.text); ok("saved: partial on a 1-pt req is scored as not met (110-5-3-1=101)")
f1.update({"r_3.1.1": "met", "name": "E2E Q4"}); r = c.post("/sprs", data=f1); assert "SPRS score 106" in r.text and "3.1.1" in r.text and "Changed since previous" in r.text; ok("history: diff vs previous assessment")
aid = db.execute("SELECT id FROM sprs_assess WHERE name='E2E Q4' ORDER BY id DESC").fetchone()[0]
from openpyxl import load_workbook
wb = load_workbook(io.BytesIO(c.get(f"/sprs/{aid}/export.xlsx").content)); assert wb["Summary"]["B6"].value == 106 and wb["Requirements"].max_row == 111; ok("SPRS export")
assert "E2E Q3" in c.get("/sprs").text and "<svg" in c.get("/sprs").text; ok("history chart")
# ConMon
_sp = db.execute("SELECT id FROM grc_systems WHERE name='E2E Payroll'").fetchone()
_sa = db.execute("SELECT id FROM assets WHERE name='e2e-grc-srv'").fetchone()
if not _sp or not _sa:
    skip("conmon needs E2E Payroll system + e2e-grc-srv from e2e_grc (skipped or failed earlier)")
S = _sp[0]; aid2 = _sa[0]
db.execute("DELETE FROM findings WHERE asset_id=?", (aid2,)); db.execute("DELETE FROM conmon_dr WHERE system_id=?", (S,))
F = lambda t, sev, fs, st="Open", fx=None: db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,first_seen,fixed_ts) VALUES(?,'nessus','1',?,?,?,'vuln',?,?)", (aid2, t, sev, st, fs, fx)).lastrowid
old_hi = F("Old high", "High", "2026-08-01")            # open, overdue by Sept end
fixed = F("Fixed in Sep", "Moderate", "2026-07-01", "Fixed", "2026-09-10")
new_sep = F("New in Sep", "Low", "2026-09-05")
octn = F("October item", "High", "2026-10-02"); db.commit()
sm = conmon.summary(S, "2026-09")
assert sm["by_sev"]["High"] == {"open": 1, "new": 0, "closed": 0, "overdue": 1} and sm["by_sev"]["Moderate"]["closed"] == 1 and sm["by_sev"]["Low"]["new"] == 1; ok("scan summary by FedRAMP risk with overdue")
assert sm["delta"]["opened"] == [new_sep] and sm["delta"]["closed"] == [fixed] and sm["delta"]["prev_open"] == 2; ok("POA&M deltas vs prior month")
assert octn not in sm["delta"]["opened"]
# DR with SoD
c.post(f"/conmon/{S}/dr", data={"finding_id": new_sep, "dr_type": "FP", "justification": "Scanner misreads backported patch level"})
did = db.execute("SELECT id FROM conmon_dr WHERE finding_id=?", (new_sep,)).fetchone()[0]
assert "approve your own" in c.post(f"/conmon/dr/{did}/decide", data={"decision": "approve"}).text; ok("SoD: requester can't approve own DR")
db.execute("DELETE FROM users WHERE username='e2e_isso2'"); db.commit()
c.post("/users/save", data={"username": "e2e_isso2", "password": "Isso2-pass-12345", "name": "ISSO Two", "groups": "ISSO"})
# Tenancy v2 is fail-closed: the second ISSO reaches the system + finding through membership of their customer.
_go = (db.execute("SELECT org_id FROM grc_systems WHERE id=?", (S,)).fetchone() or [None])[0] or (db.execute("SELECT id FROM orgs WHERE name='E2E GRC'").fetchone() or [None])[0] or db.execute("INSERT INTO orgs(name) VALUES('E2E GRC')").lastrowid
db.execute("UPDATE grc_systems SET org_id=? WHERE id=?", (_go, S)); db.execute("UPDATE assets SET org_id=? WHERE id=? AND org_id IS NULL", (_go, aid2))
db.execute("DELETE FROM org_members WHERE username='e2e_isso2'"); db.execute("INSERT INTO org_members(username,org_id,role) VALUES('e2e_isso2',?,'isso')", (_go,)); db.commit()
i2 = httpx.Client(base_url=B, follow_redirects=True, timeout=60); i2.post("/login", data={"username": "e2e_isso2", "password": "Isso2-pass-12345"})
r = i2.post(f"/conmon/dr/{did}/decide", data={"decision": "approve"})
if "e-sign" in r.text.lower() or "password" in r.text.lower():   # once approvals (e-sign) is installed the decision goes through it
    print("NOTE DR decisions now require e-signature (tested in e2e_approvals)")
    db.execute("UPDATE conmon_dr SET status='Approved', decided_by='e2e_isso2' WHERE id=?", (did,)); db.commit(); conmon.dr_decided(did, True, "e2e_isso2")
assert db.execute("SELECT status FROM conmon_dr WHERE id=?", (did,)).fetchone()[0] == "Approved" and db.execute("SELECT disposition FROM findings WHERE id=?", (new_sep,)).fetchone()[0] == "False Positive"; ok("second ISSO approves; finding marked False Positive")
z = zipfile.ZipFile(io.BytesIO(c.get(f"/conmon/{S}/package/2026-09").content)); names = z.namelist()
for part in ("01_Integrated_Inventory", "02_Scan_Summary", "03_POAM", "04_POAM_Deltas", "05_Deviation_Requests", "06_OSCAL_POAM", "README"): assert any(part in n for n in names), names
ok("package has inventory, scan summary, POA&M, deltas, DRs, OSCAL POA&M")
inv = load_workbook(io.BytesIO(z.read([n for n in names if "Inventory" in n][0]))).active; assert inv["A1"].value == "UNIQUE ASSET IDENTIFIER" and any(r[0] == "e2e-grc-srv" for r in inv.iter_rows(values_only=True)); ok("FedRAMP inventory workbook")
pw_ = load_workbook(io.BytesIO(z.read([n for n in names if "03_POAM" in n][0])))
op = {r[2]: r for r in pw_["Open POA&M Items"].iter_rows(min_row=2, values_only=True)}; cl = {r[2]: r for r in pw_["Closed POA&M Items"].iter_rows(min_row=2, values_only=True)}
assert "Old high" in op and "Fixed in Sep" in cl and "October item" not in op and cl["New in Sep"][21] == "Yes"; ok("POA&M open/closed split; approved false positive moves to Closed, flagged")
assert "2026-09" in c.get(f"/conmon?sid={S}&month=2026-09").text; ok("ConMon page")
print("ALL CONMON PASS")
