"""Milestone reminders (0.39) over HTTP: page access by role, admin-only schedule edits (validated, audited), CSRF refused,
tenant isolation of upcoming items and digests, Check now raises one digest per org per day. Usage: BASE."""
import os, re, sys, sqlite3, datetime as dt, httpx
B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P2 = "Remind-Tenant-Pass-9!"
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    c.post("/login", data={"username": u, "password": p}); return c
def clean():
    db.execute("DELETE FROM ms_notices WHERE obj_id IN (SELECT id FROM assets WHERE name LIKE 'REM-%') AND kind='eol'")
    db.execute("DELETE FROM assets WHERE name LIKE 'REM-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'rem_%'"); db.execute("DELETE FROM users WHERE username LIKE 'rem_%'")
    db.commit()
clean()
plat = C("admin", pw)
assert plat.get("/reminders").status_code == 200; ok("platform admin opens /reminders")
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"REM {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=? ORDER BY id DESC", (f"REM {n}",)).fetchone()[0] for n in ("A", "B")}
for un, org, role, groups in (("rem_a", "A", "tenant_admin", "Network"), ("rem_b", "B", "tenant_admin", "Network"), ("rem_hd", "A", "operator", "Help Desk")):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": groups})
    plat.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
soon = (dt.date.today() + dt.timedelta(days=5)).isoformat()
db.execute("INSERT INTO assets(name,vendor,model,eol_date,org_id,demo,status) VALUES('REM-FW-A','ExampleCo','X1',?,?,0,'unknown')", (soon, O["A"]))
db.execute("INSERT INTO assets(name,vendor,model,eol_date,org_id,demo,status) VALUES('REM-FW-B','ExampleCo','X2',?,?,0,'unknown')", (soon, O["B"]))
db.commit()
A, Bc, HD = C("rem_a", P2), C("rem_b", P2), C("rem_hd", P2)
ra, rb = A.get("/reminders"), Bc.get("/reminders")
assert ra.status_code == 200 and "REM-FW-A" in ra.text and "REM-FW-B" not in ra.text, ra.status_code
assert rb.status_code == 200 and "REM-FW-B" in rb.text and "REM-FW-A" not in rb.text
ok("tenant sees only its own upcoming items")
assert HD.get("/reminders").status_code == 403; ok("role without access (Help Desk) gets 403")
assert 'action="/reminders/schedule"' not in ra.text and 'action="/reminders/schedule"' in plat.get("/reminders").text; ok("schedule editor shown to global admin only")
for path, data in (("/reminders/schedule", {"kind": "eol", "offsets": "30,7", "after_mode": "daily", "enabled": "1"}), ("/reminders/run", {}),
                   ("/reminders/hour", {"hour": "3"}), ("/reminders/schedule/reset", {"kind": "eol"})):
    r = A.post(path, data=data); assert r.status_code in (403, 404), (path, r.status_code)
ok("tenant admin cannot change the schedule, digest hour or run a check (403)")
# CSRF: a POST with no token is refused even for the global admin
raw = httpx.Client(base_url=B, follow_redirects=False, timeout=30, cookies=plat.cookies)
r = raw.post("/reminders/run", headers={"X-CSRF-Token": "forged"}, data={"csrf_token": "forged"})
assert r.status_code == 403, r.status_code; ok("POST with a wrong CSRF token refused")
# validation + audit
a0 = db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
r = plat.post("/reminders/schedule", data={"kind": "eol", "offsets": "abc", "after_mode": "daily", "enabled": "1"})
assert r.status_code in (302, 303) and db.execute("SELECT offsets FROM ms_schedules WHERE kind='eol'").fetchone()[0].startswith("[365")
assert plat.post("/reminders/schedule", data={"kind": "nope", "offsets": "5"}).status_code == 400
r = plat.post("/reminders/schedule", data={"kind": "eol", "offsets": "400, 30 7,0", "after_mode": "weekly", "enabled": "1"})
row = db.execute("SELECT * FROM ms_schedules WHERE kind='eol'").fetchone()
assert row["offsets"] == "[400, 30, 7, 0]" and row["after_mode"] == "weekly" and row["updated_by"] == "admin", dict(row)
assert db.execute("SELECT action FROM audit WHERE action LIKE 'reminder schedule eol changed%' ORDER BY id DESC").fetchone()[0].endswith("after due daily->weekly")
plat.post("/reminders/schedule/reset", data={"kind": "eol"})
assert db.execute("SELECT offsets, after_mode FROM ms_schedules WHERE kind='eol'").fetchone()[1] == "daily"
assert db.execute("SELECT COUNT(*) FROM audit").fetchone()[0] >= a0 + 2
ok("bad input rejected; schedule saved, reset to defaults, both audited with before/after")
# Check now: one digest per org per day; a second run raises nothing more
plat.post("/reminders/hour", data={"hour": "0"})
r1 = plat.post("/reminders/run"); assert r1.status_code in (302, 303)
dA = db.execute("SELECT COUNT(*) FROM ms_digests WHERE org_id=? AND day=?", (O["A"], dt.date.today().isoformat())).fetchone()[0]
assert dA == 1, dA
plat.post("/reminders/run")
assert db.execute("SELECT COUNT(*) FROM ms_digests WHERE org_id=? AND day=?", (O["A"], dt.date.today().isoformat())).fetchone()[0] == 1
msgs = [r[0] for r in db.execute("SELECT message FROM alerts WHERE kind='REMINDER_DIGEST' AND org_id=?", (O["A"],))]
assert len(msgs) == 1 and "REM-FW-A" in msgs[0] and "REM-FW-B" not in msgs[0], msgs
ok("Check now: one digest alert per org per day, own items only; repeat run raises nothing")
ra, rb = A.get("/reminders").text, Bc.get("/reminders").text
assert f"<td>REM A</td>" in ra and "<td>REM B</td>" not in ra and "<td>REM A</td>" not in rb; ok("digest list is tenant-scoped")
plat.post("/reminders/hour", data={"hour": "7"})
clean()
print("ALL REMINDERS E2E PASS")
