"""B-33 report scheduling end to end against the running server: the real p4 scheduler thread runs a due schedule as its owner, email goes to a local SMTP sink,
the archive file is hashed and downloadable by the owner only, tenancy and RBAC, allow-list, pause and resume, the menu and export-bar links, CSRF.
Usage: tests/e2e_repsched.py BASE (uses E2E_DB for fixture rows)"""
import os, re, sys, time, sqlite3, hashlib, json, httpx
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from smtp_sink import Sink
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=False, timeout=60); r = s.post("/login", data={"username": n, "password": p}, follow_redirects=True); assert "Sign out" in r.text, n; return s
def tok(s): return re.search(r'name="csrf-token" content="([^"]+)"', s.get("/about", follow_redirects=True).text).group(1)
def post(s, url, data=None, **kw): return s.post(url, data=dict(data or {}, csrf_token=tok(s)), **kw)
c = S("admin", pw); db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P = "Rs-e2e-Pass-1"; sink = Sink()
def wait(sql, args=(), n=60):
    for _ in range(n * 2):
        r = db.execute(sql, args).fetchone()
        if r: return r
        time.sleep(0.5)
    raise AssertionError("timed out: " + sql)
for k, v in (("smtp_host", "127.0.0.1"), ("smtp_port", str(sink.port)), ("smtp_from", "mmit@e2e.example")): db.execute("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, v))
db.commit()
for n, g in (("rs_ta", "Network"), ("rs_tb", "Network"), ("rs_aud", "Auditor")):
    db.execute("DELETE FROM users WHERE username=?", (n,)); db.commit(); c.post("/users/save", data={"username": n, "password": P, "name": n.upper(), "email": f"{n}@e2e.example", "groups": g})
for nm in ("RS Cust A", "RS Cust B"):
    if not db.execute("SELECT 1 FROM orgs WHERE name=?", (nm,)).fetchone(): c.post("/orgs/new", data={"name": nm})
OA, OB = (db.execute("SELECT id FROM orgs WHERE name=?", (n,)).fetchone()[0] for n in ("RS Cust A", "RS Cust B"))
db.execute("DELETE FROM org_members WHERE username LIKE 'rs_%'"); db.commit()
for u_, o, r_ in (("rs_ta", OA, "tenant_admin"), ("rs_tb", OB, "tenant_admin"), ("rs_aud", OA, "auditor")): c.post(f"/orgs/{o}/member", data={"username": u_, "role": r_})
db.execute("DELETE FROM tickets WHERE title LIKE 'RS-E2E%'")
for t_, o in (("RS-E2E host 192.0.2.31 down", OA), ("RS-E2E host 192.0.2.32 down", OA), ("RS-E2E other tenant 192.0.2.99", OB)):
    db.execute("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,datetime('now'),?)", (t_, "d", "r", "Network", "P3", "New", o))
db.commit()
ta, tb, au = S("rs_ta", P), S("rs_tb", P), S("rs_aud", P)

assert "/reports/schedules" in ta.get("/reports").text and "Scheduled reports" in ta.get("/reports/schedules").text; ok("Scheduled reports is in the Reports menu and opens")
assert "Schedule this report" in ta.get("/tickets").text and "/reports/schedules/new?report=tickets" in ta.get("/tickets?f_status=New").text; ok("the export bar offers Schedule this report")
form = dict(name="RS nightly tickets", report_key="tickets", fmt="csv", freq="daily", at_time="06:30", dow="1", dom="1", cron="", query="q=RS-E2E&f_status=New", org_id="", recipients="rs_ta@e2e.example", retention_days="30", keep_max="10", to_archive="on", to_email="on")
r = post(ta, "/reports/schedules", form); assert r.status_code == 303; sid = int(re.search(r"/reports/schedules/(\d+)", r.headers["location"]).group(1)); ok("a tenant admin creates a schedule through the form")
bad = post(ta, "/reports/schedules", dict(form, name="Stranger", recipients="outsider@evil.example")); assert bad.status_code == 200 and "allowed recipient" in bad.text; ok("an address outside the allow-list is refused")
assert post(au, "/reports/schedules", dict(form, name="aud")).status_code in (403, 404); ok("an Auditor cannot create schedules")
bt = ta.post("/reports/schedules", data=dict(form, name="csrf", csrf_token="bad"), headers={"X-CSRF-Token": "bad"}); assert bt.status_code == 403; ok("a bad CSRF token is refused")
db.execute("UPDATE rs_schedules SET next_run='2020-01-01T00:00:00Z' WHERE id=?", (sid,)); db.commit()
run = wait("SELECT * FROM rs_runs WHERE sched_id=? AND status IN ('ok','partial','failed')", (sid,)); assert run["status"] == "ok" and run["trigger"] == "schedule" and run["rows"] == 2 and run["archived"] == 1 and run["email"].startswith("sent"), dict(run); ok("the real scheduler ran the due schedule as its owner: 2 rows (own organisation only), archived and emailed")
nx = db.execute("SELECT next_run, last_status FROM rs_schedules WHERE id=?", (sid,)).fetchone(); assert nx["next_run"] > "2026" and nx["last_status"] == "ok"; time.sleep(11); assert db.execute("SELECT COUNT(*) FROM rs_runs WHERE sched_id=?", (sid,)).fetchone()[0] == 1; ok("it ran once and the next run moved forward")
d = ta.get(f"/reports/schedules/runs/{run['id']}/download"); assert d.status_code == 200 and hashlib.sha256(d.content).hexdigest() == run["sha256"] and b"192.0.2.31" in d.content and b"192.0.2.99" not in d.content; ok("the owner downloads the archive; the hash matches the record; no other tenant's rows")
m = sink.messages[-1]; assert m["rcpt"] == ["rs_ta@e2e.example"] and hashlib.sha256(sink.attachments()[0][1]).hexdigest() == run["sha256"]; ok("the email attachment is the same file (same SHA-256)")
assert tb.get(f"/reports/schedules/{sid}").status_code == 404 and tb.get(f"/reports/schedules/runs/{run['id']}/download").status_code == 404 and "RS nightly" not in tb.get("/reports/schedules").text; ok("another tenant cannot see the schedule, its history or its files")
al = db.execute("SELECT action FROM audit WHERE action LIKE ? ORDER BY id DESC", (f"report: scheduled run id={run['id']}%",)).fetchone(); assert al and "status=ok" in al[0] and "rows=2" in al[0]; ok("the run is in the audit log")
post(ta, f"/reports/schedules/{sid}/pause"); assert db.execute("SELECT enabled FROM rs_schedules WHERE id=?", (sid,)).fetchone()[0] == 0
db.execute("UPDATE rs_schedules SET next_run='2020-01-01T00:00:00Z' WHERE id=?", (sid,)); db.commit(); time.sleep(11); assert db.execute("SELECT COUNT(*) FROM rs_runs WHERE sched_id=?", (sid,)).fetchone()[0] == 1; ok("a paused schedule is not run by the scheduler")
post(ta, f"/reports/schedules/{sid}/resume"); assert db.execute("SELECT enabled FROM rs_schedules WHERE id=?", (sid,)).fetchone()[0] == 1; ok("resume")
db.execute("DELETE FROM org_members WHERE username='rs_ta'"); db.execute("UPDATE rs_schedules SET next_run='2020-01-01T00:00:00Z' WHERE id=?", (sid,)); db.commit()
f = wait("SELECT * FROM rs_runs WHERE sched_id=? AND status='failed'", (sid,)); assert "organisation" in f["error"] and not f["path"]; ok("after the owner lost the organisation, the next run fails with no data")
assert wait("SELECT 1 FROM alerts WHERE kind='REPORT_SCHEDULE' AND message LIKE '%RS nightly tickets%'"); ok("and raises a failure alert")
for k in ("smtp_host", "smtp_port", "smtp_from"): db.execute("DELETE FROM settings WHERE k=?", (k,))
db.commit(); sink.stop(); print("ALL REPSCHED E2E PASS")
