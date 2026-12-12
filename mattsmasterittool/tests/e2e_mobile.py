"""Mobile on-call view e2e: who's on call + tel link, my shifts, ack/resolve from phone. Usage: BASE."""
import os, re, sys, sqlite3, datetime as dt, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
db.execute("DELETE FROM oncall_schedules WHERE name='MOB sched'"); db.execute("DELETE FROM pages WHERE title LIKE 'MOB %'")
db.execute("INSERT INTO oncall_schedules(name,group_name,rotation,handoff,start_date,members) VALUES('MOB sched','Server','weekly','09:00','2026-01-05','admin')")
db.execute("INSERT OR REPLACE INTO oncall_contacts(username,email,phone,channels) VALUES('admin','a@x','+15550001111','email')")
db.execute("INSERT INTO pages(ts,title,severity,status) VALUES(datetime('now'),'MOB disk full','High','Triggered')"); db.commit()
pid = db.execute("SELECT id FROM pages WHERE title='MOB disk full'").fetchone()[0]
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); c.post("/login", data={"username": "admin", "password": pw})
t = c.get("/m/oncall").text
assert 'name="viewport"' in t and "You are on call now" in t and "MOB sched" in t and 'href="tel:+15550001111"' in t and "MOB disk full" in t, t[:2000]; ok("mobile page: on-call status, tel link, open page")
assert "My shifts" in t and "MOB sched" in t.split("My shifts")[1]; ok("my shifts listed")
t = c.post(f"/m/oncall/pages/{pid}/ack").text; assert f"Page #{pid} acknowledged" in t; assert db.execute("SELECT status, acked_by FROM pages WHERE id=?", (pid,)).fetchone()[:] == ("Acknowledged", "admin"); ok("ack from phone")
assert "Nothing to do" in c.post(f"/m/oncall/pages/{pid}/ack").text; ok("double ack is a no-op")
c.post(f"/m/oncall/pages/{pid}/resolve"); assert db.execute("SELECT status FROM pages WHERE id=?", (pid,)).fetchone()[0] == "Resolved"; assert "MOB disk full" not in c.get("/m/oncall").text; ok("resolve removes it")
assert c.post(f"/m/oncall/pages/{pid}/zap").status_code == 404; assert "/login" in str(httpx.get(B + "/m/oncall", follow_redirects=True).url); ok("bad action 404, anon -> login")
assert "/m/oncall" in c.get("/oncall").text; ok("linked from /oncall")
db.execute("DELETE FROM oncall_schedules WHERE name='MOB sched'"); db.commit(); print("ALL MOBILE PASS")
