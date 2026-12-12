"""Status page e2e: components, incident linked to ticket (component status, public page/JSON/RSS w/o login, ticket note), auto-resolve when
ticket resolves, maintenance from change follows change status, no internal leak, XSS escaped. Usage: tests/e2e_status.py BASE (MMIT_PWFILE, E2E_DB)."""
import os, re, sys, time, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
anon = httpx.Client(base_url=B, timeout=30)
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; tag = f"sp{int(time.time())}"
def wait(f, n=20):
    for _ in range(n):
        if f(): return True
        time.sleep(1)
    return False
# Since PR #3 public pages show only intentionally published rows (public=1); publish explicitly here.
for n in ("Email", "VPN", "Portal"): c.post("/statuspage/components", data={"name": f"{n}-{tag}", "grp": "Core", "public": "on"})
C = {r["name"].split("-")[0]: r["id"] for r in db.execute("SELECT id,name FROM sp_components WHERE name LIKE ?", (f"%-{tag}",))}
assert len(C) == 3; ok("components added")
tid = db.execute("INSERT INTO tickets(title,description,priority,status,group_name,requester,created,due) VALUES(?,?,?,?,?,?,datetime('now','localtime'),datetime('now','localtime','+4 hours'))", (f"INTERNAL exch01 db corrupt {tag}", "secret internal detail", "P1", "New", "Server", "admin")).lastrowid; db.commit()
assert "Publish to status page" in c.get(f"/tickets/{tid}").text; ok("ticket shows publish link")
r = c.post("/statuspage/incidents", data={"title": f"Email delays <script>x</script> {tag}", "impact": "Major", "body": "We are investigating delayed email.", "components": [str(C["Email"])], "ticket_id": str(tid), "public": "on"})
assert "Published" in r.text; iid = db.execute("SELECT id FROM sp_incidents WHERE ticket_id=?", (tid,)).fetchone()[0]
assert db.execute("SELECT status FROM sp_components WHERE id=?", (C["Email"],)).fetchone()[0] == "Partial Outage"; ok("incident drives component status (Major → Partial Outage)")
c.post("/statuspage/incidents", data={"title": f"PRIVATE-internal-{tag}", "impact": "Minor", "body": "not for public"})
p = anon.get("/status"); assert f"PRIVATE-internal-{tag}" not in p.text and f"PRIVATE-internal-{tag}" not in anon.get("/status.json").text; ok("unpublished incident not on public page/JSON")
assert p.status_code == 200 and f"Email delays" in p.text and "Partial outage" in p.text; ok("public page without login")
assert "<script>x</script>" not in p.text and "&lt;script&gt;" in p.text; ok("public page escapes HTML")
assert "INTERNAL" not in p.text and "secret internal" not in p.text; ok("internal ticket text not published")
j = anon.get("/status.json").json(); assert j["status"] == "Partial Outage" and any(i["id"] == iid for i in j["incidents"]); ok("JSON feed")
assert "<rss" in anon.get("/status/rss").text; ok("RSS feed")
assert db.execute("SELECT 1 FROM ticket_notes WHERE ticket_id=? AND note LIKE '%public update [Investigating]%'", (tid,)).fetchone(); ok("public update noted on ticket")
c.post(f"/statuspage/incidents/{iid}/update", data={"status": "Identified", "body": "Cause found."}); assert db.execute("SELECT status FROM sp_incidents WHERE id=?", (iid,)).fetchone()[0] == "Identified"; ok("update posted")
db.execute("UPDATE tickets SET status='Resolved' WHERE id=?", (tid,)); db.commit()
assert wait(lambda: db.execute("SELECT status FROM sp_incidents WHERE id=?", (iid,)).fetchone()[0] == "Resolved"); ok("ticket resolved → incident auto-resolved")
assert db.execute("SELECT status FROM sp_components WHERE id=?", (C["Email"],)).fetchone()[0] == "Operational"; ok("component back to Operational")
assert "Past incidents" in anon.get("/status").text; ok("resolved incident in history")
chid = db.execute("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status) VALUES(?,?,?,?,?,?,?,?)", (f"VPN upgrade {tag}", "x", "Normal", "Low", "admin", "2099-01-01 01:00", "2099-01-01 03:00", "Scheduled")).lastrowid; db.commit()
assert "Announce maintenance" in c.get(f"/changes/{chid}").text; ok("change shows announce link")
c.post("/statuspage/incidents", data={"title": f"VPN maintenance {tag}", "impact": "Maintenance", "body": "Planned upgrade.", "components": [str(C["VPN"])], "change_id": str(chid), "start": "2099-01-01 01:00", "end": "2099-01-01 03:00"})
mid = db.execute("SELECT id FROM sp_incidents WHERE change_id=?", (chid,)).fetchone()[0]; assert db.execute("SELECT status FROM sp_incidents WHERE id=?", (mid,)).fetchone()[0] == "Scheduled"
assert db.execute("SELECT status FROM sp_components WHERE id=?", (C["VPN"],)).fetchone()[0] == "Operational"; ok("future maintenance scheduled, component untouched")
db.execute("UPDATE changes SET status='In Progress' WHERE id=?", (chid,)); db.commit()
assert wait(lambda: db.execute("SELECT status FROM sp_components WHERE id=?", (C["VPN"],)).fetchone()[0] == "Under Maintenance"); ok("change In Progress → maintenance in progress")
db.execute("UPDATE changes SET status='Completed' WHERE id=?", (chid,)); db.commit()
assert wait(lambda: db.execute("SELECT status FROM sp_incidents WHERE id=?", (mid,)).fetchone()[0] == "Completed") and db.execute("SELECT status FROM sp_components WHERE id=?", (C["VPN"],)).fetchone()[0] == "Operational"; ok("change Completed → maintenance completed")
assert anon.get("/statuspage").status_code in (401, 403) or "login" in anon.get("/statuspage", follow_redirects=True).url.path; ok("admin page needs login")
for k in C.values(): c.post(f"/statuspage/components/{k}", data={"status": "Operational", "delete": "1"})
print("ALL STATUS PASS")
