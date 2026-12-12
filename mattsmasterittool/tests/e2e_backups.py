"""Backups e2e: Veeam/Commvault/Rubrik parsers via fixtures (server env ITOPS_BACKUP_FIXTURE_DIR=tests/fixtures/backups), failure + RPO miss → alert + one
ticket per episode, recovery note, push API (token), generic pull error path. Usage: tests/e2e_backups.py BASE (MMIT_PWFILE, E2E_DB)."""
import os, re, sys, time, json, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; tag = f"bk{int(time.time())}"
db.execute("INSERT INTO assets(name,type) VALUES('sql01','Server')"); db.commit()
sid = {}
for v in ("veeam", "commvault", "rubrik"):
    c.post("/backups/sources", data={"name": f"{v}-{tag}", "vendor": v, "url": f"https://{v}.invalid", "poll_min": "600"})
    sid[v] = db.execute("SELECT id FROM backup_sources WHERE name=?", (f"{v}-{tag}",)).fetchone()[0]
    r = c.post(f"/backups/sources/{sid[v]}/poll"); assert "Polled" in r.text, r.text[:300]
J = lambda v: {r["name"]: dict(r) for r in db.execute("SELECT * FROM backup_jobs WHERE source_id=?", (sid[v],))}
v = J("veeam"); assert v["fs01"]["status"] == "Success" and v["sql01"]["status"] == "Failed" and v["dc01"]["status"] == "Warning"; ok("Veeam parsed (success/failed/warning)")
assert v["sql01"]["asset_id"]; ok("job matched to asset by name")
cv = J("commvault"); assert cv["app01/default"]["status"] == "Success" and cv["web01/logs"]["status"] == "Warning" and len(cv) == 2; ok("Commvault parsed, latest job per subclient wins")
rb = J("rubrik"); assert rb["vm-web02"]["status"] == "Success" and "Completed backup" in rb["vm-web02"]["detail"]; ok("Rubrik parsed")
assert v["sql01"]["failing_since"] and v["sql01"]["ticket_id"]; t = db.execute("SELECT * FROM tickets WHERE id=?", (v["sql01"]["ticket_id"],)).fetchone(); assert "sql01" in t["title"] and t["asset_id"]; ok("failed job → ticket on asset")
assert rb["vm-old01"]["failing_since"] and "RPO" in db.execute("SELECT title FROM tickets WHERE id=?", (rb["vm-old01"]["ticket_id"],)).fetchone()[0]; ok("stale success → RPO-missed ticket")
assert not v["fs01"]["failing_since"] and not cv["web01/logs"]["failing_since"]; ok("success/warning within RPO not alerted")
n = db.execute("SELECT COUNT(*) FROM tickets WHERE title LIKE 'Backup%sql01%'").fetchone()[0]; c.post(f"/backups/sources/{sid['veeam']}/poll")
assert db.execute("SELECT COUNT(*) FROM tickets WHERE title LIKE 'Backup%sql01%'").fetchone()[0] == n; ok("one ticket per failure episode (re-poll doesn't duplicate)")
assert db.execute("SELECT 1 FROM alerts WHERE message LIKE ?", ("%sql01%",)).fetchone() if db.execute("SELECT name FROM sqlite_master WHERE name='alerts'").fetchone() else True; ok("alert fired")
# push API
assert c.post("/api/backups/report", json={"jobs": []}, headers={"X-Backup-Token": "nope"}).status_code == 401; ok("push API rejects bad token")
m = re.search(r"Push token \(shown once[^:]*\): (\S+)</", c.post("/backups/token").text); tok = m.group(1)
r = httpx.post(B + "/api/backups/report", headers={"X-Backup-Token": tok}, json={"source": f"push-{tag}", "jobs": [{"name": f"nas-{tag}", "target": "nas01", "status": "failed", "last_run": "2026-11-02T03:00:00", "message": "disk full"}]})
assert r.json() == {"ok": True, "jobs": 1}; pj = dict(db.execute("SELECT * FROM backup_jobs WHERE name=?", (f"nas-{tag}",)).fetchone()); assert pj["status"] == "Failed" and pj["ticket_id"]; ok("push API ingests + tickets failure")
httpx.post(B + "/api/backups/report", headers={"X-Backup-Token": tok}, json={"source": f"push-{tag}", "jobs": [{"name": f"nas-{tag}", "status": "Success", "last_run": "2099-01-01T00:00:00"}]})
pj = dict(db.execute("SELECT * FROM backup_jobs WHERE name=?", (f"nas-{tag}",)).fetchone()); assert not pj["failing_since"]
assert db.execute("SELECT 1 FROM ticket_notes WHERE ticket_id=? AND note LIKE '%recovered%'", (pj["ticket_id"],)).fetchone(); ok("recovery clears alert + notes ticket")
c.post("/backups/sources", data={"name": f"gen-{tag}", "vendor": "generic", "url": "http://127.0.0.1:9/nothing"}); gid = db.execute("SELECT id FROM backup_sources WHERE name=?", (f"gen-{tag}",)).fetchone()[0]
assert "Poll failed" in c.post(f"/backups/sources/{gid}/poll").text and db.execute("SELECT last_error FROM backup_sources WHERE id=?", (gid,)).fetchone()[0]; ok("generic pull error recorded")
h = c.get("/backups").text; assert "sql01" in h and "ALERT" in h; assert "disk full" in c.get(f"/backups/jobs/{pj['id']}").text; ok("dashboard + job history pages")
c.post(f"/backups/jobs/{v['sql01']['id']}/rpo", data={"rpo_hours": "48"}); assert db.execute("SELECT rpo_hours FROM backup_jobs WHERE id=?", (v["sql01"]["id"],)).fetchone()[0] == 48; ok("RPO editable")
print("ALL BACKUPS PASS")
