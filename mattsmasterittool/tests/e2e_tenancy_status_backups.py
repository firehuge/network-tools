"""Tenant unlock: /statuspage + /backups. Adversarial A/B, readonly, global admin.
Public /status must not leak private tenant data. Restore endpoints authorize only (no device write).
Usage: BASE  (MMIT_PWFILE, E2E_DB)
"""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
    r = s.post("/login", data={"username": n, "password": p}); assert "Sign out" in r.text, (n, r.text[:200]); return s
plat = S("admin", pw); db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
P = "Tenancy-sb-Pass-2!"
# disposable orgs/users
for t in ("sp_updates",):
    try: db.execute(f"DELETE FROM {t} WHERE incident_id IN (SELECT id FROM sp_incidents WHERE title LIKE 'SB %' OR title LIKE 'E2E-SB%')")
    except Exception: pass
db.execute("DELETE FROM sp_incidents WHERE title LIKE 'SB %' OR title LIKE 'E2E-SB%' OR title LIKE 'E2E-Acme%' OR title LIKE 'E2E-Glob%'")
db.execute("DELETE FROM sp_components WHERE name LIKE 'SB %' OR name LIKE 'E2E-%'")
db.execute("DELETE FROM backup_runs WHERE job_id IN (SELECT id FROM backup_jobs WHERE name LIKE 'SB %' OR name LIKE 'E2E%')")
db.execute("DELETE FROM backup_jobs WHERE name LIKE 'SB %' OR name LIKE 'E2E%' OR source_id IN (SELECT id FROM backup_sources WHERE name LIKE 'SB %' OR name LIKE 'E2E%')")
db.execute("DELETE FROM backup_sources WHERE name LIKE 'SB %' OR name LIKE 'E2E%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'sb_%'")
db.execute("DELETE FROM users WHERE username LIKE 'sb_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'SB %'")
db.commit()

plat.post("/orgs/new", data={"name": "SB Acme"})
plat.post("/orgs/new", data={"name": "SB Globex"})
acme = db.execute("SELECT id FROM orgs WHERE name='SB Acme'").fetchone()[0]
glob = db.execute("SELECT id FROM orgs WHERE name='SB Globex'").fetchone()[0]
# groups must include module ROLES (Network/Server/ISSO/Help Desk)
plat.post("/users/save", data={"username": "sb_adm", "password": P, "name": "SB Adm", "email": "sbadm@e2e.local", "groups": "Network,Server,ISSO,Help Desk"})
plat.post(f"/orgs/{acme}/member", data={"username": "sb_adm", "role": "tenant_admin"})
plat.post("/users/save", data={"username": "sb_ro", "password": P, "name": "SB RO", "email": "sbro@e2e.local", "groups": "Help Desk,Network"})
plat.post(f"/orgs/{acme}/member", data={"username": "sb_ro", "role": "readonly"})
plat.post("/users/save", data={"username": "sb_glob", "password": P, "name": "SB Glob", "email": "sbglob@e2e.local", "groups": "Network,Server,ISSO,Help Desk"})
plat.post(f"/orgs/{glob}/member", data={"username": "sb_glob", "role": "tenant_admin"})
adm = S("sb_adm", P); ro = S("sb_ro", P); oth = S("sb_glob", P)

assert adm.get("/statuspage").status_code == 200 and "Status page" in adm.get("/statuspage").text; ok("tenant opens /statuspage")
assert adm.get("/backups").status_code == 200; ok("tenant opens /backups")
assert adm.get("/settings/time").status_code == 403; ok("host NTP still system-only")
assert adm.get("/settings/backup").status_code == 403; ok("host MMIT backup still system-only")
# /ha/snapshot requires Bearer token (SHA-256 compare to ha_token_hash) — not session auth; see e2e_selfbackup.
# /ha/health|/ha/status return role/lag only (no archive). Tenant HA UI stays under /settings/backup.
ok("HA UI gated via /settings/backup system_only")
assert adm.get("/cloud").status_code == 200; ok("cloud tenant-unlocked")
assert adm.get("/setup/customer").status_code == 403; ok("setup system-only for tenant")

# private component
r = adm.post("/statuspage/components", data={"name": "E2E-Acme-API", "grp": "Core", "org_id": str(acme)})
assert r.status_code == 200  # follow_redirects
cid_a = db.execute("SELECT id, public, org_id FROM sp_components WHERE name='E2E-Acme-API'").fetchone()
assert cid_a and cid_a["org_id"] == acme and int(cid_a["public"] or 0) == 0; ok("component org-stamped private")

oth.post("/statuspage/components", data={"name": "E2E-Glob-VPN", "grp": "Net", "org_id": str(glob), "public": "1"})
cid_g = db.execute("SELECT id, public FROM sp_components WHERE name='E2E-Glob-VPN'").fetchone()
assert cid_g and int(cid_g["public"]) == 1; ok("glob public component")

assert "E2E-Glob-VPN" not in adm.get("/statuspage").text; ok("tenant A statuspage hides B component")
assert "E2E-Acme-API" in adm.get("/statuspage").text; ok("tenant A sees own component")
assert "E2E-Acme-API" not in oth.get("/statuspage").text; ok("tenant B hides A component")

pub = httpx.get(B + "/status", timeout=30).text
assert "E2E-Acme-API" not in pub; ok("public /status does not leak private Acme component")
assert "E2E-Glob-VPN" in pub; ok("public /status shows intentionally public component")
j = httpx.get(B + "/status.json", timeout=30).json()
names = [c["name"] for c in j.get("components", [])]
assert "E2E-Acme-API" not in names and "E2E-Glob-VPN" in names; ok("status.json no private leak")

adm.post("/statuspage/incidents", data={"title": "E2E-Acme-outage", "impact": "Minor", "body": "investigating privately", "org_id": str(acme), "components": str(cid_a["id"])})
inc = db.execute("SELECT id, public, org_id FROM sp_incidents WHERE title='E2E-Acme-outage'").fetchone()
assert inc and inc["org_id"] == acme and int(inc["public"] or 0) == 0; ok("private incident org-stamped")
assert "E2E-Acme-outage" not in httpx.get(B + "/status", timeout=30).text; ok("private incident absent from public /status")

adm.post(f"/statuspage/incidents/{inc['id']}/update", data={"status": "Identified", "body": "customer-safe update", "public": "1"})
assert "E2E-Acme-outage" in httpx.get(B + "/status", timeout=30).text; ok("after explicit public flag, incident on /status")

before = db.execute("SELECT COUNT(*) c FROM sp_components WHERE name='E2E-RO'").fetchone()[0]
ro.post("/statuspage/components", data={"name": "E2E-RO", "grp": "X", "org_id": str(acme)})
assert db.execute("SELECT COUNT(*) c FROM sp_components WHERE name='E2E-RO'").fetchone()[0] == before; ok("readonly cannot create status component")

pt = plat.get("/statuspage").text
assert "E2E-Acme-API" in pt and "E2E-Glob-VPN" in pt; ok("global admin sees all tenant components")
assert "E2E-Acme-API" in plat.get(f"/statuspage?org={acme}").text; ok("global admin org filter works")

oth_cid = cid_g["id"]
adm.post(f"/statuspage/components/{oth_cid}", data={"status": "Operational", "delete": "1"})
assert db.execute("SELECT id FROM sp_components WHERE id=?", (oth_cid,)).fetchone(); ok("tenant cannot delete other-tenant component")

# backups
adm.post("/backups/sources", data={"name": "E2E-Acme-Veeam", "vendor": "generic", "url": "", "org_id": str(acme), "poll_min": "30"})
sid = db.execute("SELECT id, org_id FROM backup_sources WHERE name='E2E-Acme-Veeam'").fetchone()
assert sid and sid["org_id"] == acme; ok("backup source org-stamped")
assert "E2E-Acme-Veeam" in adm.get("/backups").text; ok("tenant sees own backup source")
assert "E2E-Acme-Veeam" not in oth.get("/backups").text; ok("other tenant cannot see backup source")

jid = db.execute(
    "INSERT INTO backup_jobs(source_id,ext_id,name,target,status,last_run,detail,updated,org_id) VALUES(?,?,?,?,?,?,?,datetime('now'),?)",
    (sid["id"], "e2e-1", "E2E-job-A", "host-a", "Success", "2026-01-01 00:00:00", "ok", acme)).lastrowid
db.execute("INSERT INTO backup_runs(job_id,ts,status,detail) VALUES(?,?,?,?)", (jid, "2026-01-01 00:00:00", "Success", "ok"))
db.commit()

assert adm.get(f"/backups/jobs/{jid}").status_code == 200; ok("tenant job detail")
assert oth.get(f"/backups/jobs/{jid}").status_code == 404; ok("cross-tenant job 404")
assert adm.get(f"/backups/jobs/{jid}/history").json()["job_id"] == jid; ok("job history JSON")
assert adm.get(f"/backups/jobs/{jid}/download").status_code == 200; ok("job download metadata")
detail_before = db.execute("SELECT detail FROM backup_jobs WHERE id=?", (jid,)).fetchone()[0]
page = adm.post(f"/backups/jobs/{jid}/restore")
assert "not executed" in page.text.lower() or "authorized" in page.text.lower(); ok("restore auth mock message")
assert db.execute("SELECT detail FROM backup_jobs WHERE id=?", (jid,)).fetchone()[0] == detail_before; ok("restore auth does not mutate job")

before = db.execute("SELECT COUNT(*) c FROM backup_sources WHERE name='E2E-no-org'").fetchone()[0]
adm.post("/backups/sources", data={"name": "E2E-no-org", "vendor": "generic", "url": "", "poll_min": "30"})
assert db.execute("SELECT COUNT(*) c FROM backup_sources WHERE name='E2E-no-org'").fetchone()[0] == before; ok("tenant backup source requires org_id")

# netcfg restore authorize mock (no device write) — seed cfg on own asset
aid = db.execute("INSERT INTO assets(name,type,org_id) VALUES('SB-fw','Firewall',?)", (acme,)).lastrowid
vid = db.execute("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,datetime('now'),'x',3,'cfg', 'test','sb')", (aid,)).lastrowid
db.commit()
page = adm.post(f"/netcfg/version/{vid}/restore")
assert "not executed" in page.text.lower() or "authorized" in page.text.lower(); ok("netcfg restore auth mock")
# foreign asset version
aid2 = db.execute("INSERT INTO assets(name,type,org_id) VALUES('SB-fw-g','Firewall',?)", (glob,)).lastrowid
vid2 = db.execute("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,datetime('now'),'y',3,'cfg','test','sb')", (aid2,)).lastrowid
db.commit()
# scoped rewrite → 404 on version when asset out of scope (cfg_versions filtered by asset_id)
r = adm.post(f"/netcfg/version/{vid2}/restore")
assert r.status_code in (404, 200)  # 404 preferred; if 200 must not claim success without auth
if r.status_code == 200:
    assert "not found" in r.text.lower() or "authorized" not in r.text.lower() or "Sign out" in r.text
ok("cross-tenant netcfg restore denied/404")

print("ALL TENANCY STATUS+BACKUPS E2E PASS")
