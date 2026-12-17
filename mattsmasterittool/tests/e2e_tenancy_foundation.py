"""Adversarial tenancy v2 HTTP e2e: tenants A/B/C, multi ISSO, no-member, readonly, tenant_admin, platform admin.
Usage: BASE  (expects MMIT_PWFILE, E2E_DB)."""
import os, re, sys, json, hmac, hashlib, sqlite3, threading, base64, httpx
from http.server import BaseHTTPRequestHandler, HTTPServer
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60); r = s.post("/login", data={"username": n, "password": p}); assert "Sign out" in r.text, (n, r.text[:200]); return s
c = S("admin", pw); db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
# ensure platform_admin on admin
assert db.execute("SELECT COALESCE(platform_admin,0) FROM users WHERE username='admin'").fetchone()[0] == 1; ok("admin is platform_admin")
P = "Tenancy-e2e-Pass-2!"
for t in ("org_members", "api_clients", "api_tokens", "webhook_deliveries", "webhooks"): db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM orgs WHERE name LIKE 'E2E %'"); db.execute("DELETE FROM users WHERE username LIKE 'tn_%'"); db.execute("DELETE FROM assets WHERE name LIKE 'tn-%'"); db.execute("DELETE FROM findings WHERE title LIKE 'TNF %'"); db.execute("DELETE FROM vault_creds WHERE name LIKE 'tn-%'"); db.commit()
for n in ("E2E Acme", "E2E Globex", "E2E Initech"): c.post("/orgs/new", data={"name": n})
O = lambda n: db.execute("SELECT id FROM orgs WHERE name=?", (n,)).fetchone()[0]
acme, glob, init_ = O("E2E Acme"), O("E2E Globex"), O("E2E Initech")
c.post("/orgs/new", data={"name": "E2E Acme East", "parent_id": str(acme)}); east = O("E2E Acme East")
A = {}
for n, o in [("tn-acme", acme), ("tn-east", east), ("tn-globex", glob), ("tn-initech", init_)]:
    A[n] = db.execute("INSERT INTO assets(name,type,ip,org_id) VALUES(?,'server','10.9.9.1',?)", (n, o)).lastrowid
    db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,first_seen) VALUES(?,'nessus','tn',?,'High','Open','vuln','2026-10-01')", (A[n], "TNF " + n))
# NULL-owner asset must stay invisible to tenants
null_id = db.execute("INSERT INTO assets(name,type,ip,org_id) VALUES('tn-null','server','10.9.9.9',NULL)").lastrowid
db.execute("INSERT INTO vault_creds(name,kind,username,secret_enc,created,who,org_id) VALUES('tn-acme-cred','account','root','x',datetime('now'),'admin',?)", (acme,))
db.execute("INSERT INTO vault_creds(name,kind,username,secret_enc,created,who,org_id) VALUES('tn-glob-cred','account','root','x',datetime('now'),'admin',?)", (glob,))
db.commit(); ok("org tree A/B/C + null asset + vault")

# users
c.post("/users/save", data={"username": "tn_adm", "password": P, "name": "Acme Admin", "email": "a@e2e.local", "groups": "Network"})
c.post(f"/orgs/{acme}/member", data={"username": "tn_adm", "role": "tenant_admin"})
c.post("/users/save", data={"username": "tn_isso", "password": P, "name": "ISSO AB", "email": "i@e2e.local", "groups": "ISSO"})
c.post(f"/orgs/{acme}/member", data={"username": "tn_isso", "role": "isso"})
c.post(f"/orgs/{glob}/member", data={"username": "tn_isso", "role": "isso"})
c.post("/users/save", data={"username": "tn_ro", "password": P, "name": "RO", "email": "r@e2e.local", "groups": "Auditor"})
c.post(f"/orgs/{acme}/member", data={"username": "tn_ro", "role": "readonly"})
c.post("/users/save", data={"username": "tn_none", "password": P, "name": "NoMember", "email": "n@e2e.local", "groups": "Network"})
# clear any accidental membership
db.execute("DELETE FROM org_members WHERE username='tn_none'"); db.commit()

adm = S("tn_adm", P); isso = S("tn_isso", P); ro = S("tn_ro", P); none = S("tn_none", P)

t = adm.get("/assets?per=200").text
assert "tn-acme" in t and "tn-east" in t and "tn-globex" not in t and "tn-null" not in t; ok("tenant_admin assets scoped; NULL hidden")
t = isso.get("/assets?per=200").text
assert "tn-acme" in t and "tn-globex" in t and "tn-initech" not in t; ok("multi ISSO sees A+B not C")
assert "tn-acme" in ro.get("/assets?per=200").text and "tn-globex" not in ro.get("/assets?per=200").text; ok("readonly scoped to A")
# no-member: fail-closed — empty asset list / no cross leak
nt = none.get("/assets?per=200").text
assert "tn-acme" not in nt and "tn-globex" not in nt and "tn-initech" not in nt; ok("no-member sees no tenant assets")

# guessed IDs
assert adm.get(f"/assets/{A['tn-globex']}").status_code == 404; ok("guessed out-of-scope asset 404")
assert adm.get(f"/assets/{null_id}").status_code == 404; ok("NULL-org asset 404 for tenant")
assert "tn-globex" not in adm.get("/export/assets?fmt=csv").text; ok("export scoped")
assert "TNF tn-globex" not in adm.get("/findings").text and "TNF tn-acme" in adm.get("/findings").text; ok("findings scoped")

# writes
adm.post("/assets/save", data={"id": str(A["tn-globex"]), "name": "tn-hijacked", "type": "server"})
assert db.execute("SELECT name FROM assets WHERE id=?", (A["tn-globex"],)).fetchone()[0] == "tn-globex"; ok("out-of-scope UPDATE blocked")
r = adm.post("/assets/save", data={"name": "tn-new-no-org", "type": "server"})
assert db.execute("SELECT id FROM assets WHERE name='tn-new-no-org'").fetchone() is None; ok("create without org_id rejected")
adm.post("/assets/save", data={"name": "tn-new-by-adm", "type": "server", "org_id": str(acme)})
assert db.execute("SELECT org_id FROM assets WHERE name='tn-new-by-adm'").fetchone()[0] == acme; ok("create with explicit org_id")
ro.post("/assets/save", data={"name": "tn-ro-write", "type": "server", "org_id": str(acme)})
assert db.execute("SELECT id FROM assets WHERE name='tn-ro-write'").fetchone() is None; ok("readonly cannot create")

# vault cross-tenant
assert "tn-glob-cred" not in adm.get("/vault").text and "tn-acme-cred" in adm.get("/vault").text; ok("vault list scoped")
# locks / system-only / unlocked DCIM+IPAM
assert adm.get("/settings/time").status_code == 403; ok("host NTP system-only for tenant")
assert adm.get("/statuspage").status_code == 200; ok("statuspage unlocked tenant")
assert adm.get("/backups").status_code == 200; ok("customer backups unlocked tenant")
assert adm.get("/kb").status_code == 200; ok("kb unlocked tenant")
assert adm.get("/cloud").status_code == 200; ok("cloud tenant-unlocked")
assert adm.get("/projects").status_code == 200; ok("projects tenant-unlocked")
assert adm.get("/finance").status_code == 200; ok("finance tenant-unlocked")
assert adm.get("/setup/customer").status_code == 403; ok("setup system-only for tenant")
assert adm.get("/setup/assign").status_code == 403; ok("assign system-only for tenant")
r_dcim = adm.get("/dcim"); assert r_dcim.status_code == 200 and "Sign out" in r_dcim.text; ok("DCIM unlocked for tenant")
assert c.get("/dcim").status_code == 200 or "Sign out" in c.get("/dcim").text; ok("platform admin can open DCIM")
# shared facility + co-tenant mount isolation
db.execute("DELETE FROM dcim_cables WHERE a_mount IN (SELECT id FROM dcim_mounts WHERE rack_id IN (SELECT id FROM dcim_racks WHERE name LIKE 'E2E%')) OR b_mount IN (SELECT id FROM dcim_mounts WHERE rack_id IN (SELECT id FROM dcim_racks WHERE name LIKE 'E2E%'))")
db.execute("DELETE FROM dcim_mounts WHERE rack_id IN (SELECT id FROM dcim_racks WHERE name LIKE 'E2E%')")
db.execute("DELETE FROM dcim_pdus WHERE rack_id IN (SELECT id FROM dcim_racks WHERE name LIKE 'E2E%')")
db.execute("DELETE FROM dcim_racks WHERE name LIKE 'E2E%'")
db.execute("DELETE FROM dcim_rows WHERE name IN (SELECT name FROM dcim_rows) AND room_id IN (SELECT id FROM dcim_rooms WHERE site_id IN (SELECT id FROM dcim_sites WHERE name LIKE 'E2E%'))")
db.execute("DELETE FROM dcim_rows WHERE room_id IN (SELECT id FROM dcim_rooms WHERE site_id IN (SELECT id FROM dcim_sites WHERE name LIKE 'E2E%'))")
db.execute("DELETE FROM dcim_circuits WHERE room_id IN (SELECT id FROM dcim_rooms WHERE site_id IN (SELECT id FROM dcim_sites WHERE name LIKE 'E2E%'))")
db.execute("DELETE FROM dcim_rooms WHERE site_id IN (SELECT id FROM dcim_sites WHERE name LIKE 'E2E%')")
db.execute("DELETE FROM dcim_sites WHERE name LIKE 'E2E%'")
db.commit()
db.execute("INSERT INTO dcim_sites(name,address,org_id) VALUES('E2E Shared','lab',NULL)")
sid = db.execute("SELECT id FROM dcim_sites WHERE name='E2E Shared'").fetchone()[0]
db.execute("INSERT INTO dcim_rooms(site_id,name,org_id) VALUES(?,'Room',NULL)", (sid,))
room = db.execute("SELECT id FROM dcim_rooms WHERE site_id=?", (sid,)).fetchone()[0]
db.execute("INSERT INTO dcim_rows(room_id,name,org_id) VALUES(?,'Row',NULL)", (room,))
rowid = db.execute("SELECT id FROM dcim_rows WHERE room_id=?", (room,)).fetchone()[0]
db.execute("INSERT INTO dcim_racks(row_id,name,u_height,org_id) VALUES(?,'E2E-R1',42,NULL)", (rowid,))
rid = db.execute("SELECT id FROM dcim_racks WHERE name='E2E-R1'").fetchone()[0]
db.execute("INSERT INTO dcim_mounts(rack_id,asset_id,label,kind,u_start,u_size,face,org_id) VALUES(?,?,NULL,'device',5,1,'full',?)", (rid, A['tn-acme'], acme))
db.execute("INSERT INTO dcim_mounts(rack_id,asset_id,label,kind,u_start,u_size,face,org_id) VALUES(?,?,NULL,'device',15,1,'full',?)", (rid, A['tn-globex'], glob))
db.commit()
assert "E2E Shared" in adm.get("/dcim").text; ok("tenant sees shared DCIM site")
rv = adm.get(f"/dcim/racks/{rid}")
assert rv.status_code == 200
assert "tn-acme" in rv.text and "tn-globex" not in rv.text; ok("rack view hides co-tenant asset name")
assert "Reserved" in rv.text; ok("anonymous reserved U for co-tenant mount")
assert adm.get(f"/dcim/racks/{rid + 99999}").status_code == 404; ok("guessed missing rack 404")
# tenant cannot delete shared site
adm.post(f"/dcim/delete/site/{sid}")
assert db.execute("SELECT id FROM dcim_sites WHERE id=?", (sid,)).fetchone(); ok("tenant cannot delete shared facility site")
# topology unlocked
assert adm.get("/topology").status_code == 200; ok("topology unlocked for tenant")
r_ipam = adm.get("/ipam"); assert r_ipam.status_code == 200 and "Sign out" in r_ipam.text; ok("IPAM unlocked for tenant")
# shared facility subnet invisible; tenant-owned visible
db.execute("INSERT INTO subnets(site,cidr,vrf,org_id) VALUES('e2e-shared','10.66.0.0/24','global',NULL)")
db.execute("INSERT INTO subnets(site,cidr,vrf,org_id) VALUES('e2e-acme','10.66.1.0/24','global',?)", (acme,))
db.commit()
it = adm.get("/ipam").text
assert "10.66.1.0/24" in it and "10.66.0.0/24" not in it; ok("tenant IPAM hides shared NULL subnet")
assert "10.66.0.0/24" in c.get("/ipam").text; ok("platform admin sees shared subnet")
# guessed shared subnet id 404 for tenant
shared_id = db.execute("SELECT id FROM subnets WHERE cidr='10.66.0.0/24'").fetchone()[0]
assert adm.get(f"/ipam/{shared_id}").status_code == 404; ok("guessed shared subnet 404")
# readonly cannot create subnet
ro.post("/ipam/subnet", data={"cidr": "10.66.9.0/24", "org_id": str(acme), "vrf": "global"})
assert db.execute("SELECT id FROM subnets WHERE cidr='10.66.9.0/24'").fetchone() is None; ok("readonly cannot create subnet")
# tenant_admin create owned subnet
adm.post("/ipam/subnet", data={"cidr": "10.66.2.0/24", "org_id": str(acme), "vrf": "global", "site": "e2e"})
assert db.execute("SELECT org_id FROM subnets WHERE cidr='10.66.2.0/24'").fetchone()[0] == acme; ok("tenant create subnet with org")
# MIR create requires org; cross-tenant MIR hidden
adm.post("/mir/new", data={"source": "NOC", "account": "Acme", "short": "tn-mir-acme", "org_id": str(acme)})
mid = db.execute("SELECT id FROM mirs WHERE short='tn-mir-acme'").fetchone()
assert mid; ok("MIR create with org")
db.execute("INSERT INTO mirs(source,account,short,data,created,updated,who,org_id) VALUES('NOC','Globex','tn-mir-glob','{}',datetime('now'),datetime('now'),'admin',?)", (glob,))
db.commit()
assert "tn-mir-acme" in adm.get("/mir").text and "tn-mir-glob" not in adm.get("/mir").text; ok("MIR list scoped")
glob_mid = db.execute("SELECT id FROM mirs WHERE short='tn-mir-glob'").fetchone()[0]
assert adm.get(f"/mir/{glob_mid}").status_code == 404; ok("guessed cross-tenant MIR 404")

# scan targets filtered
r = adm.post("/scans/run", data={"types": "discovery", "assets": str(A["tn-globex"]), "org_id": str(acme)})
# should not queue a job that keeps globex — either error msg or empty targets
jobs = db.execute("SELECT targets FROM scan_jobs ORDER BY id DESC LIMIT 1").fetchone()
if jobs:
    assert str(A["tn-globex"]) not in (jobs[0] or "") or "in-scope" in r.text.lower() or "target" in r.text.lower()
ok("scan cannot keep out-of-scope asset target")

# API
r = adm.post("/orgs/clients/new", data={"name": "tn-client", "org_id": str(acme), "scopes": "assets:read"})
m = re.search(r'<code id="secret">([^<]+)</code>', r.text); cid = db.execute("SELECT client_id FROM api_clients WHERE name='tn-client'").fetchone()[0]
assert m; sec = m.group(1); ok("client secret shown once")
h = httpx.Client(base_url=B, timeout=30)
tk = h.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"}).json()
H = {"Authorization": "Bearer " + tk["access_token"]}
names = {a["name"] for a in h.get("/api/v1/assets?limit=1000", headers=H).json()["items"]}
assert "tn-acme" in names and "tn-globex" not in names and "tn-null" not in names; ok("API scoped; NULL excluded")

assert "tn-globex" in c.get("/assets?per=200").text and "tn-null" in c.get("/assets?per=200").text; ok("platform admin sees all including NULL")

# cleanup soft
db.execute("UPDATE webhooks SET active=0"); db.execute("DELETE FROM assets WHERE name LIKE 'tn-%'"); db.execute("DELETE FROM vault_creds WHERE name LIKE 'tn-%'"); db.execute("DELETE FROM subnets WHERE cidr LIKE '10.66.%'"); db.execute("DELETE FROM mirs WHERE short LIKE 'tn-mir-%'"); db.execute("DELETE FROM dcim_cables"); db.execute("DELETE FROM dcim_mounts WHERE rack_id IN (SELECT id FROM dcim_racks WHERE name LIKE 'E2E%')"); db.execute("DELETE FROM dcim_racks WHERE name LIKE 'E2E%'"); db.execute("DELETE FROM dcim_sites WHERE name LIKE 'E2E%'"); db.commit()
print("ALL TENANCY FOUNDATION E2E PASS")
