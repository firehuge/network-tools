"""On-call tenancy e2e (PR #7): schedules/policies/pages org-owned, members/targets within org, background P1 selector and shared-token
API never pick a customer roster for unowned triggers, mobile + page/ack scoping. NO transports: refuses to run if SMTP/SMS/webhook
destinations or contact webhooks exist; notification targets are asserted from page_log only. Usage: BASE (ITOPS_P4_SECONDS short)."""
import os, re, sys, time, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
sinks = [r[0] for r in db.execute("SELECT k FROM settings WHERE k IN ('smtp_host','sms_hook_url','oncall_webhook_url','webhook_url','splunk_hec_url','alert_emails') AND COALESCE(v,'')!=''")]
hooks = db.execute("SELECT COUNT(*) FROM oncall_contacts WHERE COALESCE(webhook,'')!=''").fetchone()[0]
assert not sinks and not hooks and not db.execute("SELECT COUNT(*) FROM webhooks WHERE active=1").fetchone()[0], f"refusing: notification destinations configured {sinks} hooks={hooks}"
P2 = "Oncall-Tenant-Pass-9!"
def clean():
    for t, w in (("page_log", "page_id IN (SELECT id FROM pages WHERE title LIKE 'OCT%')"), ("pages", "title LIKE 'OCT%'"), ("tickets", "title LIKE 'OCT%'"),
                 ("oncall_overrides", "schedule_id IN (SELECT id FROM oncall_schedules WHERE name LIKE 'OCT%')"), ("oncall_schedules", "name LIKE 'OCT%'"),
                 ("esc_policies", "name LIKE 'OCT%'"), ("oncall_contacts", "username LIKE 'oct_%'"), ("org_members", "username LIKE 'oct_%'"), ("users", "username LIKE 'oct_%'"), ("orgs", "name LIKE 'OCT %'")):
        db.execute(f"DELETE FROM {t} WHERE {w}")
    db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
a = C("admin", pw)
for n in ("A", "B", "C"): a.post("/orgs/new", data={"name": f"OCT {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"OCT {n}",)).fetchone()[0] for n in ("A", "B", "C")}
for un, grp, mem in (("oct_a", "Server", [("A", "tenant_admin")]), ("oct_a2", "Server", [("A", "operator")]), ("oct_aro", "Server", [("A", "readonly")]),
                     ("oct_b", "Server", [("B", "operator")]), ("oct_c", "Server", [("C", "tenant_admin")]), ("oct_isso", "ISSO", [("A", "isso"), ("B", "isso")])):
    a.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": grp})
    for o, role in mem: a.post(f"/orgs/{O[o]}/member", data={"username": un, "role": role})
A, A2, ARO, Bc, Cc, IS = (C(x, P2) for x in ("oct_a", "oct_a2", "oct_aro", "oct_b", "oct_c", "oct_isso"))
for un, ph in (("oct_a", "+1555000A"), ("oct_b", "+1555000B")): db.execute("INSERT OR REPLACE INTO oncall_contacts(username,email,phone,channels) VALUES(?,?,?,'email,sms')", (un, f"{un}@e2e.local", ph))
db.commit()
sid = lambda n: db.execute("SELECT id FROM oncall_schedules WHERE name=?", (n,)).fetchone()[0]
pol = lambda n: db.execute("SELECT id FROM esc_policies WHERE name=?", (n,)).fetchone()[0]
# unowned MSP roster (global admin)
assert a.post("/oncall/schedules", data={"name": "OCT Legacy", "group_name": "OCTGRP", "members": "admin"}).status_code == 303
assert a.post("/oncall/policies", data={"name": "OCT Legacy pol", "group_name": "OCTGRP", "t1": f"schedule:{sid('OCT Legacy')}", "d1": "60"}).status_code == 303
assert db.execute("SELECT org_id FROM oncall_schedules WHERE name='OCT Legacy'").fetchone()[0] is None; ok("global admin unowned roster (NULL = global admin only)")
# schedules
assert A.post("/oncall/schedules", data={"name": "OCT A", "members": "oct_a"}).status_code == 400; ok("tenant schedule without org 400")
assert A.post("/oncall/schedules", data={"name": "OCT A", "members": "oct_a", "org_id": O["B"]}).status_code == 403; ok("A cannot create in B")
assert A.post("/oncall/schedules", data={"name": "OCT A", "members": "oct_a,oct_b", "org_id": O["A"]}).status_code == 400; ok("foreign member in roster 400")
assert ARO.post("/oncall/schedules", data={"name": "OCT A", "members": "oct_a", "org_id": O["A"]}).status_code == 403; ok("readonly create 403")
assert A.post("/oncall/schedules", data={"name": "OCT A", "group_name": "OCTGRP", "members": "oct_a,oct_a2", "org_id": O["A"]}).status_code == 303
assert Bc.post("/oncall/schedules", data={"name": "OCT B", "group_name": "OCTGRP", "members": "oct_b", "org_id": O["B"]}).status_code == 303; ok("own schedules created")
sA, sB, sL = sid("OCT A"), sid("OCT B"), sid("OCT Legacy")
assert A.post(f"/oncall/schedules/{sA}/override", data={"username": "oct_b", "start": "2026-01-01T00:00", "end": "2099-01-01T00:00"}).status_code == 400; ok("override with foreign member 400")
for c, s_ in ((Bc, sA), (A, sL), (Cc, sA)):
    assert c.post(f"/oncall/schedules/{s_}/override", data={"username": "oct_b", "start": "2026-01-01T00:00", "end": "2099-01-01T00:00"}).status_code == 404 and c.post(f"/oncall/schedules/{s_}/delete").status_code == 404
ok("guessed foreign/legacy schedule override/delete 404")
assert ARO.post(f"/oncall/schedules/{sA}/delete").status_code == 403; ok("readonly delete 403")
assert db.execute("SELECT COUNT(*) FROM oncall_overrides WHERE username='oct_b'").fetchone()[0] == 0 and db.execute("SELECT COUNT(*) FROM oncall_schedules WHERE name LIKE 'OCT%'").fetchone()[0] == 3; ok("nothing tampered")
# policies
assert A.post("/oncall/policies", data={"name": "OCT A pol", "org_id": O["A"], "t1": f"schedule:{sB}"}).status_code == 404; ok("policy targeting B's schedule 404")
assert A.post("/oncall/policies", data={"name": "OCT A pol", "org_id": O["A"], "t1": f"schedule:{sL}"}).status_code == 404; ok("policy targeting legacy schedule 404")
assert A.post("/oncall/policies", data={"name": "OCT A pol", "org_id": O["A"], "t1": "user:oct_b"}).status_code == 400; ok("policy targeting foreign user 400")
assert A.post("/oncall/policies", data={"name": "OCT A pol", "group_name": "OCTGRP", "org_id": O["A"], "t1": f"schedule:{sA}", "t2": "group:Server", "d1": "60"}).status_code == 303
assert Bc.post("/oncall/policies", data={"name": "OCT B pol", "group_name": "OCTGRP", "org_id": O["B"], "t1": f"schedule:{sB}", "t2": "group:Server", "d1": "0.01"}).status_code == 303; ok("own policies")
pA, pB, pL = pol("OCT A pol"), pol("OCT B pol"), pol("OCT Legacy pol")
assert Bc.post(f"/oncall/policies/{pA}/delete").status_code == 404 and A.post(f"/oncall/policies/{pL}/delete").status_code == 404 and ARO.post(f"/oncall/policies/{pA}/delete").status_code == 403; ok("policy delete: foreign/legacy 404, readonly 403")
# manual pages + references
tB = db.execute("INSERT INTO tickets(title,description,requester,status,priority,org_id,created) VALUES('OCT tb','x','oct_b','New','P3',?,datetime('now','localtime'))", (O["B"],)).lastrowid; db.commit()
assert A.post("/oncall/page", data={"title": "OCT x", "org_id": O["A"], "policy_id": pB}).status_code == 404 and A.post("/oncall/page", data={"title": "OCT x", "org_id": O["A"], "policy_id": pL}).status_code == 404; ok("manual page with foreign/legacy policy 404")
assert A.post("/oncall/page", data={"title": "OCT x", "org_id": O["A"], "policy_id": pA, "ticket_id": tB}).status_code == 404; ok("manual page referencing B ticket 404")
assert ARO.post("/oncall/page", data={"title": "OCT x", "org_id": O["A"], "policy_id": pA}).status_code == 403; ok("readonly cannot page")
r = A.post("/oncall/page", data={"title": "OCT A page", "org_id": O["A"], "policy_id": pA}); assert r.status_code == 303
time.sleep(2); PA = db.execute("SELECT * FROM pages WHERE title='OCT A page'").fetchone(); assert PA["org_id"] == O["A"] and PA["policy_id"] == pA
tg = {r[0] for r in db.execute("SELECT target FROM page_log WHERE page_id=?", (PA["id"],))}
assert tg and tg <= {"oct_a", "oct_a2", "oct_aro", "oct_isso", "-"} and "oct_b" not in tg and "admin" not in tg; ok(f"A page notifies only A members (group:Server resolved inside org) {sorted(tg)}")
assert db.execute("SELECT COUNT(*) FROM page_log WHERE page_id=? AND result IN ('sent') ", (PA["id"],)).fetchone()[0] == 0; ok("no transport configured: nothing sent")
# background P1 selector: owned ticket -> its org's policy; unowned ticket -> unowned policy, never a customer roster
db.execute("INSERT INTO tickets(title,description,requester,group_name,status,priority,org_id,created) VALUES('OCT P1 B','x','oct_b','OCTGRP','New','P1',?,datetime('now','localtime'))", (O["B"],))
db.execute("INSERT INTO tickets(title,description,requester,group_name,status,priority,org_id,created) VALUES('OCT P1 unowned','x','admin','OCTGRP','New','P1',NULL,datetime('now','localtime'))"); db.commit()
for _ in range(30):
    pb = db.execute("SELECT * FROM pages WHERE title LIKE '%OCT P1 B'").fetchone(); pu = db.execute("SELECT * FROM pages WHERE title LIKE '%OCT P1 unowned'").fetchone()
    if pb and pu: break
    time.sleep(1)
assert pb and pb["org_id"] == O["B"] and pb["policy_id"] == pB; ok("P1 ticket in B pages B's policy only")
assert pu and pu["org_id"] is None and pu["policy_id"] not in (pA, pB); ok("unowned P1 ticket never selects a customer roster")
time.sleep(6)  # B policy delay 0.01 min -> escalation ticks
tgb = {r[0] for r in db.execute("SELECT target FROM page_log WHERE page_id=?", (pb["id"],))}
assert "oct_b" in tgb and not (tgb & {"oct_a", "oct_a2", "admin"}); ok(f"background escalation of B page stays in B {sorted(tgb)}")
# shared-token API: unowned only
a.post("/oncall/settings", data={"oncall_page_p1": "on"}); tok = db.execute("SELECT v FROM settings WHERE k='oncall_api_token'").fetchone()[0]
assert not db.execute("SELECT COALESCE(v,'') FROM settings WHERE k='sms_hook_url'").fetchone()[0]
j = httpx.post(B + "/api/oncall/trigger", headers={"X-Page-Token": tok}, json={"title": "OCT api", "policy_id": pA, "group": "OCTGRP", "dedup": "oct-api"}).json()
pg = db.execute("SELECT org_id, policy_id FROM pages WHERE id=?", (j["page_id"],)).fetchone(); assert pg["org_id"] is None and pg["policy_id"] not in (pA, pB); ok("API trigger with tenant policy_id stays unowned, tenant policy ignored")
db.execute("UPDATE pages SET dedup='oct-a-dd' WHERE id=?", (PA["id"],)); db.commit()
assert httpx.post(B + "/api/oncall/trigger", headers={"X-Page-Token": tok}, json={"action": "ack", "dedup": "oct-a-dd"}).json()["ok"] is False; ok("API dedup ack cannot touch a tenant page")
assert httpx.post(B + "/api/oncall/trigger", headers={"X-Page-Token": "wrong"}, json={"title": "OCT x"}).status_code == 401; ok("bad token 401")
# views
def pg_(c, path="/oncall", **kw): r = c.get(path, params=kw or None); return r.status_code, r.text
_, ha = pg_(A); _, hb = pg_(Bc); _, hc = pg_(Cc); _, hi = pg_(IS); _, hg = pg_(a)
assert "OCT A" in ha and "OCT B" not in ha and "OCT Legacy" not in ha and "+1555000B" not in ha and "oct_b@" not in ha and "OCT P1 B" not in ha and "OCT api" not in ha; ok("A /oncall: own schedules/policies/pages; no B roster/contacts, no unowned")
assert "OCT B" in hb and "OCT A pol" not in hb and "+1555000A" not in hb; ok("B /oncall isolated")
assert "OCT A" not in hc and "OCT B" not in hc and "OCT Legacy" not in hc; ok("C sees nothing")
assert "OCT A pol" in hi and "OCT B pol" in hi and "OCT Legacy" not in hi; ok("multi-tenant ISSO sees A∪B only")
assert all(x in hg for x in ("OCT A pol", "OCT B pol", "OCT Legacy pol")) and "sms_hook_url" in hg; ok("global admin all + settings")
_, hgA = pg_(a, org=O["A"]); assert "OCT A pol" in hgA and "OCT B pol" not in hgA and "OCT Legacy pol" not in hgA; ok("global admin tenant filter")
assert pg_(A, org=O["B"])[0] == 403 and pg_(IS, org=O["C"])[0] == 403; ok("filter outside scope 403")
assert "sms_hook_url" not in ha and tok not in ha; ok("tenant page: no MSP transports or API token")
_, ma = pg_(A, "/m/oncall"); _, mb = pg_(Bc, "/m/oncall")
assert "OCT A" in ma and "OCT B" not in ma and "+1555000B" not in ma and "OCT P1 B" not in ma and "OCT Legacy" not in ma; ok("mobile A scoped (schedules, phones, open pages)")
assert "OCT B" in mb and "OCT A page" not in mb; ok("mobile B scoped")
# page objects
for c in (Bc, Cc):
    assert c.get(f"/oncall/pages/{PA['id']}").status_code == 404 and c.post(f"/oncall/pages/{PA['id']}/ack").status_code == 404 and c.post(f"/m/oncall/pages/{PA['id']}/resolve").status_code == 404
assert A.get(f"/oncall/pages/{pu['id']}").status_code == 404 and A.post(f"/m/oncall/pages/{pu['id']}/ack").status_code == 404; ok("guessed foreign/unowned page view/ack/resolve 404 (web + mobile)")
assert ARO.get(f"/oncall/pages/{PA['id']}").status_code == 200 and ARO.post(f"/oncall/pages/{PA['id']}/ack").status_code == 403 and ARO.post(f"/m/oncall/pages/{PA['id']}/ack").status_code == 403; ok("readonly: view yes, ack no")
assert db.execute("SELECT status FROM pages WHERE id=?", (PA["id"],)).fetchone()[0] == "Triggered"; ok("A page untouched by others")
assert IS.post(f"/m/oncall/pages/{pb['id']}/ack").status_code == 303 and db.execute("SELECT acked_by FROM pages WHERE id=?", (pb["id"],)).fetchone()[0] == "oct_isso"; ok("multi-tenant ISSO acks B page via mobile")
# contacts / settings
assert A.post("/oncall/contact", data={"webhook": "http://127.0.0.1:9/x"}).status_code == 403; ok("tenant cannot set personal webhook destination")
assert A.post("/oncall/contact", data={"username": "oct_b", "phone": "PWN"}).status_code == 403; ok("tenant cannot edit another user's contact")
assert A.post("/oncall/contact", data={"phone": "+1555000A2", "ch_sms": "on"}).status_code == 303 and db.execute("SELECT phone FROM oncall_contacts WHERE username='oct_a'").fetchone()[0] == "+1555000A2"; ok("own contact phone saved")
assert A.post("/oncall/settings", data={"sms_hook_url": "http://127.0.0.1:9/x"}).status_code == 403 and not db.execute("SELECT COALESCE(v,'') FROM settings WHERE k='sms_hook_url'").fetchone()[0]; ok("tenant cannot set MSP transports")
assert db.execute("SELECT COUNT(*) FROM page_log WHERE result='sent' OR result LIKE 'HTTP %'").fetchone()[0] == 0; ok("no notification sent anywhere during test")
clean(); print("ALL ONCALL TENANCY PASS")
