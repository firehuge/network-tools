"""B-25 guided capture: plans, tasks, RBAC and tenancy, CSRF, upload into the shared store, e-signed sign-off with separation of duties, expiry and renewal,
daily reminder dedup, internal sources. Script style, temp DB, synthetic data (192.0.2.x)."""
import os, sys, tempfile, re, json, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import evidence as ev, capture
def ok(m): print("PASS", m)
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text).group(1)
def post(cl, url, data=None, files=None): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), files=files, follow_redirects=False)
with TestClient(app) as pa, TestClient(app) as i1, TestClient(app) as i2, TestClient(app) as srv, TestClient(app) as ib, TestClient(app) as au:
    for un, g, p_ in (("padm", "Admin", 1), ("isso1", "ISSO", 0), ("isso2", "ISSO", 0), ("serv1", "Server", 0), ("issob", "ISSO", 0), ("audi", "Auditor", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, p_))
    O = {n: ex("INSERT INTO orgs(name,ts) VALUES(?,?)", (f"Org {n}", now())) for n in ("A", "B")}
    for un, o, rl in (("isso1", "A", "isso"), ("isso2", "A", "isso"), ("serv1", "A", "member"), ("issob", "B", "isso"), ("audi", "A", "auditor")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], rl))
    A1 = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("host-a", "Server", "Rocky", O["A"], "192.0.2.41"))
    for c_, un in ((pa, "padm"), (i1, "isso1"), (i2, "isso2"), (srv, "serv1"), (ib, "issob"), (au, "audi")): login(c_, un)
    assert {p["ctrl_id"] for p in q("SELECT ctrl_id FROM capture_plans WHERE source='builtin'")} == {"backup-restore-test", "physical-access-review", "security-awareness-training"}
    capture.migrate(); assert q("SELECT COUNT(*) n FROM capture_plans", one=True)["n"] == 3; ok("built-in plans are seeded once (idempotent migration)")
    plan = q("SELECT id FROM capture_plans WHERE ctrl_id='backup-restore-test'", one=True)["id"]; due = (dt.date.today() + dt.timedelta(days=10)).isoformat()
    F = {"asset_id": str(A1), "plan_id": str(plan), "assignee": "serv1", "due": due}
    assert pa.post("/capture/new", data=F, follow_redirects=False).status_code == 403; ok("a POST without the CSRF token is refused")
    assert post(srv, "/capture/new", F).status_code == 403 and post(au, "/capture/new", F).status_code == 403 and post(ib, "/capture/new", F).status_code in (403, 404); ok("only an ISSO or admin of the customer can request evidence")
    assert "msg=" in post(i1, "/capture/new", {**F, "assignee": "issob"}).headers["location"] and "msg=" in post(i1, "/capture/new", {**F, "due": "2001-01-01"}).headers["location"]; ok("an assignee outside the customer and a past due date are refused")
    r = post(i1, "/capture/new", F); assert r.status_code == 303; tid = q("SELECT id FROM capture_tasks", one=True)["id"]; t = q("SELECT * FROM capture_tasks WHERE id=?", (tid,), one=True)
    assert t["state"] == "open" and t["assignee"] == "serv1" and json.loads(t["required"]) == ["Restore log or screenshot", "Date and system restored"] and "Restore a recent backup" in t["instructions"]
    assert q("SELECT 1 FROM audit WHERE action=?", (f"capture: task created id={tid} ctrl=backup-restore-test assignee=serv1",), one=True); ok("task copies the plan's instructions and required items; audited")
    assert tid and ib.get(f"/capture/{tid}").status_code == 404 and post(ib, f"/capture/{tid}", {"action": "cancel"}).status_code == 404; ok("another customer gets 404")
    assert srv.get(f"/capture/{tid}").status_code == 200 and i1.get(f"/capture/{tid}").status_code == 200 and au.get(f"/capture/{tid}").status_code == 404; ok("the assignee and the ISSO see the task; an unrelated user gets 404")
    other = ex("INSERT INTO capture_tasks(asset_id,ctrl_id,assignee,due,state,title,required) VALUES(?,?,?,?,?,?,?)", (A1, "x", "isso2", due, "open", "Other person's task", "[]"))
    assert "Other person" not in srv.get("/capture").text and "Other person" in i1.get("/capture").text; ok("the assignee sees only their own tasks; the ISSO sees all in the customer")
    ex("DELETE FROM capture_tasks WHERE id=?", (other,))
    f1 = {"files": ("restore.log", b"restore ok host 192.0.2.41\n", "text/plain")}
    assert "msg=tick" in post(srv, f"/capture/{tid}", {"action": "submit"}, files=[("files", ("a.txt", b"x", "text/plain"))]).headers["location"]
    assert "msg=attach" in post(srv, f"/capture/{tid}", {"action": "submit", "ticked": ["Restore log or screenshot", "Date and system restored"]}).headers["location"]
    assert post(i1, f"/capture/{tid}", {"action": "submit", "ticked": ["Restore log or screenshot", "Date and system restored"]}, files=[("files", ("a.txt", b"x", "text/plain"))]).status_code == 403
    assert q("SELECT COUNT(*) n FROM linux_evid_results", one=True)["n"] == 0 and q("SELECT state FROM capture_tasks WHERE id=?", (tid,), one=True)["state"] == "open"; ok("missing ticks, no file, or a non-assignee submit change nothing")
    r = post(srv, f"/capture/{tid}", {"action": "submit", "ticked": ["Restore log or screenshot", "Date and system restored"], "note": "done"}, files=[("files", ("restore.log", b"restore ok\n", "text/plain")), ("files", ("restore.log", b"second\n", "text/plain"))])
    assert r.status_code == 303 and "Submitted" in r.headers["location"]
    t = q("SELECT * FROM capture_tasks WHERE id=?", (tid,), one=True); ids = json.loads(t["artifact_ids"]); assert t["state"] == "submitted" and len(ids) == 2 and t["result_id"]
    its = [q("SELECT * FROM linux_evid_items WHERE id=?", (i,), one=True) for i in ids]; assert all(i["collector"] == "upload" and i["tenant_id"] == O["A"] and os.path.exists(i["path"]) for i in its) and its[0]["path"] != its[1]["path"]
    assert all(ev.verify_chain(i["id"])["ok"] for i in its) and q("SELECT 1 FROM audit WHERE action=?", (f"capture: submitted id={tid} artifacts=2",), one=True); ok("submit stores the files in the shared store with a custody chain (same file name twice kept apart)")
    rid = t["result_id"]; assert q("SELECT bucket, verdict, plan_id FROM linux_evid_results WHERE id=?", (rid,), one=True) == {"bucket": "manual", "verdict": "review", "plan_id": "CAPTURE"}
    assert ev.snapshot(rid)["requested_by"] == "serv1"; ok("the result waits for review; the assignee is the requester for separation of duties")
    exp = {"decision": "pass", "note": "reviewed the restore log", "password": PW}
    assert post(srv, f"/linux-evidence/{rid}/signoff", exp).status_code == 403; ok("the assignee cannot sign off their own evidence (also blocked by role)")
    bad = post(i1, f"/linux-evidence/{rid}/signoff", {**exp, "password": "wrong"}); assert bad.status_code == 403 and q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (rid,), one=True)["signoff_by"] is None
    s = post(i1, f"/linux-evidence/{rid}/signoff", exp); assert s.status_code == 303 and "Signed" in s.headers["location"]
    capture.sync(); t = q("SELECT * FROM capture_tasks WHERE id=?", (tid,), one=True); assert t["state"] == "attested" and t["completed_ts"]; ok("an ISSO signs with their password; the task becomes attested")
    # renewal and expiry
    exp_day = q("SELECT signoff_expires FROM linux_evid_results WHERE id=?", (rid,), one=True)["signoff_expires"]; ed = dt.date.fromisoformat(exp_day)
    capture.sync(ed - dt.timedelta(days=30)); assert q("SELECT COUNT(*) n FROM capture_tasks WHERE renew_of=?", (tid,), one=True)["n"] == 0
    capture.sync(ed - dt.timedelta(days=10)); capture.sync(ed - dt.timedelta(days=9)); ren = q("SELECT * FROM capture_tasks WHERE renew_of=?", (tid,)); assert len(ren) == 1 and ren[0]["state"] == "open" and ren[0]["assignee"] == "serv1" and ren[0]["due"] == exp_day
    ev.expire_signoffs(ed + dt.timedelta(days=1)); capture.sync(ed + dt.timedelta(days=1)); assert q("SELECT state FROM capture_tasks WHERE id=?", (tid,), one=True)["state"] == "expired" and q("SELECT 1 FROM audit WHERE action=?", (f"capture: expired id={tid}",), one=True); ok("a renewal task opens before expiry (once); expiry marks the task expired and the control needs evidence again")
    # reminders: one alert per day
    ex("UPDATE capture_tasks SET due=? WHERE id=?", ((dt.date.today() - dt.timedelta(days=1)).isoformat(), ren[0]["id"]))
    n0 = q("SELECT COUNT(*) n FROM alerts WHERE kind='CAPTURE_DUE'", one=True)["n"]; capture.sync(); capture.sync(); n1 = q("SELECT COUNT(*) n FROM alerts WHERE kind='CAPTURE_DUE'", one=True)["n"]; assert n1 == n0 + 1; ok("an overdue task raises one reminder per day")
    # rejection returns the task; cancel
    t2 = capture.create_task({"username": "isso1", "is_platform_admin": False, "group_list": ["ISSO"]}, A1, "physical-access-review", "serv1", due, None, "Access list", "attach it")
    assert post(srv, f"/capture/{t2}", {"action": "submit"}, files=[("files", ("a.txt", b"list", "text/plain"))]).status_code == 303 and q("SELECT state FROM capture_tasks WHERE id=?", (t2,), one=True)["state"] == "submitted"
    rid2 = q("SELECT result_id FROM capture_tasks WHERE id=?", (t2,), one=True)["result_id"]; post(i1, f"/linux-evidence/{rid2}/signoff", {"decision": "fail", "note": "wrong list", "password": PW}); capture.sync()
    assert q("SELECT state FROM capture_tasks WHERE id=?", (t2,), one=True)["state"] == "open"; ok("a rejected sign-off returns the task to the assignee")
    assert post(i1, f"/capture/{t2}", {"action": "cancel"}).status_code == 303 and q("SELECT state FROM capture_tasks WHERE id=?", (t2,), one=True)["state"] == "cancelled" and post(srv, f"/capture/{t2}", {"action": "cancel"}).status_code == 403; ok("an ISSO can cancel an open task; the assignee cannot")
    t4 = capture.create_task({"username": "isso1", "is_platform_admin": False, "group_list": ["ISSO"]}, A1, "c4", "isso2", due, None, "ISSO supplies", "")
    assert post(i2, f"/capture/{t4}", {"action": "submit"}, files=[("files", ("n.txt", b"n", "text/plain"))]).status_code == 303; rid4 = q("SELECT result_id FROM capture_tasks WHERE id=?", (t4,), one=True)["result_id"]
    sod = post(i2, f"/linux-evidence/{rid4}/signoff", exp); assert sod.status_code == 403 and q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (rid4,), one=True)["signoff_by"] is None
    assert post(i1, f"/linux-evidence/{rid4}/signoff", exp).status_code == 303; ok("an ISSO who supplied the evidence cannot sign it (separation of duties); another ISSO can")
    # internal source
    ev.register_internal_source("demo-records", lambda org, asset: [{"title": "Record B", "href": "/x/2", "ts": "2026-01-02T00:00:00Z", "record_json": {"n": 2}}, {"title": "Record A", "href": "/x/1", "ts": "2026-01-01T00:00:00Z", "record_json": {"n": 1}}])
    t3 = capture.create_task({"username": "isso1", "is_platform_admin": False, "group_list": ["ISSO"]}, A1, "c3", "serv1", due, None, "With snapshot", "")
    assert "Submitted" in post(srv, f"/capture/{t3}", {"action": "submit", "source": "demo-records"}, files=[("files", ("n.txt", b"n", "text/plain"))]).headers["location"]
    snaps = q("SELECT * FROM linux_evid_items WHERE derivation='internal_snapshot'"); assert len(snaps) == 2 and all(s["collector"] == "internal:demo-records" and ev.verify_chain(s["id"])["ok"] for s in snaps) and len(json.loads(q("SELECT artifact_ids FROM capture_tasks WHERE id=?", (t3,), one=True)["artifact_ids"])) == 3; ok("an internal source is snapshotted as internal_snapshot artifacts with custody")
    # plans: read for all, write for the platform admin only
    assert srv.get("/capture/plans").status_code == 200 and post(i1, "/capture/plans", {"framework_key": "f", "ctrl_id": "c", "title": "T"}).status_code == 403
    assert post(pa, "/capture/plans", {"framework_key": "f", "ctrl_id": "c", "title": "T", "required": "b\na", "renew_days": "30"}).status_code == 303 and json.loads(q("SELECT required FROM capture_plans WHERE ctrl_id='c'", one=True)["required"]) == ["b", "a"]; ok("plans: everyone reads, only the platform admin edits")
print("ALL PASS")
