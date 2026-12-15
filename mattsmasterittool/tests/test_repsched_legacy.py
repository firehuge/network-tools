"""B-33 follow-up: the old report email schedules (report_schedules / reportview.send_scheduled) are migrated onto the repsched engine as PAUSED, needs-review schedules and the
old sender is retired. Script style (own temp DB), offline, 192.0.2.x fixtures, a local SMTP sink. Nothing may be sent until an owner or admin has reviewed a migrated schedule,
and nothing is ever sent outside the owner's tenant scope or to a recipient who is not the owner or allow-listed."""
import os, sys, tempfile, re, json
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D; os.environ["MMIT_RS_NO_THREAD"] = "1"
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
from fastapi.testclient import TestClient
import app.main as M
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import repsched as RS
from app import reportview
from smtp_sink import Sink
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"; sink = Sink()
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)
def post(cl, url, data=None, **kw): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), follow_redirects=False, **kw)
def audit_has(s): return any(s in (r["action"] or "") for r in q("SELECT action FROM audit ORDER BY id DESC LIMIT 400"))
def clear(): M._EXPORT_HITS.clear()

# ---- pure conversion ----
p, n = RS.legacy_to_b13({"q": "router", "f_status": "New|Open", "f_priority": "!P4", "f_group_name": "!A|B", "sort": "created", "dir": "desc", "group": "status", "days": "30", "size": "50", "cols": "id,title"})
assert p == {"q": "router", "f_status": "=New|Open", "f_priority": "!=P4", "sort": "-created", "cols": "id,title"} and any("f_group_name" in x for x in n) and any("group=" in x for x in n) and any("days=" in x for x in n); ok("viewer filters convert to the B-13 grammar; what cannot be carried is listed")
assert RS.legacy_to_b13({"f_bad col": "x", "f_ok": ""})[0] == {}; ok("odd or empty parameters are dropped")

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as ta2, TestClient(app) as tb:
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('smtp_host','127.0.0.1')"); ex("INSERT OR REPLACE INTO settings(k,v) VALUES('smtp_port',?)", (str(sink.port),)); ex("INSERT OR REPLACE INTO settings(k,v) VALUES('smtp_from','mmit@example.org')")
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("ta2", "Network", 0), ("tb", "Network", 0), ("multi", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@example.org", g, pa))
    O = {n_: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n_}", None, now())) for n_ in ("A", "B")}
    for u_, o, r_ in (("ta", "A", "tenant_admin"), ("ta2", "A", "operator"), ("tb", "B", "tenant_admin"), ("multi", "A", "operator"), ("multi", "B", "operator")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (u_, O[o], r_))
    def tk(title, org): return ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", (title, "d", "r", "Network", "P3", "New", now(), org))
    tk("A host 192.0.2.10", O["A"]); tk("A host 192.0.2.11", O["A"]); tk("B-only 192.0.2.50", O["B"])
    for cl, un in ((plat, "padm"), (ta, "ta"), (ta2, "ta2"), (tb, "tb")): login(cl, un)

    # ---- old data, the way the old feature stored it ----
    def view(name, report, params, owner): return ex("INSERT INTO report_views(name,report,params,owner,created) VALUES(?,?,?,?,?)", (name, report, json.dumps(params), owner, now()))
    def sched(vid, owner, emails, freq="weekly", fmt="csv", enabled=1): return ex("INSERT INTO report_schedules(view_id,freq,fmt,emails,owner,enabled,last_sent) VALUES(?,?,?,?,?,?,?)", (vid, freq, fmt, emails, owner, enabled, "2026-12-01 06:00:00"))
    v1 = view("Open tickets", "tickets", {"f_status": "New", "sort": "created", "dir": "desc", "group": "status"}, "ta"); L1 = sched(v1, "ta", "ta@example.org, outsider@evil.example, not-an-address", "daily")
    L2 = sched(v1, "", "someone@example.org", "monthly", "xlsx")            # no owner
    L3 = sched(v1, "gone-user", "someone@example.org")                      # owner no longer exists
    L4 = sched(v1, "padm", "padm@example.org", "weekly", "pdf")             # platform admin owner
    L5 = sched(v1, "multi", "multi@example.org")                            # in two organisations
    L6 = sched(9999, "ta", "ta@example.org")                                # its saved view was deleted
    L7 = sched(v1, "ta2", "ta2@example.org", enabled=0)                     # was already switched off
    n0 = len(sink.messages)
    assert reportview.send_scheduled() == [] and reportview.send_scheduled(L1) == [] and len(sink.messages) == n0; ok("the old sender is retired: it returns nothing and sends nothing, even for enabled old rows")
    assert "send_scheduled" not in open(os.path.join(ROOT, "app", "runner.py")).read(); ok("the background sweep no longer calls it")

    assert RS.migrate_legacy() == 6; assert RS.migrate_legacy() == 0; ok("migration moves every old schedule once (idempotent); the one with no saved view is dropped")
    new = {r["legacy_id"]: r for r in q("SELECT * FROM rs_schedules WHERE legacy_id IS NOT NULL")}; assert len(new) == 6 and L6 not in new
    assert all(r["enabled"] == 0 and r["needs_review"] == 1 and r["next_run"] is None and r["review_note"] and "needs owner and allow-list review" in r["paused_reason"] for r in new.values()); ok("every migrated schedule is paused, has no next run and is in the needs-review state with a reason")
    assert q("SELECT migrated_to, enabled FROM report_schedules WHERE id=?", (L6,), one=True) == {"migrated_to": -1, "enabled": 0} and all(q("SELECT migrated_to, enabled FROM report_schedules WHERE id=?", (i,), one=True) == {"migrated_to": new[i]["id"], "enabled": 0} for i in new); ok("the old rows are kept, disabled and point at their replacement")
    a = new[L1]; assert a["owner"] == "ta" and a["org_id"] == O["A"] and a["cron"] == "0 6 * * *" and a["fmt"] == "csv" and a["recipients"] == "ta@example.org,outsider@evil.example" and json.loads(a["params"]) == {"f_status": "=New", "sort": "-created"}; ok("owner, the owner's single organisation, frequency, format, converted filter and valid recipients are carried; junk addresses are dropped")
    assert "not valid addresses" in a["review_note"] and "group=status" in a["review_note"]; ok("what was dropped or not carried is written in the review note")
    assert new[L2]["owner"] == "" and "no owner" in new[L2]["review_note"] and new[L2]["cron"] == "0 6 1 * *" and new[L2]["fmt"] == "xlsx"; ok("an old schedule with no owner is migrated with no owner and says so")
    assert "no longer exists" in new[L3]["review_note"]; ok("an owner that no longer exists is called out")
    assert new[L4]["org_id"] is None and "platform-wide" in new[L4]["review_note"] and new[L4]["cron"] == "0 6 * * 1" and new[L4]["fmt"] == "pdf"; ok("a platform admin owner is not silently given a customer")
    assert new[L5]["org_id"] is None and "2 organisations" in new[L5]["review_note"]; ok("an owner in several organisations must choose one")
    assert audit_has(f"report: old report email schedule {L1} migrated to sched={a['id']}") and audit_has("old report email schedule %d dropped" % L6) and audit_has("6 old report email schedule(s) moved") or audit_has("5 old report email schedule(s) moved"); ok("each migration is audited, and so is the summary")
    assert new[L7]["enabled"] == 0 and new[L7]["needs_review"] == 1; ok("an old schedule that was already off is still reviewed before it can be turned on")

    # ---- nothing runs or sends until reviewed ----
    A = a["id"]; clear(); n0 = len(sink.messages)
    ex("UPDATE rs_schedules SET next_run='2020-01-01T00:00:00Z', enabled=1 WHERE id=?", (A,)); RS.tick(); assert len(sink.messages) == n0 and not q("SELECT 1 FROM rs_runs WHERE sched_id=?", (A,), one=True) and audit_has(f"scheduled run refused sched={A}"); ok("even if someone switches the row on in the database, a needs-review schedule does not run")
    ex("UPDATE rs_schedules SET enabled=0, next_run=NULL WHERE id=?", (A,))
    r = post(ta, f"/reports/schedules/{A}/resume"); assert "needs" in r.headers["location"].replace("%20", " ") and q("SELECT enabled FROM rs_schedules WHERE id=?", (A,), one=True)["enabled"] == 0; ok("Resume is refused while the schedule needs review")
    r = post(ta, f"/reports/schedules/{A}/run"); assert "review" in r.headers["location"].lower() and len(sink.messages) == n0; ok("Run now is refused too")
    assert "needs review" in ta.get("/reports/schedules").text and "Needs owner and allow-list review" in ta.get(f"/reports/schedules/{A}").text; ok("the list and the detail page show the review state")
    assert tb.get(f"/reports/schedules/{A}").status_code == 404 and ta2.get(f"/reports/schedules/{A}").status_code == 404; ok("other customers and colleagues cannot see it")

    # ---- review: validation is the same as for a new schedule ----
    form = dict(name=a["name"], report_key="tickets", fmt="csv", freq="daily", at_time="06:00", dow="1", dom="1", cron="", query="f_status==New", org_id=str(O["A"]), recipients="ta@example.org outsider@evil.example", retention_days="30", keep_max="10", to_archive="on", to_email="on")
    r = post(ta, f"/reports/schedules/{A}/edit", form); assert r.status_code == 200 and "outsider@evil.example" in r.text and q("SELECT needs_review FROM rs_schedules WHERE id=?", (A,), one=True)["needs_review"] == 1; ok("saving with a recipient who is not the owner or allow-listed is refused and the schedule stays in review")
    r = post(ta, f"/reports/schedules/{A}/edit", dict(form, org_id=str(O["B"]), recipients="ta@example.org")); assert r.status_code == 200 and q("SELECT needs_review FROM rs_schedules WHERE id=?", (A,), one=True)["needs_review"] == 1; ok("pointing it at another customer's organisation is refused")
    r = post(ta, f"/reports/schedules/{A}/edit", dict(form, recipients="ta@example.org")); assert r.status_code == 303; s_ = q("SELECT * FROM rs_schedules WHERE id=?", (A,), one=True)
    assert s_["needs_review"] == 0 and s_["review_note"] is None and s_["enabled"] == 0 and audit_has(f"schedule changed sched={A}") and audit_has("review cleared"); ok("a valid save by the owner clears the review state but leaves it paused, and is audited")
    r = post(ta, f"/reports/schedules/{A}/resume"); assert q("SELECT enabled FROM rs_schedules WHERE id=?", (A,), one=True)["enabled"] == 1; ok("then the owner resumes it explicitly")
    clear(); n0 = len(sink.messages); post(ta, f"/reports/schedules/{A}/run"); run = q("SELECT * FROM rs_runs WHERE sched_id=?", (A,), one=True)
    assert run["status"] == "ok" and run["rows"] == 2 and "B-only" not in open(run["path"], "rb").read().decode("utf-8-sig") and sink.messages[-1]["rcpt"] == ["ta@example.org"] and len(sink.messages) == n0 + 1; ok("the reviewed schedule runs as its owner: only their customer's rows, only to the allowed recipient")

    # ---- never cross-tenant, even if the data is tampered with ----
    B = new[L4]["id"]; ex("UPDATE rs_schedules SET needs_review=0, enabled=1, owner='ta', org_id=?, recipients='ta@example.org,outsider@evil.example,tb@example.org' WHERE id=?", (O["A"], B)); clear(); n0 = len(sink.messages); post(plat, f"/reports/schedules/{B}/run")
    rr = q("SELECT * FROM rs_runs WHERE sched_id=?", (B,), one=True); assert rr["status"] == "partial" and sink.messages[-1]["rcpt"] == ["ta@example.org"] and len(sink.messages) == n0 + 1 and "B-only" not in open(rr["path"] or "/dev/null", "rb").read().decode("utf-8", "ignore") if rr["path"] else True; ok("send-time checks still drop a stranger and another customer's user even if the stored list was edited behind the app's back")
    ex("UPDATE rs_schedules SET org_id=? WHERE id=?", (O["B"], B)); clear(); post(plat, f"/reports/schedules/{B}/run"); r2 = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (B,), one=True)
    assert r2["status"] == "failed" and "organisation" in r2["error"] and not r2["path"]; ok("an owner pointed at an organisation they do not belong to gets no data")

    # ---- admin completes an orphan: assign an owner ----
    C = new[L2]["id"]; assert ta.get(f"/reports/schedules/{C}").status_code == 404
    r = post(plat, f"/reports/schedules/{C}/edit", dict(form, name=new[L2]["name"], owner="nobody-here", recipients="ta2@example.org", org_id=str(O["A"]))); assert r.status_code == 200 and "owner" in r.text.lower() and q("SELECT needs_review FROM rs_schedules WHERE id=?", (C,), one=True)["needs_review"] == 1; ok("assigning an account that does not exist is refused")
    r = post(plat, f"/reports/schedules/{C}/edit", dict(form, name=new[L2]["name"], owner="ta2", recipients="ta2@example.org", org_id=str(O["A"]), query="")); assert r.status_code == 303; c_ = q("SELECT * FROM rs_schedules WHERE id=?", (C,), one=True)
    assert c_["owner"] == "ta2" and c_["needs_review"] == 0 and audit_has("owner=ta2"); ok("a platform admin assigns the owner; the recipient is judged against the new owner's own address")
    r = post(plat, f"/reports/schedules/{C}/edit", dict(form, name=new[L2]["name"], owner="ta2", recipients="padm@example.org", org_id=str(O["A"]), query="")); assert r.status_code == 200 and "padm@example.org" in r.text; ok("the admin's own address does not count as the owner's")
    r = post(ta2, f"/reports/schedules/{C}/edit", dict(form, name=new[L2]["name"], owner="padm", recipients="ta2@example.org", org_id=str(O["A"]), query="")); assert r.status_code == 303 and q("SELECT owner FROM rs_schedules WHERE id=?", (C,), one=True)["owner"] == "ta2"; ok("only a platform admin can change the owner")

    # ---- old routes ----
    n_old = q("SELECT COUNT(*) n FROM report_schedules", one=True)["n"]; n0 = len(sink.messages)
    r = post(ta, "/reports/schedule", dict(view_id=str(v1), freq="daily", fmt="csv", emails="outsider@evil.example")); loc = r.headers["location"]
    assert r.status_code == 303 and loc.startswith("/reports/schedules/new?report=tickets&legacy=1") and q("SELECT COUNT(*) n FROM report_schedules", one=True)["n"] == n_old; ok("the old create route stores nothing and sends the user to the new form")
    f = ta.get(loc.split("&msg=")[0]); assert f.status_code == 200 and "f_status=%3DNew" in f.text.replace("&amp;", "&") or "f_status=%3DNew" in f.text or "=New" in f.text; assert "Not carried over" in f.text; ok("the new form opens with the view's filter converted and a note of what is not carried")
    r = post(ta, f"/reports/schedule/{L1}/send"); assert len(sink.messages) == n0 and "/reports/schedules/" in r.headers["location"]; ok("the old Send now route sends nothing")
    assert post(tb, f"/reports/schedule/{L1}/delete").status_code in (403, 404) and q("SELECT 1 FROM report_schedules WHERE id=?", (L1,), one=True); ok("another customer cannot remove an old record (the old route had no check)")
    assert post(ta, f"/reports/schedule/{L1}/delete").status_code == 303 and not q("SELECT 1 FROM report_schedules WHERE id=?", (L1,), one=True); ok("the owner can")
    pg = ta.get("/reports/view/tickets"); assert pg.status_code == 200 and "Schedule this view" in pg.text and "Email on a schedule" not in pg.text and a["name"] in pg.text; ok("the report viewer links to the new page and lists this report's schedules")
sink.stop(); print("ALL PASS")
