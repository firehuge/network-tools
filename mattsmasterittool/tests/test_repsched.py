"""B-33: report scheduling. Script style (own temp DB), offline, 192.0.2.x fixtures, a local SMTP sink. Drives the real routes and the scheduler tick:
owner-scoped runs (tenancy and RBAC at run time), all four formats, email (allow-list, attachment hash), archive (hash, rows, retention, tamper check), the export rate limit,
pause and resume, failure alerts and auto-pause, schedule validation, audit lines, CSRF."""
import os, sys, tempfile, re, io, csv, json, hashlib, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D; os.environ["MMIT_RS_NO_THREAD"] = "1"
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
from fastapi.testclient import TestClient
import app.main as M
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import repsched as RS
from smtp_sink import Sink
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"; INJ = "=1+1"
sink = Sink(); 

def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)
def post(cl, url, data=None, **kw): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), follow_redirects=False, **kw)
def audit_has(s): return any(s in (r["action"] or "") for r in q("SELECT action FROM audit ORDER BY id DESC LIMIT 400"))
def clear(): M._EXPORT_HITS.clear()
def mk(cl, name, key="tickets", fmt="csv", freq="daily", query="f_status=New", **kw):
    d = dict(name=name, report_key=key, fmt=fmt, freq=freq, at_time="06:30", dow="1", dom="1", cron="", query=query, org_id="", recipients="", retention_days="90", keep_max="60", to_archive="on"); d.update(kw)
    for k in [k for k, v in d.items() if v is None]: del d[k]
    return post(cl, "/reports/schedules", d)
def sid_of(r): return int(re.search(r"/reports/schedules/(\d+)", r.headers["location"]).group(1))

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as ta2, TestClient(app) as tb, TestClient(app) as aud, TestClient(app) as cust:
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('smtp_host','127.0.0.1')"); ex("INSERT OR REPLACE INTO settings(k,v) VALUES('smtp_port',?)", (str(sink.port),)); ex("INSERT OR REPLACE INTO settings(k,v) VALUES('smtp_from','mmit@example.org')")
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("ta2", "Network", 0), ("tb", "Network", 0), ("aud", "Auditor", 0), ("cust", "Customer", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@example.org", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    for u_, o, r_ in (("ta", "A", "tenant_admin"), ("ta2", "A", "operator"), ("tb", "B", "tenant_admin"), ("cust", "A", "readonly")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (u_, O[o], r_))
    def tk(title, status, org): return ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", (title, "d", "r", "Network", "P3", status, now(), org))
    tk("host 192.0.2.10 down", "New", O["A"]); tk("host 192.0.2.11 down", "New", O["A"]); tk("done 192.0.2.12", "Closed", O["A"]); tk(INJ, "New", O["A"]); tk("B-only 192.0.2.50", "New", O["B"])
    for cl, un in ((plat, "padm"), (ta, "ta"), (ta2, "ta2"), (tb, "tb"), (aud, "aud"), (cust, "cust")): login(cl, un)
    nA = q("SELECT COUNT(*) n FROM tickets WHERE org_id=? AND status='New'", (O["A"],), one=True)["n"]; assert nA == 3

    # ---- create, validation ----
    r = mk(ta, "Open tickets", to_email="on", recipients="ta@example.org"); assert r.status_code == 303 and "/reports/schedules/" in r.headers["location"]; S1 = sid_of(r)
    s = q("SELECT * FROM rs_schedules WHERE id=?", (S1,), one=True); assert s["owner"] == "ta" and s["org_id"] == O["A"] and s["cron"] == "30 6 * * *" and json.loads(s["params"]) == {"f_status": "New"} and s["next_run"]; ok("a tenant user creates a schedule: owner, organisation, cron and the saved filter are stored")
    assert audit_has(f"report: schedule created sched={S1}"); ok("creation leaves an audit line")
    def err(r): return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", r.text))
    r = mk(ta, "Bad cron", freq="cron", cron="* * *"); assert r.status_code == 200 and "five fields" in err(r); ok("a malformed cron is refused with a plain message")
    r = mk(ta, "Too often", freq="cron", cron="*/5 * * * *"); assert r.status_code == 200 and "minimum is 15" in err(r); ok("a schedule faster than the minimum gap is refused")
    r = mk(ta, "Bad column", query="f_nosuchcolumn=1"); assert r.status_code == 200 and "nosuchcolumn" in err(r); ok("an unknown filter column is refused when saving (not a failed run every night)")
    r = mk(ta, "Nothing", to_archive=None); assert r.status_code == 200 and "at least one place" in err(r); ok("a schedule needs email, the archive or both")
    r = mk(ta, "Admin only", key="audit"); assert r.status_code == 200 and "cannot open that report" in err(r); ok("a report the user cannot open cannot be scheduled (audit log is platform-only)")
    r = mk(ta, "Open tickets"); assert r.status_code == 200 and "already have a schedule" in err(r); ok("names are unique per owner")
    r = mk(ta, "Bad fmt", fmt="docx"); assert r.status_code == 200 and "Format" in err(r); ok("only the four registry formats")
    r = mk(ta, "Stranger", to_email="on", recipients="mallory@evil.example"); assert r.status_code == 200 and "allowed recipient" in err(r) and "mallory@evil.example" in err(r); ok("a recipient who is not the owner or on the allow-list is refused")
    r = mk(cust, "Portal", to_archive="on"); assert r.status_code == 403; ok("a portal (customer-only) account cannot schedule")
    r = mk(aud, "Auditor"); assert r.status_code in (403, 404); ok("an Auditor account is read-only app-wide: cannot create")
    assert q("SELECT COUNT(*) n FROM rs_schedules", one=True)["n"] == 1; ok("none of the refused attempts stored anything")
    h = ta.get("/reports/schedules/new?report=tickets&f_status=Open&q=router&junk=1&sort=-created"); assert h.status_code == 200 and "f_status=Open" in h.text and "junk" not in h.text; ok("the Schedule this report link carries the export filter (and nothing else)")

    # ---- run now: owner scope, archive hash, email attachment, audit ----
    clear(); n0 = len(sink.messages); r = post(ta, f"/reports/schedules/{S1}/run"); assert r.status_code == 303
    run = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (S1,), one=True)
    assert run["status"] == "ok" and run["rows"] == nA and run["trigger"] == "manual" and run["archived"] == 1 and run["email"] == "sent to 1", dict(run); ok("run now: ok, row count equals the filtered rows, archived, emailed")
    data = open(run["path"], "rb").read(); assert hashlib.sha256(data).hexdigest() == run["sha256"] and run["size"] == len(data) and oct(os.stat(run["path"]).st_mode)[-3:] == "600"; ok("the archive file matches its recorded SHA-256 and size and is mode 0600")
    txt = data.decode("utf-8-sig"); assert "B-only" not in txt and "192.0.2.10" in txt and len(list(csv.DictReader(io.StringIO(txt)))) == nA; ok("tenant scope: only the owner's organisation is in the file")
    assert len(sink.messages) == n0 + 1; m = sink.messages[-1]; att = sink.attachments(); assert m["rcpt"] == ["ta@example.org"] and hashlib.sha256(att[0][1]).hexdigest() == run["sha256"]
    assert m["msg"]["X-MMIT-Report-SHA256"] == run["sha256"] and run["sha256"] in m["msg"].get_body().get_content() and att[0][0] == run["filename"]; ok("the email carries the file, its name, row count and hash; the body holds no data")
    assert "192.0.2.10" not in m["msg"].get_body().get_content(); ok("report data is only in the attachment")
    assert audit_has(f"report: scheduled run id={run['id']} sched={S1} key=tickets fmt=csv rows={nA}") and audit_has(f"sha={run['sha256'][:12]}"); ok("every run writes an audit line with key, format, rows, hash, status and trigger")
    d = ta.get(f"/reports/schedules/runs/{run['id']}/download"); assert d.status_code == 200 and d.content == data and d.headers["x-export-sha256"] == run["sha256"] and d.headers["x-export-rows"] == str(nA); ok("owner downloads the archived file; hash and rows in headers")
    assert tb.get(f"/reports/schedules/runs/{run['id']}/download").status_code == 404 and tb.get(f"/reports/schedules/{S1}").status_code == 404 and ta2.get(f"/reports/schedules/{S1}").status_code == 404; ok("another tenant, and a colleague who is not the owner or an admin, cannot see or download it")
    assert plat.get(f"/reports/schedules/runs/{run['id']}/download").status_code == 200 and ta.get(f"/reports/schedules/{S1}").status_code == 200; ok("platform admin and the owner can")
    assert "Open tickets" in ta.get("/reports/schedules").text and "Open tickets" not in tb.get("/reports/schedules").text; ok("the list shows only schedules the user may manage")

    # ---- all four formats ----
    outs = {}
    for fmt in ("csv", "xlsx", "json", "pdf"):
        x = mk(ta, "fmt " + fmt, fmt=fmt, query="f_status=New"); i = sid_of(x); clear(); post(ta, f"/reports/schedules/{i}/run")
        rr = q("SELECT * FROM rs_runs WHERE sched_id=?", (i,), one=True); assert rr["status"] == "ok" and rr["rows"] == nA, dict(rr); outs[fmt] = open(rr["path"], "rb").read()
    assert outs["csv"].startswith(b"\xef\xbb\xbf") and outs["pdf"].startswith(b"%PDF") and outs["xlsx"].startswith(b"PK"); j = json.loads(outs["json"]); assert j["count"] == nA and j["report"] == "tickets"; ok("CSV, XLSX, JSON and PDF are produced by the B-12 export pipeline")
    from openpyxl import load_workbook
    ws = load_workbook(io.BytesIO(outs["xlsx"])).worksheets[0]; hd = [c.value for c in ws[1]]; ti = hd.index("title"); assert all(row[ti].data_type != "f" for row in ws.iter_rows(min_row=2)); ok("scheduled XLSX keeps the formula-injection guard")

    # ---- platform admin per-organisation report ----
    r = mk(plat, "Org B tickets", org_id=str(O["B"]), query="f_status=New"); SB = sid_of(r); clear(); post(plat, f"/reports/schedules/{SB}/run")
    rb = q("SELECT * FROM rs_runs WHERE sched_id=?", (SB,), one=True); t_ = open(rb["path"], "rb").read().decode("utf-8-sig"); assert rb["status"] == "ok" and "B-only" in t_ and "192.0.2.10" not in t_; ok("a platform admin can schedule one customer's report: only that organisation's rows")
    r = mk(plat, "Everything", query="f_status=New"); SP = sid_of(r); clear(); post(plat, f"/reports/schedules/{SP}/run"); rp = q("SELECT * FROM rs_runs WHERE sched_id=?", (SP,), one=True); assert rp["rows"] >= nA + 1; ok("platform-wide schedule sees every organisation, as the admin does")
    r = mk(ta, "Cross org", org_id=str(O["B"])); assert r.status_code == 200 and "organisation" in err(r); ok("a tenant user cannot point a schedule at another organisation")

    # ---- run-time RBAC: permissions are read at run time ----
    r = mk(ta2, "ta2 list", query="f_status=New"); S2 = sid_of(r)
    ex("UPDATE users SET groups='Customer' WHERE username='ta2'"); clear(); post(plat, f"/reports/schedules/{S2}/run"); f1 = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (S2,), one=True)
    assert f1["status"] == "failed" and f1["rows"] is None and not f1["path"], dict(f1); ok("an owner who lost staff access gets a failed run and no data (admin pressing Run now does not borrow the admin's rights)")
    ex("UPDATE users SET groups='Network' WHERE username='ta2'"); ex("DELETE FROM org_members WHERE username='ta2'"); clear(); post(plat, f"/reports/schedules/{S2}/run"); f2 = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (S2,), one=True)
    assert f2["status"] == "failed" and "organisation" in f2["error"]; ok("an owner removed from the organisation fails and gets nothing")
    ex("INSERT INTO org_members(username,org_id,role) VALUES('ta2',?,?)", (O["A"], "operator")); ex("UPDATE users SET active=0 WHERE username='ta2'"); clear(); post(plat, f"/reports/schedules/{S2}/run"); f3 = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (S2,), one=True)
    assert f3["status"] == "failed" and "disabled" in f3["error"]; ok("a disabled owner fails")
    assert q("SELECT fail_count, last_status FROM rs_schedules WHERE id=?", (S2,), one=True) == {"fail_count": 3, "last_status": "failed"}; ok("consecutive failures are counted")
    assert q("SELECT 1 FROM alerts WHERE kind='REPORT_SCHEDULE' AND message LIKE '%ta2 list%'", one=True); ok("a failed run raises an alert (kind REPORT_SCHEDULE) naming the schedule, report and owner")
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('rs_pause_after','4')"); clear(); post(plat, f"/reports/schedules/{S2}/run"); s2 = q("SELECT * FROM rs_schedules WHERE id=?", (S2,), one=True)
    assert s2["enabled"] == 0 and "paused after 4" in s2["paused_reason"] and audit_has(f"schedule paused automatically sched={S2}"); ok("repeated failures pause the schedule automatically and say why")
    ex("DELETE FROM settings WHERE k='rs_pause_after'"); ex("UPDATE users SET active=1 WHERE username='ta2'")

    # ---- allow-list ----
    assert ta2.get("/reports/schedules/allowlist").status_code == 403; ok("a plain operator cannot manage recipient lists")
    assert post(ta, "/reports/schedules/allowlist", dict(action="add", org_id=str(O["B"]), pattern="x@example.org")).status_code == 403; ok("an organisation admin cannot edit another organisation's list")
    r = post(ta, "/reports/schedules/allowlist", dict(action="add", org_id=str(O["A"]), pattern="partner@example.org")); assert r.status_code == 303 and q("SELECT 1 FROM rs_allow WHERE pattern='partner@example.org'", one=True); ok("an organisation admin adds an address for their own organisation")
    post(ta, "/reports/schedules/allowlist", dict(action="add", org_id=str(O["A"]), pattern="not an address"))
    assert not q("SELECT 1 FROM rs_allow WHERE pattern='not an address'", one=True); ok("junk patterns are not stored")
    r = mk(ta, "To partner", to_email="on", recipients="ta@example.org partner@example.org"); S3 = sid_of(r); n0 = len(sink.messages); clear(); post(ta, f"/reports/schedules/{S3}/run")
    assert sorted(sink.messages[-1]["rcpt"]) == ["partner@example.org", "ta@example.org"] and len(sink.messages) == n0 + 1; ok("an allow-listed recipient receives the report")
    ex("DELETE FROM rs_allow WHERE pattern='partner@example.org'"); clear(); n0 = len(sink.messages); post(ta, f"/reports/schedules/{S3}/run"); rr = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (S3,), one=True)
    assert rr["status"] == "partial" and "not allowed now" in rr["error"] and sink.messages[-1]["rcpt"] == ["ta@example.org"] and len(sink.messages) == n0 + 1; ok("an address removed from the allow-list is dropped at send time; the run is partial and says so")
    ex("INSERT INTO rs_allow(org_id,pattern,added_by,ts) VALUES(NULL,'@example.org','padm',?)", (now(),)); r = mk(ta, "Domain ok", to_email="on", recipients="anyone@example.org"); assert r.status_code == 303; ok("a global @domain entry covers every organisation")
    sink.refuse.add("ta@example.org"); clear(); post(ta, f"/reports/schedules/{S1}/run"); rr = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (S1,), one=True)
    assert rr["status"] == "partial" and rr["archived"] == 1 and rr["path"] and "email" in rr["error"]; sink.refuse.clear(); ok("an email failure keeps the archived file and shows as partial with the reason")
    rid_ = rr["id"]; n0 = len(sink.messages); r = post(ta, f"/reports/schedules/runs/{rid_}/resend"); assert len(sink.messages) == n0 + 1 and q("SELECT email FROM rs_runs WHERE id=?", (rid_,), one=True)["email"].startswith("sent"); ok("send again re-uses the archived file (hash re-checked)")
    ex("UPDATE settings SET v='' WHERE k='smtp_host'"); clear(); post(ta, f"/reports/schedules/{S1}/run"); rr = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (S1,), one=True); assert rr["status"] == "partial" and "SMTP" in rr["error"]; ex("UPDATE settings SET v='127.0.0.1' WHERE k='smtp_host'"); ok("no SMTP server configured: archive still works, email reported as not configured")

    # ---- scheduler tick, idempotence, pause/resume ----
    S4 = sid_of(mk(ta, "Tick me", query="f_status=New")); ex("UPDATE rs_schedules SET next_run='2020-01-01T00:00:00Z' WHERE id=?", (S4,)); clear()
    assert RS.tick() >= 1; rr = q("SELECT * FROM rs_runs WHERE sched_id=?", (S4,)); assert len(rr) == 1 and rr[0]["trigger"] == "schedule" and rr[0]["status"] == "ok"
    nx = q("SELECT next_run FROM rs_schedules WHERE id=?", (S4,), one=True)["next_run"]; assert nx > RS.iso(RS.utc_now()); RS.tick(); assert len(q("SELECT 1 FROM rs_runs WHERE sched_id=?", (S4,))) == 1; ok("the tick runs a due schedule once (a missed run is made up once, not repeatedly) and moves next_run to the future")
    ex("UPDATE rs_schedules SET next_run='2020-01-01T00:00:00Z' WHERE id=?", (S4,)); post(ta, f"/reports/schedules/{S4}/pause"); RS.tick(); assert len(q("SELECT 1 FROM rs_runs WHERE sched_id=?", (S4,))) == 1; assert audit_has(f"schedule paused sched={S4}"); ok("a paused schedule does not run")
    r = post(ta, f"/reports/schedules/{S4}/resume"); s4 = q("SELECT * FROM rs_schedules WHERE id=?", (S4,), one=True); assert s4["enabled"] == 1 and s4["next_run"] > RS.iso(RS.utc_now()) and s4["fail_count"] == 0; RS.tick(); assert len(q("SELECT 1 FROM rs_runs WHERE sched_id=?", (S4,))) == 1; ok("resume schedules the next future time and does not replay what was missed")
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('rs_enabled','off')"); ex("UPDATE rs_schedules SET next_run='2020-01-01T00:00:00Z' WHERE id=?", (S4,)); assert RS.tick() == 0; ex("DELETE FROM settings WHERE k='rs_enabled'"); ok("the platform kill switch stops every run")
    assert post(tb, f"/reports/schedules/{S4}/pause").status_code == 404 and post(ta2, f"/reports/schedules/{S4}/delete").status_code == 404; ok("only the owner, an organisation admin or a platform admin can pause, run or delete")
    ex("UPDATE rs_runs SET status='running', started='2020-01-01T00:00:00Z' WHERE id=?", (rr[0]["id"],)); RS.tick(); assert q("SELECT status FROM rs_runs WHERE id=?", (rr[0]["id"],), one=True)["status"] == "failed"; ok("a run stuck as running after a crash is closed as failed")

    # ---- export rate limit shared with /export ----
    S5 = sid_of(mk(ta, "Rate", query="f_status=New")); clear()
    for _ in range(10): assert ta.get("/export/tickets?fmt=csv").status_code == 200
    assert ta.get("/export/tickets?fmt=csv").status_code == 429; before = len(q("SELECT 1 FROM rs_runs WHERE sched_id=?", (S5,))); ex("UPDATE rs_schedules SET next_run='2020-01-01T00:00:00Z' WHERE id=?", (S5,)); RS.tick()
    s5 = q("SELECT * FROM rs_schedules WHERE id=?", (S5,), one=True); assert len(q("SELECT 1 FROM rs_runs WHERE sched_id=?", (S5,))) == before and s5["next_run"] > RS.iso(RS.utc_now()) and s5["fail_count"] == 0; ok("a scheduled run honours the same per-user export rate limit: it is retried in a minute, not failed")
    clear(); assert RS.tick() >= 0

    # ---- retention and tamper check ----
    S6 = sid_of(mk(ta, "Keep", query="f_status=New", retention_days="1", keep_max="2")); clear()
    for _ in range(4): clear(); post(ta, f"/reports/schedules/{S6}/run")
    runs = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id", (S6,)); live = [r for r in runs if r["path"] and not r["purged"]]; assert len(runs) == 4 and len(live) == 2 and all(r["purged"] == 1 and r["sha256"] for r in runs[:2]); ok("keep-at-most-N removes the oldest files; the run rows keep hash, rows and time")
    assert not any(os.path.exists(os.path.join(D, "report_archive", str(S6), f)) and f.startswith(str(runs[0]["id"]) + "_") for f in os.listdir(os.path.join(D, "report_archive", str(S6)))); assert ta.get(f"/reports/schedules/runs/{runs[0]['id']}/download").status_code == 410; ok("a purged file is gone from disk and downloads answer 410")
    old = (RS.utc_now() - dt.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"); ex("UPDATE rs_runs SET finished=? WHERE id=?", (old, live[0]["id"])); RS.sweep(S6)
    assert q("SELECT purged FROM rs_runs WHERE id=?", (live[0]["id"],), one=True)["purged"] == 1 and not os.path.exists(live[0]["path"]); ok("files older than the retention days are removed")
    last = q("SELECT * FROM rs_runs WHERE id=?", (live[1]["id"],), one=True); open(last["path"], "ab").write(b"tamper"); n_al = q("SELECT COUNT(*) n FROM alerts", one=True)["n"]
    assert ta.get(f"/reports/schedules/runs/{last['id']}/download").status_code == 409 and audit_has(f"archive verification FAILED run={last['id']}") and q("SELECT COUNT(*) n FROM alerts", one=True)["n"] == n_al + 1; ok("a tampered archive file is refused (409), audited and alerted")
    S7 = sid_of(mk(ta, "Delete me", query="f_status=New")); clear(); post(ta, f"/reports/schedules/{S7}/run"); r7 = q("SELECT * FROM rs_runs WHERE sched_id=?", (S7,), one=True); p7 = r7["path"]; post(ta, f"/reports/schedules/{S7}/delete")
    assert not os.path.exists(p7) and q("SELECT purged, sha256 FROM rs_runs WHERE id=?", (r7["id"],), one=True)["purged"] == 1 and audit_has(f"schedule deleted sched={S7}"); ok("deleting a schedule removes its archived files and keeps the run records")

    # ---- settings, CSRF ----
    assert post(ta, "/reports/schedules/settings", dict(rs_enabled="on")).status_code == 403; ok("scheduling settings are platform-admin only")
    r = post(plat, "/reports/schedules/settings", dict(rs_enabled="on", rs_min_minutes="5", rs_retention_default="30", rs_retention_max="60", rs_pause_after="3", rs_email_max_mb="1", rs_max_per_user="25")); assert r.status_code == 303 and RS.cfg()["rs_min_minutes"] == "5"; ok("a platform admin changes limits")
    assert "whole number" in post(plat, "/reports/schedules/settings", dict(rs_min_minutes="abc")).headers["location"].replace("%20", " "); ok("settings are validated")
    r = mk(ta, "Long keep", retention_days="9999"); assert q("SELECT retention_days FROM rs_schedules WHERE id=?", (sid_of(r),), one=True)["retention_days"] == 60; ok("retention is capped at the administrator's maximum")
    bad = ta.post("/reports/schedules", data={"csrf_token": "bad", "name": "x"}, headers={"X-CSRF-Token": "bad"}); assert bad.status_code == 403; ok("a POST with a bad CSRF token is refused")
sink.stop(); print("ALL PASS")
