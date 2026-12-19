"""E-07 Timekeeping: acceptance tests 1-8 (fictional people, charge codes and a November fixture month). No network."""
import os, sys, tempfile, re, pathlib, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def test_timekeep():
  with TestClient(app, raise_server_exceptions=True):
    import app.main as _M, app.p4 as _p4
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    from app.p4 import timekeep as T
    T.migrate(); T.migrate()
    from app import db as _db
    TA = "TimeApprover" if "TimeApprover" in _db.GROUPS else "PM"   # E-00 provisions TimeApprover; PM is only the fallback before it
    users = (("tk_adm", "Admin", 1), ("tk_emp", "Server", 0), ("tk_mgr", TA, 0), ("tk_oth", TA, 0), ("tk_fin", "Finance", 0), ("tk_util", "Network", 0), ("tk_cust", "Customer", 0))
    for un, grp, plat in users:
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    U = {un: {"username": un, "name": un, "groups": g, "group_list": [g], "is_admin": g == "Admin", "is_platform_admin": bool(p)} for un, g, p in users}
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('TK Org A', NULL, '2026-01-01')")
    with conn() as k: k.execute("INSERT INTO org_members(username, org_id, role) VALUES('tk_cust', ?, 'operator')", (oa,))
    mgr = ex("INSERT INTO people(username, full_name, status) VALUES('tk_mgr', 'Manager One', 'Active')")
    for un in ("tk_emp", "tk_util"): ex("INSERT INTO people(username, full_name, status, manager_id) VALUES(?,?, 'Active', ?)", (un, un, mgr))
    # E-06 CLIN stand-in when E-06 is not on this branch
    with conn() as k:
        k.execute("CREATE TABLE IF NOT EXISTS k_clins(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, clin TEXT NOT NULL, rate REAL)")
        clin = k.execute("INSERT INTO k_clins(contract_id, clin, rate) VALUES(1, '0001', 100)").lastrowid
    adm = U["tk_adm"]
    direct = T.set_code(adm, None, "TK-DIRECT", "Task order labor", "Direct", 1, clin, "2026-01-01", "2027-12-31", "", True)
    ovh = T.set_code(adm, None, "TK-OVH", "Overhead", "Indirect", None, None, "", "", "", False)
    old = T.set_code(adm, None, "TK-OLD", "Expired", "Direct", None, None, "2025-01-01", "2026-06-30", "", True)
    priv = T.set_code(adm, None, "TK-PRIV", "Allow-list only", "Direct", None, None, "", "", "tk_util", True)
    assert {r["name"] for r in q("PRAGMA table_info(charge_codes)")} >= {"kind", "contract_id", "clin_id", "valid_from", "valid_to", "allowed", "billable"}
    # AT1
    _, e = T.add_entry(U["tk_emp"], "2026-11-02", old, 8, today="2026-11-02"); assert e and "expired on 2026-06-30" in e, e
    _, e = T.add_entry(U["tk_emp"], "2026-11-02", priv, 8, today="2026-11-02"); assert e and "allow-list" in e, e
    assert T.add_entry(U["tk_util"], "2026-11-02", priv, 0.5, today="2026-11-02")[1] is None
    ok("AT1: entry on an expired code or off the allow-list is refused with a clear message; an allowed user can charge it")
    # AT2 + AT4
    e1, e = T.add_entry(U["tk_emp"], "2026-11-02", direct, 6, "design", today="2026-11-02"); assert not e, e
    e2, e = T.add_entry(U["tk_emp"], "2026-11-02", ovh, 2, "staff meeting", today="2026-11-02"); assert not e, e
    sh = T.sheet("tk_emp", "2026-11-02"); assert (sh["period_start"], sh["period_end"], sh["status"]) == ("2026-11-02", "2026-11-08", "Open")
    assert "own timesheet" in T.certify(U["tk_mgr"], sh["id"], PW)
    assert "password" in T.certify(U["tk_emp"], sh["id"], "wrong-password")
    assert T.certify(U["tk_emp"], sh["id"], PW) is None and T.get_sheet(sh["id"])["status"] == "Certified"
    assert "supervisor" in T.approve(U["tk_oth"], sh["id"], PW)
    assert "password" in T.approve(U["tk_mgr"], sh["id"], "wrong-password")
    assert T.approve(U["tk_mgr"], sh["id"], PW) is None and T.get_sheet(sh["id"])["status"] == "Approved"
    ms, _ = T.add_entry(U["tk_mgr"], "2026-11-02", ovh, 8, today="2026-11-02"); msh = T.sheet("tk_mgr", "2026-11-02")
    assert T.certify(U["tk_mgr"], msh["id"], PW) is None
    assert "Separation of duties" in T.approve(U["tk_mgr"], msh["id"], PW)
    led = q("SELECT kind, signer, decision FROM esign WHERE ref=? AND kind IN ('tscert', 'tsapprove') ORDER BY id", (str(sh["id"]),))
    assert [(r["kind"], r["signer"], r["decision"]) for r in led] == [("tscert", "tk_emp", "Certified"), ("tsapprove", "tk_mgr", "Approved")], led
    ok("AT4: supervisor can't approve their own sheet, a non-supervisor can't approve, wrong password refused; cert + approval land in the e-sign ledger")
    (rid, nid), e = T.correct_entry(U["tk_emp"], e1, 5, "Hour was overhead, not task order"); assert not e
    rows = {r["id"]: r for r in q("SELECT * FROM ts_entries WHERE sheet_id=?", (sh["id"],))}
    assert rows[e1]["hours"] == 6 and rows[rid]["hours"] == -6 and rows[rid]["reverses_id"] == e1 and rows[nid]["hours"] == 5 and rows[nid]["reason"] and rows[rid]["reason"]
    assert T.get_sheet(sh["id"])["status"] == "Reopened"
    assert [r["kind"] for r in q("SELECT kind FROM ts_events WHERE sheet_id=? ORDER BY id", (sh["id"],))] == ["cert", "approve", "correct", "reopen"]
    assert T.correct_entry(U["tk_emp"], e1, 4, "again")[1] and T.correct_entry(U["tk_emp"], nid, 4, "")[1] and T.correct_entry(U["tk_mgr"], nid, 4, "x")[1]
    assert sum(r["hours"] for r in T.live_entries(sh["id"])) == 7
    ok("AT2: correcting an approved entry adds a reversing row and a replacement with the reason; sheet Reopened; original still readable")
    # AT3
    for sql in ("UPDATE ts_entries SET hours=1 WHERE id=?", "DELETE FROM ts_entries WHERE id=?"):
        try:
            with conn() as k: k.execute(sql, (e1,))
            raise AssertionError(sql)
        except AssertionError: raise
        except Exception as x: assert "append-only" in str(x), x
    try:
        with conn() as k: k.execute("DELETE FROM ts_events")
        raise AssertionError("events delete")
    except AssertionError: raise
    except Exception: pass
    ok("AT3: SQL UPDATE / DELETE on ts_entries (and ts_events) fail in the database")
    # AT5 + AT6: fixture month for tk_util, Nov 2-27 2026 = 20 business days = 160 available hours
    day = dt.date(2026, 11, 2); n = 0
    while day <= dt.date(2026, 11, 27):
        if day.weekday() < 5:
            n += 1; cid = direct if n <= 15 else ovh
            assert T.add_entry(U["tk_util"], day.isoformat(), cid, 8 if day.isoformat() != "2026-11-02" else 7.5, today=day.isoformat())[1] is None
        day += dt.timedelta(days=1)
    p, t = T.utilization(U["tk_fin"], "2026-11-02", "2026-11-27")
    row = [r for r in p if r[0] == "tk_util"][0]; assert row[2:] == (120, 160, 75.0), row
    assert any(r[0] == "team: (no team)" for r in t)
    want = q("SELECT SUM(e.hours) h FROM ts_entries e JOIN charge_codes c ON c.id=e.code_id WHERE c.clin_id=? AND e.day BETWEEN '2026-11-01' AND '2026-11-30'", (clin,), one=True)["h"]
    dist = dict(T.labor_distribution(U["tk_fin"], "2026-11-01", "2026-11-30", "clin")); assert dist["0001"] == want == 119.5 + 5, (dist, want)   # 7.5 + 14 x 8 for tk_util (0.5 h went to TK-PRIV), 5 for tk_emp
    burn = q("SELECT c.clin_id, substr(e.day,1,7) m, SUM(e.hours) h FROM ts_entries e JOIN charge_codes c ON c.id=e.code_id WHERE c.clin_id IS NOT NULL GROUP BY c.clin_id, m")
    assert [(r["clin_id"], r["m"], r["h"]) for r in burn] == [(clin, "2026-11", want)]
    assert dict(T.labor_distribution(U["tk_emp"], "2026-11-01", "2026-11-30", "person")) == {"tk_emp": 7}
    ok("AT5: labor distribution to CLIN 0001 equals the sum of its entries and matches the E-06 burn query (hours x CLIN rate there)")
    ok("AT6: utilization 120 direct of 160 available = 75 %")
    # AT7
    _, e = T.add_entry(U["tk_emp"], "2026-11-09", direct, 8, today="2026-11-11"); assert e and "late" in e, e
    assert T.add_entry(U["tk_emp"], "2026-11-09", direct, 8, today="2026-11-10")[1] is None   # 1 business day: on time
    le, e = T.add_entry(U["tk_emp"], "2026-11-06", direct, 8, late_reason="was on travel", today="2026-11-10"); assert not e, e
    m, late, unc = T.missing_late(U["tk_fin"], "2026-11-02", "2026-11-13", today="2026-11-16")
    assert [r["id"] for r in late] == [le] and ("tk_emp", "2026-11-03") in m and ("tk_emp", "2026-11-09") not in m
    assert any(s["username"] == "tk_emp" and s["period_start"] == "2026-11-09" for s in unc)
    ok("AT7: an entry two business days late needs a late reason and shows on the late report (missing days and uncertified sheets too)")
    # AT8
    pid = ex("INSERT INTO projects(name, owner, status) VALUES('TK project', 'tk_adm', 'Active')")
    tid = ex("INSERT INTO tasks(project_id, wbs, name) VALUES(?, '1', 'TK task')", (pid,))
    leg = ex("INSERT INTO time_entries(task_id, who, day, hours, note) VALUES(?, 'tk_emp', '2026-10-01', 3, 'old')", (tid,))
    assert T.import_legacy() == 1 and T.import_legacy() == 0
    h = q("SELECT * FROM ts_entries WHERE legacy_id=?", (leg,), one=True); assert h["historical"] == 1 and h["hours"] == 3 and h["task_id"] == tid
    te, e = T.add_entry(U["tk_emp"], "2026-11-12", direct, 1, task_id=tid, today="2026-11-12"); assert not e, e
    assert q("SELECT COALESCE(SUM(hours),0) h FROM time_entries WHERE task_id=?", (tid,), one=True)["h"] == 4 and T.import_legacy() == 0
    def login(cl, un):
        tx = cl.get("/login").text; mm = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": mm.group(1)} if mm else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    CL = {un: TestClient(app) for un in ("tk_adm", "tk_emp", "tk_mgr", "tk_fin", "tk_cust")}
    for un, cl in CL.items(): login(cl, un)
    TK = {un: tok(cl) for un, cl in CL.items()}
    P = lambda un, url, **d: CL[un].post(url, data={**d, "csrf_token": TK[un]}, follow_redirects=False)
    r = P("tk_adm", f"/tasks/{tid}/delete"); assert r.status_code in (302, 303), r.status_code
    assert not q("SELECT 1 FROM tasks WHERE id=?", (tid,), one=True) and q("SELECT COUNT(*) n FROM time_entries WHERE task_id=?", (tid,), one=True)["n"] == 2
    assert q("SELECT COUNT(*) n FROM ts_entries WHERE task_id=?", (tid,), one=True)["n"] == 2
    ok("AT8: old time_entries migrate as historical rows (idempotent, originals kept); task time mirrors into time_entries; task delete keeps the time")
    # pages + RBAC
    for path in ("/time", "/time/reports", "/time/approve", "/time/codes"): assert CL["tk_cust"].get(path).status_code == 403, path
    assert CL["tk_emp"].get("/time/approve").status_code == 403 and CL["tk_emp"].get("/time/codes").status_code == 403
    t1 = CL["tk_emp"].get("/time?day=2026-11-02"); assert t1.status_code == 200 and "TK-DIRECT" in t1.text and "BETA" in t1.text
    for rep in ("distribution", "utilization", "missing", "corrections"):
        rr = CL["tk_fin"].get(f"/time/reports?report={rep}&start=2026-11-01&end=2026-11-30&by=clin"); assert rr.status_code == 200, rep
    assert "tk_util" not in CL["tk_emp"].get("/time/reports?report=distribution&start=2026-11-01&end=2026-11-30&by=person").text
    csvt = CL["tk_fin"].get("/time/reports/export?report=corrections&start=2026-11-01&end=2026-11-30&fmt=csv").text; assert "Hour was overhead" in csvt and "-6" in csvt
    x = CL["tk_fin"].get("/time/reports/export?report=distribution&start=2026-11-01&end=2026-11-30&fmt=xlsx"); assert x.content[:2] == b"PK"
    sh2 = T.sheet("tk_emp", "2026-11-09"); assert P("tk_emp", f"/time/{sh2['id']}/certify", password=PW).status_code in (302, 303) and T.get_sheet(sh2["id"])["status"] == "Certified"
    ap = CL["tk_mgr"].get("/time/approve"); assert ap.status_code == 200 and "2026-11-09" in ap.text
    assert P("tk_mgr", f"/time/{sh2['id']}/approve", decision="Approved", password=PW).status_code in (302, 303) and T.get_sheet(sh2["id"])["status"] == "Approved"
    td = dt.date.today(); mon = td - dt.timedelta(days=td.weekday())
    r = P("tk_emp", "/time/entry", code_id=str(direct), start=mon.isoformat(), note="grid", **{f"h{td.weekday()}": "8"})
    assert r.status_code in (302, 303) and q("SELECT 1 FROM ts_entries WHERE username='tk_emp' AND day=? AND note='grid'", (td.isoformat(),), one=True)
    assert CL["tk_fin"].get("/time/codes").status_code == 200 and CL["tk_adm"].get("/time/approve").status_code == 200
    ok("pages: customer-side 403 everywhere; employee can't approve or set codes; reports render, CSV / XLSX export; certify + approve via forms; weekly grid entry")
    # Regression: select options given as {"value", "label"} dicts render as clean <option>s, never as a Python dict string
    for _url in ("/time", "/time/reports"):
        _t = CL["tk_fin"].get(_url).text if _url.endswith("reports") else CL["tk_emp"].get(_url).text
        assert "{'value':" not in _t and "{&#39;value&#39;:" not in _t, _url
    _t = CL["tk_emp"].get("/time").text
    assert '<option value="" selected>(same)</option>' in _t or '<option value="">(same)</option>' in _t, 'Code (optional) dropdown should offer a plain (same) choice'
    assert f'<option value="{direct}"' in _t and "TK-DIRECT (Direct)" in _t, "charge code options should carry the id as value and the code as label"
    assert "TK-DIRECT ({&#39;" not in _t
    ok("dropdowns: /time renders (same) and charge-code labels cleanly, no raw dict strings on /time or /time/reports")
    print("ALL TIMEKEEP UNIT PASS")

if __name__ == "__main__": test_timekeep()
