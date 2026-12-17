"""E-01 capture pipeline v2 + SAM.gov feed: acceptance tests 1-7 against a mocked SAM.gov (http://192.0.2.10:8080, scrubbed fixtures),
plus budget hard cap, key redaction, the daily scheduler claim, offline import and page RBAC. No network."""
import os, sys, tempfile, re, pathlib, json, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
FAKE_KEY = "fixture-key-0000"
os.environ["SAMGOV_API_KEY"] = FAKE_KEY
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def notice(i, naics="541512", sa="SBA", due="2027-02-01T17:00:00-05:00"):
    return {"noticeId": f"fx{i:04d}", "title": f"Network modernization support {i}", "solicitationNumber": f"FX-27-{i:03d}",
            "fullParentPathName": "DEPT OF EXAMPLE.EXAMPLE BUREAU.EXAMPLE CONTRACTING OFFICE", "postedDate": "2026-12-10", "type": "Combined Synopsis/Solicitation",
            "baseType": "Combined Synopsis/Solicitation", "typeOfSetAside": sa, "typeOfSetAsideDescription": "Total Small Business Set-Aside",
            "responseDeadLine": due, "naicsCode": naics, "classificationCode": "DA01", "active": "Yes",
            "placeOfPerformance": {"city": {"name": "Example City"}, "state": {"code": "VA"}, "country": {"code": "USA"}}, "uiLink": f"https://sam.gov/opp/fx{i:04d}/view"}

FIX = {"three": json.dumps({"totalRecords": 4, "opportunitiesData": [notice(1), notice(2), notice(3), notice(9, naics="236220")]}).encode()}

class Mock:
    def __init__(self): self.calls = []; self.queue = []
    def __call__(self, url, timeout=60):
        assert url.startswith("http://192.0.2.10:8080/opportunities/v2/search?"), url
        self.calls.append(url)
        return self.queue.pop(0) if self.queue else (200, FIX["three"])

def test_capture_samgov():
  with TestClient(app, raise_server_exceptions=True):
    import app.main as _M, app.p4 as _p4
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    from app.p4 import bdcapture as C, proposals as BD
    from app.main_p2 import setset
    BD.migrate(); C.migrate(); C.migrate()
    assert {"source", "source_id", "naics", "pwin_calc", "capture_mgr"} <= {r["name"] for r in q("PRAGMA table_info(bd_opps)")}
    assert q("SELECT COUNT(*) n FROM bd_gate_defs", one=True)["n"] == 5 and q("SELECT COUNT(*) n FROM bd_pwin_factors", one=True)["n"] == 6
    ok("migrations idempotent: bd_opps capture columns, 5 gates, 6 Pwin factors seeded once")
    setset("samgov_base_url", "http://192.0.2.10:8080/opportunities/v2/search")
    M = Mock(); _orig_http = C._http_get; C._http_get = M
    day = dt.date(2026, 12, 15)
    s1 = ex("INSERT INTO bd_saved_searches(name, params, owner, enabled, priority) VALUES('IT services', ?, 'cap_bd', 1, 9)", (json.dumps({"naics": ["541512"]}),))
    r = C.run_search(q("SELECT * FROM bd_saved_searches WHERE id=?", (s1,), one=True), "manual", "cap_bd", day)
    assert r["status"] == "ok" and r["items"] == 4 and r["matched"] == 3 and r["new"] == 3, r
    assert len(M.calls) == 1 and "ncode=541512" in M.calls[0] and "postedFrom=11%2F15%2F2026" in M.calls[0] and "limit=1000" in M.calls[0]
    assert q("SELECT COUNT(*) n FROM bd_feed_items", one=True)["n"] == 3 and q("SELECT COUNT(*) n FROM sam_opportunities", one=True)["n"] == 4
    run = q("SELECT * FROM bd_feed_runs WHERE id=?", (r["id"],), one=True); art = pathlib.Path(C.DATA_DIR, "samgov", run["artifact"])
    import hashlib; assert art.exists() and hashlib.sha256(art.read_bytes()).hexdigest() == run["sha256"] and FAKE_KEY not in art.read_text()
    r2 = C.run_search(q("SELECT * FROM bd_saved_searches WHERE id=?", (s1,), one=True), "manual", "cap_bd", day)
    assert r2["status"] == "ok" and r2["new"] == 0 and q("SELECT COUNT(*) n FROM bd_feed_items", one=True)["n"] == 3 and "postedFrom=12%2F15%2F2026" in M.calls[1]
    ok("AT1: NAICS 541512 search -> 3 feed items (4 notices cached for E-02, raw artifact SHA-256 matches, no key in it); rerun from the last good date -> 0 new")
    fid = q("SELECT id FROM bd_feed_items WHERE source_id='fx0002'", one=True)["id"]; oid = C.watch(fid, "cap_bd")
    o = q("SELECT * FROM bd_opps WHERE id=?", (oid,), one=True)
    assert (o["naics"], o["psc"], o["set_aside_code"], o["response_due"], o["agency_path"], o["source"], o["source_id"], o["stage"]) == (
        "541512", "DA01", "SBA", "2027-02-01", "DEPT OF EXAMPLE > EXAMPLE BUREAU > EXAMPLE CONTRACTING OFFICE", "sam", "fx0002", "Target / Watch"), o
    assert C.watch(fid, "cap_bd") == oid and q("SELECT COUNT(*) n FROM bd_opps WHERE source_id='fx0002'", one=True)["n"] == 1
    try: ex("INSERT INTO bd_opps(number, name, source, source_id) VALUES('OPP-9999', 'dup', 'sam', 'fx0002')"); raise AssertionError("dup allowed")
    except AssertionError: raise
    except Exception: pass
    ok("AT2: Watch maps NAICS, PSC, set-aside, response due, agency path; watching twice reuses it; (source, source_id) unique in the DB")
    # AT3 budget: limit 2, three searches, a fresh day
    setset("samgov_daily_limit", "2")
    ex("INSERT INTO bd_saved_searches(name, params, owner, enabled, priority) VALUES('Cyber', ?, 'cap_bd', 1, 5)", (json.dumps({"naics": ["541519"], "keywords": "cyber"}),))
    ex("INSERT INTO bd_saved_searches(name, params, owner, enabled, priority) VALUES('Low prio', ?, 'cap_bd', 1, 1)", (json.dumps({"psc": ["DA01", "DA10"]}),))
    n0 = len(M.calls); res = C.run_daily("manual", "cap_bd", dt.date(2026, 12, 16))
    assert [x["status"] for x in res] == ["ok", "ok", "deferred"] and len(M.calls) - n0 == 2, res
    assert q("SELECT last_status FROM bd_saved_searches WHERE name='Low prio'", one=True)["last_status"] == "deferred, budget spent"
    assert C.budget_used("2026-12-16") == 2 and not C.budget_take("2026-12-16")
    setset("samgov_daily_limit", "1"); nx = C.run_daily("manual", "cap_bd", dt.date(2026, 12, 17))
    assert [x["status"] for x in nx] == ["ok", "deferred", "deferred"] and q("SELECT search_id FROM bd_feed_runs WHERE posted_to='2026-12-17' AND status='ok'", one=True)["search_id"] == q("SELECT id FROM bd_saved_searches WHERE name='Low prio'", one=True)["id"]
    n0 = len(M.calls)
    setset("samgov_daily_limit", "500"); assert C.daily_limit() == 10
    for _ in range(8): assert C.budget_take("2026-12-16")
    assert C.budget_used("2026-12-16") == 10 and not C.budget_take("2026-12-16") and C.budget_used("2026-12-16") == 10
    res = C.run_daily("manual", "cap_bd", dt.date(2026, 12, 16)); assert all(x["status"] == "deferred" for x in res) and len(M.calls) == n0
    ok("AT3: budget 2 with 3 searches -> 2 calls, third 'deferred, budget spent' and runs first next day; setting 500 is capped at 10; claim refused at 10 (no request made)")
    # AT4: 401 then 429 -> error status, no partial rows, audit
    setset("samgov_daily_limit", "10"); before_items = q("SELECT COUNT(*) n FROM bd_feed_items", one=True)["n"]; before_cache = q("SELECT COUNT(*) n FROM sam_opportunities", one=True)["n"]
    M.queue = [(401, b'{"error":"API_KEY_INVALID"}'), (429, b'{"error":"OVER_RATE_LIMIT"}')]
    s4 = q("SELECT * FROM bd_saved_searches WHERE id=?", (s1,), one=True)
    e1 = C.run_search(s4, "manual", "cap_bd", dt.date(2026, 12, 18)); e2 = C.run_search(s4, "manual", "cap_bd", dt.date(2026, 12, 18))
    assert (e1["status"], e1["http_status"], e2["status"], e2["http_status"]) == ("error", 401, "error", 429) and "401" in e1["error"] and "429" in e2["error"]
    assert q("SELECT COUNT(*) n FROM bd_feed_items", one=True)["n"] == before_items and q("SELECT COUNT(*) n FROM sam_opportunities", one=True)["n"] == before_cache
    assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'SAM.gov pull failed%'", one=True)["n"] == 2 and q("SELECT last_status FROM bd_saved_searches WHERE id=?", (s1,), one=True)["last_status"].startswith("error")
    def boom(url, timeout=60): raise OSError(f"connection refused for {url}")
    C._http_get = boom; e3 = C.run_search(s4, "manual", "cap_bd", dt.date(2026, 12, 18)); C._http_get = M
    allerr = " ".join(r["error"] or "" for r in q("SELECT error FROM bd_feed_runs")) + " ".join(r["action"] for r in q("SELECT action FROM audit"))
    assert e3["status"] == "error" and "[REDACTED]" in e3["error"] and FAKE_KEY not in allerr
    ok("AT4: 401 then 429 -> error status with the code, no partial rows, audit written; a network error message is stored with the key redacted")
    # AT5 gates: capture manager can't sign G2; Executive (ISSO until the group exists) signs with re-auth; the capture manager holds the signer role so SoD is what refuses them
    from app import db as _db
    EXEC = "Executive" if "Executive" in _db.GROUPS else "ISSO"   # E-00 provisions Executive; ISSO is only the fallback before it
    BDG = "BD" if "BD" in _db.GROUPS else "PM"                    # likewise BD (PM before E-00)
    for un, grp, plat in (("cap_adm", "Admin", 1), ("cap_bd", BDG, 0), ("cap_exec", EXEC, 0), ("cap_fin", "Finance", 0), ("cap_cust", "Customer", 0), ("cap_cm", EXEC, 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Cap Org A', NULL, '2026-01-01')")
    with conn() as k: k.execute("INSERT INTO org_members(username, org_id, role) VALUES('cap_cust', ?, 'operator')", (oa,))
    from app.main import user as _u
    U = lambda un: {**q("SELECT * FROM users WHERE username=?", (un,), one=True), "group_list": [q("SELECT groups FROM users WHERE username=?", (un,), one=True)["groups"]], "is_platform_admin": un == "cap_adm"}
    ex("UPDATE bd_opps SET capture_mgr='cap_cm' WHERE id=?", (oid,))
    g, err = C.sign_gate(U("cap_bd"), oid, "G2", "Go", PW); assert g is None and "Executive" in err
    g, err = C.sign_gate(U("cap_cm"), oid, "G2", "Go", PW); assert g is None and "Separation of duties" in err, err
    g, err = C.sign_gate(U("cap_exec"), oid, "G2", "Go", "wrong-password"); assert g is None and "password" in err
    g, err = C.sign_gate(U("cap_exec"), oid, "G2", "No-go", PW); assert g is None and "comment" in err
    g, err = C.sign_gate(U("cap_exec"), oid, "G2", "Go", PW, "fits our core work"); assert g and not err
    es = q("SELECT * FROM esign WHERE kind='bdgate' AND ref=?", (f"{oid}:G2",), one=True); assert es and es["signer"] == "cap_exec" and es["decision"] == "Go"
    g0, err = C.sign_gate(U("cap_bd"), oid, "G0", "Go", PW); assert g0 and not err
    try: ex("DELETE FROM bd_gates WHERE id=?", (g,)); raise AssertionError("gate deleted")
    except AssertionError: raise
    except Exception: pass
    from app.p4 import approvals as AP; assert AP.verify()[0] if isinstance(AP.verify(), tuple) else AP.verify()
    ok("AT5: capture manager can't sign G2 (SoD), PM-as-BD can't sign an Executive gate, wrong password refused, Executive (ISSO before E-00) e-signs into the ledger; gates append-only; chain verifies")
    # AT6 pwin
    model = {"Customer access": 80, "Solution fit": 90, "Price position": 50, "Past performance relevance": 70, "Incumbent status": 20, "Teaming strength": 100}
    want = round((80 * 3 + 90 * 3 + 50 * 2 + 70 * 2 + 20 * 2 + 100 * 1) / 13); assert C.pwin_calc(model) == want == 68
    assert C.pwin_calc({"Solution fit": 100}) == round(300 / 13)
    assert C.override_pwin(U("cap_bd"), oid, "90", "") == "An override needs a reason" and q("SELECT p_win FROM bd_opps WHERE id=?", (oid,), one=True)["p_win"] is None
    assert C.override_pwin(U("cap_bd"), oid, "90", "customer told us directly") is None and q("SELECT p_win FROM bd_opps WHERE id=?", (oid,), one=True)["p_win"] == 90
    assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE ? ", (f"opportunity #{oid} Pwin override 90%%",), one=True)["n"] == 1
    ok("AT6: pwin_calc = weighted average of factor scores (68 for the fixture); override without a reason refused; with a reason saved and audited")
    # AT7 forecast import
    csvt = "Forecast ID,Title,Agency,NAICS,Anticipated Award Date,Estimated Value,Set Aside\n" \
           "F-1,Help desk support,Dept of Example,541512,2027-03-01,1000000,SBA\nF-2,Cabling refresh,Dept of Example,238210,04/15/2027,250000,\n" \
           "F-3,,Dept of Example,541512,2027-05-01,10,\nF-4,Cloud migration,Dept of Example,541512,2027-06-01,\"$2,000,000\",8A\nF-5,SOC services,Dept of Example,541519,2027-07-01,500000,SDVOSBC\n"
    made, bad = C.import_forecasts(csvt.encode(), "forecast.csv", {}, "cap_bd")
    assert len(made) == 4 and bad == [(4, "missing title")], (made, bad)
    assert q("SELECT est_value FROM bd_opps WHERE source='forecast' AND source_id='F-4'", one=True)["est_value"] == 2000000 and q("SELECT response_due FROM bd_opps WHERE source_id='F-2'", one=True)["response_due"] == "2027-04-15"
    made2, _ = C.import_forecasts(csvt.encode(), "forecast.csv", {}, "cap_bd"); assert made2 == []
    ok("AT7: forecast CSV with 5 rows (1 malformed) -> 4 opportunities at Target / Watch, bad row reported; re-import creates none")
    # offline import through the same parser (JSON and CSV export)
    n21 = {**notice(21, naics="999999"), "classificationCode": "Z1AA"}
    exp = json.dumps({"opportunitiesData": [notice(20), n21, {"title": "no id"}]}).encode()
    ns, new, bad = C.import_export(exp, "cap_bd"); assert len(ns) == 2 and new == 2 and bad == [(3, "notice without noticeId")]
    assert q("SELECT matched_search_id FROM bd_feed_items WHERE source_id='fx0020'", one=True)["matched_search_id"] == s1 and q("SELECT matched_search_id FROM bd_feed_items WHERE source_id='fx0021'", one=True)["matched_search_id"] is None
    csv_exp = "NoticeId,Title,Sol#,Department/Ind.Agency,Sub-Tier,Office,PostedDate,Type,SetASideCode,ResponseDeadLine,NaicsCode,ClassificationCode\n" \
              "fx0030,Wireless survey,FX-30,DEPT OF EXAMPLE,EXAMPLE BUREAU,EXAMPLE OFFICE,2026-12-11,Solicitation,SBA,2027-01-20T12:00:00-05:00,541512,DA01\n"
    ns, new, bad = C.import_export(csv_exp.encode(), "cap_bd"); assert len(ns) == 1 and new == 1 and q("SELECT agency_path, response_due FROM sam_opportunities WHERE notice_id='fx0030'", one=True) == {"agency_path": "DEPT OF EXAMPLE > EXAMPLE BUREAU > EXAMPLE OFFICE", "response_due": "2027-01-20"}
    ok("offline: SAM.gov JSON and CSV exports go through the same parser (dedupe, search matching, bad rows reported)")
    # scheduler: off by default; once per day after the hour; claim before run
    calls0 = len(M.calls); assert C.tick(dt.datetime(2026, 12, 19, 6, 0)) == 0 and len(M.calls) == calls0
    setset("samgov_enabled", "on"); setset("samgov_hour", "5")
    assert C.tick(dt.datetime(2026, 12, 19, 4, 59)) == 0 and C.tick(dt.datetime(2026, 12, 19, 5, 1)) == 3 and C.tick(dt.datetime(2026, 12, 19, 9, 0)) == 0
    assert len(M.calls) - calls0 == 3
    setset("samgov_enabled", "off")
    ok("scheduler: off by default; runs the batch once per day at/after 05:00 (claimed first), never twice")
    # pages and RBAC
    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    CL = {un: TestClient(app) for un in ("cap_adm", "cap_bd", "cap_cust")}
    for un, cl in CL.items(): login(cl, un)
    TK = {un: tok(cl) for un, cl in CL.items()}
    for path in ("/proposals/capture", "/proposals/feed", "/proposals/searches", "/proposals/vehicles", "/proposals/forecasts/import", f"/proposals/{oid}/capture", "/proposals/feed?status=watched"):
        r = CL["cap_adm"].get(path); assert r.status_code == 200 and "BETA" in r.text and FAKE_KEY not in r.text, (path, r.status_code)
        assert CL["cap_bd"].get(path).status_code == 200, path
        assert CL["cap_cust"].get(path).status_code in (403, 404), path
    assert "Feed settings" in CL["cap_adm"].get("/proposals/searches").text and "Feed settings" not in CL["cap_bd"].get("/proposals/searches").text
    P = lambda un, url, **d: CL[un].post(url, data={**d, "csrf_token": TK[un]}, follow_redirects=False)
    assert P("cap_bd", "/proposals/searches/settings", enabled="1").status_code == 403 and P("cap_bd", "/proposals/feed/run").status_code == 403
    assert P("cap_cust", "/proposals/searches", name="x").status_code == 403
    r = P("cap_bd", "/proposals/vehicles", name="Example GWAC", kind="GWAC", role="prime", ceiling="1,000,000", ordering_end="2030-01-01", scope_naics="541512 541519"); assert r.status_code == 303
    vid = q("SELECT id FROM bd_vehicles WHERE name='Example GWAC'", one=True)["id"]
    assert P("cap_bd", f"/proposals/{oid}/capture/fields", contract_type="FFP", vehicle_id=str(vid), capture_mgr="cap_cm").status_code == 303 and q("SELECT vehicle_id FROM bd_opps WHERE id=?", (oid,), one=True)["vehicle_id"] == vid
    assert P("cap_bd", f"/proposals/{oid}/plan", win_themes="fast", competitors="A\nB").status_code == 303 and json.loads(q("SELECT competitors FROM bd_capture_plan WHERE opp_id=?", (oid,), one=True)["competitors"]) == ["A", "B"]
    r = P("cap_bd", "/proposals/searches/settings", enabled="1"); assert r.status_code == 403
    r = P("cap_adm", "/proposals/searches/settings", hour="6", limit="99", key_file=D + "/nokey.env"); assert r.status_code == 303 and C.daily_limit() == 10
    os.environ.pop("SAMGOV_API_KEY"); pathlib.Path(D, "k.env").write_text("# comment\nSAMGOV_API_KEY=" + FAKE_KEY + "\n"); setset("samgov_key_file", D + "/k.env"); assert C.api_key() == FAKE_KEY
    assert FAKE_KEY not in CL["cap_adm"].get("/proposals/searches").text and FAKE_KEY not in json.dumps(q("SELECT * FROM settings"))
    ok("pages render for admin and BD (Finance / PM until the BD group exists), customer-side 403; settings and Run now are global-admin only; budget setting capped; key file read, never shown or stored")
    _, by = C.pipeline(); assert any(k.startswith("FY2027") for k in by) and round(sum(v["weighted"] for v in by.values()), 2) > 0
    ok("weighted pipeline by fiscal quarter")
    C._http_get = _orig_http; setset("samgov_base_url", C.SAM_URL); setset("samgov_key_file", ""); setset("samgov_enabled", "off")
  print("ALL CAPTURE SAMGOV UNIT PASS")

if __name__ == "__main__": test_capture_samgov()
