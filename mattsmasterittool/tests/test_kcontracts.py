"""E-06 Contracts v2: acceptance tests 1-8 (fictional task order with 3 CLINs and 2 options), eCFR mocked at http://192.0.2.13:8080. No network."""
import os, sys, tempfile, re, pathlib, json, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def test_kcontracts():
  with TestClient(app, raise_server_exceptions=True):
    import app.main as _M, app.p4 as _p4
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    from app.p4 import kcontracts as K, milestones as MS
    from app.main_p2 import setset
    from app import db as _db
    CON = "Contracts" if "Contracts" in _db.GROUPS else "Finance"   # E-00 provisions Contracts; Finance is only the fallback before it
    for un, grp, plat in (("kc_adm", "Admin", 1), ("kc_con", CON, 0), ("kc_pm", "PM", 0), ("kc_pm2", "PM", 0), ("kc_cust", "Customer", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('KC Org A', NULL, '2026-01-01')")
    with conn() as k:
        k.execute("INSERT INTO org_members(username, org_id, role) VALUES('kc_cust', ?, 'operator')", (oa,))
        for un in ("kc_con", "kc_pm", "kc_pm2"): k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?, ?, 'operator')", (un, oa))
    U = {"username": "kc_con", "group_list": [CON], "is_platform_admin": False}
    # AT1: Won-wizard row (v0.39 shape) migrates without loss
    kid = ex("INSERT INTO fin_customer_contracts(org_id, opp_id, name, kind, start, end_date, value, status, notes, created) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (oa, None, "Example task order", "Services", "2026-10-01", "2027-09-30", 900000, "Active", "from won wizard", "2026-10-01"))
    K.migrate(); K.migrate()
    k = q("SELECT * FROM fin_customer_contracts WHERE id=?", (kid,), one=True)
    assert (k["pop_start"], k["pop_end"], k["ceiling"], k["start"], k["end_date"], k["value"], k["notes"]) == ("2026-10-01", "2027-09-30", 900000, "2026-10-01", "2027-09-30", 900000, "from won wizard")
    assert {"contract_id", "clin_id"} <= {r["name"] for r in q("PRAGMA table_info(cmp_cdrl)")}
    ok("AT1: Won wizard contract migrates into pop_start / pop_end / ceiling with the original fields intact; cmp_cdrl gains contract_id / clin_id; migration idempotent")
    for c, ceil, rate in (("0001", 400000, 100), ("0002", 40000, 120), ("0003", 20000, None)):
        ex("INSERT INTO k_clins(contract_id, clin, description, type, ceiling, rate) VALUES(?,?,?,?,?,?)", (kid, c, f"CLIN {c}", "T&M" if rate else "ODC", ceil, rate))
    try: ex("INSERT INTO k_clins(contract_id, clin, ceiling, funded) VALUES(?, '0009', 10, 10)", (kid,)); raise AssertionError("funded insert")
    except AssertionError: raise
    except Exception: pass
    # AT2
    K.add_mod(U, kid, "P00001", "Funding", "2026-10-01", "initial funding", {"0001": 100000, "0002": 40000})
    K.add_mod(U, kid, "P00002", "Funding", "2026-11-01", "increment", {"0001": 100000})
    assert q("SELECT funded FROM k_clins WHERE contract_id=? AND clin='0001'", (kid,), one=True)["funded"] == 200000
    for sql in ("UPDATE k_clins SET funded=999999 WHERE contract_id=? AND clin='0001'", "UPDATE k_mods SET funding_delta='{}' WHERE contract_id=?", "DELETE FROM k_mods WHERE contract_id=?"):
        try: ex(sql, (kid,)); raise AssertionError("allowed: " + sql)
        except AssertionError: raise
        except Exception: pass
    assert q("SELECT funded FROM k_clins WHERE contract_id=? AND clin='0001'", (kid,), one=True)["funded"] == 200000
    from fastapi import HTTPException
    try: K.add_mod(U, kid, "P00003", "Funding", "2026-11-02", "too much", {"0002": 1}); raise AssertionError("over ceiling")
    except HTTPException as e: assert "ceiling" in e.detail
    assert q("SELECT COUNT(*) n FROM k_mods WHERE contract_id=? AND mod_no='P00003'", (kid,), one=True)["n"] == 0
    ok("AT2: funding mod +100k on CLIN 0001 -> funded 200k; direct UPDATE of funded refused by the DB; mods append-only; over-ceiling mod rolled back")
    # AT3: 3 months of burn
    today = dt.date(2026, 12, 15)
    for m in ("2026-09", "2026-10", "2026-11"):
        ex("INSERT INTO k_burn(contract_id, clin_id, month, source, amount) SELECT ?, id, ?, 'ODC', 10000 FROM k_clins WHERE contract_id=? AND clin IN ('0001','0002')", (kid, m, kid))
    st = {s["clin"]: s for s in K.clin_status(kid, today)}
    assert st["0001"]["used"] == 30000 and st["0001"]["remaining"] == 170000 and st["0001"]["avg3"] == 10000
    assert st["0001"]["runout"] == (today + dt.timedelta(days=int(17 * 30.4375))).isoformat()
    assert st["0002"]["pct"] == 75.0 and st["0002"]["runout"] == (today + dt.timedelta(days=30)).isoformat()
    n1 = K.check_alerts(today); n2 = K.check_alerts(today)
    kinds = sorted(a["kind"] for a in q("SELECT kind FROM k_alerts WHERE contract_id=?", (kid,)))
    assert n2 == 0 and kinds == ["Funding 75%", "Run-out"] and n1 == 2, (n1, kinds)
    ok("AT3: 3 months of burn -> run-out = remaining / 3-month average; 75% and 60-day run-out alerts fire once (second run adds none)")
    # AT4 options + milestone notice
    o1 = ex("INSERT INTO k_options(contract_id, period, start, end, value, exercise_by) VALUES(?, 'Option 1', '2027-10-01', '2028-09-30', 950000, ?)", (kid, (today + dt.timedelta(days=60)).isoformat()))
    ex("INSERT INTO k_options(contract_id, period, start, end, value, exercise_by) VALUES(?, 'Option 2', '2028-10-01', '2029-09-30', 980000, '2028-08-01')", (kid,))
    assert "k_option" in MS.schedules()
    MS.collect(today); n = q("SELECT * FROM ms_notices WHERE kind='k_option' AND obj_id=? AND state='pending'", (o1,))
    assert len(n) == 1 and str(n[0]["milestone"]) == "60", n
    K.check_alerts(today); assert q("SELECT 1 FROM k_alerts WHERE key=?", (f"option60:{o1}",), one=True)
    K.add_mod(U, kid, "P00004", "Option exercise", "2027-01-15", "exercise option 1", {}, o1)
    assert q("SELECT status FROM k_options WHERE id=?", (o1,), one=True)["status"] == "Exercised"
    MS.collect(today); assert not q("SELECT 1 FROM ms_notices WHERE kind='k_option' AND obj_id=? AND state='pending'", (o1,), one=True)
    ok("AT4: option exercise_by in 60 days -> milestone notice (60) + alert; exercising via a mod moves it to Exercised and clears the notice")
    # AT5 eCFR mock + cache + deviation
    setset("k_ecfr_base", "http://192.0.2.13:8080")
    calls = []
    def mock(url, timeout=30):
        assert url.startswith("http://192.0.2.13:8080/api/versioner/v1/full/2026-12-15/title-48.xml?section=52.204-21"), url; calls.append(url)
        return 200, b"<SECTION><SECTNO>52.204-21</SECTNO><SUBJECT>Basic Safeguarding of Covered Contractor Information Systems.</SUBJECT><P>(a) Definitions. As used in this clause&#8212;</P><P>(b) Safeguarding requirements and procedures.</P></SECTION>"
    orig = K._http_get; K._http_get = mock
    r1 = K.clause_text("52.204-21", "2026-12-15"); r2 = K.clause_text("52.204-21", "2026-12-15"); K._http_get = orig
    assert len(calls) == 1 and "Safeguarding requirements" in r1["text"] and "<P>" not in r1["text"] and r2["sha256"] == r1["sha256"]
    cid = ex("INSERT INTO k_clauses(number, title, source, flowdown_required) VALUES('52.204-21', 'Basic Safeguarding', 'FAR', 1)")
    assert "eCFR 48 CFR 52.204-21 as of 2026-12-15" == K.effective_text(cid, "2026-12-15")["source"]
    ex("UPDATE k_clauses SET deviation_ref='Class deviation 2026-O0025 Rev 3 (acquisition.gov)', deviation_text='Deviation text in force' WHERE id=?", (cid,))
    t = K.effective_text(cid, "2026-12-15"); assert t["text"] == "Deviation text in force" and t["source"].startswith("Deviation in force: Class deviation 2026-O0025")
    ok("AT5: eCFR mock returns 52.204-21 text, cached by date (one fetch), tags stripped; a deviation entry shows over the codified text with its source")
    # AT6 flowdown
    c2 = ex("INSERT INTO k_clauses(number, title, source, flowdown_required) VALUES('252.204-7012', 'Safeguarding CDI', 'DFARS', 1)")
    for c in (cid, c2): ex("INSERT INTO k_contract_clauses(contract_id, clause_id) VALUES(?,?)", (kid, c))
    s1 = ex("INSERT INTO k_subs(contract_id, sub_name, value, flowdowns) VALUES(?, 'Sample Networks Inc', 50000, ?)", (kid, json.dumps([cid])))
    s2 = ex("INSERT INTO k_subs(contract_id, sub_name, value, flowdowns) VALUES(?, 'Example Cameras Co', 20000, ?)", (kid, json.dumps([cid, c2])))
    assert K.flowdown_gaps(kid, q("SELECT * FROM k_subs WHERE id=?", (s1,), one=True)) == ["252.204-7012"] and K.flowdown_gaps(kid, q("SELECT * FROM k_subs WHERE id=?", (s2,), one=True)) == []
    ok("AT6: subcontract missing a required flowdown clause is flagged; a complete one is not")
    # AT7 CPARS
    pid = K.add_cpars(U, kid, "FY26", "Interim", "2026-12-10")
    assert q("SELECT rebuttal_deadline FROM k_cpars WHERE id=?", (pid,), one=True)["rebuttal_deadline"] == "2026-12-24"
    K.check_alerts(today); assert q("SELECT 1 FROM k_alerts WHERE key=?", (f"cpars:{pid}",), one=True)
    MS.collect(today); assert q("SELECT 1 FROM ms_notices WHERE kind='k_cpars' AND obj_id=? AND state='pending'", (pid,), one=True)
    ok("AT7: CPARS notice sets the rebuttal deadline 14 days out, an alert and a reminder")
    # AT8 RBAC over HTTP
    k2 = ex("INSERT INTO fin_customer_contracts(org_id, name, kind, value, status, pm_owner) VALUES(?, 'Other contract', 'Services', 1000, 'Active', 'kc_pm2')", (oa,))
    ex("UPDATE fin_customer_contracts SET pm_owner='kc_pm' WHERE id=?", (kid,))
    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    CL = {un: TestClient(app) for un in ("kc_adm", "kc_con", "kc_pm", "kc_cust")}
    for un, cl in CL.items(): login(cl, un)
    TK = {un: tok(cl) for un, cl in CL.items()}
    P = lambda un, url, **d: CL[un].post(url, data={**d, "csrf_token": TK[un]}, follow_redirects=False)
    lst = CL["kc_pm"].get("/contracts").text; assert "Example task order" in lst and "Other contract" not in lst
    assert CL["kc_pm"].get(f"/contracts/{k2}").status_code == 404 and CL["kc_pm"].get(f"/contracts/{kid}?tab=clins").status_code == 200
    for path in ("/contracts", f"/contracts/{kid}", "/contracts/clauses"): assert CL["kc_cust"].get(path).status_code == 403, path
    for tab in [t for t, _ in K.TABS]:
        r = CL["kc_adm"].get(f"/contracts/{kid}?tab={tab}"); assert r.status_code == 200 and "BETA" in r.text, tab
    for path in ("/contracts", "/contracts/clauses", f"/contracts/clauses?show={cid}", "/contracts/vehicles"): assert CL["kc_adm"].get(path).status_code == 200, path
    assert P("kc_pm", f"/contracts/{kid}/mods", mod_no="X1", kind="Funding", funding="0001=5").status_code == 403
    assert P("kc_pm", f"/contracts/{kid}/clins", clin="0004").status_code == 403
    r = P("kc_con", f"/contracts/{kid}/mods", mod_no="P00005", kind="Funding", funding="0003=5000"); assert r.status_code == 303 and q("SELECT funded FROM k_clins WHERE contract_id=? AND clin='0003'", (kid,), one=True)["funded"] == 5000
    r = P("kc_con", f"/contracts/{kid}/subs", sub_name="Late Sub", flowdowns="52.204-21"); import urllib.parse as _up; assert "missing flowdown 252.204-7012" in _up.unquote_plus(r.headers.get("location", ""))
    ok("AT8: PM sees only assigned contracts (others 404), customer-side 403; PM can't fund or add CLINs; Contracts (Finance before E-00) funds by mod; every tab renders")
  print("ALL KCONTRACTS UNIT PASS")

if __name__ == "__main__": test_kcontracts()
