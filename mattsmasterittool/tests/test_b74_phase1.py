"""B-74 Phase 1: one status rule (exception > fail > needs review > pass > N/A), finding-to-control map, owner column with
owner filter and bulk assign (CSRF, RBAC, tenancy), one-row-per-problem dedup, and the plain-English control card / auditor answer.
Script style, own temp DB, synthetic data only. Also collected by pytest (test_phase1_ran)."""
import os, sys, tempfile, re, json, datetime as dt
D = tempfile.mkdtemp(prefix="mmit-b74-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.compliance import cstatus as cs
from app.p4 import linuxevid as LE
def ok(m): print("PASS", m)
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
TODAY = dt.date(2026, 6, 15); YDAY = (TODAY - dt.timedelta(days=1)).isoformat(); TMRW = (TODAY + dt.timedelta(days=1)).isoformat()
FUTURE = (dt.date.today() + dt.timedelta(days=90)).isoformat(); PAST = (dt.date.today() - dt.timedelta(days=3)).isoformat()

# ---------------- pure: normalize every source ----------------
for raw, want in [("Open", "fail"), ("NotAFinding", "pass"), ("Not_Applicable", "na"), ("Not_Reviewed", "review"), ("Not Reviewed", "review"),
                  ("Pass", "pass"), ("Fail", "fail"), ("N/A", "na"), ("pass", "pass"), ("fail", "fail"), ("review", "review"), ("attest", "review"),
                  ("na", "na"), ("error", "review"), (None, "review"), ("", "review"), ("something odd", "review")]:
    assert cs.normalize(raw) == want, (raw, cs.normalize(raw), want)
ok("every checklist, device-check and evidence status maps to one of the 5 states; error and unknown read Needs review, never Pass")

# ---------------- pure: precedence, all 5 states ----------------
EX_OK = dict(approved=True, expires=TMRW); EX_OLD = dict(approved=True, expires=YDAY); EX_TODAY = dict(approved=True, expires=TODAY.isoformat())
EX_PROP = dict(approved=False, expires=TMRW); EX_NOEXP = dict(approved=True, expires=None); EX_BAD = dict(approved=True, expires="not a date")
cst = lambda res, exc=(), stale=False: cs.control_status(res, exc, stale=stale, today=TODAY)
assert cst(["Fail"], [EX_OK]) == "exception"; assert cst(["Pass"], [EX_OK]) == "exception"; assert cst([], [EX_OK]) == "exception"
assert cst(["Fail", "Pass"]) == "fail"; assert cst(["Fail"], stale=True) == "fail"; assert cst(["fail", "review"]) == "fail"
assert cst(["Pass"], stale=True) == "review"; assert cst([]) == "review"; assert cst(["Pass", "Not_Reviewed"]) == "review"; assert cst(["pass", "error"]) == "review"
assert cst(["Pass"]) == "pass"; assert cst(["Pass", "N/A"]) == "pass"
assert cst(["N/A"]) == "na"; assert cst(["Not_Applicable", "na"]) == "na"
assert [cst(["Fail"], [EX_OK]), cst(["Fail"]), cst([]), cst(["Pass"]), cst(["N/A"])] == list(cs.STATES)
ok("precedence: Exception > Fail > Needs review (stale or no data) > Pass > N/A, all 5 states")
assert cst(["Fail"], [EX_OLD]) == "fail" and cst(["Pass"], [EX_OLD]) == "pass"; ok("an expired exception is ignored (the real result shows)")
assert cst(["Fail"], [EX_TODAY]) == "exception"; ok("an exception still counts on its expiry day")
assert cst(["Fail"], [EX_PROP]) == "fail" and cst(["Fail"], [EX_BAD]) == "fail"; ok("not-yet-approved and bad-date exceptions never count")

# ---------------- Admin ruling: approved exceptions with no expiry date ----------------
NOTE = "Exception needs a review date"
assert cs.UNDATED_NOTE == NOTE
for blank in (None, "", "   "):
    exu = dict(approved=True, expires=blank)
    assert not cs.is_active_exception(exu, TODAY) and cs.is_undated_exception(exu)
    assert cst(["Fail"], [exu]) == "review" and cst(["Open"], [exu]) == "review", blank          # not Fail, not Exception
    assert cst(["Pass"], [exu]) == "review" and cst([], [exu]) == "review"
    assert cs.status_note([exu], TODAY) == NOTE
assert not cs.is_undated_exception(dict(approved=False, expires=None)) and cst(["Fail"], [dict(approved=False, expires=None)]) == "fail"
assert not cs.is_undated_exception(EX_BAD) and cs.status_note([EX_BAD], TODAY) == ""
ok("approved exception with no expiry date (None, empty, blank) on a failing control reads Needs review with 'Exception needs a review date', never Fail or Exception")
assert cst(["Fail"], [EX_OK]) == "exception" and cs.status_note([EX_OK], TODAY) == ""; ok("approved exception with a future expiry date counts as Exception")
assert cst(["Fail"], [EX_NOEXP, EX_OK]) == "exception" and cst(["Fail"], [EX_OK, EX_NOEXP]) == "exception" and cs.status_note([EX_NOEXP, EX_OK], TODAY) == ""
ok("an active dated exception wins over an undated approved exception")
assert cst(["Fail"], [EX_OLD]) == "fail" and cst(["Fail"], [EX_OLD, EX_NOEXP]) == "review" and cst(["Pass"], [EX_OLD]) == "pass"
ok("an expired exception is not active and falls through (to Fail on a failing control)")
assert cst(["Fail"], [EX_NOEXP]) != "exception" and ["exception", "review", "fail"] == [cst(["Fail"], [EX_OK]), cst(["Fail"], [EX_NOEXP]), cst(["Fail"])]
ok("precedence: active dated Exception > undated approved exception (Needs review) > Fail")
cu = cs.control_card("V-220518", "FIPS mode", cst(["Fail"], [EX_NOEXP]), devices=1, failing=1, proof_href="/proof/x",
                     exception=dict(kind="Accepted risk", approved=True, expires=None, by="isso1"))
assert cu["state"] == "review" and cu["status"] == "Needs review" and cu["note"] == NOTE and NOTE in cu["isso_answer"] and "/proof/x" in cu["isso_answer"]
cn = cs.control_card("V-220518", "FIPS mode", "review", note=NOTE); assert cn["note"] == NOTE and NOTE in cn["isso_answer"]
tu = cs.card_text(cu); assert NOTE in tu and "Status: Needs review - Exception needs a review date" in tu
cr = cs.control_card("V-220518", "FIPS mode", "review", review=1); assert cr["note"] == "" and NOTE not in cr["isso_answer"] and NOTE not in cs.card_text(cr)
assert "Status: Fail" in cs.card_text(cs.control_card("V-1", "x", "fail"))
ok("control_card() and card_text() show 'Exception needs a review date' for an undated approved exception; ordinary Needs review is unchanged")
assert cs.default_expiry(dt.date(2026, 6, 15)) == "2027-06-15" and cs.default_expiry() == (dt.date.today() + dt.timedelta(days=365)).isoformat()
ok("default expiry for a new exception is one year (365 days) from today")
assert cst(["Fail"], [EX_OLD, EX_OK]) == "exception"; ok("one active exception among expired ones wins")
assert cs.counts(["pass", "fail", "fail", "weird"]) == {"exception": 0, "fail": 2, "review": 1, "pass": 1, "na": 0}
assert [cs.label(s) for s in cs.STATES] == ["Exception", "Fail", "Needs review", "Pass", "N/A"] and cs.label("bogus") == "Needs review"; ok("labels are plain English")

# ---------------- pure: mapping + dedup ----------------
f_ckl = dict(id=1, asset_id=1, source="ckl", ref="V-220518", title="The device must use FIPS mode", kind="compliance", severity="CAT II")
f_osc = dict(id=2, asset_id=2, source="oscap", ref="xccdf_org.ssgproject.content_rule_fips", title="FIPS mode (V-220518)", kind="compliance", severity="CAT I")
assert ("STIG", "V-220518") in cs.auto_controls(f_ckl) and ("STIG", "V-220518") in cs.auto_controls(f_osc) and ("SCAP", "xccdf_org.ssgproject.content_rule_fips") in cs.auto_controls(f_osc)
assert cs.group_key(f_ckl) == cs.group_key(f_osc) == "STIG:V-220518"; ok("the same STIG check from a checklist and a SCAP scan maps to one control and one problem key")
f_cve = dict(id=3, asset_id=3, source="nessus", ref="Plugin 1234", title="OpenSSL flaw", cve="cve-2024-12345", kind="vuln", severity="High")
assert ("CVE", "CVE-2024-12345") in cs.auto_controls(f_cve) and ("NIST 800-53", "SI-2") in cs.auto_controls(f_cve) and cs.group_key(f_cve) == "CVE:CVE-2024-12345"
assert cs.group_key(dict(source="custom", ref="", title="  Weak  SSH ciphers! ")) == cs.group_key(dict(source="other", ref=None, title="weak ssh ciphers")); ok("CVEs map to the CVE and NIST SI-2; titles normalise for dedup")
rows40 = [dict(id=100 + i, asset_id=500 + i, source="nessus", ref="Plugin 1234", cve="CVE-2024-12345", title="OpenSSL flaw", kind="vuln",
               severity="Critical" if i == 7 else "Medium", owner="group:Server" if i % 2 else "", owner_group="Network", status="Open", first_seen=f"2026-01-{(i % 28) + 1:02d}") for i in range(40)]
rows40.append(dict(id=999, asset_id=501, source="ckl", ref="V-1", title="Banner", kind="compliance", severity="Low", status="Open"))
gr = cs.grouped(rows40)
assert len(gr) == 2 and gr[0]["device_count"] == 40 and len(gr[0]["ids"]) == 40 and gr[0]["severity"] == "Critical" and gr[0]["first_seen"] == "2026-01-01"
assert gr[0]["owners"] == ["group:Network", "group:Server"] and gr[0]["owner_labels"] == ["Network team", "Server team"] and gr[1]["owner_labels"] == ["Nobody yet"]
ok("same problem on 40 devices = 1 row (device count 40, worst severity, oldest first seen, every owner); worst first")
assert cs.owner_of(dict(owner="alice", owner_group="Server")) == "alice" and cs.owner_of(dict(owner="", owner_group="Server")) == "group:Server" and cs.owner_of({}) == ""
assert cs.owner_label("alice") == "alice" and cs.owner_label("group:ISSO") == "ISSO team"; ok("owner: the finding's own owner, else the device's team, else nobody")
assert cs.ids_of('["AC-2", "V-1"]') == ["AC-2", "V-1"] and cs.ids_of("AC-2, AC-3") == ["AC-2", "AC-3"] and cs.ids_of(None) == []

# ---------------- pure: control card + auditor answer ----------------
cards = {s: cs.control_card("V-220518", "FIPS mode", s, what="Checks that the device runs in FIPS mode. More detail follows here.", proof_href="/proof/x",
                            devices=4, failing=2, review=3, owner="group:Network", na_reason="Device has no web interface.",
                            exception=dict(kind="Accepted risk", approved=True, expires="2027-01-31", by="isso1", why="Vendor fix due next quarter")) for s in cs.STATES}
assert all(c["status"] == cs.LABEL[s] and c["state"] == s and c["proof"] == "/proof/x" and "/proof/x" in c["isso_answer"] and c["isso_answer"].startswith("V-220518: ") for s, c in cards.items())
assert cards["pass"]["isso_answer"].startswith("V-220518: Met.") and "4 devices" in cards["pass"]["isso_answer"]
assert "Not met. 2 of 4 devices fail" in cards["fail"]["isso_answer"] and "Network team" in cards["fail"]["isso_answer"]
assert "Not yet confirmed. 3 devices have no current result" in cards["review"]["isso_answer"]
assert "approved exception (accepted risk), approved by isso1, expires 2027-01-31" in cards["exception"]["isso_answer"] and "Vendor fix due next quarter" in cards["exception"]["isso_answer"]
assert "Not applicable. Device has no web interface." in cards["na"]["isso_answer"]
assert cards["pass"]["what"].startswith("Checks that the device runs in FIPS mode.")
long = cs.control_card("AC-2", "", "pass", what="x " * 400); assert len(long["what"]) <= 225
assert cs.control_card("AC-2", "Accounts", "nonsense")["state"] == "review"; ok("control card: what it checks, one-word status, proof link and a ready auditor answer for each of the 5 states")
txt = cs.card_text(cards["fail"]); assert cards["fail"]["isso_answer"] in txt and "Status: Fail" in txt and "What it checks:" in txt; ok("the cover-sheet text uses the same words as the screen")
one = cs.control_card("V-1", "Banner", "pass", devices=1); assert "1 device and" in one["isso_answer"] and "Proof" not in one["isso_answer"]

# ---------------- app level ----------------
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def ackall(cl):
    for path in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=/findings").text)
        if m: cl.post(path + "/ack", data={"agree": "1", "next": "/findings", "csrf_token": m.group(1)})
def tok(cl):
    for _ in range(3):
        m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/findings").text)
        if m: return m.group(1)
        ackall(cl)
    raise AssertionError("no csrf token")
def post(cl, url, data, token=True):
    t = tok(cl) if token else ""
    return cl.post(url, data={**data, **({"csrf_token": t} if token else {})}, headers={"x-csrf-token": t} if token else {}, follow_redirects=False)

RAN = False
with TestClient(app) as plat, TestClient(app) as i1, TestClient(app) as i2, TestClient(app) as aud:
    cols = [r["name"] for r in q("PRAGMA table_info(findings)")]
    assert {"owner", "owner_by", "owner_ts"} <= set(cols) and q("SELECT name FROM sqlite_master WHERE name='finding_controls'", one=True)
    cs.migrate(); cs.migrate(); ok("migration adds the owner columns and the finding_controls table, and can run again")
    for un, g, pa in (("padm", "Admin", 1), ("isso1", "ISSO", 0), ("isso2", "ISSO", 0), ("audi", "Auditor", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("isso1", "A", "isso"), ("isso2", "B", "isso"), ("audi", "A", "auditor")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    A = [ex("INSERT INTO assets(name,type,vendor,org_id,owner_group) VALUES(?,?,?,?,?)", (f"fw-a{i}", "Firewall", "Juniper", O["A"], "Network")) for i in range(3)]
    B1 = ex("INSERT INTO assets(name,type,vendor,org_id) VALUES(?,?,?,?)", ("fw-b1", "Firewall", "Juniper", O["B"]))
    def F(aid, title, cve=None, ref="Plugin 77", sev="High", status="Open", src="nessus"):
        return ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,cve,ts,kind,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?)", (aid, src, ref, title, sev, status, cve, now(), "vuln", now()))
    FA = [F(a, "TLS flaw", "CVE-2025-0001") for a in A]; FB = F(B1, "TLS flaw", "CVE-2025-0001")
    for c_, u_ in ((plat, "padm"), (i1, "isso1"), (i2, "isso2"), (aud, "audi")): login(c_, u_)

    # mapping in the DB
    assert cs.sync_auto(FA + [FB]) >= 8 and cs.sync_auto(FA + [FB]) == 0
    assert {(r["standard"], r["control_id"]) for r in cs.controls_for(FA[0])} >= {("CVE", "CVE-2025-0001"), ("NIST 800-53", "SI-2")}
    assert set(cs.findings_for_control("CVE", "CVE-2025-0001")) == set(FA + [FB])
    assert cs.map_finding(FA[0], "NIST 800-53", "RA-5", who="padm") is True and cs.map_finding(FA[0], "NIST 800-53", "RA-5") is False
    try: cs.map_finding(FA[0], "", "x"); raise AssertionError("blank allowed")
    except ValueError: pass
    nf = F(A[0], "Unmapped thing", None, ref="V-999001", src="ckl"); assert ("STIG", "V-999001") in {(r["standard"], r["control_id"]) for r in cs.controls_for(nf)}
    ok("finding-to-control map: automatic rows once (repeat adds none), manual rows, lookups both ways; controls_for fills a new finding")

    # owner filter + page
    t = i1.get("/findings?status=Open").text
    assert "Owner" in t and "Network team" in t and "fw-b1" not in t and "Assign owner" in t
    t = i1.get("/findings?status=Open&owner=group:Network").text; assert t.count('name="ids"') == 4, t.count('name="ids"')
    assert i1.get("/findings?status=Open&owner=none").text.count('name="ids"') == 0
    g = i1.get("/findings?status=Open&group=1").text; assert 'name="gids"' in g and "One row per problem" in g
    m = re.findall(r'name="gids" value="([0-9,]+)"', g); tls = [x for x in m if str(FA[0]) in x.split(",")][0]
    assert sorted(map(int, tls.split(","))) == sorted(FA); ok("findings page: Owner column, owner filter (team / nobody), one-row-per-problem view scoped to the tenant")
    assert "Assign owner" not in aud.get("/findings?status=Open").text

    # bulk assign: CSRF, RBAC, tenancy
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "me", "ids": str(FA[0])}, token=False); assert r.status_code in (400, 403), r.status_code
    assert q("SELECT owner FROM findings WHERE id=?", (FA[0],), one=True)["owner"] is None; ok("bulk assign without a CSRF token is refused")
    r = post(aud, "/findings/bulk", {"action": "assign", "owner": "me", "ids": str(FA[0])}); assert r.status_code == 403; ok("Auditor cannot assign")
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "group:Server", "ids": [str(FA[0]), str(FB)]}); assert r.status_code == 404, r.status_code
    assert q("SELECT owner FROM findings WHERE id=?", (FA[0],), one=True)["owner"] is None and q("SELECT owner FROM findings WHERE id=?", (FB,), one=True)["owner"] is None
    ok("a selection that includes another tenant's finding changes nothing (404, no partial write)")
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "group:Nope", "gids": tls}); assert r.status_code == 303 and q("SELECT COUNT(*) n FROM findings WHERE owner IS NOT NULL", one=True)["n"] == 0
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "ghost-user", "gids": tls}); assert q("SELECT COUNT(*) n FROM findings WHERE owner IS NOT NULL", one=True)["n"] == 0; ok("unknown team or user is refused")
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "group:Server", "gids": tls}); assert r.status_code == 303
    assert {x["owner"] for x in q(f"SELECT owner FROM findings WHERE id IN ({','.join(map(str, FA))})")} == {"group:Server"}
    assert q("SELECT owner_by FROM findings WHERE id=?", (FA[1],), one=True)["owner_by"] == "isso1" and q("SELECT owner FROM findings WHERE id=?", (FB,), one=True)["owner"] is None
    assert q("SELECT 1 FROM audit WHERE action LIKE 'bulk 3 findings owner -> Server team%'", one=True) and q("SELECT COUNT(*) n FROM finding_events WHERE stage='Assigned' AND text LIKE 'owner set to Server team'", one=True)["n"] == 3
    ok("bulk assign on one problem row sets the owner on all 3 devices' findings, with audit and history lines")
    assert i1.get("/findings?status=Open&owner=group:Server").text.count('name="ids"') == 3 and i1.get("/findings?status=Open&owner=group:Network").text.count('name="ids"') == 1
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "me", "ids": str(FA[2])}); assert q("SELECT owner FROM findings WHERE id=?", (FA[2],), one=True)["owner"] == "isso1"
    assert i1.get("/findings?status=Open&owner=isso1").text.count('name="ids"') == 1
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "", "ids": str(FA[2])}); assert q("SELECT owner FROM findings WHERE id=?", (FA[2],), one=True)["owner"] is None
    ok("owner filter follows assignment; Me and clear work")
    r = post(i2, "/findings/bulk", {"status": "Fixed", "note": "", "ids": str(FA[0])}); assert r.status_code == 404 and q("SELECT status FROM findings WHERE id=?", (FA[0],), one=True)["status"] == "Open"
    ok("bulk status change also refuses another tenant's finding")
    ex_ = i1.get("/findings/export?fmt=csv&status=Open&owner=group:Server"); assert ex_.status_code == 200 and ex_.text.count("TLS flaw") == 2 and ",owner," in ex_.text.splitlines()[0] and "Server" in ex_.text
    ok("export honours the owner filter and carries an owner column (a cleared owner falls back to the device's team)")

    # exceptions from the existing tables
    ex("UPDATE findings SET status='Accepted Risk', isso_status='Risk Accepted', disposition='Risk Acceptance', milestone=?, isso_by='isso1', disp_just='Vendor fix pending' WHERE id=?", (FUTURE, FA[0]))
    ex("UPDATE findings SET status='Accepted Risk', isso_status='Risk Accepted', disposition='Risk Acceptance', milestone=?, isso_by='isso1', disp_just='Old acceptance' WHERE id=?", (PAST, FA[1]))
    e0 = cs.exceptions_for(A[0]); e1 = cs.exceptions_for(A[1])
    assert e0["CVE-2025-0001"][0]["active"] and e0["SI-2"][0]["active"] and not e1["CVE-2025-0001"][0]["active"]
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,decided_by,org_id) VALUES('asset',?,?,?,?,?,?,?)", (A[2], "control:V-777", "Approved by board", FUTURE, "approved", "isso1", O["A"]))
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,org_id) VALUES('asset',?,?,?,?,?,?)", (A[2], "control:V-778", "Still proposed", FUTURE, "proposed", O["A"]))
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,decided_by,org_id) VALUES('asset',?,?,?,?,?,?,?)", (A[2], "control:V-779", "Old", PAST, "approved", "isso1", O["A"]))
    e2 = cs.exceptions_for(A[2]); assert e2["V-777"][0]["active"] and not e2["V-778"][0]["active"] and not e2["V-779"][0]["active"]
    assert cs.control_status(["Fail"], cs.exceptions_matching(e2, "V-777")) == "exception" and cs.control_status(["Fail"], cs.exceptions_matching(e2, "V-779")) == "fail"
    ok("exceptions read from accepted risks (ISSO approved, review date = expiry) and approved device deviations; expired and proposed ones do not count")

    # Admin ruling: existing approved exceptions with no expiry date read Needs review, not Fail
    ex("UPDATE findings SET milestone=NULL WHERE id=?", (FA[1],))
    e1 = cs.exceptions_for(A[1]); u1 = e1["CVE-2025-0001"][0]
    assert not u1["active"] and u1["undated"] and u1["note"] == NOTE
    assert cs.control_status(["Fail"], cs.exceptions_matching(e1, "CVE-2025-0001")) == "review" and cs.status_note(cs.exceptions_matching(e1, "CVE-2025-0001")) == NOTE
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,decided_by,org_id) VALUES('asset',?,?,?,?,?,?,?)", (A[2], "control:V-790", "Legacy, no date", "", "approved", "isso1", O["A"]))
    e2 = cs.exceptions_for(A[2]); assert e2["V-790"][0]["undated"] and not e2["V-790"][0]["active"]
    assert cs.control_status(["Fail"], cs.exceptions_matching(e2, "V-790")) == "review"
    ok("existing undated accepted risks and approved deviations from the tables read Needs review with 'Exception needs a review date'")

    # new exceptions: forms default to one year, backend rejects blank / invalid expiry
    ONEYR = (dt.date.today() + dt.timedelta(days=365)).isoformat()
    fp = plat.get(f"/findings/{FB}").text
    m = re.search(r'<input type="date" name="milestone"[^>]*>', fp); assert m and f'value="{ONEYR}"' in m.group(0) and "required" in m.group(0), m and m.group(0)
    ok("finding disposition form: review date defaults to one year from today and is required")
    before = q("SELECT disposition, milestone FROM findings WHERE id=?", (FB,), one=True)
    for bad in ("", "   ", "not a date", "2027-13-01"):
        r = post(plat, f"/findings/{FB}/disposition", {"kind": "Risk Acceptance", "justification": "vendor appliance, no fix", "milestone": bad})
        assert r.status_code == 303 and "Not saved" in r.headers.get("location", "").replace("+", " ").replace("%20", " "), (bad, r.status_code, r.headers.get("location"))
    r = post(plat, f"/findings/{FB}/disposition", {"kind": "Risk Acceptance", "justification": "vendor appliance, no fix"})
    assert "Not saved" in r.headers.get("location", "").replace("+", " ").replace("%20", " ")
    assert q("SELECT disposition, milestone FROM findings WHERE id=?", (FB,), one=True) == before
    ok("new risk acceptance with a blank, missing or invalid review date is refused and nothing is saved")
    r = post(plat, f"/findings/{FB}/disposition", {"kind": "Risk Acceptance", "justification": "vendor appliance, no fix", "milestone": ONEYR})
    assert q("SELECT disposition, milestone FROM findings WHERE id=?", (FB,), one=True)["milestone"] == ONEYR
    ok("new risk acceptance with the default one-year review date is saved")
    dp = plat.get("/settings/profiles/deviations").text
    m = re.search(r'<input type="date" name="expires"[^>]*>', dp)
    if m:
        assert f'value="{ONEYR}"' in m.group(0) and "required" in m.group(0), m.group(0)
        ok("deviation form: expiry defaults to one year from today and is required")
    else:
        raise AssertionError("deviation form not shown to the platform admin")
    from app.p4 import profiles as PF
    KEY = sorted(PF.registry())[0]
    dev = {"scope": "platform|", "setting_key": KEY, "justification": "Legacy setting kept for now", "risk_note": "Reviewed yearly"}
    n0 = q("SELECT COUNT(*) n FROM profile_deviation", one=True)["n"]
    for bad in ("", "   ", "not a date", "2027-02-30"):
        r = post(plat, "/settings/profiles/deviations/new", dict(dev, expires=bad)); assert r.status_code == 400, (bad, r.status_code)
        assert "expiry" in r.text.lower(), r.text[:200]
    r = post(plat, "/settings/profiles/deviations/new", dev); assert r.status_code == 400 and "expiry" in r.text.lower()
    assert q("SELECT COUNT(*) n FROM profile_deviation", one=True)["n"] == n0
    ok("new deviation with a blank, missing or invalid expiry date is refused (400) and nothing is saved")
    r = post(plat, "/settings/profiles/deviations/new", dict(dev, expires=ONEYR)); assert r.status_code == 303, (r.status_code, r.text[:200])
    assert q("SELECT expires FROM profile_deviation ORDER BY id DESC LIMIT 1", one=True)["expires"] == ONEYR
    ok("new deviation with the default one-year expiry (exactly 365 days ahead) is accepted")

    # wiring: device checklist
    fwid = ex("INSERT INTO frameworks(key,name,version,kind,device_type,source,n) VALUES('stig:b74','B74 STIG','1','stig','Firewall','synthetic',4)")
    pks = {}
    for vid, st in (("V-777", "Open"), ("V-779", "Open"), ("V-780", "NotAFinding"), ("V-781", "Not_Applicable"), ("V-782", None)):
        pks[vid] = ex("INSERT INTO fw_controls(framework_id,ctrl_id,vuln_id,rule_id,title,severity,check_text) VALUES(?,?,?,?,?,?,?)", (fwid, "SRG-" + vid, vid, "SV-" + vid[2:] + "r1_rule", "Check " + vid, "medium", "Verify the setting for " + vid + "."))
        if st: ex("INSERT INTO checklist(asset_id,control_pk,status,who,ts) VALUES(?,?,?,?,?)", (A[2], pks[vid], st, "padm", now()))
    ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (A[2], fwid))
    t = i1.get(f"/devices/{A[2]}/checklist?fwk=stig").text
    st_ = re.search(r'id="stv-state">(.*?)</div>', t, re.S); assert st_, "no overall status row"
    s_ = re.sub(r"<[^>]+>", "", st_.group(1))
    for want in ("Exception: 1", "Fail: 1", "Needs review: 1", "Pass: 1", "N/A: 1"): assert want in s_, (want, s_)
    t = i1.get(f"/devices/{A[2]}/checklist?fwk=stig&pk={pks['V-777']}").text; card = re.search(r'id="stv-card">(.*?)</div>', t, re.S).group(1)
    assert "Exception" in card and "approved by isso1" in card and "Approved by board" in card and f"/devices/{A[2]}/checklist?pk={pks['V-777']}" in card
    t = i1.get(f"/devices/{A[2]}/checklist?fwk=stig&pk={pks['V-779']}").text; card = re.search(r'id="stv-card">(.*?)</div>', t, re.S).group(1)
    assert "Fail" in card and "Not met" in card and "Network team" in card
    assert i2.get(f"/devices/{A[2]}/checklist").status_code in (403, 404)
    ok("device checklist reads the one status rule (all 5 states) and shows the card's auditor answer; another tenant cannot open it")
    pks["V-790"] = ex("INSERT INTO fw_controls(framework_id,ctrl_id,vuln_id,rule_id,title,severity,check_text) VALUES(?,?,?,?,?,?,?)", (fwid, "SRG-V-790", "V-790", "SV-790r1_rule", "Check V-790", "medium", "Verify the setting for V-790."))
    ex("INSERT INTO checklist(asset_id,control_pk,status,who,ts) VALUES(?,?,?,?,?)", (A[2], pks["V-790"], "Open", "padm", now()))
    t = i1.get(f"/devices/{A[2]}/checklist?fwk=stig&pk={pks['V-790']}").text; card = re.search(r'id="stv-card">(.*?)</div>', t, re.S).group(1)
    assert "Needs review" in card and "Exception needs a review date" in card and 'id="stv-card-note"' in card and "Not met" not in card, card
    ok("device checklist: an open check with an approved deviation that has no expiry date shows Needs review and 'Exception needs a review date' on the card")

    # wiring: evidence views
    for rule, verdict in (("V-777", "fail"), ("r-pass", "pass"), ("r-att", "attest"), ("r-na", "na")):
        ex("INSERT INTO linux_evid_results(asset_id,job_id,rule,plan_id,bucket,verdict,ctrl_ids,title,severity,ts,domain) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           (A[2], 1, rule, "p-" + rule, "auto", verdict, json.dumps([]), "Rule " + rule, "medium", now(), "network"))
    rows = LE._rows(A[2], "network"); st_by = {r["rule"]: r["state"] for r in rows}
    assert st_by == {"V-777": "exception", "r-pass": "pass", "r-att": "review", "r-na": "na"}, st_by
    d = LE.device_summary(rows)[0]; assert (d["exception"], d["failed"], d["signoff"], d["passed"], d["na"], d["total"]) == (1, 0, 1, 1, 1, 4), d
    t = plat.get(f"/network-evidence?asset_id={A[2]}").text; assert "<th>Exception</th>" in t
    ok("evidence views read the one status rule: an approved exception on a failed check counts as Exception, not Failed")
    pure = LE.device_summary([dict(asset_id=1, asset="x", eff="fail"), dict(asset_id=1, asset="x", eff="error"), dict(asset_id=1, asset="x", eff="pass")])[0]
    assert (pure["failed"], pure["signoff"], pure["passed"], pure["exception"]) == (1, 1, 1, 0); ok("rows without a stored state still go through the rule (error is never Pass)")

    # wiring: device checks (legacy)
    cpk = ex("INSERT INTO controls(framework,control_id,title,device_type) VALUES(?,?,?,?)", ("B74 legacy", "V-777", "Legacy check", "Any"))
    cpk2 = ex("INSERT INTO controls(framework,control_id,title,device_type) VALUES(?,?,?,?)", ("B74 legacy", "AC-9", "Legacy two", "Any"))
    for aid, pk, st in ((A[2], cpk, "Fail"), (A[2], cpk2, "Fail"), (A[1], cpk2, "Pass")):
        ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?)", (aid, pk, st, now(), "padm"))
    t = plat.get("/compliance").text; assert "<th>Exception</th>" in t
    row = re.search(r'<tr><td><a href="/compliance/%d">fw-a2</a></td>.*?</tr>' % A[2], t, re.S).group(0); cells = re.findall(r"<td>(\d+)</td>", row)
    assert cells[:3] == ["1", "1", "0"], cells
    ok("device checks: counts come from the one status rule (1 fail, 1 exception)")
    RAN = True

def test_phase1_ran(): assert RAN
print("ALL B-74 PHASE 1 TESTS PASSED")
