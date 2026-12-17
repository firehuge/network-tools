"""B-64 Windows evidence page (/windows-evidence): plain-language labels, one shared "Config evidence" tab bar (no new menu item), the same e-sign flow as /linux-evidence. Script style, temp DB, fixtures only."""
import os, sys, tempfile, re
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "wincfg"))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.compliance import wincfg as W, linux_evidence as le
from app.compliance.wincfg import store
from app import nav
import wintree as T
def ok(m): print("PASS", m)
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text).group(1)
def post(cl, url, data=None): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), follow_redirects=False)

with TestClient(app) as pa, TestClient(app) as i1, TestClient(app) as fin:
    for un, g, p_ in (("padm", "Admin", 1), ("isso1", "ISSO", 0), ("fin1", "Finance", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, p_))
    O = ex("INSERT INTO orgs(name,ts) VALUES(?,?)", ("Org A", now()))
    for un, rl in (("isso1", "isso"), ("fin1", "finance")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O, rl))
    A1 = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("win-host-a", "Server", "Microsoft", O, "192.0.2.31"))
    for c_, un in ((pa, "padm"), (i1, "isso1"), (fin, "fin1")): login(c_, un)
    h = T.baseline("win2022"); T.violate(h, "pol-minimumpasswordlength"); T.violate(h, "chk-gpo-managed") if False else None
    recs = W.audit(T.bundle(h), ("stig",), T.PARAMS, platform="win2022", asset=A1, only={"pol-minimumpasswordlength", "pol-passwordcomplexity", "rev-active-directory-adminsdholder-object-must-be-configured-with-proper-a", "chk-ntp-source"})
    ids = store.store_records(A1, recs); assert len(ids) == len(recs) >= 3
    pg = i1.get(f"/windows-evidence?asset_id={A1}"); assert pg.status_code == 200
    t = pg.text
    assert "Windows evidence" in t and "Needs your sign-off" in t and "win-host-a" in t and "Passed" in t or "Failed" in t; ok("the page renders for an ISSO with plain-language labels")
    assert 'class="hubtabs' in t and 'href="/compliance/devices"' in t and 'aria-current="page">Devices<' in t; ok("Compliance phase 2: the Windows evidence page opens under Compliance > Devices")
    dv = i1.get("/compliance/devices").text; assert all(f'href="{h}"' in dv for h in ("/linux-evidence", "/network-evidence", "/windows-evidence")); ok("Compliance > Devices links the three evidence pages")
    assert "Compliance &middot; Config evidence" in t; ok("one Config evidence heading")
    bad = [w for w in ("B64W-stig", "rule:b64-windows-1", "Needs review", "Compliant", "Proposed") if w in t]; assert not bad, [(w, t[max(0, t.find(w) - 80): t.find(w) + 60]) for w in bad]; ok("no plan codes, rule ids or Linux wording on the Windows page")
    assert "Suggested: Failed" in t and "no AI" in t; ok("the suggested answer is in plain words")
    for url in ("/linux-evidence", "/network-evidence"):
        r_ = i1.get(url); assert r_.status_code == 200 and 'aria-current="page">Devices<' in r_.text; ok(f"{url} opens under the same Compliance > Devices tab")
    assert fin.get("/windows-evidence").status_code == 403 and 'href="/windows-evidence"' not in fin.get("/").text; ok("a user without a compliance role is refused and sees no link")
    m = nav.menu_for({"username": "padm", "is_platform_admin": True, "group_list": ["Admin"]}, "/windows-evidence")
    ev = [(h_, l_) for s in m["sections"] for h_, l_ in s["links"] if h_ in ("/windows-evidence", "/linux-evidence", "/network-evidence")]; assert all(l_ == "Config evidence" for _h, l_ in ev) and len(ev) <= 1, ev; ok("no new top-level or section menu entry (evidence pages are Config evidence hub tabs)")
    fail = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule='pol-minimumpasswordlength'", (A1,), one=True)
    bad = post(i1, f"/linux-evidence/{fail['id']}/signoff", {"decision": "fail", "note": "confirmed", "password": "wrong"}); assert bad.status_code == 403; ok("sign-off refuses a wrong password")
    g = post(i1, f"/linux-evidence/{fail['id']}/signoff", {"decision": "fail", "note": "Checked the cited line", "password": PW}); assert g.status_code == 303 and g.headers["location"].startswith(f"/windows-evidence?asset_id={A1}") and "Signed" in g.headers["location"], g.headers.get("location"); ok("a person signs it off and lands back on /windows-evidence")
    r2 = q("SELECT * FROM linux_evid_results WHERE id=?", (fail["id"],), one=True); assert r2["signoff_by"] == "isso1" and le.effective(r2) == "fail"
    t2 = i1.get(f"/windows-evidence?asset_id={A1}").text; assert "Failed" in t2 and "isso1" in t2; ok("the signed result reads Failed")
    assert "win-host-a" not in i1.get(f"/linux-evidence?asset_id={A1}").text; ok("Windows rows never appear on the Linux page")
print("ALL WINDOWS EVIDENCE PAGE PASS")
