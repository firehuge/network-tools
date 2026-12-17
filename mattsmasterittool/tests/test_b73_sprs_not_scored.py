"""B-73 round 2 (Admin B): the SPRS page says "Not scored yet, start the assessment" until an
assessment has started, instead of showing -203."""
import os, sys, tempfile, re, pathlib
D = tempfile.mkdtemp(prefix="mmit-b73sp-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
def ok(m): print("PASS", m)
PW = "B73-Pass-77!"

def login(name):
    cl = TestClient(app); tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
    r = cl.post("/login", data={"username": name, "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=True)
    assert "Sign out" in r.text, name
    return cl

with TestClient(app):
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('b73_adm',?,'a','a@example.invalid','Admin',1)", (hashpw(PW),))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('b73_aud',?,'b','b@example.invalid','Auditor',0)", (hashpw(PW),))
    adm = login("b73_adm")
    t = adm.get("/sprs").text
    assert "Not scored yet, <a href=\"#sf-reqs\">start the assessment</a>" in t, "editor message"
    assert 'id="sprs-live-wrap" hidden' in t and "calc();{% else" not in t
    ok("before any assessment, an editor sees \"Not scored yet, start the assessment\" with a link, and the live score is hidden")
    aud = login("b73_aud")
    r = aud.get("/sprs")
    if r.status_code == 200:
        assert "Not scored yet, start the assessment" in r.text and 'id="sf"' not in r.text
        ok("a read-only viewer also sees \"Not scored yet\" instead of a score")
    else:
        ok("read-only viewer cannot open /sprs (%d), unchanged" % r.status_code)

    m = re.search(r'name="csrf-token" content="([^"]+)"', adm.get("/sprs").text)
    data = {"name": "First", "has_ssp": "1", **({"csrf_token": m.group(1)} if m else {})}
    r = adm.post("/sprs", data=data, follow_redirects=False)
    assert r.status_code in (302, 303), r.status_code
    aid = q("SELECT MAX(id) i FROM sprs_assess", one=True)["i"]
    t = adm.get("/sprs").text
    assert "Not scored yet" not in t and "sprs-live-wrap" not in t and "calc();" in t
    ok("once an assessment is saved, the page shows the live score as before")
    t = adm.get("/sprs?base=%d" % aid).text
    assert "Not scored yet" not in t
    t = adm.get("/sprs").text
    assert t.count('<abbr class="tip"') == 1 and '<abbr class="tip" title="Controlled unclassified information' in t and '>CUI</abbr>' in t
    ok("the first use of CUI on the SPRS page has a glossary hover, and later uses do not")
print("ALL OK")
