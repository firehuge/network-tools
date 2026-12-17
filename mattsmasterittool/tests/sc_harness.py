"""Shared setup for the supply-chain tests (E-08/E-09/E-11): own temp DB, logged-in test clients per user, CSRF helper. Script style; RFC 5737 addresses only."""
import os, re, sys, tempfile
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
PW = "Pw-12345678!x"
def ok(m): print("PASS", m)

def login(cl, un):
    m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get("/login").text); cl.post("/login", data={"username": un, "password": PW, "csrf_token": m.group(1)})

def tok(cl, page="/cmmc"):
    t = cl.get(page).text
    if "csrf-token" not in t:
        for p in ("/banner", "/banner/after"):
            m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(p + "?next=" + page).text)
            if m: cl.post(p + "/ack", data={"agree": "1", "next": page, "csrf_token": m.group(1)})
        t = cl.get(page).text
    return re.search(r'name="csrf-token" content="([^"]+)"', t).group(1)

def users(spec, orgs=("A", "B")):
    """spec: [(username, groups, platform_admin, org or None, org role)] -> ({org: id}, {username: TestClient already signed in})."""
    from fastapi.testclient import TestClient
    from app.main import app
    from app.db import ex, hashpw, now
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in orgs}
    cls = {}
    for un, g, pa, o, role in spec:
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
        if o: ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    return O, cls
