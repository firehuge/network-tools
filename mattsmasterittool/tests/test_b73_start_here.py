"""B-73: the Start here card on each role's Home. Wording from app/data/start_here.json; only steps the person can open and that
exist in this build; auto-ticked when MMIT sees the step done; manual tick; hide and show again. Own temp DB. RFC 5737 addresses."""
import os, re, sys, tempfile, pathlib, json
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4", "ITOPS_TRAPS"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tests"))
from sc_harness import users, PW, ok
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, q
from app import starthere as SH
cl0 = TestClient(app); cl0.__enter__()
O, _ = users([("sh_isso", "ISSO", 0, "A", "member"), ("sh_net", "Network", 0, "A", "member"), ("sh_ga", "Admin", 1, None, None),
              ("sh_bd", "BD", 0, "A", "member"), ("sh_cust", "Customer", 0, "A", "member")])
def client(un):
    c = TestClient(app); c.__enter__()
    m = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text)
    c.post("/login", data={"username": un, "password": PW, "csrf_token": m.group(1) if m else ""})
    return c
def token(c, page="/"):
    t = c.get(page).text
    m = re.search(r'name="csrf-token" content="([^"]+)"', t)
    return m.group(1) if m else ""
def card(t):
    m = re.search(r'<div class="card" id="start-here">(.*?)</ol>', t, re.S); return m.group(1) if m else ""

data = json.loads((ROOT / "app/data/start_here.json").read_text())["roles"]
assert len(data) == 18 and all(len(v) >= 5 for v in data.values()); ok("18 role lists loaded from app/data/start_here.json")
u = lambda un: dict(q("SELECT * FROM users WHERE username=?", (un,), one=True), group_list=None)
assert SH.role_for({"username": "x", "is_platform_admin": True}) == "Global admin"
assert SH.role_for(dict(u("sh_isso"), groups="ISSO")) == "ISSO" and SH.role_for(dict(u("sh_net"), groups="Network")) == "Network"
ok("role choice: global admin, then the person's role")

isso = client("sh_isso"); t = isso.get("/").text; c = card(t)
assert c and "Start here" in t and 'href="/compliance/hub"' in c and "Fix queue" in c, c[:500]
assert "/proposals" not in c and "/finance" not in c; ok("ISSO Home shows the ISSO Start here list with its links")
# every link in the card is one the person can open
for h in set(re.findall(r'href="(/[^"#?]*)', c)):
    r = isso.get(h, follow_redirects=False); assert r.status_code != 403, (h, r.status_code)
ok("no Start here link leads to a 403")

# templated / unbuilt pages are hidden (Proposal step with /proposals/{id}/shred)
built = SH._routes(app); assert all(all(h in built for t, h in s["parts"] if h) for s in SH.for_user(dict(u("sh_isso"), groups="ISSO"), app)["steps"])
assert "/proposals/{id}/shred" not in built and any("/proposals/{id}/shred" in s["hrefs"] for s in data["Proposal"])
pr = SH.for_user({"username": "sh_prop", "groups": "Proposal"}, app) or {"steps": []}
assert not any(h == "/proposals/{id}/shred" for s in pr["steps"] for t, h in s["parts"])
ok("only steps whose pages exist in this build are shown")

# auto tick: a real device makes "Add your first device" done for Network
net = client("sh_net"); c = card(net.get("/").text); assert c, "network card"
first = re.search(r'<li class="([^"]*)" data-step="Network:1"', c); assert first and "done" not in first.group(1)
ex("INSERT INTO assets(name, ip, status, org_id) VALUES('sh-fw','192.0.2.44','up',?)", (O["A"],))
c = card(net.get("/").text); assert re.search(r'<li class="done" data-step="Network:1"', c), c[:800]; ok("adding a device ticks that step automatically")

# manual tick, then untick, with CSRF
tk = token(net)
r = net.post("/home/start-here/tick", data={"key": "Network:3", "done": "1"}, headers={"X-CSRF-Token": tk}, follow_redirects=False); assert r.status_code == 303, r.status_code
assert re.search(r'<li class="done" data-step="Network:3"', card(net.get("/").text)); ok("a step can be ticked by hand")
r = net.post("/home/start-here/tick", data={"key": "ISSO:1", "done": "1"}, headers={"X-CSRF-Token": tk}, follow_redirects=False)
assert "ISSO:1" not in json.loads(q("SELECT v FROM settings WHERE k='start_here:sh_net'", one=True)["v"])["done"]; ok("a person cannot tick another role's steps")
r = net.post("/home/start-here/tick", data={"key": "Network:3", "done": "1"}, follow_redirects=False); assert r.status_code in (400, 403), r.status_code; ok("tick without the CSRF token is refused")

# hide and show again
net.post("/home/start-here/hide", headers={"X-CSRF-Token": tk}); t = net.get("/").text
assert 'id="start-here"' not in t and 'id="start-here-show"' in t; ok("Hide this list hides the card and leaves a Show button")
net.post("/home/start-here/show", headers={"X-CSRF-Token": tk}); assert 'id="start-here"' in net.get("/").text; ok("the list can be brought back")

# business-only and customer Homes get their lists too
bd = client("sh_bd"); c = card(bd.get("/").text); assert c and "/proposals/capture" in c and "/assets" not in c; ok("BD Home shows the BD list, no IT links")
cu = client("sh_cust"); t = cu.get("/", follow_redirects=True).text
if 'id="start-here"' in t:
    assert "/assets" not in card(t) and "/admin" not in card(t); ok("customer Home shows the customer list only")
else:
    ok("customer Home goes to the portal (no staff list)")
ga = client("sh_ga"); t = ga.get("/").text; assert 'id="start-here"' in t and "Set-up guide" in card(t) and "Finish setting up MMIT" not in t
ok("global admin sees Start here (with the Set-up guide) instead of a second set-up card")
print("ALL START HERE PASS")
