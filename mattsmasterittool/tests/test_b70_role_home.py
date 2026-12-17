"""B-70 items 1, 2 and 5: business roles map to a workspace, business-only users get a business Home (no IT tiles), Opportunities
naming, one contract vehicle register. Run: python tests/test_b70_role_home.py (or pytest)."""
import os, sys, re, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw
from app import nav
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def login(cl, un):
    tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

def test_role_home():
    for r in ("BD", "Proposal", "Pricing", "Contracts", "Executive", "FSO", "TimeApprover"):
        assert nav.default_workspace({"username": "x", "group_list": [r]}) == "pm", r
    ok("item 1: every business role maps to the Business workspace")
    with TestClient(app):
        for un, g in (("rh_ctr", "Contracts"), ("rh_ta", "TimeApprover"), ("rh_bd", "BD"), ("rh_exe", "Executive"), ("rh_net", "Network")):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)", (un, hashpw(PW), un, un + "@x.invalid", g))
        from app import rolehome
        for un, g, first in (("rh_ctr", "Contracts", "/contracts"), ("rh_ta", "TimeApprover", "/time/approve"), ("rh_bd", "BD", "/proposals/capture")):
            c = TestClient(app); login(c, un); t = c.get("/").text
            assert 'id="role-tiles"' in t and 'id="health-strip"' not in t and "Out of compliance" not in t, un
            u = {"username": un, "group_list": [g]}
            tiles = rolehome.tiles_for(u)
            assert tiles and tiles[0][0] == first and len(tiles) <= 4, (un, tiles)
            assert all(nav.can_open(u, h) for h, _l, _w in tiles)
            assert all(c.get(h).status_code == 200 for h, _l, _w in tiles), un   # each tile opens, so the main page is 2 clicks from Home at most
        ok("item 2: business-only Home shows role tiles (each one opens), no IT tiles or health strip")
        c = TestClient(app); login(c, "rh_net"); t = c.get("/").text
        assert 'id="health-strip"' in t and 'id="role-tiles"' not in t; ok("IT staff keep the IT dashboard")
        c = TestClient(app); login(c, "rh_bd"); t = c.get("/proposals/capture").text
        assert "<h1" in t and "Opportunities" in t and "Capture pipeline" not in t; ok("item 5: /proposals/capture is titled Opportunities")
        c = TestClient(app); login(c, "rh_exe")
        r = c.get("/contracts/vehicles", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/proposals/vehicles"; ok("item 5: one vehicle register (Contracts > vehicles redirects users who can open it)")
        c = TestClient(app); login(c, "rh_ctr"); t = c.get("/contracts/vehicles").text
        assert "E-01" not in t and "Opportunities" in t; ok("item 4 (contracts): no internal id on the vehicles view")

if __name__ == "__main__":
    test_role_home(); print("ALL B70 ROLE HOME PASS")
