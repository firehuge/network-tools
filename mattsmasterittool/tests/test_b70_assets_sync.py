"""B-70: CMDB sync folded into All assets. /assets shows a "Sync sources" button (global admins only) that links to the unchanged
/cmdb/sync page, and a "last synced" line from cmdb_sync_runs. /cmdb/sync keeps its handlers and permissions.
Run: python tests/test_b70_assets_sync.py (or pytest)."""
import os, sys, re, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw
from app import nav, nav_registry as R
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def login(cl, un):
    tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]

def test_assets_sync():
    assert "/cmdb/sync" not in [h for h, _l in nav.HUBS.get("all_assets", [])] and R.PAGE_BY_HREF["/cmdb/sync"].kind == "detail"
    ok("registry: no Asset sync tab in the Assets hub; /cmdb/sync is a child of All assets")
    with TestClient(app):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)", ("as_adm", hashpw(PW), "a", "a@x.invalid", "Admin"))
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)", ("as_net", hashpw(PW), "n", "n@x.invalid", "Network"))
        n = TestClient(app); login(n, "as_net")
        t = n.get("/assets").text
        assert 'id="sync-sources"' not in t and 'href="/cmdb/sync"' not in t; ok("non-admin: no Sync sources button")
        r = n.get("/cmdb/sync", follow_redirects=False); assert r.status_code == 403, r.status_code
        assert n.post("/cmdb/sync/run", data={"csrf_token": tok(n), "sources": "agent"}, follow_redirects=False).status_code == 403
        ok("non-admin: /cmdb/sync page and the run action still answer 403 (no redirect)")
        a = TestClient(app); login(a, "as_adm")
        t = a.get("/assets").text
        assert 'id="sync-sources"' in t and 'href="/cmdb/sync"' in t and 'id="last-synced"' in t and "never" in t[t.index('id="last-synced"'):][:120]
        ok("admin: Sync sources button links to /cmdb/sync; last synced says never before any run")
        assert a.get("/cmdb/sync", follow_redirects=False).status_code == 200; ok("admin: /cmdb/sync page unchanged (200, no redirect)")
        ex("INSERT INTO cmdb_sync_runs(started, finished, status, trigger, who) VALUES('2026-12-01T10:00:00','2026-12-01T10:05:00','done','manual','as_adm')")
        t = a.get("/assets").text; assert "2026-12-01 10:05" in t[t.index('id="last-synced"'):][:120]; ok("last synced shows the latest finished run")

if __name__ == "__main__":
    test_assets_sync(); print("ALL B70 ASSETS SYNC PASS")
