"""0.35.0-beta.1 security polish: /agents/{id}/rotate and /agents/{id}/revoke are browser actions and must require CSRF.
The blanket "/agents/" CSRF exemption is gone; machine routes (/api/agent/*) stay exempt and keep working with the agent key."""
import os, sys, tempfile, re, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app import agents as ag, security
def ok(m): print("PASS", m)

assert not any(p.startswith("/agents") for p in security.CSRF_EXEMPT_PREFIXES), security.CSRF_EXEMPT_PREFIXES
assert not any(p.startswith("/agents") for p in security.CSRF_EXEMPT_EXACT)
assert "/api/" not in security.CSRF_EXEMPT_PREFIXES and "/api/agent/ingest" in security.CSRF_EXEMPT_EXACT
ok("no /agents/ CSRF exemption; /api/ machine routes still exempt")

with TestClient(app, raise_server_exceptions=True) as c:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('padm',?,'A','a@x.invalid','Admin',1)", (hashpw("Pw-12345678!x"),))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('ro1',?,'R','r@x.invalid','',0)", (hashpw("Pw-12345678!x"),))
    _eid, etok = ag.new_enrollment("t", "ubuntu", "padm", 1, 5)
    r = c.post("/api/agent/enroll", json={"token": etok, "hostname": "csrf-host", "platform": "ubuntu", "version": "2.4.0", "ip": ""}).json()
    key = r["agent_key"]
    g = q("SELECT * FROM agents WHERE asset_id=? AND revoked=0", (r["asset_id"],), one=True); gid = g["id"]
    assert c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.4.0", "cpu": 1}, headers={"X-Agent-Token": key}).status_code == 200
    ok("agent enroll + ingest (machine API, no CSRF) still work")

    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]

    with TestClient(app) as a:
        login(a, "padm")
        assert "Sign out" in a.get("/monitoring/agents").text
        for act in ("rotate", "revoke"):
            r1 = a.post(f"/agents/{gid}/{act}", follow_redirects=False)
            assert r1.status_code == 403, (act, r1.status_code)
            r2 = a.post(f"/agents/{gid}/{act}", data={"csrf_token": "forged-" + "x" * 30}, follow_redirects=False)
            assert r2.status_code == 403, (act, "forged", r2.status_code)
        g2 = q("SELECT rotate_pending, revoked FROM agents WHERE id=?", (gid,), one=True)
        assert not g2["rotate_pending"] and not g2["revoked"], dict(g2)
        ok("POST /agents/{id}/rotate and /agents/{id}/revoke without (or with a forged) CSRF token -> 403, agent unchanged")

        t = tok(a); assert t
        assert a.post(f"/agents/{gid}/rotate", data={"csrf_token": t}).status_code == 200
        assert q("SELECT rotate_pending FROM agents WHERE id=?", (gid,), one=True)["rotate_pending"] == 1
        assert a.post(f"/agents/{gid}/revoke", headers={"X-CSRF-Token": t}).status_code == 200
        assert q("SELECT revoked FROM agents WHERE id=?", (gid,), one=True)["revoked"] == 1
        assert c.post("/api/agent/ingest", json={"cpu": 1}, headers={"X-Agent-Token": key}).status_code == 401
        ok("with a valid CSRF token (form field or X-CSRF-Token header) rotate and revoke work; revoked key is refused")

    with TestClient(app) as ro:
        login(ro, "ro1")
        eid2, _t2 = ag.new_enrollment("t2", "ubuntu", "padm", 1, 5)
        r3 = ro.post(f"/enrollments/{eid2}/revoke", data={"csrf_token": tok(ro)}, follow_redirects=False)
        assert r3.status_code in (302, 303, 403), r3.status_code
        assert not q("SELECT revoked FROM agent_enrollments WHERE id=?", (eid2,), one=True)["revoked"]
        ok("a user without Server / Network / ISSO / Admin cannot revoke enrollment tokens")
print("ALL PASS")
