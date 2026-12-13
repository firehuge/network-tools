"""Browser-session /api/* mutations require CSRF; machine endpoints stay exempt.

Walks every mutating route so a new session route can't silently land under an exemption, and a
machine route that starts reading the session user fails here."""
import os, sys, tempfile, re, json, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER"): os.environ[k] = "0"
os.environ["ITOPS_P4"] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app, user
from app.db import ex, hashpw
from app import security
def ok(m): print("PASS", m)

assert "/api/" not in security.CSRF_EXEMPT_PREFIXES and not any(p.startswith("/status") for p in security.CSRF_EXEMPT_PREFIXES)
def walk(routes, prefix=""):
    for r in routes:
        sub = getattr(r, "original_router", None)
        if sub is not None:
            yield from walk(sub.routes, prefix + (getattr(r, "prefix", "") or ""))
        else:
            yield prefix + getattr(r, "path", ""), r
exempt, protected_api = [], []
for p, r in walk(app.routes):
    if not ((getattr(r, "methods", None) or set()) - {"GET", "HEAD", "OPTIONS"}): continue
    is_ex = p in security.CSRF_EXEMPT_EXACT or any(p.startswith(x) for x in security.CSRF_EXEMPT_PREFIXES)
    if is_ex:
        deps = [d.call for d in r.dependant.dependencies]
        assert user not in deps, f"{p} is CSRF-exempt but authenticates with the browser session"
        exempt.append(p)
    elif p.startswith("/api/"):
        protected_api.append(p)
assert {"/api/agent/ingest", "/api/agent/enroll", "/api/agent/job-result", "/api/backups/report", "/api/fim/report",
        "/api/oncall/trigger", "/api/snmp/ingest", "/api/topology/neighbors", "/oauth/token"} <= set(exempt), exempt
for must in ("/api/ui/pins", "/api/ui/workspace", "/api/activity/seen", "/api/monitoring/thresholds", "/api/monitoring/maintenance", "/api/audit/verify"):
    assert must in protected_api, (must, protected_api)
ok(f"{len(exempt)} exempt mutating routes, none use the session user; {len(protected_api)} session /api/* mutations protected")

with TestClient(app) as c:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('padm',?,'A','a@x.invalid','Admin',1)", (hashpw("Pw-12345678!x"),))
    t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    c.post("/login", data={"username": "padm", "password": "Pw-12345678!x", "csrf_token": m.group(1)})
    tok = (re.search(r'name="csrf-token" content="([^"]+)"', c.get("/about").text) or [None, ""])[1]; assert tok
    body = {"href": "/assets", "pinned": True}
    r = c.post("/api/ui/pins", json=body, headers={"Accept": "application/json"})
    assert r.status_code == 403 and "CSRF" in r.text, (r.status_code, r.text[:200])
    assert c.post("/api/ui/pins", json=body, headers={"X-CSRF-Token": "forged-" + "x" * 30}).status_code == 403
    assert c.post("/api/monitoring/thresholds", json={}).status_code == 403
    assert c.post("/statuspage/settings", data={"title": "x"}).status_code == 403
    ok("cookie-session POST /api/ui/pins, /api/monitoring/thresholds, /statuspage/settings without (or forged) token -> 403")
    r = c.post("/api/ui/pins", json=body, headers={"X-CSRF-Token": tok})
    assert r.status_code == 200 and "/assets" in json.dumps(r.json()), r.text[:200]
    ok("cookie-session POST /api/ui/pins with X-CSRF-Token -> 200")
with TestClient(app) as m:
    r = m.post("/api/agent/ingest", json={"cpu": 1}, headers={"X-Agent-Token": "nope"})
    assert r.status_code == 401, r.status_code
    r = m.post("/api/monitoring/thresholds", json={}, headers={"Authorization": "Bearer not-a-real-token"}, follow_redirects=False)
    assert "CSRF" not in r.text, r.text[:200]
    r = m.get("/api/v1/assets", headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401 and "CSRF" not in r.text
    ok("agent-key and bearer calls without CSRF reach their own auth (no CSRF 403)")
print("ALL PASS")
