"""Regression: GET /sysadmin/ad shows an unreachable LDAPS directory as an error instead of HTTP 500."""
import os, sys, tempfile, pathlib, re
D = tempfile.mkdtemp(prefix="mmit-ad-unreach-")
os.environ["ITOPS_DB"] = os.path.join(D, "t.db"); os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
import app.main as M
from app.db import ex, hashpw
from app.p4 import admgmt as A

PW = "AdAdmin!2026#Strong"
M.init(); A.migrate()
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("ad_admin", hashpw(PW), "ad admin", "ad@example.test", "Admin", 1))
ex("INSERT INTO ad_dirs(org_id, name, url, bind_dn, ous, created, by_user) VALUES(NULL, 'Unreachable LDAPS', 'ldaps://192.0.2.10:636', 'cn=svc,dc=example,dc=test', 'ou=staff,dc=example,dc=test', '2026-01-01', 'ad_admin')")

def boom(d, write=False):
    raise OSError("connection refused")
A.CONNECT = boom
with TestClient(M.app, raise_server_exceptions=False) as c:
    tok = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', c.get("/login").text)
    r = c.post("/login", data={"username": "ad_admin", "password": PW, **({"csrf_token": tok.group(1)} if tok else {})}, follow_redirects=False)
    assert r.status_code == 303, r.status_code
    r = c.get("/sysadmin/ad")
    assert r.status_code == 200, r.status_code
    assert "Directory unreachable" in r.text and "OSError" in r.text, r.text[:500]
print("PASS GET /sysadmin/ad returns 200 with a 'Directory unreachable' message when the LDAPS host cannot be reached")

def tlsfail(d, write=False):
    raise ConnectionError("timed out")
A.CONNECT = tlsfail
with TestClient(M.app, raise_server_exceptions=False) as c:
    tok = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', c.get("/login").text)
    c.post("/login", data={"username": "ad_admin", "password": PW, **({"csrf_token": tok.group(1)} if tok else {})}, follow_redirects=False)
    r = c.get("/sysadmin/ad")
    assert r.status_code == 200 and "ConnectionError" in r.text, r.status_code
print("PASS connection timeouts are shown as unreachable too")
A.CONNECT = None
print("ALL AD UNREACHABLE CHECKS PASSED")
