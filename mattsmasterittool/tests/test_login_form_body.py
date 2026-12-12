"""Login form fields must reach Form() after CSRF middleware (browser path: no X-CSRF-Token header).

Reproduces the TEST 422 {detail: missing username/password} caused by BaseHTTPMiddleware
consuming the body in request.form() before the route. Talks to the full middleware stack
via TestClient, stripping any sitecustomize-injected CSRF header.
"""
import os, sys, re, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
tmpdir = tempfile.mkdtemp(prefix="mmit-loginform-")
os.environ["ITOPS_DB"] = os.path.join(tmpdir, "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"

from fastapi.testclient import TestClient
from app.main import app
from app.db import init, ex, hashpw
init()
ex("INSERT INTO users(username,pw_hash,name,email,groups,active) VALUES(?,?,?,?,?,1)",
   ("loginform_admin", hashpw("AdminPass1234!"), "A", "a@e", "Admin"))

def ok(m):
    print("PASS", m)

def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]*)"', html)
    assert m, html[:500]
    return m.group(1)

def post_browser(client: TestClient, path: str, fields: dict, *, multipart: bool = False):
    """POST like a browser form: csrf in the body only, never X-CSRF-Token."""
    if multipart:
        files = {k: (None, str(v)) for k, v in fields.items()}
        req = client.build_request("POST", path, files=files)
    else:
        req = client.build_request("POST", path, data=fields)
    req.headers.pop("x-csrf-token", None)
    req.headers.pop("X-CSRF-Token", None)
    return client.send(req, follow_redirects=False)

c = TestClient(app, follow_redirects=False)
r = c.get("/login")
assert r.status_code == 200 and "text/html" in r.headers.get("content-type", ""), r.status_code
tok = csrf_from(r.text)
ok("GET /login 200 HTML with csrf_token")

# urlencoded, bogus user — fields must arrive (401 invalid credentials, never 422 JSON)
r = post_browser(c, "/login", {
    "csrf_token": tok,
    "username": "loginfix_nosuch_user",
    "password": "not-a-real-password",
})
assert r.status_code == 401, (r.status_code, r.headers.get("content-type"), r.text[:400])
assert "text/html" in r.headers.get("content-type", "")
assert "Wrong username or password" in r.text
assert "Field required" not in r.text
assert "Unprocessable" not in r.text
ok("urlencoded login without X-CSRF-Token: fields arrive, 401 HTML")

# multipart, same path
tok = csrf_from(c.get("/login").text)
r = post_browser(c, "/login", {
    "csrf_token": tok,
    "username": "loginfix_nosuch_user",
    "password": "not-a-real-password",
}, multipart=True)
assert r.status_code == 401, (r.status_code, r.headers.get("content-type"), r.text[:400])
assert "text/html" in r.headers.get("content-type", "")
assert "Wrong username or password" in r.text
assert "Field required" not in r.text
ok("multipart login without X-CSRF-Token: fields arrive, 401 HTML")

# valid credentials, urlencoded, no header — session login works
tok = csrf_from(c.get("/login").text)
r = post_browser(c, "/login", {
    "csrf_token": tok,
    "username": "loginform_admin",
    "password": "AdminPass1234!",
})
assert r.status_code in (302, 303), (r.status_code, r.text[:300])
assert r.headers.get("location") in ("/", "/catalog") or (r.headers.get("location") or "").startswith("/")
ok("urlencoded valid login without X-CSRF-Token redirects")

# missing fields: friendly HTML, not raw FastAPI 422 JSON
c2 = TestClient(app, follow_redirects=False)
tok = csrf_from(c2.get("/login").text)
r = post_browser(c2, "/login", {"csrf_token": tok})
assert r.status_code in (400, 422), r.status_code
ctype = r.headers.get("content-type", "")
assert "application/json" not in ctype, ctype
assert "text/html" in ctype
assert "Sign in" in r.text or "Please check the form" in r.text
assert "Field required" not in r.text
ok("missing login fields render HTML, not JSON 422")

print("ALL LOGIN FORM BODY PASS")
