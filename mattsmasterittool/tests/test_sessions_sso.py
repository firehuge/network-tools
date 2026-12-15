"""B-27 on the federated sign-in paths: OIDC (Okta and other OpenID providers), SAML and CAC all end in sso.start_session -> main.bind_session,
so each must land in the user_sessions registry, count toward the concurrent-session limit, and pass through the idle lock. The identity provider is stubbed
(discovery, token exchange, ID-token check, SAML verification); everything after that is the real route. Script style, own temp DB, synthetic data only."""
import os, sys, tempfile, re, time
from unittest import mock
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app import authguard as ag
from app.p4 import sso, sessions as ss
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def setset(k, v):
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v)); ag.flush_cache(); ss._C["t"] = 0.0
def uid_of(un): return q("SELECT id FROM users WHERE username=?", (un,), one=True)["id"]
def rows(un): return ss.active_rows(uid_of(un))

ISS = "https://okta.example.invalid/oauth2/default"
sso.discovery = lambda: {"issuer": ISS, "authorization_endpoint": ISS + "/authorize", "token_endpoint": ISS + "/token", "jwks_uri": ISS + "/keys"}
class R:
    status_code = 200
    def json(self): return {"id_token": "stub"}
sso.httpx.post = lambda *a, **k: R()
class K: key = "k"
sso.jwt.PyJWKClient = lambda *a, **k: type("P", (), {"get_signing_key_from_jwt": lambda self, t: K()})()
CLAIMS = {}
def decode(tok, key, **kw): return dict(CLAIMS)
sso.jwt.decode = decode
sso.saml_verify = lambda b64, expect_id, acs, sp: ("samluser", {"groups": []})

def oidc_login(cl, un):
    r = cl.get("/sso/oidc/login", follow_redirects=False); assert r.status_code == 303, r.status_code
    st = re.search(r"[?&]state=([^&]+)", r.headers["location"]).group(1)
    nonce = None
    CLAIMS.clear(); CLAIMS.update(iss=ISS, sub="sub-" + un, preferred_username=un, nonce=re.search(r"[?&]nonce=([^&]+)", r.headers["location"]).group(1), name=un, email=un + "@example.invalid")
    return cl.get("/sso/oidc/callback", params={"code": "c", "state": st}, follow_redirects=False)

def saml_login(cl, un):
    r = cl.get("/sso/saml/login", follow_redirects=False); assert r.status_code in (200, 302, 303), r.status_code
    sso.saml_verify = lambda b64, expect_id, acs, sp: (un, {"groups": []})
    return cl.post("/sso/saml/acs", data={"SAMLResponse": "eA=="}, headers={"Origin": "http://testserver", "X-CSRF-Token": cl.cookies.get("csrf_token") or ""}, follow_redirects=False)   # the test client is not the browser harness; a real IdP POST is cross-site

def cac_login(cl, un):
    key = sso.cac_key()
    return cl.get("/sso/cac", headers={"x-mmit-proxy-key": key, "x-ssl-client-verify": "SUCCESS", "x-ssl-client-s-dn": "CN=DOE.JOHN.1234567890"}, follow_redirects=False)

def ack(cl, path):
    for p in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(p + "?next=" + path).text)
        if m: cl.post(p + "/ack", data={"agree": "1", "next": path, "csrf_token": m.group(1)})

def get(cl, path):
    r = cl.get(path, follow_redirects=False)
    if r.status_code == 303 and "/banner" in r.headers.get("location", ""): ack(cl, path); r = cl.get(path, follow_redirects=False)
    return r

with TestClient(app) as boot:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)", ("padm", hashpw(PW), "padm", "p@x.invalid", "Admin"))
    for k, v in (("sso_oidc_enabled", "on"), ("sso_oidc_client_id", "cid"), ("sso_saml_enabled", "on"), ("sso_cac_enabled", "on"), ("sso_auto_create", "on"), ("idp_default_access", "portal")): setset(k, v)
    for un, src in (("oktauser", "oidc"), ("samluser", "saml")): ex("INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", "Server", src))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,source,cac_id) VALUES(?,?,?,?,?,?,?)", ("cacuser", hashpw(PW), "cac", "c@x.invalid", "Server", "cac", "1234567890"))

    for name, fn, un in (("OIDC (Okta)", oidc_login, "oktauser"), ("SAML", saml_login, "samluser"), ("CAC", cac_login, "cacuser")):
        with TestClient(app) as cl:
            r = fn(cl, un); assert r.status_code == 303, (name, r.status_code, r.text[:200])
            got = rows(un); assert len(got) == 1, (name, got)
            assert q("SELECT last_login FROM users WHERE username=?", (un,), one=True)["last_login"], name
            assert get(cl, "/me/sessions").status_code == 200, name
            ok(f"{name}: sign-in is registered in user_sessions through bind_session")

            # idle lock applies to this session and is not a logout
            setset("session_lock_minutes", "1")
            real = time.time; skew = [0]
            with mock.patch("time.time", lambda: real() + skew[0]):
                skew[0] = 120; r = get(cl, "/me/sessions")
                assert r.status_code == 303 and r.headers["location"].startswith("/lock?next="), (name, r.status_code, r.headers.get("location"))
                assert rows(un) and rows(un)[0]["state"] == "locked", name
                lp = cl.get("/lock", follow_redirects=False); assert lp.status_code == 200 and "Sign out instead" in lp.text, name
            setset("session_lock_minutes", "0")
            ok(f"{name}: an idle session is locked (asks to sign in again, session kept), so the idle lock covers this path")

    # concurrent-session limit counts federated sessions: a second OIDC sign-in of the same account ends the first
    setset("session_concurrent_max", "1")
    a, b = TestClient(app), TestClient(app)
    assert oidc_login(a, "oktauser").status_code == 303 and oidc_login(b, "oktauser").status_code == 303
    assert len(rows("oktauser")) == 1 and get(b, "/me/sessions").status_code == 200
    r = get(a, "/me/sessions"); assert r.status_code == 303 and "login" in r.headers["location"], (r.status_code, r.headers.get("location"))
    ok("concurrent-session limit applies to federated sessions (oldest ended)")
print("ALL PASS")

# ---- B-20 grace: the old-signer window stays 8 h even though the cookie lifetime is 72 h (B-27)
from app import sessionsign as S
D2 = tempfile.mkdtemp(); S.Sha256SessionMiddleware(None, "s" * 32, data_dir=D2, max_age=72 * 3600)
assert abs(float(open(D2 + "/session_signer_cutover").read()) - (time.time() + 8 * 3600)) < 5; print("PASS old-signer grace is 8 h with a 72 h cookie lifetime")
