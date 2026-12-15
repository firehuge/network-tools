"""B-20: session cookie signer is HMAC-SHA-256; old SHA-1 cookies are accepted only inside the one-session-lifetime window. Own temp DB."""
import os, sys, tempfile, time, re, json, base64, hashlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
for k in ("MMIT_SESSION_LEGACY", "MMIT_FIPS_STRICT"): os.environ.pop(k, None)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import itsdangerous
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw
from app import fips, sessionsign as S
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"; SECRET = open(D + "/session_secret").read().strip()
def old_cookie(data):   # what every earlier MMIT version issued
    return itsdangerous.TimestampSigner(SECRET).sign(base64.b64encode(json.dumps(data).encode())).decode()
def get(cookie):   # a fresh client that presents exactly this cookie
    with TestClient(app) as c: return c.get("/", headers={"Cookie": "session=" + cookie}, follow_redirects=False)
def sig_len(c): return len(base64.urlsafe_b64decode(c.rsplit(".", 1)[1] + "=="))

with TestClient(app) as cl:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("ssu", hashpw(PW), "ssu", "ssu@x.invalid", "Admin", 1))
    m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get("/login").text)
    r = cl.post("/login", data={"username": "ssu", "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=False); assert r.status_code in (302, 303)
    ck = cl.cookies.get("session"); assert sig_len(ck) == 32; ok("new session cookies carry a 32-byte HMAC-SHA-256 signature (not 20-byte SHA-1)")
    assert not itsdangerous.TimestampSigner(SECRET).validate(ck); assert itsdangerous.TimestampSigner(SECRET, digest_method=hashlib.sha256).validate(ck); ok("verifies with SHA-256 only")
    assert cl.get("/", follow_redirects=False).status_code == 200; ok("signed-in session works")
    tampered = ck[:-2] + ("AA" if not ck.endswith("AA") else "BB"); assert get(tampered).status_code in (302, 303); ok("tampered cookie = signed out")
    # an old-format cookie of the signed-in user, inside the window
    sess = json.loads(base64.b64decode(ck.rsplit(".", 2)[0] + "=="))
    r3 = get(old_cookie(sess))
    assert r3.status_code == 200 and sig_len(re.search(r"session=([^;]+)", r3.headers["set-cookie"]).group(1)) == 32; ok("inside the window an old SHA-1 cookie still works and is re-issued with SHA-256")
    os.environ["MMIT_SESSION_LEGACY"] = "0"; r4 = get(old_cookie(sess))
    assert r4.status_code in (302, 303) and "/login" in r4.headers.get("location", ""); ok("MMIT_SESSION_LEGACY=0: an old cookie sends the user to sign-in (clean forced re-login)")
    del os.environ["MMIT_SESSION_LEGACY"]
    os.environ["MMIT_FIPS_STRICT"] = "1"; fips._S["t"] = 0; 
    assert get(old_cookie(sess)).status_code in (302, 303); ok("FIPS-strict: old SHA-1 cookies refused at once")
    del os.environ["MMIT_FIPS_STRICT"]; fips._S["t"] = 0
    D2 = tempfile.mkdtemp(); mw = S.Sha256SessionMiddleware(None, SECRET, data_dir=D2, max_age=8 * 3600)   # first start: window opens
    assert abs(float(open(D2 + "/session_signer_cutover").read()) - (time.time() + 8 * 3600)) < 5; mw.signer.unsign(old_cookie(sess).encode(), max_age=8 * 3600); ok("first start records cut-over = now + one session lifetime; old cookie accepted until then")
    open(D2 + "/session_signer_cutover", "w").write(str(time.time() - 1)); mw2 = S.Sha256SessionMiddleware(None, SECRET, data_dir=D2, max_age=8 * 3600)
    try: mw2.signer.unsign(old_cookie(sess).encode(), max_age=8 * 3600); raise AssertionError("old cookie accepted after cut-over")
    except itsdangerous.BadSignature: pass
    mw2.signer.unsign(mw2.signer.sign(b"x"), max_age=60); ok("after the cut-over time old cookies are refused; new ones still verify")
    f = S._legacy_until(D2, 8 * 3600); assert f < time.time(); ok("cut-over is recorded once (session_signer_cutover) and not extended by restarts")
    assert oct(os.stat(D2 + "/session_signer_cutover").st_mode & 0o777) == "0o600"; ok("cut-over file is 0600")
print("ALL OK")
