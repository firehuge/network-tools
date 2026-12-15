"""B-20: PBKDF2-HMAC-SHA256 password hashing, legacy bcrypt compatibility and transparent re-hash on sign-in. Own temp DB, no network."""
import os, sys, tempfile, re, hashlib, bcrypt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
for k in ("MMIT_PASSWORD_HASH", "MMIT_FIPS_STRICT"): os.environ.pop(k, None)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, q, hashpw, checkpw
from app import pwhash, fips, security as sec
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
LEG = bcrypt.hashpw(PW.encode(), bcrypt.gensalt()).decode()          # what every earlier version stored

with TestClient(app) as cl:
    assert pwhash.target() == "bcrypt" and hashpw(PW).startswith("$2b$"); ok("non-FIPS host, auto: bcrypt still written (older MMIT can read the table)")
    h = pwhash.hashpw(PW, "pbkdf2"); p = h.split("$")
    assert h.startswith("$pbkdf2-sha256$i=600000$") and len(p) == 5 and checkpw(PW, h) and not checkpw(PW + "x", h) and not checkpw("", h); ok("PBKDF2-HMAC-SHA256 hash verifies, wrong password does not")
    salt = base64 = None
    import base64; salt = base64.b64decode(p[3] + "=="); assert len(salt) == 16 and base64.b64decode(p[4] + "==") == hashlib.pbkdf2_hmac("sha256", PW.encode(), salt, 600000, 32); ok("format = 16-byte salt + hashlib.pbkdf2_hmac(sha256, 600k, 32 bytes)")
    assert pwhash.hashpw(PW, "pbkdf2") != h; ok("per-hash random salt")
    assert checkpw(PW, LEG) and not checkpw("nope", LEG); ok("existing bcrypt hashes keep verifying")
    low = "$pbkdf2-sha256$i=1000$" + p[3] + "$" + p[4]; assert not checkpw(PW, low) and not checkpw(PW, "$pbkdf2-sha256$bad") and not checkpw(PW, "garbage") and not checkpw(PW, ""); ok("malformed / below-floor / unknown hashes never verify")
    assert checkpw("x" * 200, pwhash.hashpw("x" * 200, "pbkdf2")); ok("PBKDF2 has no 72-byte limit")
    assert not pwhash.needs_rehash(LEG); os.environ["MMIT_PASSWORD_HASH"] = "pbkdf2"
    assert pwhash.needs_rehash(LEG) and not pwhash.needs_rehash(h) and pwhash.needs_rehash(pwhash.hash_pbkdf2(PW, 100_000)); ok("needs_rehash: other scheme or fewer iterations")
    assert sec.validate_new_password("x1" * 60) is None and "too long" in (sec.validate_new_password("x1" * 600) or ""); ok("password length limit follows the scheme (72 bytes bcrypt, 1024 PBKDF2)")

    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("pwu", LEG, "pwu", "pwu@x.invalid", "Admin", 1))
    def login(c, pw):
        m = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text)
        return c.post("/login", data={"username": "pwu", "password": pw, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=False)
    assert login(cl, "wrong").status_code == 401 and q("SELECT pw_hash FROM users WHERE username='pwu'", one=True)["pw_hash"] == LEG; ok("failed sign-in leaves the hash alone")
    assert login(cl, PW).status_code in (302, 303)
    new = q("SELECT pw_hash FROM users WHERE username='pwu'", one=True)["pw_hash"]; assert new.startswith("$pbkdf2-sha256$") and checkpw(PW, new); ok("successful sign-in re-hashes bcrypt -> PBKDF2 (target pbkdf2)")
    with TestClient(app) as c2: assert login(c2, PW).status_code in (302, 303); ok("and the account still signs in with the new hash")
    assert q("SELECT pw_hash FROM users WHERE username='pwu'", one=True)["pw_hash"] == new; ok("no re-hash when already current")
    # back to bcrypt target: a PBKDF2 hash converts back (rollback path)
    os.environ["MMIT_PASSWORD_HASH"] = "bcrypt"
    with TestClient(app) as c3: assert login(c3, PW).status_code in (302, 303)
    assert q("SELECT pw_hash FROM users WHERE username='pwu'", one=True)["pw_hash"].startswith("$2b$"); ok("target bcrypt converts a PBKDF2 hash back on sign-in")
    # strict
    os.environ["MMIT_FIPS_STRICT"] = "1"; fips._S["t"] = 0; os.environ.pop("MMIT_PASSWORD_HASH")
    assert pwhash.target() == "pbkdf2" and hashpw(PW).startswith("$pbkdf2-sha256$"); ok("FIPS-strict writes PBKDF2 whatever the setting")
    try: pwhash.hashpw(PW, "bcrypt"); raise AssertionError
    except fips.NotApproved: pass
    ok("FIPS-strict refuses to create a bcrypt hash")
    with TestClient(app) as c4: assert login(c4, PW).status_code in (302, 303)
    assert q("SELECT pw_hash FROM users WHERE username='pwu'", one=True)["pw_hash"].startswith("$pbkdf2-sha256$"); ok("strict sign-in with a bcrypt hash still works and upgrades it")
    del os.environ["MMIT_FIPS_STRICT"]; fips._S["t"] = 0
print("ALL OK")
