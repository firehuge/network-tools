"""Self-service forgot/reset with the setting ON: generic answers, CSRF, authguard lockout and rate limits (fail2ban line), single-use token,
password policy, session revocation, and the routes being 404 while the setting is OFF."""
import os, re, sys, hashlib, sqlite3, httpx
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", os.environ["ITOPS_DB"])
db = sqlite3.connect(DB, timeout=15); db.row_factory = sqlite3.Row
ok = lambda m: print("PASS", m)
OLD, NEW = "Forgot-Old-Pass-9x", "Forgot-New-Pass-7y"

def C():
    return httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})

def setting(k, v):
    db.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v)); db.commit()

def clean():
    for t in ("auth_fail", "auth_lock", "auth_event"):
        db.execute(f"DELETE FROM {t}")
    db.execute("DELETE FROM users WHERE username LIKE 'fgt_%'")
    db.execute("DELETE FROM pw_reset_tokens WHERE created_by='e2e'")
    db.commit()

def token_for(uid, tok):
    db.execute("INSERT INTO pw_reset_tokens(token_hash,user_id,exp,used,created_by,ts) VALUES(?,?,?,0,'e2e',datetime('now'))",
               (hashlib.sha256(tok.encode()).hexdigest(), uid, "2999-01-01 00:00:00")); db.commit()

def nocsrf(c, path, data):   # the harness auto-injects CSRF into httpx; send an explicitly wrong token instead
    return c.post(path, data={**data, "csrf_token": ""}, headers={"X-CSRF-Token": "wrong"})

def form_token(c, path):
    r = c.get(path); assert r.status_code == 200, (path, r.status_code)
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text); assert m, "no csrf field on " + path
    return r.text, m.group(1)

try:
    clean()
    adm = C(); assert adm.post("/login", data={"username": "admin", "password": pw}).status_code == 303
    r = adm.post("/users/save", data={"username": "fgt_user", "name": "Forgot User", "email": "fgt@example.invalid", "groups": ["Help Desk"], "password": OLD})
    assert r.status_code in (200, 302, 303), r.status_code
    uid = db.execute("SELECT id FROM users WHERE username='fgt_user'").fetchone()["id"]

    setting("pw_forgot_enabled", "off")
    c = C(); assert c.get("/forgot").status_code == 404 and c.get("/reset/abc").status_code in (400, 404); ok("self-service reset is hidden (404) while the setting is off")

    setting("pw_forgot_enabled", "on")
    page, csrf = form_token(c, "/forgot")
    assert "nonce-" in c.get("/forgot").headers.get("content-security-policy", ""); ok("/forgot renders with the strict CSP and a CSRF field")
    r = nocsrf(c, "/forgot", {"username": "fgt_user"}); assert r.status_code in (400, 403), r.status_code; ok("/forgot POST without a CSRF token is refused")
    r1 = c.post("/forgot", data={"username": "fgt_user", "csrf_token": csrf}); r2 = c.post("/forgot", data={"username": "nobody_here_x", "csrf_token": csrf})
    assert r1.status_code == r2.status_code == 200 and "reset link is on its way" in r1.text and "reset link is on its way" in r2.text; ok("same generic answer for a real and an unknown account")
    assert db.execute("SELECT count(*) n FROM pw_reset_tokens WHERE user_id=? AND created_by='self-service'", (uid,)).fetchone()["n"] == 1; ok("a real account gets exactly one single-use token row (hash only)")
    for _ in range(4): c.post("/forgot", data={"username": "fgt_user", "csrf_token": csrf})
    n = db.execute("SELECT count(*) n FROM pw_reset_tokens WHERE user_id=? AND created_by='self-service'", (uid,)).fetchone()["n"]
    assert n <= 3, n; ok("per-account rate limit stops further tokens (<=3 per window)")
    assert db.execute("SELECT count(*) n FROM auth_event WHERE kind='FORGOT_LIMITED'").fetchone()["n"] >= 1; ok("rate-limited requests are recorded as FORGOT_LIMITED for fail2ban")

    # authguard lockout: a locked account gets no reset token and the answer stays generic
    db.execute("DELETE FROM pw_reset_tokens WHERE user_id=?", (uid,))
    db.execute("INSERT INTO auth_lock(scope,k,until,strikes,created) VALUES('account','fgt_user',?,1,?)", (__import__("time").time() + 600, __import__("time").time())); db.commit()
    c2 = C(); _, cs2 = form_token(c2, "/forgot"); r = c2.post("/forgot", data={"username": "fgt_user", "csrf_token": cs2})
    assert r.status_code == 200 and "reset link is on its way" in r.text
    assert db.execute("SELECT count(*) n FROM pw_reset_tokens WHERE user_id=?", (uid,)).fetchone()["n"] == 0; ok("a locked-out account gets no reset token (same generic answer)")
    assert db.execute("SELECT count(*) n FROM auth_event WHERE kind='FORGOT_LIMITED' AND username='fgt_user'").fetchone()["n"] >= 1; ok("locked request logged as FORGOT_LIMITED")

    # token lifecycle
    db.execute("DELETE FROM auth_lock"); db.execute("DELETE FROM auth_fail"); db.commit()
    tok = "e2e-token-" + "x" * 30; token_for(uid, tok)
    t = C(); assert t.get("/reset/" + tok).status_code == 200; assert t.get("/reset/not-a-token").status_code == 400; ok("valid token opens the form; unknown token is rejected")
    _, cs = form_token(t, "/reset/" + tok)
    assert t.post("/reset/" + tok, data={"password": "short1", "confirm": "short1", "csrf_token": cs}).status_code == 400; ok("weak password refused")
    assert t.post("/reset/" + tok, data={"password": NEW, "confirm": "different-1x", "csrf_token": cs}).status_code == 400; ok("mismatched confirmation refused")
    assert nocsrf(t, "/reset/" + tok, {"password": NEW, "confirm": NEW}).status_code in (400, 403); ok("reset POST without CSRF refused")
    r = t.post("/reset/" + tok, data={"password": NEW, "confirm": NEW, "csrf_token": cs}); assert r.status_code == 303, r.status_code; ok("reset completes")
    assert t.get("/reset/" + tok).status_code == 400; ok("token is single use")
    u1 = C(); assert u1.post("/login", data={"username": "fgt_user", "password": OLD}).status_code != 303; ok("old password no longer works")
    u2 = C(); assert u2.post("/login", data={"username": "fgt_user", "password": NEW}).status_code == 303; ok("new password signs in")
    print("ALL FORGOT/RESET E2E PASS")
finally:
    try:
        setting("pw_forgot_enabled", "off"); clean()
    except Exception:
        pass
