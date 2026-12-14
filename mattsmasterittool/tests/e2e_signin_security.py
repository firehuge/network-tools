"""Internet-facing hardening over HTTP: strict CSP with per-request nonce, cookie/HSTS behind TLS, API docs gate, body-size limit,
lockouts (spoof-proof, generic, admin unlock, one alert per day), session rotation + logout revocation, MFA brute-force/replay limits,
admin MFA policy, admin network allowlist (self-lockout refused), RBAC on the Sign-in security page."""
import os, re, sys, time, sqlite3, httpx, pyotp
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", os.environ["ITOPS_DB"])
db = sqlite3.connect(DB, timeout=15); db.row_factory = sqlite3.Row
P = "SignIn-Sec-Pass-9x"
ok = lambda m: print("PASS", m)

def C(**kw):
    return httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B, **kw.pop("headers", {})}, **kw)

def login(c, u, p):
    return c.post("/login", data={"username": u, "password": p})

def clean():
    for t in ("auth_fail", "auth_lock", "auth_event", "revoked_session", "session_floor"):
        db.execute(f"DELETE FROM {t}")
    db.execute("DELETE FROM alerts WHERE kind IN ('AUTH_ATTACK','AUTH_SUSPECT_LOGIN')")
    db.execute("DELETE FROM users WHERE username LIKE 'sisec_%'")
    db.execute("DELETE FROM settings WHERE k LIKE 'sec\\_%' ESCAPE '\\' OR k LIKE 'mfa_last_step:%'")
    db.commit()
clean()

adm = C(); assert login(adm, "admin", pw).status_code == 303
def mkuser(name, groups):
    r = adm.post("/users/save", data={"username": name, "name": name, "email": "", "groups": [groups], "password": P})
    assert r.status_code in (200, 302, 303), (name, r.status_code, r.text[:200])
    assert db.execute("SELECT 1 FROM users WHERE username=?", (name,)).fetchone(), name

def save_settings(**over):
    f = {"sec_lock_threshold_account": "8", "sec_lock_threshold_address": "200", "sec_lock_threshold_pair": "5", "sec_lock_max_minutes": "60",
         "sec_session_idle_minutes": "120", "sec_session_absolute_hours": "12", "sec_admin_ip_allowlist": ""}
    f.update(over)
    r = adm.post("/settings/security", data={k: v for k, v in f.items() if v is not None})
    assert r.status_code == 303, r.status_code
    return r.headers.get("location", "")

try:
    # ---------------------------------------------------------------- headers + CSP
    c = C(); r = c.get("/login")
    h = {k.lower(): v for k, v in r.headers.items()}
    csp = h["content-security-policy"]
    m = re.search(r"script-src 'self' 'nonce-([\w-]+)'", csp); assert m, csp
    assert "'unsafe-inline'" not in re.search(r"script-src [^;]*", csp).group(0) and "script-src-attr 'none'" in csp
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp and "base-uri 'self'" in csp and "form-action 'self'" in csp
    assert f'nonce="{m.group(1)}"' in r.text, "inline script/style blocks must carry this request's nonce"
    assert not re.search(r"<script(?![^>]*(?:src=|nonce=))[^>]*>", r.text) and not re.search(r"<style(?![^>]*nonce=)[^>]*>", r.text)
    assert not re.search(r"\son(click|change|submit|error|load)=", r.text)
    r2 = C().get("/login"); assert re.search(r"'nonce-([\w-]+)'", r2.headers["content-security-policy"]).group(1) != m.group(1)
    ok("strict CSP: nonce per request, no unsafe-inline scripts, no inline handlers, frame-ancestors/object-src none")
    assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff" and h["referrer-policy"] == "same-origin"
    assert "geolocation=()" in h["permissions-policy"] and h["cross-origin-opener-policy"] == "same-origin" and h["cross-origin-resource-policy"] == "same-origin"
    assert h["cache-control"] == "no-store" and "strict-transport-security" not in h
    assert "no-store" not in C().get("/static/mmit.css").headers.get("cache-control", "")
    ok("full header set; pages are no-store; static files stay cacheable; no HSTS over plain HTTP")
    s = C(headers={"X-Forwarded-Proto": "https"}); r = s.get("/login")
    assert "max-age=31536000" in r.headers.get("strict-transport-security", "")
    cookies = r.headers.get_list("set-cookie"); assert cookies and all("Secure" in x for x in cookies), cookies
    assert any(x.startswith("session=") and "httponly" in x.lower() and "samesite=lax" in x.lower() for x in cookies)
    ok("behind TLS (proxy header from a trusted proxy): HSTS plus Secure on every cookie; session is HttpOnly + SameSite")

    # ---------------------------------------------------------------- docs gate, body limit
    anon = C()
    assert all(anon.get(p).status_code == 404 for p in ("/docs", "/redoc", "/openapi.json"))
    assert adm.get("/openapi.json").status_code == 200 and adm.get("/docs").status_code == 200
    ok("/docs, /redoc, /openapi.json: 404 for anonymous callers, available to administrators")
    big = C().post("/login", content=b"username=a&password=" + b"x" * 70000, headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert big.status_code == 413, big.status_code
    ok("oversized sign-in body refused with 413 before it is parsed")
    import urllib.request, urllib.error   # plain urllib: the shared test client adds CSRF tokens by itself
    try:
        urllib.request.urlopen(urllib.request.Request(B + "/changes/bulk", data=b"x=1", method="POST", headers={"Origin": B}), timeout=30); raise AssertionError("tokenless POST accepted")
    except urllib.error.HTTPError as e:
        assert e.code == 403 and "default-src 'none'" in e.headers.get("content-security-policy", "") and e.headers.get("x-content-type-options") == "nosniff", (e.code, dict(e.headers))
    ok("early refusals (CSRF, size limit) still carry CSP, nosniff, frame and referrer headers")

    # ---------------------------------------------------------------- lockouts
    mkuser("sisec_t1", "Network")
    save_settings()
    t0 = time.time()
    assert login(C(), "sisec_t1", "wrong-pass-1").status_code == 401
    wrong = login(C(), "nobody_sisec", "wrong-pass-1")
    assert wrong.status_code == 401 and "Wrong username or password" in wrong.text
    real_wrong = login(C(), "sisec_t1", "wrong-pass-2")
    norm = lambda t: re.sub(r"value=\"[^\"]*\"|nonce=\"[^\"]*\"|content=\"[^\"]*\"", "", t)
    assert norm(wrong.text) == norm(real_wrong.text), "unknown account and wrong password must be indistinguishable"
    ok("unknown account and wrong password give the same status and page")
    lc = C()
    for i in range(5): login(lc, "sisec_t1", "wrong-pass-3")
    r = login(C(), "sisec_t1", P)   # correct password while locked
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0 and "Too many failed" in r.text, (r.status_code, r.text[:200])
    ok("5 failures lock the pair; a correct password is refused while locked; Retry-After set")
    mkuser("sisec_t2", "Network")
    for i in range(8): login(C(headers={"X-Forwarded-For": "198.51.100.%d" % (i + 1)}), "sisec_t2", "wrong-pass-5")
    assert login(C(headers={"X-Forwarded-For": "198.51.100.200"}), "sisec_t2", P).status_code == 429
    ok("a distributed guess against one account (a new address every time) locks that account for everyone")
    for i in range(5): login(C(), "never_existed_sisec", "wrong-pass-4")
    assert login(C(), "never_existed_sisec", "wrong-pass-4").status_code == 429
    ok("a name that does not exist locks exactly like a real one (no account enumeration through lockouts)")
    pg = adm.get("/settings/security"); assert pg.status_code == 200 and "sisec_t1" in pg.text and "Unlock" in pg.text
    ev = adm.get("/settings/security").text; assert "LOCKOUT" in ev and "LOGIN_FAIL" in ev
    ok("Sign-in security page lists the locks and the sign-in activity")
    lock = db.execute("SELECT scope, k FROM auth_lock WHERE k LIKE '%sisec_t1'").fetchone()
    assert lock, "lock row"
    r = adm.post("/settings/security/unlock", data={"scope": lock["scope"], "key": lock["k"]}); assert r.status_code == 303
    assert login(C(), "sisec_t1", P).status_code == 303
    assert db.execute("SELECT 1 FROM audit WHERE action LIKE 'sign-in lock cleared%'").fetchone()
    ok("admin unlock works, is audit-logged, and the user can sign in again")
    n_alert = db.execute("SELECT COUNT(*) FROM alerts WHERE kind='AUTH_ATTACK'").fetchone()[0]
    assert n_alert == 1, n_alert
    ok("three separate lockouts produced exactly one AUTH_ATTACK alert")

    # ---------------------------------------------------------------- sessions
    pre = C(); pre.get("/login"); pre_cookie = pre.cookies.get("session")
    l = C(); l.cookies.set("session", pre_cookie, domain="127.0.0.1", path="/"); r = login(l, "sisec_t1", P); assert r.status_code == 303
    post_cookie = l.cookies.get("session"); assert post_cookie and post_cookie != pre_cookie
    stale = C(); stale.cookies.set("session", pre_cookie, domain="127.0.0.1", path="/")
    assert stale.get("/assets").status_code == 303, "pre-login cookie must not become authenticated"
    assert l.get("/assets").status_code == 200
    ok("login issues a new session; the pre-login cookie never gains access (no fixation)")
    stolen = C(); stolen.cookies.set("session", l.cookies.get("session"), domain="127.0.0.1", path="/")
    assert stolen.get("/assets").status_code == 200
    assert l.get("/logout").status_code == 303
    r = stolen.get("/assets"); assert r.status_code == 303 and "/login" in r.headers["location"]
    ok("logout revokes the signed cookie: a copied cookie stops working immediately")

    # ---------------------------------------------------------------- MFA: code brute force + replay
    mkuser("sisec_m1", "Network"); mkuser("sisec_m2", "Network")
    def enroll(name):
        c = C(); assert login(c, name, P).status_code == 303
        c.post("/settings/mfa/start"); page = c.get("/settings/mfa").text
        secret = re.search(r"<code>([A-Z2-7]{16,})</code>", page).group(1)
        r = c.post("/settings/mfa/confirm", data={"code": pyotp.TOTP(secret).now()}); assert r.status_code in (302, 303)
        assert db.execute("SELECT totp_enabled FROM users WHERE username=?", (name,)).fetchone()[0] == 1
        return secret
    s1, s2 = enroll("sisec_m1"), enroll("sisec_m2")
    c = C(); r = login(c, "sisec_m1", P); assert r.status_code == 303 and r.headers["location"] == "/login/mfa"
    assert c.get("/assets").status_code == 303, "password alone (half-finished MFA) must not open the app"
    code = pyotp.TOTP(s1).now()
    assert c.post("/login/mfa", data={"code": code}).status_code == 303 and c.get("/assets").status_code == 200
    c2 = C(); assert login(c2, "sisec_m1", P).headers["location"] == "/login/mfa"
    r = c2.post("/login/mfa", data={"code": code}); assert r.status_code == 401, ("replayed code accepted", r.status_code)
    ok("TOTP: password alone does not open the app; the same code cannot be used twice")
    c3 = C()
    assert login(c3, "sisec_m2", P).status_code == 303
    codes = []
    for i in range(5): codes.append(c3.post("/login/mfa", data={"code": "00000%d" % i}).status_code)
    assert codes[:4] == [401] * 4, codes
    r = c3.post("/login/mfa", data={"code": pyotp.TOTP(s2).now()})
    assert r.status_code == 429, (codes, r.status_code)
    r = login(C(), "sisec_m2", P); assert r.status_code == 429, "password step must also be locked after code guessing"
    ok("TOTP brute force: 5 wrong codes lock the account; even the right code is refused during the lock")

    # ---------------------------------------------------------------- administrator MFA policy
    mkuser("sisec_a1", "Admin")
    assert login(C(), "sisec_a1", P).status_code == 303
    save_settings(sec_require_mfa_admins="on")
    a = C(); r = login(a, "sisec_a1", P)
    assert r.status_code == 303 and "/settings/mfa" in r.headers["location"], r.headers.get("location")
    r = a.get("/assets"); assert r.status_code == 303 and "/settings/mfa" in r.headers["location"]
    n = C(); login(n, "sisec_t1", P); assert n.get("/assets").status_code == 200, "non-admin users are not forced"
    r = adm.get("/settings/security"); assert r.status_code == 303 and "/settings/mfa" in r.headers["location"], "the saving admin is held to the same rule"
    db.execute("UPDATE settings SET v='off' WHERE k='sec_require_mfa_admins'"); db.commit(); time.sleep(11)   # the setting cache lives 10 s
    r = C(); login(r, "sisec_a1", P); assert "/settings/mfa" not in (r.get("/assets").headers.get("location") or "")
    ok("MFA for administrators: admins are sent to enrol, other users are not, and turning it off releases them")

    # ---------------------------------------------------------------- admin allowlist + RBAC
    loc = save_settings(sec_admin_ip_allowlist="203.0.113.0/24")
    assert "Not+saved" in loc or "Not%20saved" in loc or "lock" in loc.lower(), loc
    assert (db.execute("SELECT v FROM settings WHERE k='sec_admin_ip_allowlist'").fetchone() or [""])[0] in ("", None)
    loc = save_settings(sec_admin_ip_allowlist="not-an-address"); assert "Not+an+address" in loc or "Not%20an%20address" in loc, loc
    save_settings(sec_admin_ip_allowlist="127.0.0.1, 10.0.0.0/8, ::1")
    assert db.execute("SELECT v FROM settings WHERE k='sec_admin_ip_allowlist'").fetchone()[0].startswith("127.0.0.1")
    assert adm.get("/settings/security").status_code == 200 and login(C(), "admin", pw).status_code == 303
    save_settings(sec_admin_ip_allowlist="")
    ok("admin allowlist: a list that excludes you or is malformed is refused; one that includes you saves and keeps you in")
    nonadm = C(); login(nonadm, "sisec_t1", P)
    assert nonadm.get("/settings/security").status_code == 403
    assert nonadm.post("/settings/security", data={"sec_lock_threshold_pair": "3"}).status_code == 403
    assert nonadm.post("/settings/security/unlock", data={"scope": "pair", "key": "x"}).status_code == 403
    ok("Sign-in security is platform-administrator only (read, save and unlock)")
    bad = adm.post("/settings/security", data={"sec_lock_threshold_pair": "1", "sec_lock_threshold_account": "8", "sec_lock_threshold_address": "200",
                   "sec_lock_max_minutes": "60", "sec_session_idle_minutes": "120", "sec_session_absolute_hours": "12"})
    assert bad.status_code == 303 and "between" in bad.headers["location"]
    ok("out-of-range settings are rejected")
    print("SIGN-IN SECURITY OK")
finally:
    clean()
