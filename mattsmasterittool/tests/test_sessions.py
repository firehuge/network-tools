"""B-27 session controls: signed cookie valid for the whole absolute lifetime (8 h cap fixed), concurrent-session limit (global and per role class, oldest ends first),
last sign-in display, idle lock that is not a logout (password to continue, still signed in, sign-out still applies), session pages RBAC and CSRF.
Script style, own temp DB, synthetic data only."""
import os, sys, tempfile, re, time
from unittest import mock
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app import authguard as ag, nav
from app.p4 import profiles as pf, sessions as ss, mfa
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def setting(k): return (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v")
def setset(k, v):
    if v is None: ex("DELETE FROM settings WHERE k=?", (k,))
    else: ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    ag.flush_cache(); ss._C["t"] = 0.0
def audited(like): return bool(q("SELECT 1 FROM audit WHERE action LIKE ?", (like,), one=True))
def ack(cl, nxt):
    for path in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=" + nxt).text)
        if m: cl.post(path + "/ack", data={"agree": "1", "next": nxt, "csrf_token": m.group(1)})
def tk(cl, path):
    for _ in range(3):
        m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get(path).text)
        if m: return m.group(1)
        ack(cl, path)
    raise AssertionError("no csrf token " + path)
def post(cl, url, data=None, page="/me/sessions", **kw):
    t = tk(cl, page); return cl.post(url, data=dict(data or {}, csrf_token=t), headers={"x-csrf-token": t}, follow_redirects=False, **kw)
def login(cl, un, pw=PW):
    m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get("/login").text); return cl.post("/login", data={"username": un, "password": pw, "csrf_token": m.group(1)}, follow_redirects=False)
def alive(cl, path="/me/sessions"):
    r = cl.get(path, follow_redirects=False)
    if r.status_code == 303 and "/banner" in r.headers.get("location", ""): ack(cl, path); r = cl.get(path, follow_redirects=False)
    return r

# ---- registry, bounds, cookie cap (static)
reg = pf.registry()
for k, hi in (("session_concurrent_max", 20), ("session_limit_admin", 20), ("session_limit_tenant_admin", 20), ("session_limit_user", 20), ("session_lock_minutes", 1440)):
    assert reg[k]["available"] and "requires" not in reg[k] and reg[k]["min"] == 0 and reg[k]["max"] == hi, k
assert pf.load()[1] == [] and pf.check_value(reg["session_concurrent_max"], 21) and "/me/sessions" in nav.CUSTOMER_ALLOW and "/lock" in nav.CUSTOMER_ALLOW
mw = [m for m in app.user_middleware if getattr(m.cls, "__name__", "") == "Sha256SessionMiddleware"][0]
opts = getattr(mw, "kwargs", None) or dict(getattr(mw, "options", {})); assert opts["max_age"] >= ag.SESSION_ABSOLUTE_MAX_H * 3600 == 72 * 3600
from app.p4 import signin; assert dict((k, hi) for k, _l, lo, hi in signin.INT_FIELDS)["sec_session_absolute_hours"] == ag.SESSION_ABSOLUTE_MAX_H; ok("settings registered with bounds; the cookie lifetime covers the largest absolute-lifetime setting")

with TestClient(app) as padm, TestClient(app) as tadm:
    for un, g, pa in (("padm", "Admin", 1), ("tadm", "Helpdesk", 0), ("bob", "Server", 0), ("amy", "Server", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    o = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A", None, now())); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tadm", o, "tenant_admin"))
    assert login(padm, "padm").status_code == 303 and login(tadm, "tadm").status_code == 303

    # ---- cookie cap: 10 h after sign-in the session is still good when the absolute lifetime is 24 h
    setset("sec_session_absolute_hours", "24"); setset("sec_session_idle_minutes", "1440")
    with TestClient(app) as c:
        login(c, "amy"); assert alive(c).status_code == 200
        real = time.time
        with mock.patch("time.time", lambda: real() + 10 * 3600): r = alive(c)
        assert r.status_code == 200, (r.status_code, r.headers.get("location")); ok("a session older than 8 hours stays valid up to the configured absolute lifetime")
    setset("sec_session_absolute_hours", None); setset("sec_session_idle_minutes", None)

    # ---- last sign-in
    with TestClient(app) as c:
        login(c, "bob"); r = alive(c); assert r.status_code == 200 and "Last sign-in:" not in r.text and "first recorded sign-in" in r.text
    with TestClient(app) as c0: login(c0, "bob", "wrong-password-1")
    with TestClient(app) as c:
        login(c, "bob"); r = alive(c); assert "Last sign-in:" in r.text and "1 failed attempt" in r.text, r.text[:300]
        assert "Last sign-in:" not in alive(c).text; assert "Before this one" in c.get("/me/sessions").text; ok("last sign-in and failed attempts since are shown once after sign-in and always on My sessions")
        assert q("SELECT prev_login FROM users WHERE username='bob'", one=True)["prev_login"]

    # ---- concurrent limit: global, role class, logout frees a slot, admin/own end
    assert ss.limit_for(q("SELECT * FROM users WHERE username='bob'", one=True)) == 0
    cs = [TestClient(app) for _ in range(4)]
    for c in cs[:3]: login(c, "amy")
    assert all(alive(c).status_code == 200 for c in cs[:3]); ok("no limit by default")
    setset("session_concurrent_max", "2")
    login(cs[3], "amy")
    rs = [alive(c, "/me/sessions") for c in cs]; st = [x.status_code for x in rs]
    assert st.count(200) == 2 and st[3] == 200 and st[2] == 200 and st[0] == 303 and st[1] == 303, st
    assert "session%20limit" in rs[0].headers["location"], rs[0].headers["location"]
    assert len(ss.active_rows(q("SELECT id FROM users WHERE username='amy'", one=True)["id"])) == 2 and audited("session ended: concurrent-session limit (2) reached for amy%"); ok("over the limit the oldest sessions are signed out and audited")
    cs[3].get("/logout"); login(cs[0], "amy"); assert alive(cs[0]).status_code == 200 and alive(cs[2]).status_code == 200; ok("a logout frees a slot and a limited account can sign in again")
    setset("session_limit_user", "1"); a1, a2 = TestClient(app), TestClient(app); login(a1, "bob"); login(a2, "bob")
    assert alive(a2).status_code == 200 and alive(a1).status_code == 303; ok("a role limit replaces the global one")
    setset("session_limit_user", None); setset("session_concurrent_max", None); setset("session_limit_admin", "1")
    p2 = TestClient(app); login(p2, "padm"); assert alive(p2, "/settings/sessions").status_code in (200, 303) and alive(padm).status_code == 303; setset("session_limit_admin", None)
    login(padm, "padm"); assert ss.role_class(q("SELECT * FROM users WHERE username='tadm'", one=True)) == "tenant_admin" and ss.role_class(q("SELECT * FROM users WHERE username='padm'", one=True)) == "admin"; ok("limits by role class: platform administrator, tenant administrator, everyone else")

    # ---- own and admin end
    login(a1, "bob"); mine = ss.active_rows(q("SELECT id FROM users WHERE username='bob'", one=True)["id"]); assert len(mine) >= 2
    other = [r for r in mine if r["sid"] != a1.cookies.get("session")][0]
    ref_other = q("SELECT ref FROM user_sessions WHERE uid=(SELECT id FROM users WHERE username='amy') LIMIT 1", one=True)["ref"]
    r = post(a1, "/me/sessions/end", {"ref": ref_other}); assert "Pick+another" in r.headers["location"] or "another" in r.headers["location"]; assert alive(cs[2]).status_code == 200
    r = post(a1, "/me/sessions/end-others"); assert r.status_code == 303 and alive(a1).status_code == 200 and alive(a2).status_code == 303; ok("a user ends their own other sessions, never another account's")
    login(a2, "bob"); ref_b = q("SELECT ref FROM user_sessions WHERE sid=?", (q("SELECT sid FROM user_sessions WHERE uid=(SELECT id FROM users WHERE username='bob') AND state!='ended' ORDER BY created DESC", one=True)["sid"],), one=True)["ref"]
    ack(padm, "/settings/sessions"); r = padm.get("/settings/sessions"); assert r.status_code == 200 and "Session controls" in r.text and "bob" in r.text
    r = post(padm, "/settings/sessions/end", {"ref": ref_b}, page="/settings/sessions"); assert r.status_code == 303 and audited("session ended by an administrator: bob%")
    r = alive(a2); assert r.status_code == 303 and "administrator" in r.headers["location"], r.headers["location"]; ok("an administrator can end any session, audited")

    # ---- settings page: validation, RBAC, CSRF
    ack(tadm, "/settings/sessions"); assert tadm.get("/settings/sessions").status_code == 403 and post(tadm, "/settings/sessions/end", {"ref": ref_b}, page="/me/sessions").status_code == 403 and post(tadm, "/settings/sessions", {"session_lock_minutes": "5"}, page="/me/sessions").status_code == 403
    assert padm.post("/settings/sessions", data={"session_lock_minutes": "5"}, follow_redirects=False).status_code == 403 and setting("session_lock_minutes") is None; ok("settings page and session ending are platform administrator only; CSRF enforced")
    r = post(padm, "/settings/sessions", {"session_concurrent_max": "21", "session_limit_admin": "0", "session_limit_tenant_admin": "0", "session_limit_user": "0", "session_lock_minutes": "0"}, page="/settings/sessions"); assert "between" in r.headers["location"] and setting("session_concurrent_max") is None
    r = post(padm, "/settings/sessions", {"session_concurrent_max": "3", "session_limit_admin": "2", "session_limit_tenant_admin": "0", "session_limit_user": "0", "session_lock_minutes": "1"}, page="/settings/sessions")
    assert r.status_code == 303 and setting("session_concurrent_max") == "3" and setting("session_lock_minutes") == "1" and audited("session controls saved:%session_concurrent_max=3%") and pf.live("session_lock_minutes") == 1 and "oldest" in ss.row_warn("session_concurrent_max", 5, 2)
    setset("session_concurrent_max", None); setset("session_limit_admin", None); ok("saves are range-checked, written, audited and visible to profiles")

    # ---- idle lock is not a logout
    setset("session_lock_minutes", "1")
    with TestClient(app) as c:
        login(c, "bob"); assert alive(c).status_code == 200; sid = q("SELECT sid FROM user_sessions WHERE uid=(SELECT id FROM users WHERE username='bob') ORDER BY created DESC", one=True)["sid"]
        real = time.time; skew = [0]; pt = mock.patch("time.time", lambda: real() + skew[0]); pt.start()   # signed cookies reject future timestamps, so the clock only moves forward
        skew[0] = 120; r = alive(c)
        assert r.status_code == 303 and r.headers["location"].startswith("/lock?next=") and audited("session locked (idle)%"), r.headers["location"]
        assert q("SELECT state FROM user_sessions WHERE sid=?", (sid,), one=True)["state"] == "locked" and not q("SELECT 1 FROM revoked_session WHERE sid=?", (sid,), one=True); ok("an idle session is locked, not revoked")
        rl = c.get("/lock", follow_redirects=False); assert rl.status_code == 200 and "Unlock" in rl.text, (rl.status_code, rl.headers.get("location"), rl.text[:200]); assert alive(c, "/me/sessions").status_code == 303
        tt = tk(c, "/lock") if False else re.search(r'name="csrf_token" value="([^"]+)"', c.get("/lock").text).group(1)
        r = c.post("/me/sessions/end-others", data={"csrf_token": tt}, headers={"x-csrf-token": tt}, follow_redirects=False); assert r.status_code == 423 and "locked" in r.text
        r = c.post("/lock/unlock", data={"password": "wrong-pw", "next": "/me/sessions", "csrf_token": tt}, headers={"x-csrf-token": tt}, follow_redirects=False); assert r.status_code == 401 and audited("session unlock failed")
        r = c.post("/lock/unlock", data={"password": "x", "next": "//evil.invalid/", "csrf_token": tt}, headers={"x-csrf-token": tt}, follow_redirects=False); assert r.status_code == 401
        r = c.post("/lock/unlock", data={"password": PW, "next": "//evil.invalid/", "csrf_token": tt}, headers={"x-csrf-token": tt}, follow_redirects=False); assert r.status_code == 303 and r.headers["location"] == "/"
        assert alive(c).status_code == 200 and audited("session unlocked") and q("SELECT state FROM user_sessions WHERE sid=?", (sid,), one=True)["state"] == "active"; ok("the password unlocks the same session; an open redirect target is ignored; wrong passwords count as failed sign-ins")
        r = post(c, "/lock/now"); assert r.status_code == 303 and r.headers["location"] == "/lock" and alive(c).status_code == 303; ex("DELETE FROM auth_fail"); ex("DELETE FROM auth_lock")
        skew[0] = 3 * 3600; r = alive(c); pt.stop()
        assert r.status_code == 303 and "login" in r.headers["location"] and "inactivity" in r.headers["location"]; ok("a locked session is still signed out after the idle timeout")
    # MFA account needs the code as well
    try:
        import pyotp
        sec = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"; ex("UPDATE users SET totp_enabled=1, totp_secret=? WHERE username='amy'", (sec,))
        with TestClient(app) as c:
            m = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text); c.post("/login", data={"username": "amy", "password": PW, "csrf_token": m.group(1)}, follow_redirects=False)
            m = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login/mfa").text); r = c.post("/login/mfa", data={"code": pyotp.TOTP(sec).now(), "csrf_token": m.group(1)}, follow_redirects=False); assert r.status_code == 303, r.status_code
            assert alive(c).status_code == 200; post(c, "/lock/now"); tt = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/lock").text).group(1)
            assert 'name="code"' in c.get("/lock").text
            r = c.post("/lock/unlock", data={"password": PW, "code": "000000", "next": "/", "csrf_token": tt}, headers={"x-csrf-token": tt}, follow_redirects=False); assert r.status_code == 401; ok("an account with MFA must give a code to unlock")
    except ImportError:
        print("SKIP pyotp not installed")
print("ALL PASS")
