"""Sign-in protection unit tests (app/authguard.py): lockouts with backoff, no enumeration, spoof-proof addresses, admin allowlist,
session rotation / absolute timeout / revocation, constant-ish login timing, fail2ban log format, deduplicated alerts."""
import os, re, sys, tempfile, time, statistics
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
td = tempfile.mkdtemp(prefix="mmit-authguard-")
os.environ["ITOPS_DB"] = os.path.join(td, "itops.db")
os.environ["MMIT_AUTH_LOG"] = os.path.join(td, "auth.log")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
for k in ("MMIT_LOCK_THRESHOLD_ADDRESS", "MMIT_LOCK_THRESHOLD_ACCOUNT", "MMIT_LOCK_THRESHOLD_PAIR"):
    os.environ.pop(k, None)

import app.main  # noqa: F401  (import the app first: seeding imports main_p2, which needs main loaded)
from app.db import conn, init, hashpw, ex
init()
from app import authguard as ag

class _C:
    def __init__(self, host): self.host = host
class Req:
    def __init__(self, ip="203.0.113.9", **hdr):
        self.client = _C(ip); self.headers = hdr; self.session = {}

def ok(m): print("PASS", m)
def setset(k, v): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v)); ag.flush_cache()
def reset():
    with conn() as c:
        for t in ("auth_fail", "auth_lock", "auth_event", "revoked_session", "session_floor", "alerts"): c.execute(f"DELETE FROM {t}")
    ag.flush_cache()

# --- schema is idempotent and replaces the old tables
ag.migrate(); ag.migrate()
with conn() as c:
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
assert {"auth_fail", "auth_lock", "auth_event", "revoked_session", "session_floor"} <= names and not ({"login_fail", "login_lock"} & names)
ok("migrate is idempotent; old login_fail/login_lock tables dropped")

# --- pair lock: 5 failures, then even a correct password is refused until it ends; exponential repeat
reset(); r = Req("198.51.100.7")
for i in range(4):
    ag.register_failure(r, "alice"); assert ag.blocked_seconds(r, "alice") == 0, i
ag.register_failure(r, "alice"); w = ag.blocked_seconds(r, "alice")
assert 55 <= w <= 61, w
assert ag.blocked_seconds(Req("198.51.100.8"), "bob") == 0, "unrelated address+account stays open"
ok("5th failure locks the address+account pair for ~60 s")
with conn() as c: c.execute("UPDATE auth_lock SET until=? WHERE scope='pair'", (time.time() - 1,))
for i in range(5): ag.register_failure(r, "alice")
w2 = ag.blocked_seconds(r, "alice"); assert 115 <= w2 <= 121, w2
with conn() as c: c.execute("UPDATE auth_lock SET until=? WHERE scope='pair'", (time.time() - 1,))
for i in range(5): ag.register_failure(r, "alice")
w3 = ag.blocked_seconds(r, "alice"); assert 235 <= w3 <= 241, w3
ok("repeat lockouts double: 60 s, 120 s, 240 s")
setset("sec_lock_max_minutes", "3")
with conn() as c: c.execute("UPDATE auth_lock SET until=? WHERE scope='pair'", (time.time() - 1,))
for i in range(5): ag.register_failure(r, "alice")
assert ag.blocked_seconds(r, "alice") <= 181
ok("lock length is capped by 'longest lockout'")
setset("sec_lock_max_minutes", "60")

# --- locks never reveal whether an account exists; distributed guessing against one account is caught
reset()
for i in range(10): ag.register_failure(Req(f"192.0.2.{i+1}"), "ghost-account-xyz")   # 10 different addresses, one name that does not exist
assert ag.blocked_seconds(Req("192.0.2.200"), "ghost-account-xyz") > 0
assert ag.blocked_seconds(Req("192.0.2.200"), "someone-else") == 0
ok("10 addresses against one account name lock that name (existing or not)")
reset()
for i in range(30): ag.register_failure(Req("192.0.2.99"), f"user{i}")                 # credential stuffing: one address, many names
assert ag.blocked_seconds(Req("192.0.2.99"), "brand-new-name") > 0
assert 295 <= ag.blocked_seconds(Req("192.0.2.99"), "brand-new-name") <= 301
ok("30 failures from one address lock the address for 5 min whatever name is tried")

# --- success clears only the pair, an address that guessed one password does not reset its totals
reset(); r = Req("198.51.100.20")
for i in range(3): ag.register_failure(r, "carol")
ag.register_success(r, "carol")
with conn() as c:
    assert c.execute("SELECT COUNT(*) FROM auth_fail WHERE scope='pair'").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM auth_fail WHERE scope='address'").fetchone()[0] == 3
ok("success clears the pair only; address/account totals keep counting")

# --- admin unlock
reset(); r = Req("198.51.100.30")
for i in range(5): ag.register_failure(r, "dave")
lk = [l for l in ag.list_locks() if l["scope"] == "pair"]; assert len(lk) == 1
assert ag.unlock("pair", lk[0]["key"], "admin") is True and ag.blocked_seconds(r, "dave") == 0
assert ag.unlock("pair", lk[0]["key"], "admin") is False
assert any(e["kind"] == "UNLOCK" for e in ag.recent_events(10))
ok("admin unlock clears the lock and is logged")

# --- the address is the socket peer; X-Forwarded-For cannot be used to dodge or to frame another address
r1 = Req("198.51.100.40", **{"x-forwarded-for": "1.2.3.4"})
assert ag.client_ip(r1) == "198.51.100.40"
reset()
for i in range(5): ag.register_failure(Req("198.51.100.41", **{"x-forwarded-for": f"10.9.8.{i}"}), "erin")
assert ag.blocked_seconds(Req("198.51.100.41", **{"x-forwarded-for": "10.0.0.1"}), "erin") > 0
ok("rotating X-Forwarded-For does not bypass the limits")

# --- admin network allowlist
nets, bad = ag.parse_allowlist("10.0.0.0/8, 203.0.113.7  2001:db8::/32 nonsense")
assert len(nets) == 3 and bad == ["nonsense"]
assert ag.ip_in("10.4.5.6", nets) and ag.ip_in("203.0.113.7", nets) and ag.ip_in("2001:db8::1", nets) and not ag.ip_in("198.51.100.1", nets)
setset("sec_admin_ip_allowlist", "10.0.0.0/8")
adm = {"platform_admin": 1, "groups": ""}; adm2 = {"platform_admin": 0, "groups": "Network,Admin"}; usr = {"platform_admin": 0, "groups": "Network"}
assert not ag.admin_ip_ok(Req("198.51.100.1"), adm) and not ag.admin_ip_ok(Req("198.51.100.1"), adm2)
assert ag.admin_ip_ok(Req("10.1.1.1"), adm) and ag.admin_ip_ok(Req("198.51.100.1"), usr)
setset("sec_admin_ip_allowlist", ""); assert ag.admin_ip_ok(Req("198.51.100.1"), adm)
ok("admin allowlist: admins outside the list refused, other users and an empty list unaffected")

# --- sessions: rotation, absolute lifetime, logout revocation, sign-out-everywhere
r = Req(); r.session.update({"_csrf": "tok", "uid": 5, "mfa_uid": 9, "preview_role": "Auditor", "stale": 1})
ag.new_session(r, uid=7)
assert r.session["uid"] == 7 and r.session["_csrf"] == "tok" and "preview_role" not in r.session and "mfa_uid" not in r.session and "stale" not in r.session
sid1 = r.session["_sid"]; ag.new_session(r, uid=7); assert r.session["_sid"] != sid1
ok("login replaces the whole session (new id, stale keys dropped, CSRF token kept)")
assert ag.session_problem(r.session) is None
r.session["_login_ts"] = time.time() - ag.absolute_secs() - 5; assert ag.session_problem(r.session) == "absolute"
ok("sessions end after the absolute lifetime even when active")
r = Req(); ag.new_session(r, uid=7); ag.revoke_session(r.session); assert ag.session_problem(r.session) == "revoked"
r2 = Req(); ag.new_session(r2, uid=7); assert ag.session_problem(r2.session) is None
ag.revoke_user_sessions(7); assert ag.session_problem(r2.session) == "revoked"
r3 = Req(); time.sleep(0.01); ag.new_session(r3, uid=7); assert ag.session_problem(r3.session) is None
ok("logout revokes that cookie; sign-out-everywhere revokes older sessions only")
legacy = Req(); legacy.session["uid"] = 3
assert ag.session_problem(legacy.session) is None and legacy.session["_sid"] and legacy.session["_login_ts"]
ok("sessions from older login paths are stamped on first use (no mass logout on upgrade)")
setset("sec_session_absolute_hours", "2"); assert ag.absolute_secs() == 7200; setset("sec_session_absolute_hours", "12")
assert ag.mfa_pending_ok({"mfa_uid": 1, "mfa_ts": time.time()}) and not ag.mfa_pending_ok({"mfa_uid": 1, "mfa_ts": time.time() - 301})
ok("half-finished MFA sign-in expires after 5 minutes")

# --- constant-ish timing: unknown account costs a bcrypt compare like a real one
real = {"pw_hash": hashpw("correct horse battery 9")}
def t(u, n=4):
    xs = []
    for _ in range(n):
        s = time.perf_counter(); assert ag.verify_password(u, "wrong-password-1") is False; xs.append(time.perf_counter() - s)
    return statistics.median(xs)
t_real, t_none, t_nohash = t(real), t(None), t({"pw_hash": None})
assert t_none > 0.5 * t_real and t_nohash > 0.5 * t_real, (t_real, t_none, t_nohash)
assert ag.verify_password(real, "correct horse battery 9") is True
ok(f"unknown-account login costs {t_none/t_real:.2f}x a real wrong password (bcrypt on both)")

# --- fail2ban-friendly log line
reset(); open(os.environ["MMIT_AUTH_LOG"], "w").close(); ag.register_failure(Req("198.51.100.77"), 'bad"user\nforged LOGIN_OK ip=1.1.1.1')
txt = open(os.environ["MMIT_AUTH_LOG"]).read()
lines = [l for l in txt.splitlines() if " mmit-auth: " in l]
assert lines and all(re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4} mmit-auth: [A-Z_]+ ip=\S+ user=\"[^\" \n]*\"", l) for l in lines), lines
assert not any("forged LOGIN_OK" in l and l.split("mmit-auth: ")[1].startswith("LOGIN_OK") for l in lines) and len(lines) == txt.count("\n"), "log injection"
assert re.search(r"mmit-auth: LOGIN_FAIL ip=198\.51\.100\.77 user=", txt)
ok("auth log: one line per event, ISO time + 'mmit-auth: EVENT ip=<addr> user=\"..\"', no log injection through the username")

# --- alerts: one attack alert per day, never one per attempt; suspect-login alert once per account
reset()
for n in range(4):
    for i in range(5): ag.register_failure(Req(f"203.0.113.{10+n}"), f"victim{n}")
with conn() as c:
    kinds = [r[0] for r in c.execute("SELECT kind FROM alerts")]
assert kinds.count("AUTH_ATTACK") == 1, kinds
ok("4 separate lockouts raise exactly one AUTH_ATTACK alert")
reset(); r = Req("203.0.113.50")
with conn() as c:
    for i in range(9): c.execute("INSERT INTO auth_event(ts, kind, ip, username, detail) VALUES(?,?,?,?,?)", (time.time(), "LOGIN_FAIL", "198.51.100.5", "frank", ""))
ag.register_success(r, "frank"); ag.register_success(r, "frank")
with conn() as c:
    assert [x[0] for x in c.execute("SELECT kind FROM alerts")].count("AUTH_SUSPECT_LOGIN") == 1
ok("success right after a failure burst raises one AUTH_SUSPECT_LOGIN alert per account per day")
reset(); ag.register_success(Req(), "grace")
with conn() as c: assert c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
ok("an ordinary login raises no alert")

# --- docs exposure gate
os.environ.pop("MMIT_API_DOCS", None)
assert ag.docs_allowed({}) is False and ag.docs_allowed({"uid": 99999}) is False
uid = ex("INSERT INTO users(username,pw_hash,name,groups,platform_admin) VALUES('docadm','x','d','Admin',1)")
uid2 = ex("INSERT INTO users(username,pw_hash,name,groups,platform_admin) VALUES('docusr','x','d','Network',0)")
assert ag.docs_allowed({"uid": uid}) is True and ag.docs_allowed({"uid": uid2}) is False
ok("API docs / openapi.json: administrators only")
print("AUTHGUARD OK")
