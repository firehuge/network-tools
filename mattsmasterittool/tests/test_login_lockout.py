"""SQLite login lockout is shared across connections (multi-worker), not just process memory."""
import os, sys, tempfile, time
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
td = tempfile.mkdtemp(prefix="mmit-lockout-")
os.environ["ITOPS_DB"] = os.path.join(td, "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"

from app.db import conn
from app import security as sec

class _Client:
    def __init__(self, host): self.host = host
class Req:
    def __init__(self, ip="203.0.113.9"):
        self.headers = {}
        self.client = _Client(ip)

def ok(m): print("PASS", m)

sec.migrate_lockout()
# tables exist
with conn() as c:
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
assert "login_fail" in names and "login_lock" in names
ok("lockout tables created")

req = Req()
user = "lockstore_nosuch_user"
assert sec.login_is_locked(req, user) is False
for i in range(sec.LOGIN_MAX_FAIL - 1):
    sec.login_register_failure(req, user)
    assert sec.login_is_locked(req, user) is False, i
ok("7 failures do not lock")
sec.login_register_failure(req, user)
assert sec.login_is_locked(req, user) is True
ok("8th failure locks in this process")

# Fresh module-level memory would be empty; a new 'worker' reading the same DB must still see the lock.
sec._fail.clear(); sec._lock_until.clear()
assert sec.login_is_locked(req, user) is True
ok("lock visible after clearing in-memory cache (shared SQLite)")

# Other username / other IP not locked
assert sec.login_is_locked(Req(), "someone_else") is False
assert sec.login_is_locked(Req("198.51.100.7"), user) is False
ok("lock is scoped to ip|username")

sec.login_register_success(req, user)
assert sec.login_is_locked(req, user) is False
with conn() as c:
    assert c.execute("SELECT COUNT(*) n FROM login_fail WHERE k=?", (sec.login_key(req, user),)).fetchone()["n"] == 0
    assert c.execute("SELECT COUNT(*) n FROM login_lock WHERE k=?", (sec.login_key(req, user),)).fetchone()["n"] == 0
ok("success clears fail rows and lock")

# Expired lock is not honored
k = sec.login_key(req, "expired_lock_user")
with conn() as c:
    c.execute("INSERT INTO login_lock(k, until) VALUES(?,?)", (k, time.time() - 10))
assert sec.login_is_locked(req, "expired_lock_user") is False
ok("expired lock row is ignored")

print("ALL LOGIN LOCKOUT STORE PASS")
