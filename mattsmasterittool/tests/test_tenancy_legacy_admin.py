"""Regression: one-time legacy Admin→platform_admin migration + no escalation."""
import os, sys, tempfile, shutil
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
TD = tempfile.mkdtemp(prefix="mmit-legacy-admin-")
os.environ["ITOPS_DB"] = os.path.join(TD, "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
os.environ.pop("MMIT_BOOTSTRAP_PLATFORM_ADMIN", None)

from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw, now
from app import db

def ok(m): print("PASS", m)

with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
with conn() as c:
    cols = {r[1] for r in c.execute("PRAGMA table_info(subnets)")}
    if "vrf" not in cols: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
# Two legacy Admin-group accounts + one substring decoy + one Network-only
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)",
   ("admin", hashpw("AdminPass1234!"), "A", "a@e.local", "Admin"))
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)",
   ("boss", hashpw("BossPass12345!"), "B", "b@e.local", "Network,Admin"))
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)",
   ("decoy", hashpw("DecoyPass1234!"), "D", "d@e.local", "Administrator"))
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)",
   ("netonly", hashpw("NetOnlyPass12!"), "N", "n@e.local", "Network"))

from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.p4 import tenancy as ten

# First migrate promotes exact Admin only
assert q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='admin'", one=True)["pa"] == 1
assert q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='boss'", one=True)["pa"] == 1
assert q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='decoy'", one=True)["pa"] == 0
assert q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='netonly'", one=True)["pa"] == 0
assert ten._get_setting(ten.LEGACY_ADMIN_MARKER) == "1"
ok("legacy migrate promotes exact Admin group only")

# Remigrate / reboot simulation does not change flags after revoke
with db.conn() as c:
    c.execute("UPDATE users SET platform_admin=0 WHERE username='boss'")
ten.migrate(); ten.bootstrap_platform_admin()
assert q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='boss'", one=True)["pa"] == 0
ok("revoked global admin stays revoked after remigrate")

# Future Admin-group user not promoted
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
   ("newbie", hashpw("NewbiePass123!"), "New", "new@e.local", "Admin"))
ten.migrate()
assert q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='newbie'", one=True)["pa"] == 0
ok("future Admin-group user not promoted")

# Tenant-admin privilege escalation: cannot grant global admin via platform-admin route without flag
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("CustA", None, now()))
oid = q("SELECT id FROM orgs WHERE name='CustA'", one=True)["id"]
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
   ("ta", hashpw("TenantAdm1234!"), "TA", "ta@e.local", "Network"))
ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", oid, "tenant_admin"))
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("CustB", None, now()))
oid_b = q("SELECT id FROM orgs WHERE name='CustB'", one=True)["id"]

u_ta = {"username": "ta", "is_platform_admin": False, "is_admin": False}
# admin_orgs for ta should be CustA subtree only
assert oid in ten.admin_orgs(u_ta) and oid_b not in ten.admin_orgs(u_ta)
ok("tenant_admin admin_orgs limited to own tenant")

# Simulate require_platform
try:
    ten.require_platform(u_ta)
    raise SystemExit("tenant_admin should not pass require_platform")
except Exception as e:
    assert getattr(e, "status_code", None) == 403 or "Platform" in str(e) or "admin" in str(e).lower()
ok("tenant_admin blocked from require_platform")

# _can other tenant
assert not ten._can(u_ta, oid_b)
ok("tenant_admin cannot _can other tenant")

shutil.rmtree(TD, ignore_errors=True)
print("ALL LEGACY ADMIN MIGRATION PASS")
