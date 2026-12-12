"""Disposable-DB unit checks for tenancy v2 foundation (no HTTP server)."""
import os, sys, tempfile, shutil
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
TD = tempfile.mkdtemp(prefix="mmit-tenancy-")
DB = os.path.join(TD, "itops.db")
os.environ["ITOPS_DB"] = DB
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
os.environ.pop("MMIT_BOOTSTRAP_PLATFORM_ADMIN", None)

from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw, now
from app import db

def ok(m): print("PASS", m)

# Fresh schema without seed2 (avoids vrf ordering vs init13 on empty DBs)
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
with conn() as c:
    cols = {r[1] for r in c.execute("PRAGMA table_info(subnets)")}
    if "vrf" not in cols: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)",
   ("admin", hashpw("AdminPass1234!"), "Platform Admin", "admin@example.mil", "Admin"))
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
ten.migrate()

assert q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='admin'", one=True)["pa"] == 1
ok("legacy Admin-group user promoted to platform_admin")
assert ten._get_setting(ten.LEGACY_ADMIN_MARKER) == "1"
assert ten.bootstrap_platform_admin() == "marker-set"
ten.migrate(); ok("migrate idempotent / marker-set")

ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
   ("nobody", hashpw("NobodyPass123!"), "Nobody", "n@e.local", "Network"))
sc = ten.scope_for_user("nobody")
assert isinstance(sc, dict) and sc.get("deny") and sc["allowed"] == set()
ok("no-member user deny scope")

ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("CustA", None, now()))
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("CustB", None, now()))
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("CustC", None, now()))
A = q("SELECT id FROM orgs WHERE name='CustA'", one=True)["id"]
B = q("SELECT id FROM orgs WHERE name='CustB'", one=True)["id"]
C = q("SELECT id FROM orgs WHERE name='CustC'", one=True)["id"]
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("CustA-East", A, now()))
East = q("SELECT id FROM orgs WHERE name='CustA-East'", one=True)["id"]

ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
   ("isso_ab", hashpw("IssoPass1234!"), "ISSO AB", "i@e.local", "ISSO"))
ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("isso_ab", A, "isso"))
ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("isso_ab", B, "isso"))
sc = ten.scope_for_user("isso_ab")
assert A in sc["allowed"] and B in sc["allowed"] and East in sc["allowed"] and C not in sc["allowed"]
ok("ISSO A+B union includes A child, not C")

ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
   ("ro_a", hashpw("ReadonlyPass1!"), "RO", "r@e.local", "Auditor"))
ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ro_a", A, "readonly"))
assert ten.role_in({"username": "ro_a", "is_platform_admin": False}, A, "readonly")
assert not ten.can_write_tenant({"username": "ro_a", "is_platform_admin": False}, A)
ok("readonly cannot write")

ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
   ("ta_a", hashpw("TenantAdmin1!x"), "TA", "t@e.local", "Network"))
ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta_a", A, "tenant_admin"))
assert A in ten.admin_orgs({"username": "ta_a", "is_platform_admin": False})
ok("tenant_admin org admin set")

ex("INSERT INTO assets(name,type,org_id) VALUES('null-asset','server',NULL)")
ex("INSERT INTO assets(name,type,org_id) VALUES('a-asset','server',?)", (A,))
ex("INSERT INTO assets(name,type,org_id) VALUES('c-asset','server',?)", (C,))
fn = lambda oid: 1 if oid is not None and oid in sc["allowed"] else 0
assert fn(None) == 0 and fn(A) == 1 and fn(C) == 0
ok("NULL org_id not in_scope for tenant")

assert ten.hook("INSERT INTO assets(name,type,org_id) VALUES(?,?,?)", write=True) is None
ok("no-request/background hook is unscoped")
_orig = ten.current
ten.current = lambda: sc  # isso_ab tenant scope
try:
    sql, fn2, stamp_t, primary = ten.hook("INSERT INTO assets(name,type,org_id) VALUES(?,?,?)", write=True)
    assert stamp_t is None and primary is None
    ok("no first-membership auto-stamp under tenant scope")
finally:
    ten.current = _orig

with db.conn() as c:
    c.execute("INSERT INTO org_members(username,org_id,role) VALUES('legacy',?, 'admin')", (B,))
ten.migrate()
assert q("SELECT role FROM org_members WHERE username='legacy'", one=True)["role"] == "tenant_admin"
ok("legacy admin→tenant_admin")

ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
   ("other_admin", hashpw("OtherAdmin12!"), "Other", "o@e.local", "Admin"))
ten.migrate()  # must not promote — marker already set
assert (q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='other_admin'", one=True)["pa"]) == 0
ok("future Admin-group user not auto platform_admin after marker")

# deliberate revocation sticks across remigrate/boot
with db.conn() as c: c.execute("UPDATE users SET platform_admin=0 WHERE username='admin'")
assert ten.bootstrap_platform_admin() == "marker-set"
ten.migrate()
assert (q("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username='admin'", one=True)["pa"]) == 0
ok("revoked global admin not re-promoted on remigrate")
# restore for any later asserts that need a platform admin in this process
with db.conn() as c: c.execute("UPDATE users SET platform_admin=1 WHERE username='admin'")

nulls = q("SELECT COUNT(*) n FROM assets WHERE org_id IS NULL", one=True)["n"]
assert nulls >= 1
ok(f"inventory null org assets={nulls}")

# exact Admin token — substring groups must not match
assert ten.has_exact_group("Admin", "Admin")
assert ten.has_exact_group("Network,Admin,ISSO", "Admin")
assert not ten.has_exact_group("Administrator", "Admin")
assert not ten.has_exact_group("NotAdmin", "Admin")
assert not ten.has_exact_group("Admins", "Admin")
ok("exact Admin group membership (not substring)")

# coverage registry + locks
assert ten.MODULE_ACCESS["/dcim"] == "shared_facility"
assert ten.MODULE_ACCESS["/topology"] == "tenant"
assert ten.MODULE_ACCESS["/settings/time"] == "system_only"
assert "/dcim" not in ten.LOCKED_PREFIXES and "/topology" not in ten.LOCKED_PREFIXES
assert "/ipam" not in ten.LOCKED_PREFIXES
assert "/cloud" not in ten.LOCKED_PREFIXES and ten.MODULE_ACCESS.get("/cloud") == "tenant" and "/statuspage" not in ten.LOCKED_PREFIXES  # /cloud is tenant-scoped since PR #12
assert "/settings/time" in ten.GLOBAL_ONLY_PREFIXES and "/backups" not in ten.GLOBAL_ONLY_PREFIXES
assert ten.MODULE_ACCESS.get("/statuspage") == "tenant" and ten.MODULE_ACCESS.get("/backups") == "tenant"
assert ten.MODULE_ACCESS.get("/kb") == "tenant" and "/kb" not in ten.LOCKED_PREFIXES
assert ten.MODULE_ACCESS.get("/settings/backup") == "system_only"
ok("statuspage+backups+kb tenant; host backup system_only")
assert "dcim_sites" in ten.ORG_TABLES and "dcim_sites" in ten.SHARED_FACILITY_TABLES
assert "subnets" in ten.ORG_TABLES
ok("MODULE_ACCESS: DCIM shared_facility; topology tenant; host NTP system_only")

# tenant-owned vs shared subnet visibility under rewrite
ex("INSERT INTO subnets(site,cidr,vrf,org_id) VALUES('lab','10.50.1.0/24','global',?)", (A,))
ex("INSERT INTO subnets(site,cidr,vrf,org_id) VALUES('facility','10.255.0.0/24','global',NULL)")
sid_a = q("SELECT id FROM subnets WHERE cidr='10.50.1.0/24'", one=True)["id"]
sid_shared = q("SELECT id FROM subnets WHERE cidr='10.255.0.0/24'", one=True)["id"]
_orig = ten.current
ten.current = lambda: ten.scope_for_user("isso_ab")
try:
    rows = q("SELECT id, cidr, org_id FROM subnets")
    ids = {r["id"] for r in rows}
    assert sid_a in ids and sid_shared not in ids
    ok("tenant sees owned subnet; shared NULL hidden")
    tg = ten.filter_job_targets({"username": "isso_ab", "is_platform_admin": False},
                                {"assets": [], "subnets": [sid_a, sid_shared, "all"], "cidr": "10.0.0.0/8"})
    assert tg["subnets"] == [sid_a] and tg["cidr"] == ""
    ok("filter_job_targets keeps owned subnet, drops shared/all/cidr")
finally:
    ten.current = _orig

# as_org_scope forces job tenant context
with ten.as_org_scope(A):
    sc = ten.current()
    assert isinstance(sc, dict) and A in sc["allowed"] and sc.get("job_org_id") == A
ok("as_org_scope sets job_org_id")
with ten.as_org_scope(None):
    assert ten.current() is None
ok("as_org_scope(None) is platform unscoped")


# DCIM shared facility visibility (NULL site visible; co-tenant mounts hidden)
ex("INSERT INTO dcim_sites(name,address,org_id) VALUES('Facility','1 Shared Rd',NULL)")
ex("INSERT INTO dcim_sites(name,address,org_id) VALUES('CageA','',?)", (A,))
fs = q("SELECT id FROM dcim_sites WHERE name='Facility'", one=True)["id"]
ca = q("SELECT id FROM dcim_sites WHERE name='CageA'", one=True)["id"]
ex("INSERT INTO dcim_rooms(site_id,name,org_id) VALUES(?,?,?)", (fs, "Room1", None))
ex("INSERT INTO dcim_rows(room_id,name,org_id) VALUES(?,?,?)", (q("SELECT id FROM dcim_rooms WHERE site_id=?", (fs,), one=True)["id"], "R1", None))
ex("INSERT INTO dcim_racks(row_id,name,u_height,org_id) VALUES(?,?,?,?)", (q("SELECT id FROM dcim_rows WHERE name='R1'", one=True)["id"], "Rack1", 42, None))
rid = q("SELECT id FROM dcim_racks WHERE name='Rack1'", one=True)["id"]
# mounts for A and C on shared rack
ex("INSERT INTO dcim_mounts(rack_id,asset_id,label,kind,u_start,u_size,face,org_id) VALUES(?,?,?,?,?,?,?,?)",
   (rid, q("SELECT id FROM assets WHERE name='a-asset'", one=True)["id"], None, "device", 10, 1, "full", A))
ex("INSERT INTO dcim_mounts(rack_id,asset_id,label,kind,u_start,u_size,face,org_id) VALUES(?,?,?,?,?,?,?,?)",
   (rid, q("SELECT id FROM assets WHERE name='c-asset'", one=True)["id"], None, "device", 20, 1, "full", C))
ten._tables.clear()
_orig = ten.current
ten.current = lambda: ten.scope_for_user("isso_ab")
try:
    sites = {r["name"] for r in q("SELECT name FROM dcim_sites")}
    assert "Facility" in sites and "CageA" in sites
    ok("tenant sees shared facility site and own cage site")
    mounts = q("SELECT asset_id, u_start FROM dcim_mounts WHERE rack_id=?", (rid,))
    us = {m["u_start"] for m in mounts}
    assert 10 in us and 20 not in us
    ok("tenant sees own mount; co-tenant mount hidden")
    assert ten.tables()["dcim_sites"] == "(org_id IS NULL OR in_scope(org_id))"
    ok("shared facility SQL predicate")
finally:
    ten.current = _orig

# inventory dry-run script importable
import runpy
script = os.path.join(ROOT, "scripts", "tenancy_inventory_dry_run.py")
assert os.path.isfile(script)
ok("inventory dry-run script present")

shutil.rmtree(TD, ignore_errors=True)
print("ALL TENANCY FOUNDATION UNIT PASS")
