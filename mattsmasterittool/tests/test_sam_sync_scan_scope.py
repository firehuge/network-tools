"""Org-scoped sync_scan: tenant A cannot wipe/rebuild tenant B's scan inventory.

Disposable DB — no HTTP. /licenses remains temporary_denied; this only covers the
callable unit that must be safe before any unlock.
"""
import os, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
TD = tempfile.mkdtemp(prefix="mmit-sync-scan-")
DB = os.path.join(TD, "itops.db")
os.environ["ITOPS_DB"] = DB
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

# Two orgs, one asset each, scanner targets+pkgs, preexisting scan rows
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("SyncA", None, now()))
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("SyncB", None, now()))
oa = q("SELECT id FROM orgs WHERE name='SyncA'", one=True)["id"]
ob = q("SELECT id FROM orgs WHERE name='SyncB'", one=True)["id"]
ex("INSERT INTO assets(name,type,org_id) VALUES(?,?,?)", ("host-a", "server", oa))
ex("INSERT INTO assets(name,type,org_id) VALUES(?,?,?)", ("host-b", "server", ob))
aa = q("SELECT id FROM assets WHERE name='host-a'", one=True)["id"]
ab = q("SELECT id FROM assets WHERE name='host-b'", one=True)["id"]

# vs_targets / vs_pkgs (schema from vulnscan init)
ex("INSERT INTO vs_targets(asset_id,host,enabled,ecosystem,last_scan) VALUES(?,?,1,'Linux',?)",
   (aa, "host-a.example", now()))
ex("INSERT INTO vs_targets(asset_id,host,enabled,ecosystem,last_scan) VALUES(?,?,1,'Linux',?)",
   (ab, "host-b.example", now()))
ta = q("SELECT id FROM vs_targets WHERE asset_id=?", (aa,), one=True)["id"]
tb = q("SELECT id FROM vs_targets WHERE asset_id=?", (ab,), one=True)["id"]
ex("INSERT INTO vs_pkgs(target_id,name,version,ecosystem) VALUES(?,?,?,?)",
   (ta, "openssl", "1.1.1", "deb"))
ex("INSERT INTO vs_pkgs(target_id,name,version,ecosystem) VALUES(?,?,?,?)",
   (ta, "bash", "5.0", "deb"))
ex("INSERT INTO vs_pkgs(target_id,name,version,ecosystem) VALUES(?,?,?,?)",
   (tb, "openssl", "3.0.0", "deb"))
ex("INSERT INTO vs_pkgs(target_id,name,version,ecosystem) VALUES(?,?,?,?)",
   (tb, "curl", "7.88", "deb"))

# Stale scan rows for both tenants (would be wiped by old global DELETE)
ex("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen) VALUES('scan',?,?,?,?,?)",
   ("host-a.example", aa, "stale-a", "0", now()))
ex("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen) VALUES('scan',?,?,?,?,?)",
   ("host-b.example", ab, "stale-b", "0", now()))
# Non-scan import row must survive any sync
ex("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen) VALUES('import',?,?,?,?,?)",
   ("host-b.example", ab, "keep-import", "1", now()))

from app.p4 import licenses as lic

# --- org-scoped: SyncA only ---
r = lic.sync_scan(org_id=oa)
assert r["mode"] == "org" and oa in r["org_ids"] and ob not in r["org_ids"], r
assert r["inserted"] == 2, r  # openssl + bash for A
ok(f"org sync_scan SyncA deleted={r['deleted']} inserted={r['inserted']}")

a_rows = q("SELECT software, version FROM sam_inventory WHERE source='scan' AND asset_id=? ORDER BY software", (aa,))
assert {x["software"] for x in a_rows} == {"bash", "openssl"}, a_rows
assert not any(x["software"] == "stale-a" for x in a_rows)
ok("SyncA scan inventory rebuilt from vs_pkgs; stale-a gone")

b_scan = q("SELECT software FROM sam_inventory WHERE source='scan' AND asset_id=?", (ab,))
assert len(b_scan) == 1 and b_scan[0]["software"] == "stale-b", b_scan
ok("SyncB scan rows untouched by SyncA sync_scan")

imp = q("SELECT software FROM sam_inventory WHERE source='import' AND asset_id=?", (ab,))
assert len(imp) == 1 and imp[0]["software"] == "keep-import"
ok("import rows never deleted by sync_scan")

# --- tenant_scope via as_org_scope(SyncB): rebuild B, leave A alone ---
a_before = q("SELECT software, version FROM sam_inventory WHERE source='scan' AND asset_id=? ORDER BY software", (aa,))
with ten.as_org_scope(ob):
    r2 = lic.sync_scan()  # no org_id → tenant_scope
assert r2["mode"] == "tenant_scope" and set(r2["org_ids"]) == set(ten.subtree([ob])), r2
assert r2["inserted"] == 2, r2  # openssl + curl
ok(f"tenant_scope SyncB deleted={r2['deleted']} inserted={r2['inserted']}")

a_after = q("SELECT software, version FROM sam_inventory WHERE source='scan' AND asset_id=? ORDER BY software", (aa,))
assert [(x["software"], x["version"]) for x in a_before] == [(x["software"], x["version"]) for x in a_after]
ok("SyncA scan inventory unchanged after SyncB tenant_scope sync")

b_rows = q("SELECT software FROM sam_inventory WHERE source='scan' AND asset_id=? ORDER BY software", (ab,))
assert {x["software"] for x in b_rows} == {"curl", "openssl"}, b_rows
assert not any(x["software"] == "stale-b" for x in b_rows)
ok("SyncB scan inventory rebuilt; stale-b gone")

# --- empty allowed set inserts/deletes nothing ---
tok = ten._forced_scope.set({"allowed": set(), "roles": {}, "admin_orgs": set(), "deny": False, "job_org_id": None})
try:
    r3 = lic.sync_scan()
finally:
    ten._forced_scope.reset(tok)
assert r3["mode"] == "empty" and r3["deleted"] == 0 and r3["inserted"] == 0, r3
ok("empty tenant scope is no-op")

# Confirm A/B still intact after empty
assert len(q("SELECT id FROM sam_inventory WHERE source='scan' AND asset_id=?", (aa,))) == 2
assert len(q("SELECT id FROM sam_inventory WHERE source='scan' AND asset_id=?", (ab,))) == 2
ok("empty scope left both tenants' scan rows intact")

# --- platform full rebuild replaces both ---
r4 = lic.sync_scan()  # no scope → platform
assert r4["mode"] == "platform" and r4["inserted"] == 4, r4
ok(f"platform sync_scan deleted={r4['deleted']} inserted={r4['inserted']}")
all_scan = q("SELECT asset_id, software FROM sam_inventory WHERE source='scan' ORDER BY asset_id, software")
assert len(all_scan) == 4
assert {x["software"] for x in all_scan if x["asset_id"] == aa} == {"bash", "openssl"}
assert {x["software"] for x in all_scan if x["asset_id"] == ab} == {"curl", "openssl"}
ok("platform rebuild covers both tenants from vs_pkgs")
assert q("SELECT COUNT(*) n FROM sam_inventory WHERE source='import'", one=True)["n"] == 1
ok("platform rebuild still preserves import rows")

# Idempotent: second platform sync same counts
r5 = lic.sync_scan()
assert r5["mode"] == "platform" and r5["inserted"] == 4
assert len(q("SELECT id FROM sam_inventory WHERE source='scan'")) == 4
ok("platform sync_scan idempotent")

# Idempotent org sync
r6 = lic.sync_scan(org_id=oa)
assert r6["inserted"] == 2 and len(q("SELECT id FROM sam_inventory WHERE source='scan' AND asset_id=?", (aa,))) == 2
assert len(q("SELECT id FROM sam_inventory WHERE source='scan' AND asset_id=?", (ab,))) == 2
ok("org sync_scan idempotent and does not touch other tenant")


# --- adversarial: explicit org_id must be authorized (not SQL-only) ---
def _tenant_scope(oids, roles, job=False):
    allowed = set()
    for o in oids:
        allowed |= set(ten.subtree([o]))
    sc = {"allowed": allowed, "roles": dict(roles), "admin_orgs": set(), "deny": False}
    if job:
        sc["job_org_id"] = next(iter(oids))
    return ten._forced_scope.set(sc)

# Seed scan rows again for cross-tenant probe (platform rebuilt both earlier)
def _scan_count(aid):
    return q("SELECT COUNT(*) n FROM sam_inventory WHERE source='scan' AND asset_id=?", (aid,), one=True)["n"]

# Ensure both have scan rows
assert _scan_count(aa) == 2 and _scan_count(ab) == 2

tok = _tenant_scope([oa], {oa: "tenant_admin"})
try:
    bad = lic.sync_scan(org_id=ob)  # SyncA admin asks for SyncB
finally:
    ten._forced_scope.reset(tok)
assert bad["mode"] == "denied" and bad.get("error") == "org_out_of_scope", bad
assert _scan_count(ab) == 2 and _scan_count(aa) == 2
ok("tenant A explicit org_id=B denied; neither inventory touched")

# Same under as_org_scope(A) — job scope still must not accept foreign org_id
with ten.as_org_scope(oa):
    bad2 = lic.sync_scan(org_id=ob)
assert bad2["mode"] == "denied" and bad2.get("error") == "org_out_of_scope", bad2
assert _scan_count(ab) == 2
ok("as_org_scope(A) + org_id=B denied")

# --- readonly cannot rebuild ---
tok = _tenant_scope([oa], {oa: "readonly"})
try:
    ro1 = lic.sync_scan()
    ro2 = lic.sync_scan(org_id=oa)
finally:
    ten._forced_scope.reset(tok)
assert ro1["mode"] == "denied" and ro1.get("error") == "readonly", ro1
assert ro2["mode"] == "denied" and ro2.get("error") == "readonly", ro2
assert _scan_count(aa) == 2
ok("readonly tenant cannot trigger rebuild (implicit or explicit)")

# operator can rebuild own org
tok = _tenant_scope([oa], {oa: "operator"})
try:
    # mark stale then rebuild
    ex("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen) VALUES('scan',?,?,?,?,?)",
       ("host-a.example", aa, "stale-ro", "0", now()))
    op = lic.sync_scan(org_id=oa)
finally:
    ten._forced_scope.reset(tok)
assert op["mode"] == "org" and op["inserted"] == 2, op
assert not q("SELECT 1 FROM sam_inventory WHERE software='stale-ro'", one=True)
assert _scan_count(ab) == 2
ok("operator may rebuild own org; sibling untouched")

# --- parent / child / sibling membership ---
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("SyncParent", None, now()))
op_id = q("SELECT id FROM orgs WHERE name='SyncParent'", one=True)["id"]
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("SyncChildA", op_id, now()))
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("SyncChildB", op_id, now()))
oca = q("SELECT id FROM orgs WHERE name='SyncChildA'", one=True)["id"]
ocb = q("SELECT id FROM orgs WHERE name='SyncChildB'", one=True)["id"]
ex("INSERT INTO assets(name,type,org_id) VALUES(?,?,?)", ("host-ca", "server", oca))
ex("INSERT INTO assets(name,type,org_id) VALUES(?,?,?)", ("host-cb", "server", ocb))
aca = q("SELECT id FROM assets WHERE name='host-ca'", one=True)["id"]
acb = q("SELECT id FROM assets WHERE name='host-cb'", one=True)["id"]
ex("INSERT INTO vs_targets(asset_id,host,enabled,ecosystem,last_scan) VALUES(?,?,1,'Linux',?)", (aca, "host-ca.example", now()))
ex("INSERT INTO vs_targets(asset_id,host,enabled,ecosystem,last_scan) VALUES(?,?,1,'Linux',?)", (acb, "host-cb.example", now()))
tca = q("SELECT id FROM vs_targets WHERE asset_id=?", (aca,), one=True)["id"]
tcb = q("SELECT id FROM vs_targets WHERE asset_id=?", (acb,), one=True)["id"]
ex("INSERT INTO vs_pkgs(target_id,name,version,ecosystem) VALUES(?,?,?,?)", (tca, "nginx", "1.0", "deb"))
ex("INSERT INTO vs_pkgs(target_id,name,version,ecosystem) VALUES(?,?,?,?)", (tcb, "redis", "7.0", "deb"))
ex("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen) VALUES('scan',?,?,?,?,?)",
   ("host-ca.example", aca, "stale-ca", "0", now()))
ex("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen) VALUES('scan',?,?,?,?,?)",
   ("host-cb.example", acb, "stale-cb", "0", now()))

# Assigned only to ChildA — cannot sync sibling ChildB or parent
tok = _tenant_scope([oca], {oca: "tenant_admin"})
try:
    sib = lic.sync_scan(org_id=ocb)
    par = lic.sync_scan(org_id=op_id)
    own = lic.sync_scan(org_id=oca)
finally:
    ten._forced_scope.reset(tok)
assert sib["mode"] == "denied" and sib.get("error") == "org_out_of_scope", sib
assert par["mode"] == "denied" and par.get("error") == "org_out_of_scope", par
assert own["mode"] == "org" and own["inserted"] == 1, own
assert q("SELECT software FROM sam_inventory WHERE source='scan' AND asset_id=?", (aca,), one=True)["software"] == "nginx"
assert q("SELECT software FROM sam_inventory WHERE source='scan' AND asset_id=?", (acb,), one=True)["software"] == "stale-cb"
ok("child assignee: sibling+parent org_id denied; own child rebuild ok")

# Parent tenant_admin may scoped-sync a child
tok = _tenant_scope([op_id], {op_id: "tenant_admin"})
try:
    # parent allowed includes both children via subtree
    assert oca in set(ten.subtree([op_id])) and ocb in set(ten.subtree([op_id]))
    ch = lic.sync_scan(org_id=ocb)
finally:
    ten._forced_scope.reset(tok)
assert ch["mode"] == "org" and ch["inserted"] == 1, ch
assert q("SELECT software FROM sam_inventory WHERE source='scan' AND asset_id=?", (acb,), one=True)["software"] == "redis"
# ChildA left as nginx from prior; parent sync of B must not wipe A
assert q("SELECT software FROM sam_inventory WHERE source='scan' AND asset_id=?", (aca,), one=True)["software"] == "nginx"
ok("parent admin may scoped-sync child; sibling child untouched")

# --- global admin (no tenant scope) may scoped sync one org ---
before_b = _scan_count(ab)
plat = lic.sync_scan(org_id=oa)
assert plat["mode"] == "org" and oa in plat["org_ids"] and ob not in plat["org_ids"], plat
assert plat["inserted"] == 2
assert _scan_count(ab) == before_b
ok("platform/global admin scoped sync(org_id=A) leaves B intact")

# deny scope + explicit org_id
tok = ten._forced_scope.set({"allowed": set(), "roles": {}, "admin_orgs": set(), "deny": True})
try:
    dny = lic.sync_scan(org_id=oa)
finally:
    ten._forced_scope.reset(tok)
assert dny["mode"] == "denied" and dny.get("error") == "deny_scope", dny
ok("deny scope rejects explicit org_id")

print("ALL PASS test_sam_sync_scan_scope")
