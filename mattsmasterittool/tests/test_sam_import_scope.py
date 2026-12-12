"""Org-scoped license inventory import: A/B/C, readonly, cross-tenant replace, platform."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-samimp-"), "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw, now
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
with conn() as c:
    if "vrf" not in {r[1] for r in c.execute("PRAGMA table_info(subnets)")}: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)", ("admin", hashpw("AdminPass1234!"), "A", "a@e", "Admin"))
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.p4 import tenancy as ten, licenses as lic
ten.migrate(); lic.migrate(); lic.migrate()
def ok(m): print("PASS", m)
assert "org_id" in {r["name"] for r in ten.q_raw("PRAGMA table_info(sam_inventory)")}; ok("migrate adds nullable org_id idempotently")
O = {}
for n in ("A", "B", "C"):
    ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Imp" + n, None, now())); O[n] = q("SELECT id FROM orgs WHERE name=?", ("Imp" + n,), one=True)["id"]
for n in ("A", "B"):
    ex("INSERT INTO assets(name,type,org_id) VALUES(?,?,?)", ("h" + n, "server", O[n]))
def scope(oid, role):
    return ten._forced_scope.set({"allowed": set(ten.subtree([oid])), "roles": {oid: role}, "admin_orgs": set(), "deny": False})
def run(oid, role, rows, org_id, replace=False):
    tok = scope(oid, role)
    try: return lic.import_inventory(rows, org_id, replace)
    finally: ten._forced_scope.reset(tok)
def cnt(o): return q("SELECT COUNT(*) n FROM sam_inventory WHERE source='import' AND org_id=?", (o,), one=True)["n"]
ex("INSERT INTO sam_inventory(source,host,software,seen) VALUES('scan','hA','scan-keep',?)", (now(),))
r = run(O["A"], "operator", [{"host": "hA", "software": "Office"}, {"host": "hB", "software": "Probe"}], O["A"])
assert r["inserted"] == 2 and cnt(O["A"]) == 2
rows = q("SELECT host, asset_id FROM sam_inventory WHERE source='import' AND org_id=?", (O["A"],))
aB = q("SELECT id FROM assets WHERE name='hB'", one=True)["id"]
assert all(x["asset_id"] != aB for x in rows); ok("A import stamped A; cannot bind B's asset by hostname")
r = run(O["B"], "tenant_admin", [{"host": "hB", "software": "Visio"}], O["B"]); assert cnt(O["B"]) == 1
r = run(O["A"], "tenant_admin", [{"host": "x", "software": "y"}], O["B"], replace=True)
assert r["error"] == "org_out_of_scope" and cnt(O["B"]) == 1; ok("A cannot import/replace into B")
r = run(O["A"], "operator", [], O["A"], replace=True)
assert r["deleted"] == 2 and cnt(O["A"]) == 0 and cnt(O["B"]) == 1; ok("A replace deletes only A's import rows")
assert q("SELECT COUNT(*) n FROM sam_inventory WHERE source='scan'", one=True)["n"] == 1; ok("scan rows untouched by import replace")
r = run(O["A"], "readonly", [{"host": "hA", "software": "z"}], O["A"]); assert r["error"] == "readonly"; ok("readonly cannot import")
r = run(O["C"], "tenant_admin", [{"host": "hA", "software": "z"}], None); assert r["error"] == "org_id_required"; ok("tenant import requires org_id")
r = run(O["C"], "tenant_admin", [], O["A"], replace=True); assert r["error"] == "org_out_of_scope" and cnt(O["B"]) == 1; ok("C cannot wipe A/B")
r = lic.import_inventory([{"host": "hA", "software": "Plat"}], O["A"])
assert r["error"] is None and cnt(O["A"]) == 1; ok("global admin scoped import into A")
r = lic.import_inventory([], O["A"], replace=True); assert cnt(O["A"]) == 0 and cnt(O["B"]) == 1; ok("global admin scoped replace leaves B")
print("ALL PASS test_sam_import_scope")
