"""License/SAM tenant ownership: position isolation, refs, hosts, per-org check jobs, legacy NULL rows."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-samten-"), "itops.db")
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
import re
def ok(m): print("PASS", m)
assert "org_id" in {r["name"] for r in ten.q_raw("PRAGMA table_info(sam_inventory)")}; ok("migrate adds nullable org_id idempotently")
import re
def ok(m): print("PASS", m)
O = {}
for n, par in (("A", None), ("B", None), ("C", None)):
    ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("T" + n, par, now())); O[n] = q("SELECT id FROM orgs WHERE name=?", ("T" + n,), one=True)["id"]
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("TA-child", O["A"], now())); O["Ac"] = q("SELECT id FROM orgs WHERE name='TA-child'", one=True)["id"]
for t in ("sam_products", "sam_entitlements", "sam_assign", "sam_org_hosts"):
    assert ten.q_raw(f"PRAGMA table_info({t})"), t
ok("migrate idempotent: org_id columns + sam_assign/sam_org_hosts")
W = lic._W
shared = W("INSERT INTO sam_products(name,match_re,metric,org_id,notes) VALUES('SQL','^SQL','core',NULL,'internal-note')")
W("UPDATE sam_products SET core_min_proc=0, core_min_server=0 WHERE id=?", (shared,))
visio = W("INSERT INTO sam_products(name,match_re,metric,org_id) VALUES('Visio','^Visio','device',NULL)")
aprod = W("INSERT INTO sam_products(name,match_re,metric,org_id) VALUES('A-only','^Secret','device',?)", (O["A"],))
m365 = W("INSERT INTO sam_products(name,match_re,metric,org_id) VALUES('M365','^M365','user',NULL)")
# same hostname "srv1" in A and B; legacy NULL import row
for o, host, sw, user in ((O["A"], "srv1", "SQL 2022", ""), (O["B"], "srv1", "SQL 2022", ""), (O["A"], "ws1", "Visio Pro", "alice"),
                          (O["B"], "ws9", "Secret Tool", ""), (O["Ac"], "kid1", "Visio Pro", ""), (O["A"], "ws1", "M365 Apps", "alice"), (O["B"], "wb", "M365 Apps", "alice")):
    W("INSERT INTO sam_inventory(source,host,software,version,username,seen,org_id) VALUES('import',?,?,?,?,?,?)", (host, sw, "", user, now(), o))
W("INSERT INTO sam_inventory(source,host,software,seen,org_id) VALUES('import','legacy1','Visio Pro',?,NULL)", (now(),))
W("INSERT INTO sam_org_hosts VALUES(?,?,?,?)", (O["A"], "srv1", 1, 8)); W("INSERT INTO sam_org_hosts VALUES(?,?,?,?)", (O["B"], "srv1", 2, 32))
W("INSERT INTO sam_hosts(host,procs,cores) VALUES('srv1',4,64)")
W("INSERT INTO sam_entitlements(product_id,qty,org_id) VALUES(?,?,?)", (visio, 5, O["B"]))
W("INSERT INTO sam_entitlements(product_id,qty,org_id) VALUES(?,?,NULL)", (visio, 100))
def P(view, **k): return {p["name"]: p for p in lic.position(view, **k)}
a = P({O["A"]}, tenant=True)
assert set(a) == {"SQL", "Visio", "A-only", "M365"} and a["SQL"]["consumed"] == 8 and a["SQL"]["notes"] == ""; ok("A: core uses A's srv1 (8), never B's (32) or global (64); shared notes hidden")
assert a["Visio"]["consumed"] == 1 and a["Visio"]["entitled"] == 0; ok("A: B's/legacy entitlements invisible; child rows excluded from exact org view")
assert a["A-only"]["consumed"] == 0; ok("A product never matches B's 'Secret Tool' inventory")
b = P({O["B"]}, tenant=True)
assert "A-only" not in b and b["Visio"]["entitled"] == 5 and b["SQL"]["consumed"] == 32; ok("B: cannot see A's product; own entitlement; own host cores")
assert P(set(ten.subtree([O["A"]])))["Visio"]["consumed"] == 2; ok("parent subtree view includes child org rows")
ab = P({O["A"], O["B"]})
assert ab["SQL"]["consumed"] == 40 and ab["M365"]["consumed"] == 2; ok("multi-tenant union keys devices/users by (org,name): srv1 and alice not merged")
g = P(None)
assert g["Visio"]["consumed"] == 3 and g["Visio"]["entitled"] == 105; ok("global admin all view: every tenant + legacy NULL rows")
leg = P(lic.LEGACY)
assert leg["Visio"]["consumed"] == 1 and "A-only" not in leg; ok("legacy view: only NULL-owned rows, no auto-assignment")
assert lic.position(set()) == [] and lic.unmanaged(set()) == []; ok("empty scope sees nothing")
um = {r["software"] for r in lic.unmanaged({O["B"]})}; assert "Secret Tool" in um and "Visio Pro" not in um
assert "Secret Tool" not in {r["software"] for r in lic.unmanaged({O["A"]})}; ok("unmanaged list scoped per tenant; A's product rule does not hide B's software from B")
fired = []
fake = lambda k, s, m, org_id=None: fired.append(m)
import app.alerts as AL
real = AL.fire; AL.fire = lambda *x: (_ for _ in ()).throw(AssertionError("real alert send"))
try:
    n1 = lic.check(fire=fake)
    assert n1 >= 2 and any(m.startswith("[TA] ") for m in fired) and not any("Secret" in m and m.startswith("[TA]") for m in fired)
    assert all(not m.startswith("[TB]") or "srv1" in m or "shortfall" in m for m in fired); ok(f"background check per explicit org context: {n1} alerts, org-labelled, delivery stubbed")
    assert lic.check(fire=fake) == 0; ok("re-check dedupes per org key")
    ks = [r["k"] for r in ten.q_raw("SELECT k FROM sam_alerted")]
    assert any(k.startswith(f"o{O['A']}:") for k in ks) and all(re.match(r"^(o\d+:)?(short|prohib|exp):", k) for k in ks); ok("alert keys org-prefixed; legacy keys keep original format")
    fired.clear(); W("DELETE FROM sam_alerted")
    n = lic.check(orgs=[O["B"]], legacy=False, fire=fake)
    assert fired and all(m.startswith("[TB] ") for m in fired); ok("tenant-triggered check limited to its orgs")
finally:
    AL.fire = real
assert ten.q_raw("SELECT COUNT(*) n FROM sam_inventory WHERE source='import'")[0]["n"] == 8; ok("check never deletes import inventory")
print("ALL PASS test_sam_tenancy")
