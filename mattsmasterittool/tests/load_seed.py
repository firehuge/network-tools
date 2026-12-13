"""Synthetic volume seed for tests/load_test.py. Isolated DATA_DIR only; every value is generated (no customer data).
Usage: ITOPS_DB=<tmp>/itops.db DATA_DIR=<tmp> MMIT_TEST_DIR=<tmp> python tests/load_seed.py [--scale 1.0]
Creates (at scale 1): 5,000 tickets, 3,000 assets, 20,000 alerts, 50,000 audit entries, 300 people, 150 HR cases,
and compliance rows (POA&M, CDRLs, CAPA, policies, DR plans). Admin: loadadmin / Load-Test-Pw1!"""
import os, sys, random, sqlite3, time, datetime as dt
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.isolation import require_isolated; require_isolated()
SCALE = float(sys.argv[sys.argv.index("--scale") + 1]) if "--scale" in sys.argv else 1.0
N = lambda n: max(1, int(n * SCALE))
random.seed(20261213)
from fastapi.testclient import TestClient
from app.main import app
import app.main as M, app.p4 as P
from app.db import hashpw
with TestClient(app):
    for m in P.mods(): M.T.env.globals.update(getattr(m, "JINJA", {}))
    from app.p4 import people as PE, hr as HR, auditlog
c = sqlite3.connect(os.environ["ITOPS_DB"]); c.row_factory = sqlite3.Row
def cols(t): return {r[1]: r for r in c.execute(f"PRAGMA table_info({t})")}
def ins(t, rows):
    cs = cols(t)
    if not cs or not rows: return 0
    keys = [k for k in rows[0] if k in cs]
    fill = [n for n, r in cs.items() if r[3] and r[4] is None and not r[5] and n not in keys]
    allk = keys + fill; defaults = {n: (0 if "INT" in (cs[n][2] or "").upper() else "") for n in fill}
    c.executemany(f"INSERT INTO {t}({','.join(allk)}) VALUES({','.join('?'*len(allk))})", [[r.get(k, defaults.get(k)) for k in allk] for r in rows])
    return len(rows)
base = dt.datetime(2026, 12, 13, 8, 0, 0)
ts = lambda d=0, s=0: (base - dt.timedelta(days=d, seconds=s)).strftime("%Y-%m-%dT%H:%M:%S")
pw = hashpw("Load-Test-Pw1!")
c.execute("DELETE FROM users WHERE username='loadadmin'")
ins("users", [dict(username="loadadmin", pw_hash=pw, name="Load Admin", email="load@example.invalid", groups="Admin,HR,ISSO", platform_admin=1, active=1)])
orgs = [r[0] for r in c.execute("SELECT id FROM orgs")] or [None]
words = ["router", "switch", "firewall", "vpn", "backup", "patch", "certificate", "latency", "disk", "password", "printer", "dns", "license", "tunnel", "storage"]
types = ["Firewall", "Switch", "Router", "Server", "Workstation", "Load Balancer"]
print("assets", ins("assets", [dict(name=f"lt-{random.choice(words)}-{i:05d}", type=random.choice(types), vendor=random.choice(["Cisco", "Fortinet", "Palo Alto", "Dell", "HPE"]), model=f"M{i%40}", os_version=f"{random.randint(7,12)}.{i%9}",
        serial=f"LT{i:07d}", ip=f"10.{(i>>8)&255}.{i&255}.{i%250+1}", site=f"Site {i%25}", owner_group="Network", status=random.choice(["up", "up", "up", "down", "warn"]),
        last_seen=ts(0, i), cpu=random.random()*100, mem=random.random()*100, disk=random.random()*100, org_id=random.choice(orgs)) for i in range(N(3000))]))
aids = [r[0] for r in c.execute("SELECT id FROM assets")]
st = ["Open", "In Progress", "Pending", "Resolved", "Closed"]; pr = ["P1", "P2", "P3", "P4"]
print("tickets", ins("tickets", [dict(title=f"{random.choice(words).title()} issue at site {i%25} #{i}", description="synthetic load-test ticket " + "x" * 200, requester=f"user{i%300}", group_name=random.choice(["Network", "Server", "Help Desk"]),
        assignee=random.choice(["", "loadadmin"]), priority=random.choice(pr), status=random.choice(st), created=ts(i % 300, i), due=ts(-(i % 10)), ticket_key=f"INC-LT{i:06d}", org_id=random.choice(orgs)) for i in range(N(5000))]))
print("alerts", ins("alerts", [dict(ts=ts(i % 60, i), kind=random.choice(["device-down", "cpu-high", "disk-full", "cert-expiry", "backup-failed", "tunnel-down"]), severity=random.choice(["Critical", "High", "Medium", "Low"]),
        message=f"synthetic alert {i} on lt-device", delivered="", asset_id=random.choice(aids) if aids else None, org_id=random.choice(orgs)) for i in range(N(20000))]))
print("audit", ins("audit", [dict(ts=ts(i // 800, i % 800), who=random.choice(["loadadmin", "system", "user1"]), action=f"synthetic audit action {i}: updated record {i%5000}") for i in range(N(50000))]))
print("people", ins("people", [dict(full_name=f"Synthetic Person {i:04d}", title="Engineer", department=random.choice(["IT", "Finance", "Ops", "HR"]), work_email=f"p{i}@example.invalid", status="Active", username=f"user{i}") for i in range(N(300))]))
print("hr_cases", ins("hr_cases", [dict(case_no=f"HR-LT{i:05d}", requester="loadadmin", category=random.choice(["Onboarding", "Offboarding", "Other"]), status=random.choice(["New", "In review", "Closed"]),
        title_enc=HR.enc(f"Synthetic HR case {i}"), body_enc=HR.enc("synthetic confidential body " * 5), created=ts(i % 90), updated=ts(i % 90)) for i in range(N(150))]))
n = 0
n += ins("cmp_poam", [dict(poam_key=f"POAM-LT-{i:04d}", title=f"Synthetic weakness {i}", status=random.choice(["Open", "Ongoing", "Closed"]), severity=random.choice(["High", "Moderate", "Low"]), created=ts(i % 200), scheduled_completion=ts(-(i % 90))) for i in range(N(600))])
n += ins("cmp_cdrl", [dict(cdrl_no=f"CDRL-LT-{i:04d}", title=f"Synthetic deliverable {i}", status=random.choice(["Draft", "Submitted", "Accepted"])) for i in range(N(120))])
n += ins("cmp_capa", [dict(title=f"Synthetic CAPA {i}", status=random.choice(["Open", "Closed"]), created=ts(i % 120)) for i in range(N(100))])
n += ins("cmp_policies", [dict(title=f"Synthetic policy {i}", status="Published", version="1.0") for i in range(N(40))])
n += ins("cmp_dr_plans", [dict(name=f"Synthetic DR plan {i}", status="Active") for i in range(N(30))])
print("compliance rows", n)
c.commit(); c.close()
t = time.time()
with TestClient(app):
    k = auditlog.seal(); auditlog.anchor(force=True)
print(f"sealed {k} audit rows in {time.time()-t:.1f}s")
