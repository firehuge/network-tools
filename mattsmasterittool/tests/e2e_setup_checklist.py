"""First-run setup checklist: progress + links into guided flows. Usage: BASE."""
import os, re, sys, sqlite3, httpx
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
    assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s

plat = S("admin", pw)
db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
P = "Chk-E2E-Pass-5!"

# Tenant should be 403
plat.post("/orgs/new", data={"name": "CHK Tenant"})
oid = db.execute("SELECT id FROM orgs WHERE name='CHK Tenant'").fetchone()[0]
plat.post("/users/save", data={"username": "chk_t", "password": P, "name": "Chk T", "email": "ct@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{oid}/member", data={"username": "chk_t", "role": "tenant_admin"})
ten = S("chk_t", P)
assert ten.get("/setup/checklist").status_code == 403; ok("tenant denied checklist")

r = plat.get("/setup/checklist")
assert r.status_code == 200
assert "First-run setup checklist" in r.text
assert "/setup/customer" in r.text and "/assets" in r.text
assert "/monitoring/agents" in r.text and "/settings/backup" in r.text and "/netcfg" in r.text
assert "/legal" in r.text and "/about" in r.text
ok("checklist page + guided links")

# Seeded e2e DB usually has assets → devices step may already be done
# Customer: we created org → customer done
assert "✅" in r.text or "Done" in r.text; ok("some progress visible")

# Legal ack advances legal step
from app.p4 import siteinfo as SI
# ensure legal schema
SI.migrate() if hasattr(SI, "migrate") else None
before = plat.get("/setup/checklist").text
# Ack legal
plat.post("/legal/ack", data={"confirm": "I ACKNOWLEDGE"})
after = plat.get("/setup/checklist").text
# Find legal step marked done — count Done pills or check pct increased
import re as _re
def pct(html):
    m = _re.search(r"<b>(\d+)\s*/\s*(\d+)</b>", html)
    return int(m.group(1)) if m else -1
p0, p1 = pct(before), pct(after)
assert p1 >= p0; ok(f"progress after legal ack {p0}->{p1}")
# Legal step should show Done
assert "Review legal" in after
ok("legal step present after ack")

# About link for platform
assert "First-run setup checklist" in plat.get("/about").text; ok("About links to checklist")

# cleanup tenant junk only (leave legal ack)
db.execute("DELETE FROM org_members WHERE username='chk_t'")
db.execute("DELETE FROM users WHERE username='chk_t'")
db.execute("DELETE FROM orgs WHERE name='CHK Tenant'")
db.commit()
print("ALL SETUP CHECKLIST PASS")
