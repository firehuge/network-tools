"""Per-tenant require_mfa is opt-in (default off) and does not auto-enroll existing users."""
import os, re, sys, sqlite3, httpx, pyotp
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", os.environ["ITOPS_DB"])
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P2 = "MfaTenant-Pass-9x"
ok = lambda m: print("PASS", m)

def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    c.post("/login", data={"username": u, "password": p})
    return c

def clean():
    db.execute("DELETE FROM org_members WHERE username LIKE 'mfae_%'")
    db.execute("DELETE FROM users WHERE username LIKE 'mfae_%'")
    db.execute("DELETE FROM orgs WHERE name LIKE 'MFAE %'")
    db.commit()
clean()

from app.p4 import mfa as M
M.migrate()

plat = C("admin", pw)
# default: new org is require_mfa=0
r = plat.post("/orgs/new", data={"name": "MFAE A", "parent_id": ""})
assert r.status_code in (302, 303), r.status_code
oid = db.execute("SELECT id, require_mfa FROM orgs WHERE name='MFAE A'").fetchone()
assert oid and int(oid["require_mfa"] or 0) == 0
ok("new org require_mfa defaults to off")

plat.post(f"/orgs/{oid['id']}/user", data={
    "username": "mfae_op", "name": "Op", "email": "op@e2e.local",
    "groups": "Network", "role": "operator", "password": P2,
})
# another org that stays off
plat.post("/orgs/new", data={"name": "MFAE B", "parent_id": ""})
oidB = db.execute("SELECT id FROM orgs WHERE name='MFAE B'").fetchone()["id"]
plat.post(f"/orgs/{oidB}/user", data={
    "username": "mfae_b", "name": "Bee", "email": "b@e2e.local",
    "groups": "Network", "role": "operator", "password": P2,
})
# tenant admin for A
plat.post(f"/orgs/{oid['id']}/user", data={
    "username": "mfae_ta", "name": "TA", "email": "ta@e2e.local",
    "groups": "Network", "role": "tenant_admin", "password": P2,
})
assert db.execute("SELECT totp_enabled FROM users WHERE username='mfae_op'").fetchone()["totp_enabled"] in (0, None)
ok("existing member has totp_enabled left at 0")

# with flag off, operator logs in and can open assets
op = C("mfae_op", P2)
r = op.get("/assets")
assert r.status_code == 200, r.status_code
ok("member can use the app while require_mfa is off")

# tenant admin turns the flag on
ta = C("mfae_ta", P2)
r = ta.post(f"/orgs/{oid['id']}/require_mfa", data={"require_mfa": "1"})
assert r.status_code in (302, 303), r.status_code
assert int(db.execute("SELECT require_mfa FROM orgs WHERE id=?", (oid["id"],)).fetchone()[0]) == 1
assert int(db.execute("SELECT totp_enabled FROM users WHERE username='mfae_op'").fetchone()[0] or 0) == 0
ok("turning require_mfa on does not auto-enroll existing users")

# operator login now lands on MFA setup; other pages redirect
op2 = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
r = op2.post("/login", data={"username": "mfae_op", "password": P2})
assert r.status_code in (302, 303)
assert "/settings/mfa" in (r.headers.get("location") or ""), r.headers.get("location")
r = op2.get("/assets")
assert r.status_code in (302, 303) and "/settings/mfa" in (r.headers.get("location") or ""), r.headers.get("location")
pg = op2.get("/settings/mfa")
assert pg.status_code == 200 and "requires multi-factor" in pg.text.lower()
ok("member without TOTP is forced to enroll; assets blocked")

# other tenant (flag off) still logs in freely
b = C("mfae_b", P2)
assert b.get("/assets").status_code == 200
ok("other tenant is unaffected")

# enroll with pyotp, then assets work
r = op2.post("/settings/mfa/start")
assert r.status_code in (302, 303)
secret = db.execute("SELECT totp_secret FROM users WHERE username='mfae_op'").fetchone()
# secret is only in session until confirm — read from session cookie is hard; start stores session
# Confirm via a follow of /settings/mfa which shows the secret in the page
pg = op2.get("/settings/mfa")
m = re.search(r"Secret: <code>([A-Z2-7]+)</code>", pg.text)
assert m, pg.text[:400]
code = pyotp.TOTP(m.group(1)).now()
r = op2.post("/settings/mfa/confirm", data={"code": code})
assert r.status_code in (302, 303)
assert db.execute("SELECT totp_enabled FROM users WHERE username='mfae_op'").fetchone()[0] == 1
r = op2.get("/assets")
assert r.status_code == 200, r.status_code
ok("after enroll, member can use the app")

# disable refused while org requires MFA
pg = op2.get("/settings/mfa")
assert "Disable MFA" not in pg.text
# next login must challenge TOTP (already enabled)
op3 = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
r = op3.post("/login", data={"username": "mfae_op", "password": P2})
assert r.status_code in (302, 303) and "/login/mfa" in (r.headers.get("location") or "")
ok("subsequent login challenges TOTP once enrolled")

# B cannot toggle A's flag
bb = C("mfae_b", P2)
r = bb.post(f"/orgs/{oid['id']}/require_mfa", data={"require_mfa": "0"})
assert r.status_code in (403, 404)
assert int(db.execute("SELECT require_mfa FROM orgs WHERE id=?", (oid["id"],)).fetchone()[0]) == 1
ok("cross-tenant cannot clear require_mfa")

clean()
print("ALL MFA ENFORCE PASS")
