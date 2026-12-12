"""Hardening page + routes through the real app: render, confirm gate, refusal without credentials, write-cred never echoed,
tenant isolation and read-only role. No device contact (assets use TEST-NET addresses with no read credential)."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def rows(sql, a=()):
    c = sqlite3.connect(DB, timeout=10); c.row_factory = sqlite3.Row
    try: return c.execute(sql, a).fetchall()
    finally: c.close()
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; P2 = "Hrd-Tenant-Pass-9!"
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B}); c.post("/login", data={"username": u, "password": p}); return c
plat = C("admin", pw)
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"HRD {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"HRD {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem in (("hrd_a", ("A", "tenant_admin")), ("hrd_aro", ("A", "readonly")), ("hrd_b", ("B", "tenant_admin"))):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, Bc = C("hrd_a", P2), C("hrd_aro", P2), C("hrd_b", P2)
aid = db.execute("INSERT INTO assets(name,type,ip,org_id,vendor,model) VALUES('hrd-pa','Firewall','192.0.2.180',?,'Palo Alto Networks','PA-440')", (O["A"],)).lastrowid
db.commit()
r = A.get(f"/harden/{aid}"); assert r.status_code == 200 and "pan-idle-timeout" in r.text, (r.status_code, r.text[:300])
ok("tenant admin: hardening page renders with the PAN-OS fixes")
assert ARO.get(f"/harden/{aid}").status_code == 200; ok("read-only member can view")
assert Bc.get(f"/harden/{aid}").status_code == 404; ok("other tenant: 404")
r = ARO.post(f"/harden/{aid}/run", data={"fixes": "pan-idle-timeout", "confirm": "yes"}); assert r.status_code == 403, r.status_code
assert Bc.post(f"/harden/{aid}/run", data={"fixes": "pan-idle-timeout", "confirm": "yes"}).status_code == 404
assert not rows("SELECT 1 FROM harden_runs WHERE asset_id=?", (aid,)); ok("read-only 403 / other tenant 404 on run; no run recorded")
r = A.post(f"/harden/{aid}/run", data={"fixes": "pan-idle-timeout"}); assert r.status_code in (302, 303)
assert not rows("SELECT 1 FROM harden_runs WHERE asset_id=?", (aid,)); ok("no confirm -> nothing runs")
r = httpx.post(f"{B}/harden/{aid}/run", data={"fixes": "pan-idle-timeout", "confirm": "yes"}, cookies=A.cookies, headers={"Origin": "https://evil.example"})
assert r.status_code in (400, 403), r.status_code; ok("cross-origin POST rejected")
A.post(f"/harden/{aid}/run", data={"fixes": "pan-idle-timeout", "confirm": "yes"})
row = (rows("SELECT status, log FROM harden_runs WHERE asset_id=? ORDER BY id DESC", (aid,)) or [None])[0]
assert row and row["status"] == "Refused" and "read-only API" in row["log"], dict(row) if row else None; ok("no credentials -> Refused, reason logged")
SECRET = "HRDsecretKEY-0123456789"
r = A.post(f"/harden/{aid}/writecred", data={"api_key": SECRET}); None
assert rows("SELECT 1 FROM device_creds WHERE asset_id=? AND method='api_write'", (aid,)), r.headers.get("location")
assert SECRET not in A.get(f"/harden/{aid}").text and SECRET.encode() not in open(DB, "rb").read(); ok("write key stored encrypted, never shown")
r = A.post(f"/harden/{aid}/writecred", data={"clear": "yes"}); assert not rows("SELECT 1 FROM device_creds WHERE asset_id=? AND method='api_write'", (aid,))
ok("write key removable")
print("ALL HARDEN E2E PASS")
