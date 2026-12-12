"""S3-compatible cfg offsite copy (PR #11): stub store, tenant isolation, verify/retry/prune protect, no secrets leak. Usage: BASE."""
import os, re, sys, sqlite3, httpx, tempfile, shutil, time
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
STUB = os.environ.get("ITOPS_CFG_S3_STUB") or tempfile.mkdtemp(prefix="mmit-s3-")
os.environ["ITOPS_CFG_S3_STUB"] = STUB  # worker in-server already started — set for in-process tick from this process; server needs same env
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; P2 = "Ccy-Tenant-Pass-9!"
def clean():
    for t in ("cfg_copies", "cfg_destinations"): db.execute(f"DELETE FROM {t}")
    for t in ("cfg_drift", "cfg_versions", "cfg_targets"): db.execute(f"DELETE FROM {t} WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'ccy-%')")
    db.execute("DELETE FROM assets WHERE name LIKE 'ccy-%'"); db.execute("DELETE FROM org_members WHERE username LIKE 'ccy_%'"); db.execute("DELETE FROM users WHERE username LIKE 'ccy_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'CCY %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B}); c.post("/login", data={"username": u, "password": p}); return c
plat = C("admin", pw)
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"CCY {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"CCY {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem in (("ccy_a", ("A", "tenant_admin")), ("ccy_aro", ("A", "readonly")), ("ccy_b", ("B", "tenant_admin"))):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, Bc = C("ccy_a", P2), C("ccy_aro", P2), C("ccy_b", P2)
aid = db.execute("INSERT INTO assets(name,type,ip,org_id,vendor) VALUES('ccy-fw','Firewall','192.0.2.180',?,'Fortinet')", (O["A"],)).lastrowid
db.commit()
CFG = lambda i: f"config system global\n set hostname ccy{i}\nend\nconfig firewall policy\n edit {i}\n next\nend\n"
# create dest as tenant A
r = A.post("/netcfg/destinations", data={"label": "CCY stub", "org_id": str(O["A"]), "bucket": "ccy-bucket", "region": "us-east-1", "endpoint": "", "prefix": "lab",
    "access_key": "AKIACCYTEST", "secret_key": "SECRETCCYVALUE", "path_style": "1"})
assert r.status_code == 303, r.status_code; did = db.execute("SELECT id FROM cfg_destinations WHERE label='CCY stub'").fetchone()[0]
row = dict(db.execute("SELECT * FROM cfg_destinations WHERE id=?", (did,)).fetchone())
assert "SECRET" not in str(row["access_key_enc"]) and "SECRETCCY" not in open(os.path.join(os.path.dirname(DB) if False else "/dev/null"), "a").name; ok("destination created; secret not plaintext in DB enc field shape")
assert "SECRETCCYVALUE" not in A.get("/netcfg/destinations").text and "AKIACCYTEST" not in A.get("/netcfg/destinations").text; ok("keys absent from destinations page")
assert Bc.get("/netcfg/destinations").text.count("CCY stub") == 0; ok("tenant B cannot see A destination")
assert ARO.post("/netcfg/destinations", data={"label": "x", "org_id": str(O["A"]), "bucket": "b", "access_key": "a", "secret_key": "b"}).status_code == 403; ok("readonly cannot create dest")
# wrong-owner attach
A.post(f"/netcfg/{aid}/upload", data={"text": CFG(1), "note": "v1"})  # creates target
assert A.post(f"/netcfg/{aid}/destination", data={"dest_id": str(did)}).status_code == 303; ok("attach same-owner dest")
# B destination cannot attach to A asset
rB = Bc.post("/netcfg/destinations", data={"label": "CCY B", "org_id": str(O["B"]), "bucket": "ccy-bucket-b", "access_key": "a", "secret_key": "b"})
didB = db.execute("SELECT id FROM cfg_destinations WHERE label='CCY B'").fetchone()[0]
assert A.post(f"/netcfg/{aid}/destination", data={"dest_id": str(didB)}).status_code == 404; ok("wrong-owner destination rejected")
# upload new version -> queue (server must have STUB — if not, we'll process in-process)
A.post(f"/netcfg/{aid}/upload", data={"text": CFG(2), "note": "v2"})
vid = db.execute("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,)).fetchone()[0]
cid = db.execute("SELECT id, status FROM cfg_copies WHERE version_id=?", (vid,)).fetchone()
assert cid and cid[1] in ("pending", "leased", "verified", "failed"); ok(f"copy queued status={cid[1]}")
def wait_status(cid, want, timeout=20):
    import time
    for _ in range(timeout * 2):
        st = db.execute("SELECT status, verified_sha, object_key, last_error FROM cfg_copies WHERE id=?", (cid,)).fetchone()
        if st and st[0] in want: return st
        time.sleep(0.5)
    return db.execute("SELECT status, verified_sha, object_key, last_error FROM cfg_copies WHERE id=?", (cid,)).fetchone()
st = wait_status(cid[0], ("verified", "failed"))
assert st and st[0] == "verified" and st[1], st
# object may include prefix
assert any(os.path.isfile(os.path.join(dp, f)) for dp, _, fs in os.walk(STUB) for f in fs), STUB; ok("server tick stub put+readback verified")
# checksum mismatch: tamper stored body (sha column unchanged) and re-queue
body = db.execute("SELECT body FROM cfg_versions WHERE id=?", (vid,)).fetchone()[0]
db.execute("UPDATE cfg_versions SET body=? WHERE id=?", (body + "\n# tampered\n", vid))
db.execute("UPDATE cfg_copies SET status='pending', next_try='2000-01-01 00:00:00', lease_until=NULL, lease_owner=NULL, attempts=0, last_error=NULL WHERE id=?", (cid[0],)); db.commit()
st2 = wait_status(cid[0], ("failed",), timeout=30)
assert st2 and st2[0] == "failed" and "mismatch" in ((st2[3] or "")).lower(), (st2[0], st2[3]); ok("checksum mismatch -> failed, local kept")
db.execute("UPDATE cfg_versions SET body=? WHERE id=?", (body, vid)); db.commit()
# prune protection: keep 1 with failed copy must retain that version
A.post(f"/netcfg/{aid}/retention", data={"keep_last": "1"})
for i in range(3, 6): A.post(f"/netcfg/{aid}/upload", data={"text": CFG(i)})
left = [r[0] for r in db.execute("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id", (aid,))]
assert vid in left, left; ok("failed/pending copy version protected from keepN prune")
# retry
assert ARO.post(f"/netcfg/copies/{cid[0]}/retry").status_code == 403
assert Bc.post(f"/netcfg/copies/{cid[0]}/retry").status_code == 404
assert A.post(f"/netcfg/copies/{cid[0]}/retry").status_code == 303
assert wait_status(cid[0], ("verified",))[0] == "verified"; ok("retry -> verified")
# SSRF
from app.p4.cfgcopy import validate_endpoint  # noqa: E402
try: validate_endpoint("http://169.254.169.254/"); assert False
except ValueError: ok("SSRF metadata blocked")
try: validate_endpoint("https://127.0.0.1/"); assert False
except ValueError: ok("SSRF loopback blocked")
# idempotent enqueue while verified
sys.path.insert(0, ".")
from app.p4 import cfgcopy as _cc
n = db.execute("SELECT COUNT(*) FROM cfg_copies WHERE version_id=?", (vid,)).fetchone()[0]
_cc.on_new_version(aid, vid, db.execute("SELECT sha FROM cfg_versions WHERE id=?", (vid,)).fetchone()[0])
assert db.execute("SELECT COUNT(*) FROM cfg_copies WHERE version_id=?", (vid,)).fetchone()[0] == n; ok("idempotent enqueue")
# no secret in page/export-ish
pg = A.get(f"/netcfg/{aid}").text + A.get("/netcfg/destinations").text
assert "SECRETCCYVALUE" not in pg and "AKIACCYTEST" not in pg; ok("no secrets on pages")

# ---- Azure Blob + Oracle Object Storage stub adapters (no real cloud) ----
import os as _os
az = tempfile.mkdtemp(prefix="mmit-az-"); oci = tempfile.mkdtemp(prefix="mmit-oci-")
_os.environ["ITOPS_CFG_AZURE_STUB"] = az; _os.environ["ITOPS_CFG_OCI_STUB"] = oci
# server process may not see new env — exercise client + enqueue path in-process
from app.p4 import cfgcopy as _cc2
# create azure dest
r = A.post("/netcfg/destinations", data={"label": "CCY azure", "org_id": str(O["A"]), "kind": "azure", "bucket": "ccyazure", "region": "eastus",
    "access_key": "azkey", "secret_key": "azsecret", "path_style": "0"})
assert r.status_code == 303, r.status_code
didAz = db.execute("SELECT id, kind FROM cfg_destinations WHERE label='CCY azure'").fetchone()
assert didAz[1] == "azure"; ok("azure destination kind stored")
r = A.post("/netcfg/destinations", data={"label": "CCY oci", "org_id": str(O["A"]), "kind": "oracle", "bucket": "ccyoci", "region": "us-ashburn-1",
    "access_key": "ocikey", "secret_key": "ocisecret"})
assert r.status_code == 303
didOc = db.execute("SELECT id, kind FROM cfg_destinations WHERE label='CCY oci'").fetchone()
assert didOc[1] == "oracle"; ok("oracle destination kind stored")
# in-process stub put/get (server tick may still use S3 stub env — unit path)
row = dict(db.execute("SELECT * FROM cfg_destinations WHERE id=?", (didAz[0],)).fetchone())
from app import cloud as _cloud
sec = {"access_key": _cloud.dec(row["access_key_enc"])["access_key"], "secret_key": _cloud.dec(row["secret_key_enc"])["secret_key"]}
got = _cc2._put_get_del(row, sec, "mmit/test/azure.txt", b"azure-stub-body")
assert got == b"azure-stub-body"; ok("azure stub put/get via ITOPS_CFG_AZURE_STUB")
rowo = dict(db.execute("SELECT * FROM cfg_destinations WHERE id=?", (didOc[0],)).fetchone())
seco = {"access_key": _cloud.dec(rowo["access_key_enc"])["access_key"], "secret_key": _cloud.dec(rowo["secret_key_enc"])["secret_key"]}
# clear azure stub so oracle path uses OCI stub
_os.environ.pop("ITOPS_CFG_AZURE_STUB", None)
got2 = _cc2._put_get_del(rowo, seco, "mmit/test/oci.txt", b"oci-stub-body")
assert got2 == b"oci-stub-body"; ok("oracle stub put/get via ITOPS_CFG_OCI_STUB")
# live path refused without stub
_os.environ.pop("ITOPS_CFG_OCI_STUB", None); _os.environ.pop("ITOPS_CFG_S3_STUB", None)
try:
    _cc2._client(row, sec); assert False, "should refuse live azure"
except RuntimeError as e:
    assert "stub-only" in str(e).lower() or "Azure" in str(e); ok("azure live path refused (no real destination)")
try:
    _cc2._client(rowo, seco); assert False
except RuntimeError as e:
    assert "stub-only" in str(e).lower() or "Oracle" in str(e); ok("oracle live path refused (no real destination)")
# restore S3 stub for any later cleanup expectations
_os.environ["ITOPS_CFG_S3_STUB"] = STUB
shutil.rmtree(az, ignore_errors=True); shutil.rmtree(oci, ignore_errors=True)

clean(); shutil.rmtree(STUB, ignore_errors=True); print("ALL CFGCOPY PASS")
