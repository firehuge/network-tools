"""Upgrade, backup/restore and rollback harness.

Fresh install, upgrade of 0.42-era and 0.44-era fixtures (twice, for idempotency),
self-backup plus key escrow restored into a clean directory, and rollback to a
pre-upgrade snapshot. Every server runs on its own loopback port against a temp
data directory, and every temp directory is removed in finally.

Usage: python tests/e2e_upgrade_backup_restore.py
"""
import gzip
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
FIX = ROOT / "tests" / "fixtures" / "upgrade"
PY = sys.executable
PASSED = 0
TEMPS = []
PROCS = []


def ok(msg):
    global PASSED
    PASSED += 1
    print("PASS", msg, flush=True)


def tmpdir(prefix):
    d = tempfile.mkdtemp(prefix=prefix)
    TEMPS.append(d)
    return d


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def base_env(data_dir):
    env = dict(os.environ)
    env.update({
        "MMIT_E2E": "1",
        "MMIT_REQUIRE_ISOLATED": "1",
        "ITOPS_DB": os.path.join(data_dir, "itops.db"),
        "E2E_DB": os.path.join(data_dir, "itops.db"),
        "MMIT_TEST_DIR": data_dir,
        "ITOPS_POLLER": "0",
        "ITOPS_SCANNER": "0",
        "ITOPS_RUNNER": "0",
        "ITOPS_P4": "0",
        "PYTHONPATH": str(ROOT),
        "MMIT_LOCK_THRESHOLD_ADDRESS": "100000",
        "MMIT_AUTH_LOG": "",
    })
    env.pop("MMIT_KEY_DIR", None)
    env.pop("MMIT_SEED_DEMO", None)
    return env


def start(data_dir):
    import httpx
    port = free_port()
    log = open(os.path.join(data_dir, "server.log"), "ab")
    p = subprocess.Popen(
        [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--no-server-header"],
        cwd=str(ROOT), env=base_env(data_dir), stdout=log, stderr=subprocess.STDOUT)
    PROCS.append(p)
    base = f"http://127.0.0.1:{port}"
    for _ in range(120):
        if p.poll() is not None:
            break
        try:
            r = httpx.get(base + "/login", timeout=5)
            if r.status_code in (200, 302, 303):
                return p, base
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    tail = Path(data_dir, "server.log").read_text(errors="replace")[-3000:]
    raise AssertionError(f"server did not start on {base}\n{tail}")


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=10)
    if p in PROCS:
        PROCS.remove(p)


def db_tool(data_dir, code):
    """Run a snippet against a stopped data directory in a fresh interpreter. Prints JSON on the last line."""
    r = subprocess.run([PY, "-c", code], cwd=str(ROOT), env=base_env(data_dir), capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        raise AssertionError(f"db tool failed:\n{r.stdout}\n{r.stderr}")
    return json.loads(r.stdout.strip().splitlines()[-1])


INSPECT = r'''
import json, sqlite3, os
from app import cloud
from app.p4 import auditlog
c = sqlite3.connect(os.environ["ITOPS_DB"])
tables = sorted(r[0] for r in c.execute("select name from sqlite_master where type='table'"))
cols = {t: sorted(r[1] for r in c.execute(f'pragma table_info("{t}")')) for t in tables}
def rows(sql):
    try: return [list(r) for r in c.execute(sql)]
    except sqlite3.Error as e: return "ERR " + str(e)
out = {
  "integrity": c.execute("pragma integrity_check").fetchone()[0],
  "journal": c.execute("pragma journal_mode").fetchone()[0],
  "tables": tables,
  "schema": cols,
  "orgs": rows("select id, name from orgs where name like 'Fixture Org %' order by id"),
  "users": rows("select username, groups from users where username in ('admin','fx.isso') order by username"),
  "assets": rows("select name, ip, org_id from assets where name like 'fx-%' order by name"),
  "compliance": rows("select c.asset_id, c.control_pk, c.status, c.who from compliance c join assets a on a.id=c.asset_id where a.name='fx-rtr-1' order by c.control_pk"),
  "counts": {t: c.execute(f'select count(*) from "{t}"').fetchone()[0] for t in ("orgs", "users", "assets", "compliance", "device_creds", "cloud_accounts", "audit")},
  "audit_pre": rows("select id, ts, who, action, hash from audit where id <= 4 order by id"),
}
try:
    out["device"] = cloud.dec(c.execute("select creds_enc from device_creds d join assets a on a.id=d.asset_id where a.name='fx-rtr-1'").fetchone()[0])
    out["cloud"] = cloud.dec(c.execute("select creds_enc from cloud_accounts where name='fx-cloud'").fetchone()[0])
except Exception as e:
    out["decrypt_error"] = f"{type(e).__name__}: {e}"
c.close()
v = auditlog.verify()
out["audit_ok"] = v["ok"]
out["audit_rows"] = v["rows_checked"]
out["keyring"] = os.path.exists(os.path.join(os.path.dirname(os.environ["ITOPS_DB"]), "keyring.json"))
print(json.dumps(out))
'''

BACKUP = r'''
import json, os
from app import db, keyvault
db.init()
from app.p4 import selfbackup
name = selfbackup.make_backup("harness", "manual")
escrow = keyvault.export_escrow("fixture escrow passphrase 2026")
bd = selfbackup.bdir()
print(json.dumps({"backup": os.path.join(bd, name)}))
open(os.path.join(os.path.dirname(os.environ["ITOPS_DB"]), "escrow.bin"), "wb").write(escrow)
'''

RESTORE = r'''
import json, os, sys
from app import db, keyvault
db.init()
from app.p4 import selfbackup
escrow = open(sys.argv[1], "rb").read()
added = keyvault.import_escrow(escrow, "fixture escrow passphrase 2026")
raw = open(sys.argv[2], "rb").read()
man = selfbackup.restore(raw, "", "harness", safety=False)
print(json.dumps({"added_keys": added, "created": man.get("created")}))
'''

WRITE = r'''
import json, os, sqlite3
c = sqlite3.connect(os.environ["ITOPS_DB"], timeout=10)
c.execute("insert into assets(name,type,vendor,ip,site,owner_group,status) values('fx-post-upgrade','router','Generic','192.0.2.14','Site A','Network','up')")
c.execute("insert into audit(ts,who,action) values('2026-12-18 04:00:00','admin','Fixture post-upgrade write')")
c.commit(); c.close()
from app.p4 import auditlog
auditlog.seal()
print(json.dumps({"written": True}))
'''


def place_fixture(version, dest):
    with gzip.open(FIX / f"{version}-itops.db.gz", "rb") as f:
        Path(dest, "itops.db").write_bytes(f.read())
    shutil.copy(FIX / f"{version}-keyring.json", Path(dest, "keyring.json"))


def login(base, username, password):
    import httpx
    c = httpx.Client(base_url=base, follow_redirects=False, timeout=60)
    c.get("/login")
    tok = c.cookies.get("csrf_token")
    data = {"username": username, "password": password}
    if tok:
        data["csrf_token"] = tok
    r = c.post("/login", data=data)
    return c, r


def serve_checks(base, label):
    import httpx
    assert httpx.get(base + "/ha/health", timeout=30).status_code == 200
    c, r = login(base, "admin", "Fixture-Admin-Pass-2026!")
    assert r.status_code in (302, 303), (label, r.status_code, r.text[:200])
    for path in ("/", "/assets", "/api/v1/assets"):
        rr = c.get(path)
        assert rr.status_code < 500, (label, path, rr.status_code)
    ok(f"{label}: app serves /login, /ha/health, UI and /api/v1 after startup")


NEW_TABLES = ("audit_window", "report_favorites", "aws_posture_targets", "oidc_auth_state", "oidc_mtls_links")


def fresh_install():
    import httpx
    import re
    d = tmpdir("b86-fresh-")
    p, base = start(d)
    try:
        assert httpx.get(base + "/login", timeout=30).status_code == 200
        pwfile = Path(d, "initial_admin_password.txt")
        assert pwfile.exists(), "admin bootstrap did not write the initial admin password file"
        pw = re.search(r"password: (\S+)", pwfile.read_text()).group(1)
        c, r = login(base, "admin", pw)
        assert r.status_code in (302, 303), (r.status_code, r.text[:200])
        assert c.get("/assets").status_code == 200
    finally:
        stop(p)
    info = db_tool(d, r'''
import json, sqlite3, os
c = sqlite3.connect(os.environ["ITOPS_DB"])
from app.p4 import auditlog
print(json.dumps({
  "integrity": c.execute("pragma integrity_check").fetchone()[0],
  "tables": c.execute("select count(*) from sqlite_master where type='table'").fetchone()[0],
  "admin": c.execute("select groups from users where username='admin'").fetchone(),
  "audit": c.execute("select count(*) from audit").fetchone()[0],
  "audit_ok": auditlog.verify()["ok"],
}))
''')
    assert info["tables"] > 100, info
    ok(f"fresh install: schema initialized ({info['tables']} tables)")
    assert info["admin"] and "Admin" in info["admin"][0], info
    ok("fresh install: admin bootstrap created the admin account and it can sign in")
    # The key ring is created on first use, not at startup. Initialize it the way the app does (keyvault.load)
    # and confirm a secret encrypted with it decrypts again.
    kr = db_tool(d, r'''
import json, os
from app import keyvault
ring = keyvault.load()
tok = keyvault.encrypt_bytes(b"fresh-install-probe")
print(json.dumps({"keys": len(ring["keys"]), "roundtrip": keyvault.decrypt_bytes(tok) == b"fresh-install-probe",
                  "mode": oct(os.stat(keyvault.ring_path()).st_mode & 0o777), "path": keyvault.ring_path()}))
''')
    assert kr["keys"] >= 1 and kr["roundtrip"] and kr["mode"] == "0o600" and Path(kr["path"]).exists(), kr
    ok("fresh install: keyring initialized, mode 0600, and a test secret round-trips")
    assert info["audit"] >= 1 and info["audit_ok"], info
    ok("fresh install: audit chain verifies ok")
    assert info["integrity"] == "ok", info
    ok("fresh install: PRAGMA integrity_check == ok")


def upgrade(version):
    d = tmpdir(f"b86-up-{version}-")
    place_fixture(version, d)
    before = db_tool(d, INSPECT)
    assert before["audit_ok"] and "decrypt_error" not in before, before
    missing = [t for t in NEW_TABLES if t not in before["tables"]]
    assert missing, f"{version} fixture already has every newer table"
    ok(f"{version} fixture is pre-upgrade (missing: {', '.join(missing)})")

    schemas = []
    for n in (1, 2):
        p, base = start(d)
        try:
            serve_checks(base, f"{version} upgrade start {n}")
        finally:
            stop(p)
        after = db_tool(d, INSPECT)
        schemas.append(after["schema"])
        still = [t for t in NEW_TABLES if t not in after["tables"]]
        assert not still, (version, still)
        for key in ("orgs", "users", "assets", "compliance", "audit_pre"):
            assert after[key] == before[key], (version, key, before[key], after[key])
        for t in ("orgs", "users", "assets", "compliance", "device_creds", "cloud_accounts"):
            assert after["counts"][t] >= before["counts"][t], (version, t, before["counts"], after["counts"])
        assert after["counts"]["audit"] >= before["counts"]["audit"]
        assert after["device"] == before["device"] == {"username": "fxuser", "password": "fixture-device-secret-1"}, after.get("device")
        assert after["cloud"] == before["cloud"] == {"access_key": "AKIAFIXTURE", "secret": "fixture-cloud-secret-2"}, after.get("cloud")
        assert after["audit_ok"], after
        assert after["integrity"] == "ok", after
        ok(f"{version} upgrade start {n}: new tables present, pre-upgrade rows intact, credentials decrypt identically, audit chain ok, integrity ok")
    assert schemas[0] == schemas[1]
    ok(f"{version}: second startup leaves the schema unchanged (idempotent migration)")
    return d


def snapshot(src, dst):
    os.makedirs(dst, exist_ok=True)
    s = sqlite3.connect(os.path.join(src, "itops.db"))
    s.execute("pragma wal_checkpoint(TRUNCATE)")
    t = sqlite3.connect(os.path.join(dst, "itops.db"))
    with t:
        s.backup(t)
    t.close(); s.close()
    shutil.copy(os.path.join(src, "keyring.json"), os.path.join(dst, "keyring.json"))


def backup_restore(upgraded):
    import tarfile, io
    out = db_tool(upgraded, BACKUP)
    raw = Path(out["backup"]).read_bytes()
    names = tarfile.open(fileobj=io.BytesIO(raw)).getnames()
    assert "itops.db" in names and not any(n.endswith("keyring.json") for n in names), names
    ok("self-backup: real make_backup wrote a snapshot that excludes the key ring")
    escrow = Path(upgraded, "escrow.bin").read_bytes()
    assert escrow and b"fixture" not in escrow
    ok("key escrow: real export_escrow produced an encrypted escrow file")
    src = db_tool(upgraded, INSPECT)

    clean = tmpdir("b86-restore-")
    p, base = start(clean)   # fresh install in a brand-new directory: creates its own key ring
    stop(p)
    db_tool(clean, "import json\nfrom app import keyvault\nkeyvault.load()\nprint(json.dumps({'ring': True}))")
    fresh_ring = json.loads(Path(clean, "keyring.json").read_text())
    old_ring = json.loads(Path(upgraded, "keyring.json").read_text())
    assert fresh_ring["primary"] != old_ring["primary"]
    ep = Path(upgraded, "escrow.bin")
    r = subprocess.run([PY, "-c", RESTORE, str(ep), out["backup"]], cwd=str(ROOT), env=base_env(clean), capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout + r.stderr
    ok("clean-directory restore: escrow imported and real restore applied into a new directory")
    p, base = start(clean)
    try:
        serve_checks(base, "restored")
    finally:
        stop(p)
    got = db_tool(clean, INSPECT)
    for t in ("orgs", "users", "assets", "compliance", "device_creds", "cloud_accounts"):
        assert got["counts"][t] == src["counts"][t], (t, src["counts"][t], got["counts"][t])
    # The restore itself appends its own audit event, so the audit log may only grow.
    assert got["counts"]["audit"] >= src["counts"]["audit"], (src["counts"]["audit"], got["counts"]["audit"])
    ok("restored: exact row counts match the backed-up database (audit log keeps every restored row and only gains the restore event)")
    assert got["device"] == src["device"] and got["cloud"] == src["cloud"]
    ok("restored: keyring-encrypted credentials decrypt to the same secrets")
    assert got["audit_pre"] == src["audit_pre"] and got["audit_ok"]
    ok("restored: audit chain continues and verifies ok")
    assert got["integrity"] == "ok"
    ok("restored: PRAGMA integrity_check == ok")


def rollback():
    pre = tmpdir("b86-rb-pre-")
    place_fixture("v042", pre)
    snap = tmpdir("b86-rb-snap-")
    snapshot(pre, snap)
    before = db_tool(snap, INSPECT)
    p, base = start(pre)
    stop(p)
    db_tool(pre, WRITE)
    after = db_tool(pre, INSPECT)
    assert after["counts"]["assets"] == before["counts"]["assets"] + 1
    ok("rollback: upgrade plus a post-upgrade write changed the live database")

    clean = tmpdir("b86-rb-clean-")
    snapshot(snap, clean)
    rolled = db_tool(clean, INSPECT)
    for key in ("orgs", "users", "assets", "compliance", "audit_pre", "counts"):
        assert rolled[key] == before[key], (key, before[key], rolled[key])
    assert rolled["device"] == before["device"] and rolled["cloud"] == before["cloud"]
    assert rolled["audit_ok"] and rolled["integrity"] == "ok"
    assert "fx-post-upgrade" not in json.dumps(rolled["assets"])
    ok("rollback: pre-upgrade snapshot restored in a clean dir keeps rows, secrets, audit chain and integrity ok")

    # The rolled-back copy is still a valid starting point for the current version.
    p, base = start(clean)
    try:
        serve_checks(base, "rolled back then upgraded again")
    finally:
        stop(p)
    again = db_tool(clean, INSPECT)
    assert again["assets"] == before["assets"] and again["audit_ok"] and again["integrity"] == "ok"
    ok("rollback: the restored snapshot upgrades again with its rows and audit chain intact")


def main():
    try:
        fresh_install()
        upgraded = upgrade("v042")
        upgrade("v044")
        backup_restore(upgraded)
        rollback()
        print(f"UPGRADE BACKUP RESTORE ALL OK ({PASSED} checks)")
    finally:
        for p in list(PROCS):
            stop(p)
        for d in TEMPS:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
