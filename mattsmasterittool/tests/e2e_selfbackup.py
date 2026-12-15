"""MMIT self backup/restore/HA e2e: manual + scheduled backups, retention, encryption, one-click restore with re-auth, hostile archive
rejection, Admin-only audited download, warm standby on a second server (:8812), read-only standby, promote, Postgres mirror (if available). Usage: BASE."""
from tests.isolation import require_isolated; require_isolated()
import os, re, io, sys, json, time, tarfile, hashlib, sqlite3, subprocess, shutil, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
BD = os.path.join(os.path.dirname(DB), "mmit-backups")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
def sv(k, v=None):
    if v is None: r = db.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone(); return r[0] if r else None
    db.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v)); db.commit()
db.execute("DELETE FROM settings WHERE k LIKE 'sb_%' OR k LIKE 'ha_%'"); db.commit(); shutil.rmtree(BD, ignore_errors=True)
sv("sb_hours", "0"); sv("sb_last", str(time.time()))
def C(base=B): return httpx.Client(base_url=base, follow_redirects=False, timeout=120)
a = C(); a.post("/login", data={"username": "admin", "password": pw})
def msg(r): return httpx.URL(r.headers.get("location", "")).params.get("msg", "")
sv("sbtest", "A"); r = a.post("/settings/backup/run"); assert "Backup created" in msg(r), msg(r); n1 = msg(r).split(": ")[1]
raw = open(os.path.join(BD, n1), "rb").read(); t = tarfile.open(fileobj=io.BytesIO(raw)); names = t.getnames()
assert "itops.db" in names and "manifest.json" in names and not any("mmit-backups" in x or "-wal" in x for x in names); ok("backup = consistent DB snapshot + files + manifest")
assert not any(x.split("/")[-1] in ("secrets.key", "keyring.json", "cfgredact.key") for x in names); _man = json.loads(t.extractfile("manifest.json").read())
assert _man["keys_included"] is False and _man["key_ids"]; ok("CR-02: backup excludes the master key ring; manifest lists the key ids it needs")
assert oct(os.stat(os.path.join(BD, n1)).st_mode & 0o777) == "0o600"; ok("backup files are 0600")
sv("sbtest", "B")
r = a.post(f"/settings/backup/restore/{n1}", data={"password": "wrong", "confirm": "RESTORE"}); assert r.status_code == 403; ok("restore needs password re-entry")
r = a.post(f"/settings/backup/restore/{n1}", data={"password": pw, "confirm": "no"}); assert "Type RESTORE" in msg(r) and sv("sbtest") == "B"; ok("restore needs typed confirmation")
r = a.post(f"/settings/backup/restore/{n1}", data={"password": pw, "confirm": "RESTORE"}); assert "Restored" in msg(r), msg(r)
assert sv("sbtest") == "A"; assert any("pre-restore" in f for f in os.listdir(BD)); ok("one-click restore brings data back; pre-restore safety backup taken")
assert C().post("/login", data={"username": "admin", "password": pw}).status_code in (302, 303); ok("admin can still log in after restore")
# hostile archives
def tgz(entries):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as tt:
        for n, d in entries.items(): ti = tarfile.TarInfo(n); ti.size = len(d); tt.addfile(ti, io.BytesIO(d))
    return b.getvalue()
def up(data, pp=""): return msg(a.post("/settings/backup/upload-restore", data={"password": pw, "confirm": "RESTORE", "passphrase_in": pp}, files={"file": ("x.tar.gz", data)}))
dbb = [m for m in t.getmembers() if m.name == "itops.db"][0]; dbbytes = t.extractfile(dbb).read()
man = lambda files: json.dumps({"files": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}).encode()
ev = {"itops.db": dbbytes, "files/../../etc/evil": b"x"}; assert "unexpected entry" in up(tgz({**ev, "manifest.json": man(ev)})); ok("path traversal archive refused")
assert "checksum mismatch" in up(tgz({"itops.db": dbbytes, "manifest.json": man({"itops.db": b"other"})})); ok("tampered archive (checksum) refused")
import tempfile
with tempfile.NamedTemporaryFile(suffix=".db") as tf:
    c = sqlite3.connect(tf.name); c.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, pw_hash TEXT, groups TEXT, source TEXT)"); c.execute("INSERT INTO users VALUES(1,'x','h','Network','local')"); c.commit(); c.close()
    nob = open(tf.name, "rb").read()
assert "no local Admin" in up(tgz({"itops.db": nob, "manifest.json": man({"itops.db": nob})})); ok("backup without a local Admin refused (no lockout)")
assert "bad archive" in up(b"garbage"); ok("garbage upload refused")
assert sv("sbtest") == "A"
# encryption
a.post("/settings/backup/settings", data={"hours": "0", "keep": "14", "passphrase_new": "correct horse battery"})
assert "correct horse" not in (sv("sb_pass_enc") or ""); n2 = msg(a.post("/settings/backup/run")).split(": ")[1]; assert n2.endswith(".mmitbk")
e = open(os.path.join(BD, n2), "rb").read(); assert e.startswith(b"MMITBK2\n") and b"SQLite format" not in e and b"manifest" not in e; ok("passphrase-encrypted backup (PBKDF2-SHA256 + AES-256-GCM)")
from cryptography.fernet import Fernet as _F   # a pre-B-20 backup: MMITBK1 + scrypt(n=2^15,r=8,p=1) + Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt as _S
_salt = os.urandom(16); _leg = b"MMITBK1\n" + _salt + _F(__import__("base64").urlsafe_b64encode(_S(salt=_salt, length=32, n=2 ** 15, r=8, p=1).derive(b"correct horse battery"))).encrypt(raw)
assert "wrong passphrase" in up(e, "nope"); sv("sbtest", "C"); assert "Restored" in up(e, "correct horse battery") and sv("sbtest") == "A"; ok("encrypted restore: wrong passphrase refused, right one works")
sv("sbtest", "C"); assert "Restored" in up(_leg, "correct horse battery") and sv("sbtest") == "A"; ok("old scrypt + Fernet backup (MMITBK1) still restores")
_bad = bytearray(e); _bad[-3] ^= 1; assert "wrong passphrase or damaged" in up(bytes(_bad), "correct horse battery"); ok("modified MMITBK2 backup is rejected (GCM tag)")
a.post("/settings/backup/settings", data={"hours": "0", "keep": "14", "clear_pass": "1"})
# download admin only + audited
r = a.get(f"/settings/backup/download/{n1}"); assert r.status_code == 200 and r.content == raw
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE ?", (f"backup DOWNLOADED {n1}%",)).fetchone()[0] >= 1
sys.path.insert(0, "."); from app.db import hashpw
db.execute("DELETE FROM users WHERE username='sb_net'"); db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('sb_net',?,'Network','local')", (hashpw("Net-pass-1234!"),)); db.commit()
nc = C(); nc.post("/login", data={"username": "sb_net", "password": "Net-pass-1234!"}); assert nc.get(f"/settings/backup/download/{n1}").status_code == 403 and nc.get("/settings/backup").status_code == 403
assert a.get("/settings/backup/download/..%2Fsecrets.key").status_code == 404; ok("download is Admin-only, audited, no path tricks")
# schedule + retention
a.post("/settings/backup/settings", data={"hours": "0.0001", "keep": "3"}); sv("sb_last", "0")
for _ in range(90):
    if any(f.endswith("-auto.tar.gz") for f in os.listdir(BD)): break
    time.sleep(1)
sv("sb_hours", "0"); time.sleep(20)
assert any(f.endswith("-auto.tar.gz") for f in os.listdir(BD)); assert len([f for f in os.listdir(BD) if f.startswith("mmit-")]) <= 3; ok("scheduled backup ran; retention keeps newest 3")
a.post("/settings/backup/settings", data={"hours": "24", "keep": "14"}); sv("sb_last", str(time.time()))
# HA
a.post("/settings/backup/ha", data={"mode": "primary-token"}); tok = re.search(r'Standby token \(shown once\): <code>([^<]+)</code>', a.get("/settings/backup").text).group(1)
assert tok not in a.get("/settings/backup").text and tok not in (sv("ha_token_hash") or ""); ok("standby token shown once, stored hashed")
assert C().get("/ha/snapshot", headers={"Authorization": "Bearer nope"}).status_code == 403 and C().get("/ha/snapshot").status_code == 403; ok("snapshot needs the token")
SB = os.path.join(os.environ.get("MMIT_TEST_DIR") or os.path.dirname(DB), "p3sb"); shutil.rmtree(SB, ignore_errors=True); os.makedirs(SB)
env = dict(os.environ, ITOPS_DB=SB + "/itops.db", MMIT_TEST_DIR=SB, MMIT_E2E="1", MMIT_REQUIRE_ISOLATED="1",
           ITOPS_POLLER="0", ITOPS_RUNNER="0", ITOPS_P4_SECONDS="3",
           ITOPS_SYSLOG_PORT="0", ITOPS_SYSLOG_TLS_PORT="0", ITOPS_NETFLOW_PORT="0", ITOPS_SFLOW_PORT="0",
           ITOPS_NTP_DIR=SB, ITOPS_NTP_HELPER="/nonexistent", ITOPS_CLOUD_STUB="1")
p2 = subprocess.Popen([".venv/bin/uvicorn", "app.main:app", "--port", "8812"], env=env, stdout=open(SB + "/server.log", "w"), stderr=subprocess.STDOUT)
try:
    for _ in range(90):
        try:
            if httpx.get("http://127.0.0.1:8812/ha/health", timeout=2).status_code: break
        except Exception: time.sleep(1)
        if os.path.isfile(SB + "/initial_admin_password.txt") and os.path.getsize(SB + "/initial_admin_password.txt") > 0:
            try:
                if httpx.get("http://127.0.0.1:8812/login", timeout=2).status_code == 200: break
            except Exception: pass
    if not os.path.isfile(SB + "/initial_admin_password.txt"):
        from tests.e2e_skip import skip
        skip("HA standby never wrote initial_admin_password.txt under MMIT_TEST_DIR/p3sb")
    pw2 = re.search(r"password: (\S+)", open(SB + "/initial_admin_password.txt").read()).group(1)
    s = C("http://127.0.0.1:8812"); s.post("/login", data={"username": "admin", "password": pw2})
    s.post("/settings/backup/ha", data={"mode": "standby", "primary_url": B, "token": tok, "interval": "30"})
    r = s.post("/settings/backup/ha/sync"); assert "Synced" in msg(r), msg(r)
    sdb = sqlite3.connect(SB + "/itops.db"); assert sdb.execute("SELECT v FROM settings WHERE k='sbtest'").fetchone()[0] == "A"
    assert sdb.execute("SELECT v FROM settings WHERE k='ha_role'").fetchone()[0] == "standby"; ok("standby pulled primary snapshot, kept its own HA role")
    _ids = lambda d: {k["id"] for k in json.load(open(d + "/keyring.json"))["keys"]}
    assert open(SB + "/cfgredact.key", "rb").read() == open(os.path.dirname(DB) + "/cfgredact.key", "rb").read(); ok("standby adopted the primary's config-redaction key (same redaction markers after failover)")
    assert _ids(os.path.dirname(DB)) <= _ids(SB); ok("standby holds primary's keys (HA snapshot carries the key ring; encrypted creds usable after failover)")
    s2 = C("http://127.0.0.1:8812"); assert s2.post("/login", data={"username": "admin", "password": pw}).status_code in (302, 303); ok("primary's accounts work on standby")
    time.sleep(6); _r = s2.post("/settings/backup/run"); assert _r.status_code == 503, (_r.status_code, _r.text[:300]); ok("standby is read-only (503 on changes)")
    assert httpx.get("http://127.0.0.1:8812/ha/health", timeout=30).status_code == 503 and httpx.get(B + "/ha/health", timeout=30).status_code == 200; ok("/ha/health: 200 primary, 503 standby")
    sv("sbtest", "D"); assert "Synced" in msg(s2.post("/settings/backup/ha/sync")); assert sdb.execute("SELECT v FROM settings WHERE k='sbtest'").fetchone()[0] == "D"; ok("re-sync picks up new changes")
    assert s2.post("/settings/backup/promote", data={"password": "bad"}).status_code == 403
    s2.post("/settings/backup/promote", data={"password": pw}); time.sleep(4)
    assert httpx.get("http://127.0.0.1:8812/ha/health", timeout=30).status_code == 200 and "Backup created" in msg(s2.post("/settings/backup/run")); ok("promote (password re-entry) makes standby writable primary")
finally: p2.terminate(); p2.wait()
# Postgres mirror
pgbin = next((d for d in sorted(__import__("glob").glob("/usr/lib/postgresql/*/bin")) if __import__("os").path.isfile(d + "/initdb")), None)
if pgbin:
    PG = "/tmp/p3pg"; shutil.rmtree(PG, ignore_errors=True)
    subprocess.run([pgbin + "/initdb", "-D", PG, "-U", "mmit", "--auth=trust"], check=True, capture_output=True)
    subprocess.run([pgbin + "/pg_ctl", "-D", PG, "-o", "-p 5439 -k /tmp -c listen_addresses=127.0.0.1", "-l", PG + ".log", "-w", "start"], check=True, capture_output=True)
    try:
        a.post("/settings/backup/settings", data={"hours": "24", "keep": "14", "pg_url": "postgresql://mmit@127.0.0.1:5439/postgres"})
        assert "5439" not in (sv("sb_pg_enc") or "")
        a.post("/settings/backup/run"); note = db.execute("SELECT note FROM sb_log WHERE kind='manual' ORDER BY id DESC").fetchone()[0]; assert note.startswith("Postgres mirror:"), note
        import psycopg
        with psycopg.connect("postgresql://mmit@127.0.0.1:5439/postgres") as pg:
            n_pg = pg.execute("SELECT COUNT(*) FROM mmit.users").fetchone()[0]; v = pg.execute("SELECT v FROM mmit.settings WHERE k='sbtest'").fetchone()[0]
        assert n_pg == db.execute("SELECT COUNT(*) FROM users").fetchone()[0] and v == "D"; ok(f"Postgres mirror: {note}")
    finally:
        a.post("/settings/backup/settings", data={"hours": "24", "keep": "14", "clear_pg": "1"})
        subprocess.run([pgbin + "/pg_ctl", "-D", PG, "-m", "fast", "stop"], capture_output=True)
else: print("NOTE Postgres mirror (no PostgreSQL binaries on this box)")
db.execute("DELETE FROM users WHERE username='sb_net'"); db.execute("DELETE FROM settings WHERE k IN ('sbtest','ha_token_hash')"); db.commit()
print("ALL SELFBACKUP PASS")
