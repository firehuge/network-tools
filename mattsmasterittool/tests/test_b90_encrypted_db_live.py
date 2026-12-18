"""B-90: live encrypted-database proof.

Part A (live SQLCipher, skipped with a reason when no SQLCipher driver is installed): real sqlcipher3 driver, MMIT schema init and
CRUD on an encrypted file, raw file is not readable by plain sqlite3, B-51 at-rest detection reports sqlcipher, and SQLCipher-safe
self-backup, restore, download backup, key vault inventory and PRAGMA rekey keep data and integrity.
Part B (live PostgreSQL over TLS, skipped with a reason when initdb/pg_ctl or psycopg are absent): fail-closed sslmode validation,
real verify-ca / verify-full TLS connections, translated MMIT DDL applied to the TLS server, and the runtime refusal of full-app
PostgreSQL mode. Offline; uses only temporary directories."""
import os, sys, json, sqlite3, tempfile, shutil, subprocess, socket, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="mmit-b90-")
os.environ["ITOPS_DB"] = os.path.join(TMP, "default.db"); os.environ["DATA_DIR"] = TMP
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
for k in ("MMIT_DB_ENGINE", "MMIT_DB_KEY", "MMIT_DB_KEY_FILE", "MMIT_DB_DSN", "MMIT_DB_ALLOW_INSECURE_DEV"): os.environ.pop(k, None)
sys.path.insert(0, ROOT)
P = sys.executable
RESULTS = {"pass": 0, "skip": 0}

def ok(m):
    RESULTS["pass"] += 1; print("PASS", m)

def skip(m):
    RESULTS["skip"] += 1; print("SKIP", m)

KEY1 = "b90-first-passphrase-7Q"
KEY2 = "b90-rotated-passphrase-9Z"
MAGIC = b"SQLite format 3\x00"

CHILD_INIT = r'''
import os, json
from app import db
db.init()
from app.db import q, ex
ex("INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES(?,?,?,?,?,?)", ("b90admin", "x", "B90", "", "Admin", "local"))
ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("b90_marker", "alpha"))
ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("b90_marker", "beta"))
ex("INSERT INTO settings(k,v) VALUES(?,?)", ("b90_delete_me", "x"))
n_before = q("SELECT count(*) n FROM settings", one=True)["n"]
ex("DELETE FROM settings WHERE k=?", ("b90_delete_me",))
rows = {r["k"]: r["v"] for r in q("SELECT k, v FROM settings WHERE k LIKE 'b90_%'")}
from app.p4 import atrest
a = atrest.assess(include_host_details=False)
with open(db.DB_PATH, "rb") as f: hdr = f.read(16).hex()
import sqlite3
try:
    c = sqlite3.connect(db.DB_PATH); c.execute("SELECT count(*) FROM sqlite_master").fetchall(); plain = "opened"
except sqlite3.DatabaseError as e:
    plain = "refused: " + str(e)
from app import db_backend
c = db_backend.open_sqlcipher(db.DB_PATH)
cv = c.execute("PRAGMA cipher_version").fetchone()[0]; ic = c.execute("PRAGMA integrity_check").fetchone()[0]; c.close()
print("RESULT" + json.dumps({"marker": rows, "deleted": n_before - q("SELECT count(*) n FROM settings", one=True)["n"],
      "atrest": {k: a[k] for k in ("status", "db_encrypted", "db_format", "db_backend", "db_backend_ready", "db_backend_encryption", "db_backend_tls")},
      "header": hdr, "plain": plain, "cipher_version": cv, "integrity": ic}))
'''

CHILD_BACKUP = r'''
import os, json
from app import db
from app.p4 import selfbackup as SB
from app import keyvault, db_backend
out = {}
raw = SB.build_archive()
import io, tarfile
tar = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
snap = tar.extractfile("itops.db").read()
out["snap_header"] = snap[:16].hex()
files, man = SB.validate(raw, "")
out["validated"] = True
out["preview_users"] = SB.preview_backup(raw, "")["users"]
out["roundtrip"] = SB.roundtrip_test_restore(raw, "")["ok"]
# change data, then restore the archive
db.ex("UPDATE settings SET v='changed-after-backup' WHERE k='b90_marker'")
db.ex("INSERT INTO settings(k,v) VALUES('b90_after_backup','1')")
SB.restore(raw, "", "b90-test", safety=False)
out["marker_after_restore"] = db.q("SELECT v FROM settings WHERE k='b90_marker'", one=True)["v"]
out["after_backup_row_gone"] = db.q("SELECT 1 FROM settings WHERE k='b90_after_backup'", one=True) is None
out["integrity_after_restore"] = db_backend.integrity_check(db.DB_PATH)
inv = keyvault.inventory()
out["inventory_ok"] = isinstance(inv, dict)
# download backup (/backup) helper
dl = os.path.join(os.environ["DATA_DIR"], "dl.db")
db_backend.backup_file(db.DB_PATH, dl)
out["download_header"] = open(dl, "rb").read(16).hex()
out["download_integrity"] = db_backend.integrity_check(dl)
print("RESULT" + json.dumps(out))
'''

CHILD_WRONG = r'''
import json
from app import db
try:
    db.q("SELECT count(*) FROM settings")
    print("RESULT" + json.dumps({"opened": True}))
except Exception as e:
    print("RESULT" + json.dumps({"opened": False, "error": type(e).__name__ + ": " + str(e)}))
'''

def run_child(code, db_path, extra_env):
    env = dict(os.environ, ITOPS_DB=db_path, DATA_DIR=os.path.dirname(db_path), **extra_env)
    r = subprocess.run([P, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, timeout=600)
    line = [l for l in r.stdout.splitlines() if l.startswith("RESULT")]
    if r.returncode != 0 or not line:
        raise AssertionError(f"child failed rc={r.returncode}\n{r.stdout[-1500:]}\n{r.stderr[-2500:]}")
    return json.loads(line[-1][6:])

try:
    from app import db_backend as B
    # ------------------------------------------------------------------ Part A: live SQLCipher
    drv = B._find_driver(B.SQLCIPHER_DRIVERS)
    if not drv:
        skip("SQLCipher live proof: no SQLCipher driver installed (pip install sqlcipher3-binary)")
    else:
        import importlib
        sc = importlib.import_module(drv + ".dbapi2" if drv == "sqlcipher3" else drv)
        sd = os.path.join(TMP, "sqlcipher"); os.makedirs(sd)
        dbp = os.path.join(sd, "itops.db")
        env1 = {"MMIT_DB_ENGINE": "sqlcipher", "MMIT_DB_KEY": KEY1}
        res = run_child(CHILD_INIT, dbp, env1)
        ver = getattr(sc, "sqlite_version", "?")
        assert res["marker"].get("b90_marker") == "beta" and "b90_delete_me" not in res["marker"], res["marker"]
        assert res["deleted"] == 1, res
        assert res["integrity"] == "ok" and res["cipher_version"], res
        ok(f"live SQLCipher ({drv}, SQLite {ver}, SQLCipher {res['cipher_version']}): db.init() created the full MMIT schema and insert/select/update/delete worked")

        hdr = bytes.fromhex(res["header"])
        assert hdr != MAGIC and not hdr.startswith(b"SQLite format 3"), hdr
        assert res["plain"].startswith("refused"), res["plain"]
        ok("raw SQLCipher file does not start with 'SQLite format 3' and plain sqlite3 cannot read it without the key (" + res["plain"] + ")")
        c = sc.connect(dbp); c.execute("PRAGMA key = 'wrong-key'")
        try:
            c.execute("SELECT count(*) FROM sqlite_master").fetchall(); raise AssertionError("wrong key opened SQLCipher DB")
        except sc.DatabaseError:
            pass
        finally:
            c.close()
        ok("SQLCipher driver with a wrong passphrase cannot read the database")

        a = res["atrest"]
        assert a["db_encrypted"] is True and a["db_format"] == "sqlcipher" and a["status"] == "encrypted", a
        assert a["db_backend"] == "sqlcipher" and a["db_backend_ready"] is True and "SQLCipher" in a["db_backend_encryption"], a
        assert a["db_backend_tls"] == "not applicable (local file)", a
        assert KEY1 not in json.dumps(a)
        ok(f"atrest.assess() on the live SQLCipher database: status={a['status']}, db_format={a['db_format']}, db_backend={a['db_backend']}, db_backend_ready={a['db_backend_ready']}")

        bk = run_child(CHILD_BACKUP, dbp, env1)
        assert bytes.fromhex(bk["snap_header"]) != MAGIC, bk
        assert bytes.fromhex(bk["download_header"]) != MAGIC and bk["download_integrity"] == "ok", bk
        assert bk["validated"] and bk["roundtrip"] and bk["preview_users"] >= 0 and bk["inventory_ok"], bk
        ok("SQLCipher self-backup snapshot, /backup download copy, validation, preview, temp round-trip restore and key vault inventory succeed; snapshots stay encrypted")
        assert bk["marker_after_restore"] == "beta" and bk["after_backup_row_gone"] and bk["integrity_after_restore"] == "ok", bk
        ok("SQLCipher restore rolled the live encrypted database back to the backup (changed rows reverted, later rows removed), integrity_check ok")

        # key rotation with PRAGMA rekey (offline maintenance helper)
        env_rot = dict(os.environ, **env1)
        B.rekey_sqlcipher(KEY2, dbp, env=env_rot)
        old = run_child(CHILD_WRONG, dbp, env1)
        assert old["opened"] is False and KEY1 not in old["error"] and KEY2 not in old["error"], old
        env2 = {"MMIT_DB_ENGINE": "sqlcipher", "MMIT_DB_KEY": KEY2}
        new = run_child(CHILD_WRONG, dbp, env2)
        assert new["opened"] is True, new
        chk = run_child(CHILD_BACKUP, dbp, env2)
        assert chk["marker_after_restore"] == "beta" and chk["integrity_after_restore"] == "ok", chk
        assert open(dbp, "rb").read(16) != MAGIC
        kf = os.path.join(sd, "db.key"); open(kf, "w").write(KEY2 + "\n")
        assert B.sqlcipher_cipher_version(dbp, env={"MMIT_DB_ENGINE": "sqlcipher", "MMIT_DB_KEY_FILE": kf})
        ok("PRAGMA rekey rotated the SQLCipher passphrase: old passphrase refused, new passphrase opens the data, backup/restore still works, integrity ok")
        try:
            B.rekey_sqlcipher("whatever", dbp, env=dict(os.environ, MMIT_DB_ENGINE="sqlcipher", MMIT_DB_KEY=KEY1)); raise AssertionError("rekey with old key succeeded")
        except B.BackendError as e:
            assert KEY1 not in str(e) and "whatever" not in str(e)
        ok("rekey with the wrong current passphrase fails closed without leaking passphrases")

    # default SQLite backup path unchanged
    from app import db
    db.init()
    cp = os.path.join(TMP, "plain-copy.db")
    B.backup_file(db.DB_PATH, cp)
    assert open(cp, "rb").read(16) == MAGIC and B.integrity_check(cp) == "ok"
    ok("default SQLite engine: engine-aware backup helper still produces a plain SQLite copy with integrity_check ok")

    # ------------------------------------------------------------------ Part B: PostgreSQL over TLS
    base = "postgresql://mmit:pw@localhost:5432/mmit"
    for mode in ("disable", "prefer", "require"):
        try:
            B.connect_postgresql(base + f"?sslmode={mode}", {}); raise AssertionError(f"sslmode={mode} accepted")
        except B.BackendError as e:
            assert "verify-full" in str(e) and "pw@" not in str(e), str(e)
    ok("PostgreSQL: connect_postgresql() rejects sslmode=disable, prefer and require before connecting (fail closed)")

    def pg_bin_dir():
        for d in sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True):
            if os.path.exists(os.path.join(d, "initdb")) and os.path.exists(os.path.join(d, "pg_ctl")): return d
        p = shutil.which("initdb")
        return os.path.dirname(p) if p and shutil.which("pg_ctl") else None

    bindir = pg_bin_dir()
    if not bindir or B.importlib.util.find_spec("psycopg") is None or not shutil.which("openssl"):
        skip("PostgreSQL-over-TLS live proof: initdb/pg_ctl, psycopg or openssl not available on this host")
    elif hasattr(os, "geteuid") and os.geteuid() == 0:
        skip("PostgreSQL-over-TLS live proof: initdb refuses to run as root")
    else:
        import psycopg
        pgd = os.path.join(TMP, "pg"); os.makedirs(pgd)
        data = os.path.join(pgd, "pgdata")
        ca_key, ca = os.path.join(pgd, "ca.key"), os.path.join(pgd, "ca.crt")
        sv_key, sv_csr, sv = os.path.join(pgd, "server.key"), os.path.join(pgd, "server.csr"), os.path.join(pgd, "server.crt")
        def ossl(*args):
            r = subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60)
            assert r.returncode == 0, r.stderr[-500:]
        ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca, "-days", "2", "-subj", "/CN=MMIT B-90 test CA")
        ossl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", sv_key, "-out", sv_csr, "-subj", "/CN=localhost")
        ext = os.path.join(pgd, "san.ext"); open(ext, "w").write("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        ossl("x509", "-req", "-in", sv_csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-out", sv, "-days", "2", "-extfile", ext)
        os.chmod(sv_key, 0o600)
        pw = "b90PgTestPw"
        pwf = os.path.join(pgd, "pw"); open(pwf, "w").write(pw + "\n")
        r = subprocess.run([os.path.join(bindir, "initdb"), "-D", data, "-U", "mmit", "--auth=scram-sha-256", "--pwfile", pwf, "-E", "UTF8", "--no-locale"],
                           capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stderr[-800:]
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        with open(os.path.join(data, "postgresql.conf"), "a") as f:
            f.write(f"\nssl = on\nssl_cert_file = '{sv}'\nssl_key_file = '{sv_key}'\nssl_ca_file = '{ca}'\nlisten_addresses = 'localhost'\nunix_socket_directories = '{pgd}'\nport = {port}\npassword_encryption = 'scram-sha-256'\n")
        with open(os.path.join(data, "pg_hba.conf"), "w") as f:
            f.write("hostnossl all all 127.0.0.1/32 reject\nhostssl all all 127.0.0.1/32 scram-sha-256\nhostnossl all all ::1/128 reject\nhostssl all all ::1/128 scram-sha-256\n")
        log = os.path.join(pgd, "pg.log")
        r = subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-w", "-l", log, "start"], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, open(log).read()[-1500:] if os.path.exists(log) else r.stderr
        try:
            for mode in ("verify-full", "verify-ca"):
                dsn = f"postgresql://mmit:{pw}@localhost:{port}/postgres?sslmode={mode}&sslrootcert={ca}"
                c = B.connect_postgresql(dsn, {})
                try:
                    assert c.execute("SELECT 1").fetchone()[0] == 1
                    assert c.pgconn.ssl_in_use is True
                    sslv = c.execute("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()").fetchone()
                    assert sslv[0] is True, sslv
                    server_version = c.execute("SHOW server_version").fetchone()[0]
                finally:
                    c.close()
                ok(f"PostgreSQL {server_version} over TLS: sslmode={mode} connected, SELECT 1 ok, ssl_in_use True, pg_stat_ssl {sslv[1]}")
            # server refuses plaintext (hostnossl reject)
            try:
                psycopg.connect(f"postgresql://mmit:{pw}@localhost:{port}/postgres?sslmode=disable", connect_timeout=10).close()
                raise AssertionError("plaintext connection accepted by TLS-only server")
            except psycopg.OperationalError:
                pass
            ok("PostgreSQL test server (hostnossl reject) refuses a plaintext sslmode=disable connection")
            # untrusted CA fails verification
            other = os.path.join(pgd, "other.crt")
            ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(pgd, "other.key"), "-out", other, "-days", "2", "-subj", "/CN=other CA")
            try:
                B.connect_postgresql(f"postgresql://mmit:{pw}@localhost:{port}/postgres?sslmode=verify-full&sslrootcert={other}", {}).close()
                raise AssertionError("certificate from an untrusted CA accepted")
            except B.BackendError as e:
                assert pw not in str(e)
            ok("PostgreSQL TLS: a server certificate not signed by the configured CA is rejected (verify-full)")

            rep = B.validate_schema_for_postgres(execute=False)
            translated = rep.pop("_translated")
            okc, failed = 0, []
            by_type_ok = {}
            with B.connect_postgresql(f"postgresql://mmit:{pw}@localhost:{port}/postgres?sslmode=verify-full&sslrootcert={ca}", {}) as c:
                c.autocommit = True
                assert c.pgconn.ssl_in_use is True
                for typ, name, sql in sorted(translated, key=lambda x: 0 if x[0] == "table" else 1):
                    try:
                        c.execute(sql); okc += 1; by_type_ok[typ] = by_type_ok.get(typ, 0) + 1
                    except Exception as e:
                        failed.append((typ, name, str(e).splitlines()[0][:160]))
                n_tab = c.execute("SELECT count(*) FROM pg_tables WHERE schemaname='public'").fetchone()[0]
                n_idx = c.execute("SELECT count(*) FROM pg_indexes WHERE schemaname='public'").fetchone()[0]
            gaps = {(g["object"]) for g in rep["translation_gaps"]}
            unexpected = [f for f in failed if f[1] not in gaps]
            assert not unexpected, unexpected
            assert all(f[0] in ("trigger", "table") for f in failed), failed
            print("INFO pg translated DDL over TLS:", rep["objects"], rep["by_type"], "applied", okc, dict(sorted(by_type_ok.items())),
                  "failed", len(failed), "pg_tables", n_tab, "pg_indexes", n_idx)
            ok(f"translated MMIT schema executed on the TLS PostgreSQL server: {okc}/{rep['objects']} objects applied "
               f"({by_type_ok.get('table', 0)} tables, {by_type_ok.get('index', 0)} indexes, {by_type_ok.get('view', 0)} view); "
               f"{len(failed)} failures are all documented dialect gaps (57 SQLite triggers and the FTS5 virtual table)")
            # CRUD smoke on a translated table over TLS
            with B.connect_postgresql(f"postgresql://mmit:{pw}@localhost:{port}/postgres?sslmode=verify-full&sslrootcert={ca}", {}) as c:
                c.execute("INSERT INTO settings(k, v) VALUES (%s, %s)", ("b90", "one"))
                c.execute("UPDATE settings SET v=%s WHERE k=%s", ("two", "b90"))
                assert c.execute("SELECT v FROM settings WHERE k=%s", ("b90",)).fetchone()[0] == "two"
                c.execute("DELETE FROM settings WHERE k=%s", ("b90",))
                assert c.execute("SELECT count(*) FROM settings WHERE k=%s", ("b90",)).fetchone()[0] == 0
                c.execute('INSERT INTO changes(title, "end") VALUES (%s, %s)', ("t", "2026-12-31"))
                assert c.execute('SELECT "end" FROM changes WHERE title=%s', ("t",)).fetchone()[0] == "2026-12-31"
                c.commit()
            ok("PostgreSQL over TLS: INSERT/SELECT/UPDATE/DELETE on translated settings, and the reserved-word column changes.end works quoted")
        finally:
            subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-m", "immediate", "stop"], capture_output=True, timeout=60)

    # runtime refusal of full-app PostgreSQL mode
    env = dict(os.environ, MMIT_DB_ENGINE="postgresql", MMIT_DB_DSN="postgresql://mmit@localhost:5432/mmit?sslmode=verify-full")
    r = subprocess.run([P, "-c", "from app import db\ntry:\n    db.conn()\nexcept Exception as e:\n    print('REFUSED', e)\nelse:\n    print('SERVED')"],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert "REFUSED" in r.stdout and "SQLite dialect" in r.stdout, (r.stdout, r.stderr[-500:])
    assert B.backend_status(env)["ready"] is False
    ok("MMIT runtime still refuses full-app PostgreSQL mode (query layer is SQLite dialect; ~280-file port not in this release)")

    from app.p4 import MODULES
    assert "iosxe" in MODULES and MODULES[MODULES.index("repcatalog") + 1] == "apiread" and MODULES[-1] == "servicenow"
    ok("MODULES invariants")
    print(f"ALL B-90 TESTS PASS ({RESULTS['pass']} passed, {RESULTS['skip']} skipped)")
finally:
    shutil.rmtree(TMP, ignore_errors=True)
