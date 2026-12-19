"""B-87: enterprise DB backend prep (SQLCipher, PostgreSQL over TLS, schema validator), backend posture in B-51, and the API v1 stability gate."""
import os, sys, json, sqlite3, tempfile, shutil, subprocess, types, copy, io, logging
D = tempfile.mkdtemp(prefix="mmit-b87-")
os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
for k in ("MMIT_DB_ENGINE", "MMIT_DB_KEY", "MMIT_DB_KEY_FILE", "MMIT_DB_DSN", "MMIT_DB_ALLOW_INSECURE_DEV"): os.environ.pop(k, None)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
P = sys.executable
def ok(m): print("PASS", m)
SECRET = "b87-Pass phrase 'quoted' 42"
try:
    from app import db, db_backend as B

    # ---------------- default sqlite unchanged
    assert B.engine_name({}) == "sqlite" and B.engine_name({"MMIT_DB_ENGINE": "sqlite"}) == "sqlite"
    db.init()
    with db.conn() as c:
        assert type(c) is db._Conn and isinstance(c, sqlite3.Connection)
        assert c.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    assert db.q("SELECT count(*) n FROM users", one=True)["n"] >= 0
    with open(db.DB_PATH, "rb") as f: assert f.read(16) == b"SQLite format 3\x00"
    st = db.backend_status(); assert st["engine"] == "sqlite" and st["ready"] is True
    ok("default backend is plain sqlite3 in WAL mode, plaintext SQLite header, backend_status engine=sqlite")
    env = dict(os.environ, MMIT_DB_ENGINE="sqlite")
    r = subprocess.run([P, "-c", "from app import db; db.init(); c=db.conn(); print(type(c).__name__, c.execute('PRAGMA journal_mode').fetchone()[0])"],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and r.stdout.split() == ["_Conn", "wal"], (r.stdout, r.stderr[-500:])
    ok("MMIT_DB_ENGINE=sqlite behaves the same as unset")

    # ---------------- sqlcipher config
    for bad in ({}, {"MMIT_DB_KEY": ""}):
        try: B.sqlcipher_key(bad); raise AssertionError("missing key accepted")
        except B.BackendError as e: assert "MMIT_DB_KEY" in str(e)
    try: B.sqlcipher_key({"MMIT_DB_KEY_FILE": D + "/does-not-exist"}); raise AssertionError("unreadable key file accepted")
    except B.BackendError as e: assert "MMIT_DB_KEY_FILE" in str(e) and D not in str(e)
    kf = D + "/db.key"; open(kf, "w").write(SECRET + "\n")
    assert B.sqlcipher_key({"MMIT_DB_KEY_FILE": kf}) == SECRET
    assert B.sqlcipher_key_source({"MMIT_DB_KEY": "x"}) == "env" and B.sqlcipher_key_source({}) == "missing"
    ok("sqlcipher: missing passphrase or unreadable key file rejected; MMIT_DB_KEY and MMIT_DB_KEY_FILE parsed; key file path not echoed")

    had_driver = B._find_driver(B.SQLCIPHER_DRIVERS)
    if not had_driver:
        try: B.open_sqlcipher(D + "/enc.db", env={"MMIT_DB_KEY": SECRET}); raise AssertionError("missing driver accepted")
        except B.BackendError as e: assert "sqlcipher3" in str(e) and SECRET not in str(e)
        st = B.backend_status({"MMIT_DB_ENGINE": "sqlcipher", "MMIT_DB_KEY": SECRET})
        assert st["engine"] == "sqlcipher" and st["driver_available"] is False and st["ready"] is False and SECRET not in json.dumps(st)
        env = dict(os.environ, MMIT_DB_ENGINE="sqlcipher", MMIT_DB_KEY=SECRET)
        r = subprocess.run([P, "-c", "from app import db\ntry:\n    db.conn()\nexcept db.BackendError if hasattr(db,'BackendError') else Exception as e:\n    print('ERR', e)"],
                           cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
        assert "ERR" in r.stdout and "sqlcipher3" in r.stdout and SECRET not in r.stdout + r.stderr, (r.stdout, r.stderr[-400:])
        assert not os.path.exists(D + "/enc.db")
        ok("sqlcipher: missing driver gives an actionable error through db.conn(), backend_status reports driver unavailable, no key leakage")
    else:
        ok("sqlcipher driver present; missing-driver path skipped")

    # mocked SQLCipher driver
    class FakeErr(Exception): pass
    class FakeConn:
        instances = []
        def __init__(self, path, good_key):
            self.path = path; self.good_key = good_key; self.log = []; self.closed = False; self.keyed = None
            FakeConn.instances.append(self)
        def execute(self, sql, *a):
            self.log.append(sql)
            if sql.startswith("PRAGMA key"):
                self.keyed = sql
            if "sqlite_master" in sql and self.keyed != B._key_pragma(self.good_key):
                raise FakeErr("file is not a database")
            return self
        def fetchall(self): return [(0,)]
        def close(self): self.closed = True
        def commit(self): pass
        def rollback(self): pass
    def fake_module(good_key):
        m = types.ModuleType("sqlcipher3")
        m.connect = lambda path, **kw: FakeConn(path, good_key)
        return m
    saved = sys.modules.get("sqlcipher3")
    real_find = B._find_driver
    B._find_driver = lambda names: "sqlcipher3" if names == B.SQLCIPHER_DRIVERS else real_find(names)
    try:
        sys.modules["sqlcipher3"] = fake_module(SECRET)
        c = B.open_sqlcipher(D + "/enc.db", env={"MMIT_DB_KEY": SECRET})
        log = c.log
        assert log[0] == "PRAGMA cipher_compatibility = 4", log
        assert log[1] == "PRAGMA key = 'b87-Pass phrase ''quoted'' 42'", log
        assert any("SELECT count(*) FROM sqlite_master" in s for s in log[2:]), log
        assert any("journal_mode=WAL" in s for s in log), log
        ok("sqlcipher (mocked driver): cipher_compatibility = 4, PRAGMA key with escaped quotes, decryption verified via sqlite_master, WAL")
        assert B._key_pragma("x'" + "ab" * 32 + "'") == 'PRAGMA key = "x\'' + "ab" * 32 + '\'"'

        sys.modules["sqlcipher3"] = fake_module("some other key")
        try: B.open_sqlcipher(D + "/enc.db", env={"MMIT_DB_KEY": SECRET}); raise AssertionError("wrong key accepted")
        except B.BackendError as e:
            assert "decrypt" in str(e) and SECRET not in str(e) and "other key" not in str(e)
            assert FakeConn.instances[-1].closed
        ok("sqlcipher (mocked driver): wrong passphrase fails closed with a generic error and the connection is closed")

        sys.modules["sqlcipher3"] = fake_module(SECRET)
        stream = io.StringIO(); h = logging.StreamHandler(stream); logging.getLogger().addHandler(h)
        old = db.DB_PATH
        os.environ["MMIT_DB_ENGINE"] = "sqlcipher"; os.environ["MMIT_DB_KEY"] = SECRET
        try:
            c = db.conn()
            assert isinstance(c, (db._Conn, db._ClosingConn))
            st = db.backend_status()
        finally:
            os.environ.pop("MMIT_DB_ENGINE", None); os.environ.pop("MMIT_DB_KEY", None)
            logging.getLogger().removeHandler(h)
        blob = json.dumps(st) + stream.getvalue()
        assert st["engine"] == "sqlcipher" and st["driver_available"] is True and st["ready"] is True and st["key_source"] == "env", st
        assert SECRET not in blob and D not in blob and "enc.db" not in blob
        ok("sqlcipher: db.conn() honours MMIT_DB_ENGINE=sqlcipher; backend_status() shows engine, driver and key source with zero key or path leakage")

        from app.p4 import atrest
        os.environ["MMIT_DB_ENGINE"] = "sqlcipher"; os.environ["MMIT_DB_KEY"] = SECRET
        try:
            a = atrest.assess(db.DB_PATH, platform_name="linux", cloud_attested=False)
        finally:
            os.environ.pop("MMIT_DB_ENGINE", None); os.environ.pop("MMIT_DB_KEY", None)
        assert a["db_backend"] == "sqlcipher" and "SQLCipher" in a["db_backend_encryption"] and SECRET not in json.dumps(a), a
        ok("B-51 assess() reflects the sqlcipher backend and its database-layer encryption")
    finally:
        B._find_driver = real_find
        if saved is None: sys.modules.pop("sqlcipher3", None)
        else: sys.modules["sqlcipher3"] = saved

    # ---------------- postgresql DSN validation
    base = "postgresql://mmit:S3cr3tPw@db.example.com:5432/mmit"
    for mode in ("disable", "allow", "prefer", "require", None):
        dsn = base + (f"?sslmode={mode}" if mode else "")
        try: B.validate_pg_dsn(dsn, {}); raise AssertionError(f"weak sslmode accepted: {mode}")
        except B.BackendError as e:
            msg = str(e); assert "verify-full" in msg and "S3cr3tPw" not in msg and "db.example.com" not in msg, msg
    for mode in ("verify-full", "verify-ca"):
        v = B.validate_pg_dsn(base + f"?sslmode={mode}&sslrootcert=/etc/ssl/root.pem", {})
        assert v["tls"] == mode and v["sslrootcert_configured"] is True and "SCRAM-SHA-256" in v["auth"]
    v = B.validate_pg_dsn("host=db.example.com user=mmit password=S3cr3tPw dbname=mmit sslmode=verify-full", {})
    assert v["tls"] == "verify-full" and v["password_in_dsn"] is True
    try: B.validate_pg_dsn("host=db.example.com sslmode=require", {}); raise AssertionError("keyword weak sslmode accepted")
    except B.BackendError: pass
    try: B.validate_pg_dsn("mysql://x/y?sslmode=verify-full", {}); raise AssertionError("non-postgres scheme accepted")
    except B.BackendError: pass
    try: B.validate_pg_dsn("", {}); raise AssertionError("empty DSN accepted")
    except B.BackendError as e: assert "MMIT_DB_DSN" in str(e)
    ok("postgresql: sslmode disable/allow/prefer/require/unset rejected, verify-full and verify-ca accepted, errors carry no credentials or host")

    try: B.validate_pg_dsn(base + "?sslmode=disable", {"MMIT_DB_ALLOW_INSECURE_DEV": "1"}); raise AssertionError("remote dev override accepted")
    except B.BackendError as e: assert "local" in str(e)
    v = B.validate_pg_dsn("postgresql://mmit@localhost:5432/mmit?sslmode=disable", {"MMIT_DB_ALLOW_INSECURE_DEV": "1"})
    assert v["tls"].startswith("insecure-dev-override")
    ok("postgresql: explicit local-dev override only works for localhost / Unix socket")

    for envd in ({"MMIT_DB_ENGINE": "postgresql", "MMIT_DB_DSN": base + "?sslmode=verify-full"},
                 {"MMIT_DB_ENGINE": "postgresql", "MMIT_DB_DSN": base + "?sslmode=disable"}):
        st = B.backend_status(envd); blob = json.dumps(st)
        assert st["engine"] == "postgresql" and st["ready"] is False
        assert "S3cr3tPw" not in blob and "db.example.com" not in blob and "postgresql://" not in blob, st
        assert (st["tls"] == "verify-full") == ("verify-full" in envd["MMIT_DB_DSN"]), st
    ok("postgresql: backend_status() reports TLS posture and never includes DSN, password or host")

    os.environ["MMIT_DB_ENGINE"] = "postgresql"; os.environ["MMIT_DB_DSN"] = base + "?sslmode=verify-full"
    try:
        try: db.conn(); raise AssertionError("postgresql served application traffic")
        except B.BackendError as e:
            assert "SQLite dialect" in str(e) and "S3cr3tPw" not in str(e) and "db.example.com" not in str(e)
        from app.p4 import atrest
        a = atrest.assess(db.DB_PATH, platform_name="linux", cloud_attested=False)
        assert a["db_backend"] == "postgresql" and a["db_backend_tls"] == "verify-full" and a["db_backend_ready"] is False, a
        assert "S3cr3tPw" not in json.dumps(a) and "db.example.com" not in json.dumps(a)
    finally:
        os.environ.pop("MMIT_DB_ENGINE", None); os.environ.pop("MMIT_DB_DSN", None)
    ok("postgresql: db.conn() refuses application traffic with an honest prep message; B-51 assess() reflects PostgreSQL TLS posture")

    try: B.engine_name({"MMIT_DB_ENGINE": "oracle"}); raise AssertionError("unknown engine accepted")
    except B.BackendError: pass
    os.environ["MMIT_DB_ENGINE"] = "oracle"
    try:
        try: db.conn(); raise AssertionError("unknown engine fell back to sqlite")
        except B.BackendError: pass
    finally:
        os.environ.pop("MMIT_DB_ENGINE", None)
    ok("unknown MMIT_DB_ENGINE is rejected instead of silently falling back to sqlite")

    # schema validation against MMIT's real schema
    t, notes = B.translate_sqlite_ddl_to_pg("CREATE TABLE x(id INTEGER PRIMARY KEY AUTOINCREMENT, b BLOB)")
    assert "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY" in t and "BYTEA" in t, t
    t, notes = B.translate_sqlite_ddl_to_pg("CREATE UNIQUE INDEX ux ON budgets(IFNULL(org_id,0), fy)")
    assert "COALESCE(org_id,0)" in t, t
    rep = B.validate_schema_for_postgres(execute=True)
    assert rep["objects"] > 100 and rep["by_type"].get("table", 0) > 50, rep["by_type"]
    assert rep["runtime_ready"] is False and rep["query_dialect"]["constructs"]
    names = {n for _, n, _ in rep["_translated"]}
    assert "users" in names and "assets" in names and "tickets" in names
    ex = rep["execution"]
    print("INFO pg schema objects:", rep["objects"], rep["by_type"], "translation gaps:", len(rep["translation_gaps"]),
          "execution:", {k: v for k, v in ex.items() if k != "failures"})
    r = subprocess.run([P, "-m", "app.db_backend", "--validate-pg"], cwd=ROOT, env=dict(os.environ), capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout); assert out["objects"] == rep["objects"] and out["runtime_ready"] is False
    ok(f"validate_schema_for_postgres() runs against MMIT's real schema ({rep['objects']} objects) and the --validate-pg CLI prints JSON")
    a = atrest.assess(db.DB_PATH, platform_name="linux", cloud_attested=False)
    assert a["db_backend"] == "sqlite" and a["db_format"] == "sqlite3" and a["status"] in ("encrypted", "attested", "unencrypted", "unverified")
    assert set(a) >= {"db_backend", "db_backend_ready", "db_backend_encryption", "db_backend_tls"}
    ok("B-51 default sqlite posture unchanged, with additive db_backend* fields")

    # ---------------- API v1 stability gate (also exercised inside tests/test_api_contract.py)
    import api_contract_snapshot as ACS
    locked = ACS.load(); cur = ACS.current()
    assert ACS.dumps(cur) == ACS.dumps(ACS.current())
    b, add = ACS.compare(locked, cur); assert not b, b
    assert locked["route_count"] >= 70 and locked["route_count"] == len(locked["routes"])
    m = copy.deepcopy(cur); del m["routes"]["GET /api/v1/tickets"]
    assert any("removed or renamed route" in x for x in ACS.compare(locked, m)[0])
    m = copy.deepcopy(cur); rr = m["routes"]["GET /api/v1/tickets"]["responses"]["200"]; rr["items[].subject"] = rr.pop("items[].title")
    assert any("field removed or renamed" in x for x in ACS.compare(locked, m)[0])
    m = copy.deepcopy(cur); m["routes"]["POST /api/v1/tickets"]["scopes"] = []
    assert any("scope changed" in x for x in ACS.compare(locked, m)[0])
    m = copy.deepcopy(cur); m["routes"]["GET /api/v1/zz-new"] = copy.deepcopy(m["routes"]["GET /api/v1/alerts"])
    b, add = ACS.compare(locked, m); assert not b and any("new route" in x for x in add)
    ok(f"API v1 stability gate: {locked['route_count']} locked operations; deleted route, renamed field and scope change fail; additive route passes")

    # invariants
    from app.p4 import MODULES
    assert (not os.path.exists(os.path.join(ROOT, "app/p4/iosxe.py")) or "iosxe" in MODULES) and MODULES[MODULES.index("repcatalog") + 1] == "apiread" and MODULES[-1] == "servicenow"
    assert open(os.path.join(ROOT, "VERSION")).read().strip() == "0.49.0-beta.1"
    ok("MODULES invariants and VERSION 0.49.0-beta.1")
    print("ALL B-87 TESTS PASS")
finally:
    shutil.rmtree(D, ignore_errors=True)
