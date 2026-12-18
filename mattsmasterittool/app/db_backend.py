"""B-87: opt-in database backend selection, SQLCipher and PostgreSQL-over-TLS preparation, and a PostgreSQL schema validator.

Default (``MMIT_DB_ENGINE`` unset, empty or ``sqlite``): nothing changes. ``app.db`` keeps opening plain ``sqlite3`` connections
in WAL mode exactly as before, and this module is not imported on that path.

Opt-in engines (see docs/security/DATABASE-BACKENDS.md):
  * ``sqlcipher``   single-node encrypted SQLite through the optional ``sqlcipher3`` / ``pysqlcipher3`` driver. The passphrase comes
                    from ``MMIT_DB_KEY`` or ``MMIT_DB_KEY_FILE`` and is never logged, stored or echoed in errors.
  * ``postgresql``  PostgreSQL over TLS (``MMIT_DB_DSN``). Preparation only: the adapter validates the DSN (TLS with certificate
                    verification is mandatory), can open a TLS connection, and ``validate_schema_for_postgres()`` reports how far
                    MMIT's real schema and queries are from PostgreSQL. MMIT's query layer still speaks the SQLite dialect, so
                    ``app.db.conn()`` refuses to serve application traffic from PostgreSQL instead of failing halfway.

``backend_status()`` is a read-only summary (engine, posture, driver availability) with no DSNs, passwords, keys or file paths.
"""
from __future__ import annotations
import importlib, importlib.util, os, re, sqlite3, sys
from urllib.parse import urlsplit, parse_qsl, unquote

_ALIASES = {"": "sqlite", "sqlite": "sqlite", "sqlite3": "sqlite", "sqlcipher": "sqlcipher",
            "postgresql": "postgresql", "postgres": "postgresql", "pg": "postgresql"}
SQLCIPHER_DRIVERS = ("sqlcipher3", "pysqlcipher3")
POSTGRES_DRIVERS = ("psycopg", "psycopg2")
PG_TLS_OK = ("verify-ca", "verify-full")
PG_TLS_WEAK = ("allow", "disable", "prefer", "require")
DEV_OVERRIDE = "MMIT_DB_ALLOW_INSECURE_DEV"


class BackendError(RuntimeError):
    """Configuration or driver problem. Messages never contain keys, passwords, DSNs or file paths."""


def engine_name(env=None) -> str:
    env = os.environ if env is None else env
    raw = (env.get("MMIT_DB_ENGINE") or "").strip().lower()
    if raw not in _ALIASES:
        raise BackendError("MMIT_DB_ENGINE must be one of: postgresql, sqlcipher, sqlite (or unset for the default SQLite backend)")
    return _ALIASES[raw]


def _truthy(v) -> bool:
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _find_driver(names):
    for n in names:
        try:
            if importlib.util.find_spec(n) is not None:
                return n
        except (ImportError, ValueError):
            continue
    return None


# ------------------------------------------------------------------ SQLCipher
def _sqlcipher_module():
    name = _find_driver(SQLCIPHER_DRIVERS)
    if not name:
        raise BackendError("MMIT_DB_ENGINE=sqlcipher needs an optional SQLCipher driver: install 'sqlcipher3' "
                           "(pip install sqlcipher3) or 'pysqlcipher3', or unset MMIT_DB_ENGINE to use the default SQLite backend")
    mod = importlib.import_module(name)
    if name == "pysqlcipher3" and not hasattr(mod, "connect"):
        mod = importlib.import_module("pysqlcipher3.dbapi2")
    return name, mod


def sqlcipher_key_source(env=None) -> str:
    env = os.environ if env is None else env
    if env.get("MMIT_DB_KEY"):
        return "env"
    if (env.get("MMIT_DB_KEY_FILE") or "").strip():
        return "file"
    return "missing"


def sqlcipher_key(env=None) -> str:
    """Passphrase from MMIT_DB_KEY or MMIT_DB_KEY_FILE. Never included in any error."""
    env = os.environ if env is None else env
    key = env.get("MMIT_DB_KEY") or ""
    path = (env.get("MMIT_DB_KEY_FILE") or "").strip()
    if not key and path:
        try:
            with open(path, encoding="utf-8") as f:
                key = f.read()
        except OSError:
            raise BackendError("MMIT_DB_KEY_FILE could not be read (check that the file exists and is readable by the MMIT service user)") from None
        key = key.rstrip("\r\n")
    if not key:
        raise BackendError("MMIT_DB_ENGINE=sqlcipher requires a database passphrase in MMIT_DB_KEY or MMIT_DB_KEY_FILE")
    if "\x00" in key:
        raise BackendError("The SQLCipher passphrase must not contain NUL characters")
    return key


def _key_pragma(key: str) -> str:
    # SQLCipher accepts a raw hex key as PRAGMA key = "x'...'"; anything else is a passphrase in single quotes.
    if re.fullmatch(r"x'[0-9A-Fa-f]{64}'", key):
        return 'PRAGMA key = "' + key + '"'
    return "PRAGMA key = '" + key.replace("'", "''") + "'"


def open_sqlcipher(path: str, *, timeout: float = 10, factory=None, env=None):
    """Open (or create) an encrypted SQLCipher database: cipher_compatibility = 4, PRAGMA key, then verify decryption."""
    key = sqlcipher_key(env)
    _, mod = _sqlcipher_module()
    kw = dict(check_same_thread=False, timeout=timeout)
    conn_cls = getattr(mod, "Connection", None)
    if factory is not None and isinstance(factory, type) and isinstance(conn_cls, type) and issubclass(factory, conn_cls):
        kw["factory"] = factory
    try:
        c = mod.connect(path, **kw)
    except Exception:
        raise BackendError("SQLCipher could not open the database file") from None
    try:
        c.execute("PRAGMA cipher_compatibility = 4")
        c.execute(_key_pragma(key))
        c.execute("SELECT count(*) FROM sqlite_master").fetchall()
    except Exception:
        try: c.close()
        except Exception: pass
        raise BackendError("SQLCipher could not decrypt the database: wrong passphrase, or the file is not a SQLCipher database") from None
    finally:
        key = None
    try:
        c.row_factory = sqlite3.Row
    except Exception:
        pass
    try:
        c.execute("PRAGMA journal_mode=WAL")
    except Exception:
        pass
    return c


# ------------------------------------------------------------------ PostgreSQL over TLS
def _scrub(text: str, secrets=()) -> str:
    text = str(text)
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    text = re.sub(r"(postgres(?:ql)?://)[^\s'\"]*@", r"\1***@", text)
    text = re.sub(r"(?i)\b(password|sslpassword)\s*=\s*\S+", r"\1=***", text)
    return text


def parse_pg_dsn(dsn: str) -> dict:
    """Parse a postgresql:// URL or libpq keyword/value DSN into facts used for validation."""
    dsn = (dsn or "").strip()
    if not dsn:
        raise BackendError("MMIT_DB_ENGINE=postgresql requires MMIT_DB_DSN (postgresql://USER@HOST:5432/DB?sslmode=verify-full&sslrootcert=...)")
    out = {"sslmode": None, "sslrootcert": False, "host": None, "has_password": False}
    if "://" in dsn:
        try:
            u = urlsplit(dsn)
        except ValueError:
            raise BackendError("MMIT_DB_DSN is not a valid URL") from None
        if u.scheme not in ("postgres", "postgresql"):
            raise BackendError("MMIT_DB_DSN must start with postgresql://")
        out["host"] = u.hostname
        out["has_password"] = bool(u.password)
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        out["sslmode"] = (q.get("sslmode") or "").strip().lower() or None
        out["sslrootcert"] = bool(q.get("sslrootcert"))
    else:
        kv = {}
        for m in re.finditer(r"(\w+)\s*=\s*('(?:[^'\\\\]|\\\\.)*'|\S+)", dsn):
            kv[m.group(1).lower()] = m.group(2).strip("'")
        if not kv:
            raise BackendError("MMIT_DB_DSN must be a postgresql:// URL or libpq keyword/value string")
        out["host"] = kv.get("host")
        out["has_password"] = bool(kv.get("password"))
        out["sslmode"] = (kv.get("sslmode") or "").strip().lower() or None
        out["sslrootcert"] = bool(kv.get("sslrootcert"))
    return out


def validate_pg_dsn(dsn: str, env=None) -> dict:
    """Enforce TLS with certificate verification. Returns posture facts (no credentials, no host)."""
    env = os.environ if env is None else env
    p = parse_pg_dsn(dsn)
    mode = p["sslmode"]
    dev = _truthy(env.get(DEV_OVERRIDE))
    if mode in PG_TLS_OK:
        tls = mode
    elif mode is None or mode in PG_TLS_WEAK:
        if not dev:
            shown = mode if mode else "unset (libpq default 'prefer', which allows plaintext)"
            raise BackendError(f"MMIT_DB_DSN sslmode is {shown}; PostgreSQL connections must use sslmode=verify-full "
                               f"(or verify-ca). Set {DEV_OVERRIDE}=1 only for a local development database")
        tls = f"insecure-dev-override ({mode or 'unset'})"
    else:
        raise BackendError("MMIT_DB_DSN sslmode is not a recognised value; use sslmode=verify-full")
    host = p["host"] or ""
    local = host in ("", "localhost", "127.0.0.1", "::1") or host.startswith("/")
    if tls.startswith("insecure") and not local:
        raise BackendError(f"{DEV_OVERRIDE} is only honoured for a local development database (localhost or a Unix socket)")
    if mode in PG_TLS_OK and not p["sslrootcert"]:
        pass
    return {"tls": tls, "sslrootcert_configured": p["sslrootcert"], "password_in_dsn": p["has_password"],
            "auth": "SCRAM-SHA-256 recommended (password_encryption=scram-sha-256 on the server)"}


def _dsn_secrets(dsn: str):
    out = []
    try:
        if "://" in dsn:
            u = urlsplit(dsn)
            if u.password: out += [u.password, unquote(u.password)]
            if u.hostname: out.append(u.hostname)
        else:
            for m in re.finditer(r"(password|host)\s*=\s*('(?:[^'\\\\]|\\\\.)*'|\S+)", dsn):
                out.append(m.group(2).strip("'"))
    except ValueError:
        pass
    return out


def _pg_driver():
    name = _find_driver(POSTGRES_DRIVERS)
    if not name:
        raise BackendError("MMIT_DB_ENGINE=postgresql needs an optional PostgreSQL driver: pip install 'psycopg[binary]' (v3) or psycopg2")
    return name, importlib.import_module(name)


def connect_postgresql(dsn: str | None = None, env=None):
    """Open a TLS PostgreSQL connection (adapter and migration tooling). Not used for application traffic in this release."""
    env = os.environ if env is None else env
    dsn = dsn if dsn is not None else (env.get("MMIT_DB_DSN") or "")
    validate_pg_dsn(dsn, env)
    _, mod = _pg_driver()
    try:
        c = mod.connect(dsn)
    except Exception as e:
        raise BackendError("PostgreSQL connection failed: " + _scrub(type(e).__name__ + ": " + str(e), _dsn_secrets(dsn))) from None
    return c


# ------------------------------------------------------------------ status (read-only, no secrets)
def backend_status(env=None) -> dict:
    env = os.environ if env is None else env
    try:
        eng = engine_name(env)
    except BackendError as e:
        return {"engine": "invalid", "configured": False, "ready": False, "driver": None, "driver_available": False,
                "encryption_at_rest": "unknown", "tls": "unknown", "detail": str(e)}
    if eng == "sqlite":
        return {"engine": "sqlite", "configured": bool((env.get("MMIT_DB_ENGINE") or "").strip()), "ready": True,
                "driver": "sqlite3", "driver_available": True,
                "encryption_at_rest": "none at database layer (use host volume encryption such as LUKS)",
                "tls": "not applicable (local file)", "detail": "Default zero-config SQLite backend in WAL mode"}
    if eng == "sqlcipher":
        drv = _find_driver(SQLCIPHER_DRIVERS)
        src = sqlcipher_key_source(env)
        ready = bool(drv) and src != "missing"
        detail = "SQLCipher AES-256 database encryption (cipher_compatibility 4)"
        if not drv: detail = "SQLCipher driver not installed (pip install sqlcipher3)"
        elif src == "missing": detail = "SQLCipher passphrase not configured (MMIT_DB_KEY or MMIT_DB_KEY_FILE)"
        return {"engine": "sqlcipher", "configured": True, "ready": ready, "driver": drv or "sqlcipher3 (not installed)",
                "driver_available": bool(drv), "key_source": src, "encryption_at_rest": "SQLCipher (AES-256, full database file)",
                "tls": "not applicable (local file)", "detail": detail}
    drv = _find_driver(POSTGRES_DRIVERS)
    try:
        v = validate_pg_dsn(env.get("MMIT_DB_DSN") or "", env)
        tls, cfg_ok, root = v["tls"], True, v["sslrootcert_configured"]
        detail = "PostgreSQL over TLS adapter prepared; application queries still use the SQLite dialect (runtime migration pending)"
    except BackendError as e:
        tls, cfg_ok, root, detail = "not enforced", False, False, str(e)
    return {"engine": "postgresql", "configured": True, "ready": False, "driver": drv or "psycopg (not installed)",
            "driver_available": bool(drv), "config_valid": cfg_ok, "encryption_at_rest": "server-side (depends on the PostgreSQL host volume)",
            "tls": tls, "sslrootcert_configured": root, "auth": "SCRAM-SHA-256 recommended", "detail": detail}


# ------------------------------------------------------------------ PostgreSQL schema validation
def _strip_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql or "")


def translate_sqlite_ddl_to_pg(sql: str) -> tuple[str, list[str]]:
    """Best-effort translation of one SQLite DDL statement to PostgreSQL. Returns (translated_sql, notes)."""
    notes = []
    s = _strip_comments(sql).strip()
    body = s
    if re.match(r"(?is)^CREATE\s+TABLE\b", s):
        body = re.sub(r"(?i)\bINTEGER\s+PRIMARY\s+KEY(\s+AUTOINCREMENT)?\b",
                      "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", body)
    new = re.sub(r"(?i)\bIFNULL\s*\(", "COALESCE(", body)
    if new != body: notes.append("IFNULL() mapped to COALESCE()")
    body = new
    new = re.sub(r"(?i)\bBLOB\b", "BYTEA", body)
    if new != body: notes.append("BLOB mapped to BYTEA")
    body = new
    return body, notes


def _classify_gaps(sql: str) -> list[str]:
    s = _strip_comments(sql)
    gaps = []
    if re.search(r"(?i)\bWITHOUT\s+ROWID\b", s): gaps.append("WITHOUT ROWID has no PostgreSQL equivalent")
    if re.search(r"(?i)DEFAULT\s*\(?\s*(datetime|strftime|julianday)\s*\(", s): gaps.append("SQLite date/time default function")
    if re.search(r"(?i)\bCOLLATE\s+NOCASE\b", s): gaps.append("COLLATE NOCASE needs citext or a lower() index on PostgreSQL")
    if re.match(r"(?is)^\s*CREATE\s+(TEMP\s+|TEMPORARY\s+)?(TRIGGER|VIEW)\b", s):
        gaps.append("SQLite trigger/view body uses SQLite syntax and must be rewritten")
    if re.match(r"(?is)^\s*PRAGMA\b", s): gaps.append("PRAGMA is SQLite-only")
    if re.match(r"(?is)^\s*CREATE\s+VIRTUAL\s+TABLE\b", s):
        mod = re.search(r"(?i)\bUSING\s+(\w+)", s)
        gaps.append(f"SQLite virtual table ({mod.group(1) if mod else 'module'}) has no PostgreSQL equivalent; use PostgreSQL full-text search instead")
    return gaps


def collect_schema(db_path: str | None = None) -> list[tuple[str, str, str]]:
    """Initialise a throwaway SQLite database with MMIT's full schema (db.init and every migration) and return its DDL objects."""
    import tempfile, shutil
    from . import db
    tmp = None
    if db_path is None:
        tmp = tempfile.mkdtemp(prefix="mmit-b87-schema-")
        db_path = os.path.join(tmp, "schema.db")
    old_path, old_dir = db.DB_PATH, db.DATA_DIR
    old_env = os.environ.get("ITOPS_DB")
    try:
        db.DB_PATH = db_path
        db.DATA_DIR = os.path.dirname(os.path.abspath(db_path))
        os.environ["ITOPS_DB"] = db_path
        db.init()
        c = sqlite3.connect(db_path)
        try:
            return c.execute("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
                             "ORDER BY type, name").fetchall()
        finally:
            c.close()
    finally:
        db.DB_PATH, db.DATA_DIR = old_path, old_dir
        if old_env is None: os.environ.pop("ITOPS_DB", None)
        else: os.environ["ITOPS_DB"] = old_env
        if tmp: shutil.rmtree(tmp, ignore_errors=True)


_QUERY_PATTERNS = [
    ("AUTOINCREMENT", re.compile(r"(?i)\bAUTOINCREMENT\b")),
    ("GLOB", re.compile(r"\bGLOB\b")),
    ("GROUP_CONCAT()", re.compile(r"(?i)\bGROUP_CONCAT\s*\(")),
    ("IFNULL()", re.compile(r"(?i)\bIFNULL\s*\(")),
    ("INSERT OR REPLACE / INSERT OR IGNORE", re.compile(r"(?i)\bINSERT\s+OR\s+(REPLACE|IGNORE)\b")),
    ("ON CONFLICT clause", re.compile(r"(?i)\bON\s+CONFLICT\b")),
    ("PRAGMA", re.compile(r"(?i)\bPRAGMA\s+\w+")),
    ("REPLACE INTO", re.compile(r"(?i)\bREPLACE\s+INTO\b")),
    ("lastrowid (PostgreSQL needs RETURNING)", re.compile(r"\.lastrowid\b")),
    ("rowid", re.compile(r"(?i)\browid\b")),
    ("sqlite3 module use", re.compile(r"\bsqlite3\.")),
    ("sqlite_master / sqlite_schema", re.compile(r"(?i)\bsqlite_(master|schema)\b")),
    ("strftime()/julianday()/datetime() SQLite date functions", re.compile(r"(?i)\b(strftime|julianday|datetime)\s*\(")),
]


def scan_query_dialect(root: str | None = None) -> dict:
    """Count SQLite-dialect constructs in MMIT's Python sources (application queries, not only DDL)."""
    root = root or os.path.dirname(os.path.abspath(__file__))
    counts = {name: 0 for name, _ in _QUERY_PATTERNS}
    files = 0
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d != "__pycache__"]
        for f in fn:
            if not f.endswith(".py") or f == "db_backend.py": continue
            files += 1
            try: text = open(os.path.join(dp, f), encoding="utf-8", errors="replace").read()
            except OSError: continue
            for name, rx in _QUERY_PATTERNS:
                counts[name] += len(rx.findall(text))
    return {"files_scanned": files, "constructs": dict(sorted((k, v) for k, v in counts.items() if v))}


def _pg_bin_dir():
    import glob, shutil
    for d in sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True):
        if os.path.exists(os.path.join(d, "initdb")): return d
    p = shutil.which("initdb")
    return os.path.dirname(p) if p else None


def _execute_on_local_pg(translated) -> dict:
    """Apply translated DDL to a throwaway local PostgreSQL cluster over a Unix socket. Skipped when binaries are absent."""
    import shutil, subprocess, tempfile
    bindir = _pg_bin_dir()
    if not bindir or importlib.util.find_spec("psycopg") is None:
        return {"attempted": False, "reason": "no local PostgreSQL server binaries (initdb, pg_ctl) or psycopg driver available"}
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return {"attempted": False, "reason": "initdb refuses to run as root"}
    tmp = tempfile.mkdtemp(prefix="mmit-b87-pg-")
    data, sock = os.path.join(tmp, "data"), os.path.join(tmp, "sock")
    os.mkdir(sock)
    started = False
    try:
        r = subprocess.run([os.path.join(bindir, "initdb"), "-D", data, "-U", "mmit", "--auth=trust", "-E", "UTF8", "--no-locale"],
                           capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            return {"attempted": False, "reason": "initdb failed"}
        r = subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-w", "-o", f"-k {sock} -c listen_addresses='' -p 54329",
                            "-l", os.path.join(tmp, "log"), "start"], capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return {"attempted": False, "reason": "local PostgreSQL did not start"}
        started = True
        import psycopg
        ok, failed = 0, []
        with psycopg.connect(f"host={sock} port=54329 user=mmit dbname=postgres", autocommit=True) as c:
            ver = c.execute("SHOW server_version").fetchone()[0]
            order = sorted(translated, key=lambda x: 0 if x[0] == "table" else 1)
            for typ, name, sql in order:
                try:
                    c.execute(sql); ok += 1
                except Exception as e:
                    failed.append({"object": name, "type": typ, "error": str(e).splitlines()[0][:200]})
        return {"attempted": True, "server_version": ver, "applied": ok, "failed": len(failed), "failures": failed}
    except Exception as e:
        return {"attempted": False, "reason": "local PostgreSQL check error: " + type(e).__name__}
    finally:
        if started:
            subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-m", "immediate", "stop"], capture_output=True, timeout=60)
        shutil.rmtree(tmp, ignore_errors=True)


def validate_schema_for_postgres(db_path: str | None = None, execute: bool = True) -> dict:
    """Validate MMIT's real schema against PostgreSQL.

    Translates every DDL object of a freshly initialised MMIT database and, when local PostgreSQL server binaries are available
    and execute is true, applies the translated DDL to a throwaway local cluster to see what PostgreSQL itself accepts.
    Query-dialect gaps are reported separately: DDL compatibility alone does not make MMIT run on PostgreSQL."""
    objs = collect_schema(db_path)
    translated, gaps = [], []
    kinds: dict[str, int] = {}
    for typ, name, sql in objs:
        kinds[typ] = kinds.get(typ, 0) + 1
        t, _notes = translate_sqlite_ddl_to_pg(sql)
        translated.append((typ, name, t))
        for x in _classify_gaps(sql):
            gaps.append({"object": name, "issue": x})
    report = {"objects": len(objs), "by_type": dict(sorted(kinds.items())), "translation_gaps": gaps}
    report["execution"] = _execute_on_local_pg(translated) if execute else {"attempted": False, "reason": "disabled"}
    report["query_dialect"] = scan_query_dialect()
    ex = report["execution"]
    report["ddl_compatible"] = (not gaps) and (ex["failed"] == 0 if ex.get("attempted") else None)
    report["runtime_ready"] = False
    report["runtime_note"] = ("MMIT's application queries use the SQLite dialect and sqlite3 APIs (see query_dialect); "
                              "a PostgreSQL runtime needs a query translation or rewrite layer that is not part of this preparation.")
    if execute is False or not ex.get("attempted"):
        report["translated_count"] = len(translated)
    report["_translated"] = translated
    return report


def _main(argv=None) -> int:
    import argparse, json
    ap = argparse.ArgumentParser(prog="python -m app.db_backend", description="MMIT database backend status and PostgreSQL migration validation")
    ap.add_argument("--status", action="store_true", help="print backend_status() as JSON (no secrets)")
    ap.add_argument("--validate-pg", action="store_true", help="validate MMIT's schema against PostgreSQL")
    ap.add_argument("--no-execute", action="store_true", help="skip applying translated DDL to a throwaway local PostgreSQL")
    ap.add_argument("--show-ddl", action="store_true", help="include translated DDL in the JSON output")
    a = ap.parse_args(argv)
    if a.validate_pg:
        rep = validate_schema_for_postgres(execute=not a.no_execute)
        tr = rep.pop("_translated")
        if a.show_ddl: rep["translated"] = tr
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0
    print(json.dumps(backend_status(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(_main())
