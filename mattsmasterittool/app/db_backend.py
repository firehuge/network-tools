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
        # sqlite3.Row rejects cursors from the SQLCipher driver ("Row() argument 1 must be sqlite3.Cursor"), so use the driver's own Row.
        mod = sys.modules.get(type(c).__module__)
        rf = getattr(mod, "Row", None) if mod is not None and not isinstance(c, sqlite3.Connection) else None
        c.row_factory = rf if rf is not None else sqlite3.Row
    except Exception:
        pass
    try:
        c.execute("PRAGMA journal_mode=WAL")
    except Exception:
        pass
    return c


# ------------------------------------------------------------------ B-90: engine-aware file connections (backup / restore / key vault)
def sqlcipher_active(env=None) -> bool:
    """True when MMIT_DB_ENGINE selects SQLCipher. Invalid values are left to the normal engine checks."""
    try:
        return engine_name(env) == "sqlcipher"
    except BackendError:
        return False


def database_errors() -> tuple:
    """DatabaseError classes of sqlite3 plus the SQLCipher driver (sqlcipher3 exceptions do not subclass sqlite3.Error)."""
    errs = [sqlite3.DatabaseError]
    name = _find_driver(SQLCIPHER_DRIVERS)
    if name:
        try:
            mod = importlib.import_module(name + ".dbapi2" if name == "sqlcipher3" else name)
            e = getattr(mod, "DatabaseError", None)
            if isinstance(e, type) and issubclass(e, Exception): errs.append(e)
        except Exception:
            pass
    return tuple(errs)


def connect_file(path: str, *, timeout: float = 30, env=None):
    """Open a database *file* with the configured engine.

    Default SQLite (and the PostgreSQL preparation mode, whose files are still SQLite): plain sqlite3.connect.
    SQLCipher: the SQLCipher driver keyed from MMIT_DB_KEY / MMIT_DB_KEY_FILE, so backup, restore and key-vault helpers can read
    and write encrypted files instead of failing with 'file is not a database'."""
    if sqlcipher_active(env):
        return open_sqlcipher(path, timeout=timeout, env=env)
    return sqlite3.connect(path, timeout=timeout)


def backup_file(src_path: str, dst_path: str, *, timeout: float = 30, env=None) -> None:
    """Online backup API copy from src_path to dst_path using the configured engine (an SQLCipher copy stays encrypted with the same key)."""
    if sqlcipher_active(env) and os.path.abspath(src_path) != os.path.abspath(dst_path) and os.path.exists(dst_path):
        # A destination left from an earlier backup may be encrypted with a previous passphrase (after PRAGMA rekey) and could not be
        # opened with the current one. The backup API writes a full copy, so start the destination fresh, like a new file.
        for suffix in ("", "-wal", "-shm", "-journal"):
            try: os.remove(dst_path + suffix)
            except FileNotFoundError: pass
    src = connect_file(src_path, timeout=timeout, env=env)
    try:
        dst = connect_file(dst_path, timeout=timeout, env=env)
        try:
            with dst:
                src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


def integrity_check(path: str, *, env=None) -> str:
    """PRAGMA integrity_check of a database file (decrypted first for SQLCipher)."""
    c = connect_file(path, env=env)
    try:
        return str(c.execute("PRAGMA integrity_check").fetchone()[0])
    finally:
        c.close()


def sqlcipher_cipher_version(path: str, env=None) -> str | None:
    """SQLCipher library version when *path* decrypts with the configured passphrase and reports PRAGMA cipher_version; else None."""
    try:
        c = open_sqlcipher(path, env=env)
    except Exception:
        return None
    try:
        row = c.execute("PRAGMA cipher_version").fetchone()
        v = (row[0] if row else "") or ""
        return str(v) if v else None
    except Exception:
        return None
    finally:
        try: c.close()
        except Exception: pass


def rekey_sqlcipher(new_key: str, path: str | None = None, env=None) -> None:
    """Change the SQLCipher passphrase of the database file with PRAGMA rekey (offline maintenance: stop MMIT first).

    Opens with the current MMIT_DB_KEY / MMIT_DB_KEY_FILE, verifies decryption, re-encrypts every page with the new passphrase and
    verifies the file opens with the new passphrase and passes integrity_check. Errors never include either passphrase."""
    env = dict(os.environ if env is None else env)
    if not sqlcipher_active(env):
        raise BackendError("SQLCipher key rotation needs MMIT_DB_ENGINE=sqlcipher")
    if not new_key or "\x00" in new_key:
        raise BackendError("The new SQLCipher passphrase must be non-empty and must not contain NUL characters")
    if path is None:
        from . import db
        path = db.DB_PATH
    c = open_sqlcipher(path, timeout=60, env=env)
    try:
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        c.execute("PRAGMA journal_mode=DELETE")
        c.execute(_key_pragma(new_key).replace("PRAGMA key", "PRAGMA rekey", 1))
        c.commit()
    except Exception:
        raise BackendError("SQLCipher key rotation failed") from None
    finally:
        c.close()
    check_env = dict(env)
    check_env.pop("MMIT_DB_KEY_FILE", None)
    check_env["MMIT_DB_KEY"] = new_key
    c = open_sqlcipher(path, env=check_env)
    try:
        res = str(c.execute("PRAGMA integrity_check").fetchone()[0])
    finally:
        c.close()
    if res != "ok":
        raise BackendError("SQLCipher database failed integrity_check after key rotation")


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


# PostgreSQL reserved keywords (PostgreSQL 17, Appendix C: "reserved" and "reserved (can be function or type name)").
PG_RESERVED = frozenset("""
all analyse analyze and any array as asc asymmetric authorization binary both case cast check collate collation column concurrently
constraint create cross current_catalog current_date current_role current_schema current_time current_timestamp current_user default
deferrable desc distinct do else end except false fetch for foreign freeze from full grant group having ilike in initially inner
intersect into is isnull join lateral leading left like limit localtime localtimestamp natural not notnull null offset on only or
order outer overlaps placing primary references returning right select session_user similar some symmetric system_user table
tablesample then to trailing true union unique user using variadic verbose when where window with
""".split())
_TOKEN = re.compile(r"'(?:[^']|'')*'|\"(?:[^\\\"]|\\\"\\\")*\"|\[[^\]]*\]|`[^`]*`|--[^\n]*|[A-Za-z_][A-Za-z0-9_$]*|\s+|.", re.S)


def add_missing_column_types(sql: str) -> tuple[str, int]:
    """SQLite allows columns without a declared type (FTS5 shadow tables do this); PostgreSQL requires one.
    Give such column definitions the type TEXT, matching SQLite's default affinity rules closely enough for a shadow table."""
    toks = [m.group(0) for m in _TOKEN.finditer(sql)]
    sig = [i for i, t in enumerate(toks) if t.strip()]
    if not re.match(r"(?is)^\s*CREATE\s+TABLE\b", sql):
        return sql, 0
    try:
        popen = next(j for j in range(len(sig)) if toks[sig[j]] == "(")
    except StopIteration:
        return sql, 0
    depth, items, cur = 0, [], []
    for j in range(popen, len(sig)):
        t = toks[sig[j]]
        if t == "(":
            depth += 1
            if depth == 1: continue
        if t == ")":
            depth -= 1
            if depth == 0:
                items.append(cur); break
        if depth == 1 and t == ",":
            items.append(cur); cur = []; continue
        cur.append(sig[j])
    inserts = {}
    constraint_starts = ("CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN")
    type_words_follow_ok = True
    n = 0
    for it in items:
        if not it: continue
        first = toks[it[0]]
        if first.upper() in constraint_starts: continue
        if len(it) == 1 or toks[it[1]] in (",",) or toks[it[1]].upper() in ("PRIMARY", "NOT", "NULL", "DEFAULT", "UNIQUE", "CHECK", "REFERENCES", "COLLATE", "GENERATED", "CONSTRAINT"):
            # no declared type: insert TEXT after the column name
            inserts[it[0]] = True; n += 1
    if not inserts:
        return sql, 0
    out = []
    for i, t in enumerate(toks):
        out.append(t)
        if i in inserts: out.append(" TEXT")
    return "".join(out), n


def requote_sqlite_identifiers(sql: str) -> tuple[str, int]:
    """SQLite accepts single-quoted identifiers (FTS5 writes its shadow tables as CREATE TABLE 'x_data'(...)).
    In PostgreSQL single quotes are string literals, so rewrite single-quoted identifiers in identifier position to double quotes.
    A single-quoted token is an identifier when it follows CREATE TABLE / INDEX / ON / EXISTS or a schema dot, or is followed by '('."""
    toks = [m.group(0) for m in _TOKEN.finditer(sql)]
    sig = [i for i, t in enumerate(toks) if t.strip()]
    n = 0
    for pos, i in enumerate(sig):
        t = toks[i]
        if not (len(t) >= 2 and t[0] == "'" and t[-1] == "'"):
            continue
        prev = toks[sig[pos - 1]] if pos > 0 else ""
        nxt = toks[sig[pos + 1]] if pos + 1 < len(sig) else ""
        if prev.upper() in ("TABLE", "INDEX", "ON", "EXISTS", ".") or nxt == "(":
            toks[i] = '"' + t[1:-1].replace("''", "'").replace('"', '""') + '"'; n += 1
    return "".join(toks), n


def _tokens(sql: str):
    return [(m.group(0), m.start()) for m in _TOKEN.finditer(sql)]


def _is_word(tok: str) -> bool:
    return re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$]*", tok) is not None


def quote_pg_reserved_identifiers(sql: str) -> tuple[str, list[str]]:
    """Double-quote identifiers in CREATE TABLE / CREATE INDEX DDL that are PostgreSQL reserved words (for example a column named end).

    Only identifier positions are considered: the table name, column names (the first word of each top-level column definition),
    the indexed table and the index expressions. Keywords such as CREATE, TABLE, PRIMARY KEY or DEFAULT are never quoted.
    String literals, already quoted identifiers and comments are left alone."""
    toks = _tokens(sql)
    words = [i for i, (tok, _) in enumerate(toks) if tok.strip()]
    quoted: dict[int, str] = {}

    def mark(i):
        tok = toks[i][0]
        if _is_word(tok) and tok.lower() in PG_RESERVED:
            quoted[i] = tok

    def skip_if_not_exists(k):
        seq = [toks[words[j]][0].upper() for j in range(k, min(k + 3, len(words)))]
        return k + 3 if seq == ["IF", "NOT", "EXISTS"] else k

    up = [toks[w][0].upper() for w in words]
    if len(up) < 3 or up[0] != "CREATE":
        return sql, []
    k = 1
    if up[k] == "UNIQUE":
        k += 1
    kind = up[k] if k < len(up) else ""
    if kind == "TABLE":
        k = skip_if_not_exists(k + 1)
        if k < len(words):
            mark(words[k])
            if k + 2 < len(words) and toks[words[k + 1]][0] == ".":
                k += 2; mark(words[k])
        try:
            popen = next(j for j in range(k + 1, len(words)) if toks[words[j]][0] == "(")
        except StopIteration:
            popen = None
        if popen is not None:
            depth = 0
            expect_name = True
            for j in range(popen, len(words)):
                tok = toks[words[j]][0]
                if tok == "(":
                    depth += 1; continue
                if tok == ")":
                    depth -= 1
                    if depth == 0: break
                    continue
                if depth == 1 and tok == ",":
                    expect_name = True; continue
                if depth == 1 and expect_name:
                    expect_name = False
                    if tok.upper() in ("CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"):
                        continue
                    mark(words[j])
    elif kind == "INDEX":
        k = skip_if_not_exists(k + 1)
        if k < len(words):
            mark(words[k])
        j = k + 1
        while j < len(words) and up[j] != "ON":
            j += 1
        if j + 1 < len(words):
            mark(words[j + 1])
            j += 2
            if j + 1 < len(words) and toks[words[j]][0] == ".":
                mark(words[j + 1]); j += 2
            while j < len(words) and up[j] != "WHERE":
                tok = toks[words[j]][0]
                nxt = toks[words[j + 1]][0] if j + 1 < len(words) else ""
                if tok.upper() == "COLLATE":
                    j += 2; continue
                if nxt != "(" and tok.upper() not in ("ASC", "DESC", "NULLS", "FIRST", "LAST"):
                    mark(words[j])
                j += 1
    if not quoted:
        return sql, []
    out = []
    for i, (tok, _) in enumerate(toks):
        out.append('"' + tok + '"' if i in quoted else tok)
    return "".join(out), [quoted[i] for i in sorted(quoted)]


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
    if re.match(r"(?is)^CREATE\s+(UNIQUE\s+)?(TABLE|INDEX)\b", body):
        body, rq = requote_sqlite_identifiers(body)
        if re.match(r"(?is)^CREATE\s+TABLE\b", body):
            body, mt = add_missing_column_types(body)
            if mt: notes.append(f"added TEXT type to {mt} column(s) without a declared type")
        if rq: notes.append(f"rewrote {rq} single-quoted SQLite identifier(s) to double quotes")
        body, qd = quote_pg_reserved_identifiers(body)
        if qd: notes.append("quoted PostgreSQL reserved identifier(s): " + ", ".join(sorted(set(qd))))
    if re.search(r"(?i)\)\s*WITHOUT\s+ROWID\s*;?\s*$", body):
        body = re.sub(r"(?i)\s*WITHOUT\s+ROWID(\s*;?\s*)$", r"\1", body)
        notes.append("dropped WITHOUT ROWID (no PostgreSQL equivalent; PostgreSQL tables always have a row identity)")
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
