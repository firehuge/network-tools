"""MMIT master keys and secrets at rest (CR-02 key rotation and separation, CR-03 versioned ciphertext).

Key ring: keyring.json in the key directory (MMIT_KEY_DIR, else the data directory), mode 0600, written atomically. Each key is 32 random
bytes with an id derived from its SHA-256 fingerprint ("k" + 8 hex), so ids never collide between servers. One key is primary (new writes);
the others are "retired" (decrypt only) until an administrator purges them, which is refused while any secret still uses them.
An existing DATA_DIR/secrets.key (the old single Fernet key) is adopted as the first key on first start, so nothing has to be migrated up front.

Ciphertext formats (both always decrypt):
  * Fernet token "gAAAAA..." - AES-128-CBC + HMAC-SHA256 (the format every earlier MMIT version wrote). The Fernet key is the master key itself.
  * "mmit2:<kid>:<base64url(nonce12 | ciphertext | tag16)>" - AES-256-GCM, key = HKDF-SHA256(master, info="mmit-vault-aes256gcm-v2"),
    associated data "mmit-vault-v2|<kid>". Written when the vault cipher is aesgcm: always in FIPS-strict mode or on a FIPS host (auto).
Rotation (rotate) adds a new primary key and re-encrypts every secret in the database (any table/column holding a token) and the encrypted key
files, table by table, recording progress in crypto_rotations. Re-running is safe: only tokens not already under the primary key and format change.
Key files are never put in self-backups; keep the escrow export (export_escrow) somewhere else."""
from __future__ import annotations
import os, re, json, time, base64, hashlib, threading, logging, sqlite3
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from .db import DATA_DIR

log = logging.getLogger("mmit.keys")
LEGACY_FILE = os.path.join(DATA_DIR, "secrets.key")
RING_NAME = "keyring.json"
REDACT_NAME = "cfgredact.key"
KEY_FILES = ("secrets.key", RING_NAME, REDACT_NAME)   # never written to self-backups (selfbackup.build_archive)
V2 = "mmit2:"
TOKEN_RX = re.compile(r"(mmit2:k[0-9a-f]{8}:[A-Za-z0-9_\-]+={0,2}|gAAAAA[A-Za-z0-9_\-]{60,}={0,2})")
SKIP_TABLES = {"audit", "audit_anchors", "crypto_rotations", "sb_log"}   # hash-chained / log tables are never rewritten
ESCROW_MAGIC = b"MMITKEY1\n"
ESCROW_ITER = 600_000
SCHEMA = """CREATE TABLE IF NOT EXISTS crypto_rotations(id INTEGER PRIMARY KEY, kind TEXT, started TEXT, finished TEXT, who TEXT, from_keys TEXT, to_key TEXT,
  to_format TEXT, status TEXT, scanned INTEGER DEFAULT 0, reencrypted INTEGER DEFAULT 0, failed INTEGER DEFAULT 0, tables_done TEXT, note TEXT);"""

class KeyMissing(Exception):
    """The ciphertext names a key this server does not hold (import the key escrow file)."""

_LOCK = threading.RLock(); _ROT = threading.Lock()
_CACHE = {"stamp": None, "ring": None, "objs": {}}
def _now(): return time.strftime("%Y-%m-%d %H:%M:%S")
def _b64(b): return base64.urlsafe_b64encode(b).decode()
def _ub64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def key_dir(): return os.environ.get("MMIT_KEY_DIR") or DATA_DIR
def ring_path(): return os.path.join(key_dir(), RING_NAME)
def kid_for(master: bytes): return "k" + hashlib.sha256(b"mmit-key-id|" + master).hexdigest()[:8]
def outside_data_dir(): return not os.path.realpath(key_dir()).startswith(os.path.realpath(DATA_DIR) + os.sep) and os.path.realpath(key_dir()) != os.path.realpath(DATA_DIR)

def _entry(master, origin, state="active"): return {"id": kid_for(master), "key": _b64(master), "created": _now(), "state": state, "origin": origin}

def save(ring):
    """Atomic 0600 write (tmp + fsync + rename) of the key ring."""
    with _LOCK:
        d = key_dir(); os.makedirs(d, exist_ok=True); p = ring_path(); tmp = p + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f: json.dump(ring, f, indent=1); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, p)
        try: os.chmod(p, 0o600)
        except OSError: pass
        _CACHE.update(stamp=None, ring=None, objs={})

def _bootstrap():
    if os.path.exists(LEGACY_FILE):
        raw = open(LEGACY_FILE, "rb").read().strip(); ring = {"format": 1, "keys": [_entry(_ub64(raw.decode()), "secrets.key")]}
    else:
        ring = {"format": 1, "keys": [_entry(os.urandom(32), "generated")]}
    ring["primary"] = ring["keys"][0]["id"]; save(ring); log.info("key ring created (%s)", ring["keys"][0]["origin"]); return ring

def load():
    with _LOCK:
        p = ring_path()
        try: st = os.stat(p); stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        except FileNotFoundError: stamp = None
        if stamp is not None and _CACHE["stamp"] == stamp: return _CACHE["ring"]
        ring = json.load(open(p)) if stamp is not None else _bootstrap()
        try: os.chmod(p, 0o600)
        except OSError: pass
        st = os.stat(p); _CACHE.update(stamp=(st.st_mtime_ns, st.st_size, st.st_ino), ring=ring, objs={}); return ring

def _key(ring, kid):
    for k in ring["keys"]:
        if k["id"] == kid: return k
    raise KeyMissing(kid)

def _objs(k):
    o = _CACHE["objs"].get(k["id"])
    if o is None:
        m = _ub64(k["key"]); o = {"fernet": Fernet(k["key"].encode()), "gcm": AESGCM(HKDF(hashes.SHA256(), 32, None, b"mmit-vault-aes256gcm-v2").derive(m))}
        _CACHE["objs"][k["id"]] = o
    return o

def _aad(kid): return b"mmit-vault-v2|" + kid.encode()

_FMT = {"t": 0, "v": None}
def write_format():
    """'aesgcm' or 'fernet' for new ciphertext. vault_cipher setting: auto (FIPS-strict or a FIPS host -> aesgcm, else fernet) | aesgcm | fernet.
    FIPS-strict always writes aesgcm."""
    from . import fips
    if time.time() - _FMT["t"] > 5:
        try:
            from .db import q
            _FMT["v"] = (q("SELECT v FROM settings WHERE k='vault_cipher'", one=True) or {}).get("v") or "auto"
        except Exception: _FMT["v"] = "auto"
        _FMT["t"] = time.time()
    v = os.environ.get("MMIT_VAULT_CIPHER") or _FMT["v"]
    if fips.strict_enabled(): return "aesgcm"
    if v in ("aesgcm", "fernet"): return v
    return "aesgcm" if fips.host_fips() else "fernet"
def set_write_format(v):
    from .db import ex
    if v not in ("auto", "aesgcm", "fernet"): raise ValueError("vault cipher must be auto, aesgcm or fernet")
    ex("INSERT INTO settings(k,v) VALUES('vault_cipher',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (v,)); _FMT["t"] = 0

def encrypt_bytes(data: bytes, fmt: str | None = None) -> str:
    ring = load(); k = _key(ring, ring["primary"]); fmt = fmt or write_format()
    if fmt == "aesgcm":
        n = os.urandom(12); return f"{V2}{k['id']}:" + _b64(n + _objs(k)["gcm"].encrypt(n, data, _aad(k["id"])))
    return _objs(k)["fernet"].encrypt(data).decode()

def decrypt_bytes(tok: str) -> bytes:
    ring = load(); tok = tok.strip()
    if tok.startswith(V2):
        try: _, kid, body = tok.split(":", 2)
        except ValueError: raise InvalidToken
        raw = _ub64(body); return _objs(_key(ring, kid))["gcm"].decrypt(raw[:12], raw[12:], _aad(kid))
    keys = sorted(ring["keys"], key=lambda k: k["id"] != ring["primary"])
    for k in keys:
        try: return _objs(k)["fernet"].decrypt(tok.encode())
        except InvalidToken: continue
    raise InvalidToken

def token_info(tok):
    """(format, kid or None). kid None = no key on this server opens it."""
    ring = load()
    if tok.startswith(V2):
        kid = tok.split(":")[1]; return "aesgcm", (kid if any(k["id"] == kid for k in ring["keys"]) else None)
    for k in sorted(ring["keys"], key=lambda k: k["id"] != ring["primary"]):
        try: _objs(k)["fernet"].decrypt(tok.encode()); return "fernet", k["id"]
        except InvalidToken: continue
    return "fernet", None

# ---------------- database / file walk ----------------
def _text_columns(c):
    from . import db_backend
    out = []
    for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall():
        if t in SKIP_TABLES or "audit" in t.lower() or t.endswith(("_fts", "_data", "_idx", "_docsize", "_config", "_content")): continue
        try: cols = [r[1] for r in c.execute(f'PRAGMA table_info("{t}")').fetchall() if (r[2] or "").upper() in ("", "TEXT", "BLOB", "VARCHAR", "CLOB") or "CHAR" in (r[2] or "").upper()]
        except db_backend.database_errors(): continue
        if cols: out.append((t, cols))
    return out

def _enc_files():
    """Files whose whole content is one token (the internal lab CA keys)."""
    out = []; d = os.path.join(DATA_DIR, "certauto_ca")
    if os.path.isdir(d): out += [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith(".enc")]
    return out

def inventory(db_path=None):
    """Read-only count of secrets by (format, key id). key id None = no key here opens it. Used by the status page, purge and restore checks."""
    from . import db as DB
    from . import db_backend
    counts = {}; c = db_backend.connect_file(db_path or DB.DB_PATH, timeout=30)
    try:
        for t, cols in _text_columns(c):
            if not cols: continue
            sel = ", ".join(f'"{col}"' for col in cols)
            wh = " OR ".join(f'"{col}" LIKE ? OR "{col}" LIKE ?' for col in cols)
            args = ("%gAAAAA%", "%mmit2:k%") * len(cols)
            try: rows = c.execute(" ".join(("SELECT", sel, "FROM", f'"{t}"', "WHERE", wh)), args).fetchall()
            except db_backend.database_errors():
                # Fallback per-column if a single table has unusual column expressions
                rows = []
                for col in cols:
                    try: rows.extend(c.execute(" ".join(("SELECT", f'"{col}"', "FROM", f'"{t}"', "WHERE", f'"{col}"', "LIKE ? OR", f'"{col}"', "LIKE ?")), ("%gAAAAA%", "%mmit2:k%")).fetchall())
                    except db_backend.database_errors(): continue
            for row in rows:
                for v in row:
                    if not v: continue
                    if isinstance(v, bytes): v = v.decode("utf-8", "replace")
                    for m in TOKEN_RX.finditer(v):
                        k = token_info(m.group(1)); counts[k] = counts.get(k, 0) + 1
    finally: c.close()
    if db_path is None:
        for p in _enc_files():
            k = token_info(open(p).read().strip()); counts[k] = counts.get(k, 0) + 1
    return counts

def reencrypt_all(rid=None, progress=None):
    """Bring every token to the primary key + current write format. Idempotent and resumable (tables already done are skipped for this rotation id)."""
    from . import db as DB
    from .db import q, ex
    ring = load(); primary = ring["primary"]; fmt = write_format(); stats = {"scanned": 0, "reencrypted": 0, "failed": 0}
    done = set(json.loads((q("SELECT tables_done FROM crypto_rotations WHERE id=?", (rid,), one=True) or {}).get("tables_done") or "[]")) if rid else set()
    def fix(m):
        tok = m.group(1); stats["scanned"] += 1
        f, kid = token_info(tok)
        if kid is None: stats["failed"] += 1; return tok
        if kid == primary and f == fmt: return tok
        stats["reencrypted"] += 1; return encrypt_bytes(decrypt_bytes(tok), fmt)
    from . import db_backend
    c = db_backend.connect_file(DB.DB_PATH, timeout=60)
    try:
        for t, cols in _text_columns(c):
            if t in done: continue
            for col in cols:
                try: rows = c.execute(" ".join(("SELECT rowid,", f'"{col}"', "FROM", f'"{t}"', "WHERE", f'"{col}"', "LIKE ? OR", f'"{col}"', "LIKE ?")), ("%gAAAAA%", "%mmit2:k%")).fetchall()
                except db_backend.database_errors(): continue
                for rowid, v in rows:
                    if isinstance(v, bytes): v = v.decode("utf-8", "replace")
                    new = TOKEN_RX.sub(fix, v or "")
                    if new != v: c.execute(" ".join(("UPDATE", f'"{t}"', "SET", f'"{col}"=?', "WHERE rowid=? AND", f'"{col}"=?')), (new, rowid, v))
            c.commit(); done.add(t)
            if rid: ex("UPDATE crypto_rotations SET tables_done=?, scanned=?, reencrypted=?, failed=? WHERE id=?", (json.dumps(sorted(done)), stats["scanned"], stats["reencrypted"], stats["failed"], rid))
            if progress: progress(t)
    finally: c.close()
    for p in _enc_files():
        tok = open(p).read().strip(); new = TOKEN_RX.sub(fix, tok)
        if new != tok:
            tmp = p + ".tmp"; fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f: f.write(new); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, p)
    return stats

def _ensure():
    from .db import conn
    with conn() as c: c.executescript(SCHEMA)

def start(kind, who):
    """kind 'rotate' (new primary key, then re-encrypt) or 'migrate' (re-encrypt to the current key/format only). Returns the rotation id."""
    from .db import ex
    _ensure()
    with _ROT:
        ring = load(); from_keys = [k["id"] for k in ring["keys"]]
        if kind == "rotate":
            _redaction_key()   # pin the config-redaction key before the primary changes (redaction markers stay stable)
            new = _entry(os.urandom(32), "rotation")
            for k in ring["keys"]: k["state"] = "retired"
            ring["keys"].insert(0, new); ring["primary"] = new["id"]; save(ring)
        return ex("INSERT INTO crypto_rotations(kind,started,who,from_keys,to_key,to_format,status,tables_done) VALUES(?,?,?,?,?,?,'running','[]')",
                  (kind, _now(), who, json.dumps(from_keys), load()["primary"], write_format()))

def run(rid):
    """Re-encrypt for rotation rid (safe to call again after a crash)."""
    from .db import ex, q
    with _ROT:
        try:
            st = reencrypt_all(rid)
            left = sum(n for (f, kid), n in inventory().items() if kid is None or kid != load()["primary"])
            ex("UPDATE crypto_rotations SET status=?, finished=?, scanned=?, reencrypted=?, failed=?, note=? WHERE id=?",
               ("done" if not st["failed"] else "done-with-errors", _now(), st["scanned"], st["reencrypted"], st["failed"],
                f"{left} secret(s) not under the primary key" + (" (some cannot be opened by any key here)" if st["failed"] else ""), rid))
            return st
        except Exception as e:
            ex("UPDATE crypto_rotations SET status='interrupted', note=? WHERE id=?", (f"{type(e).__name__}: {str(e)[:200]} - run again to resume", rid)); raise

def resume_pending():
    """Startup: finish rotations a restart interrupted."""
    from .db import q
    _ensure()
    for r in q("SELECT id FROM crypto_rotations WHERE status IN ('running','interrupted') ORDER BY id"):
        try: run(r["id"])
        except Exception: log.exception("resuming key rotation %s", r["id"])

def rotations(limit=10):
    from .db import q
    _ensure(); return q("SELECT * FROM crypto_rotations ORDER BY id DESC LIMIT ?", (limit,))

def purge_retired(who):
    """Remove retired keys. Refused while any secret still needs one of them (or cannot be opened at all)."""
    ring = load(); inv = inventory(); retired = [k["id"] for k in ring["keys"] if k["id"] != ring["primary"]]
    blocking = {kid: n for (f, kid), n in inv.items() if kid in retired}
    if blocking: raise ValueError("secrets still use retired key(s) " + ", ".join(f"{k} ({n})" for k, n in blocking.items()) + " - run a rotation or migration first")
    if not retired: return []
    with _ROT:
        legacy = [k for k in ring["keys"] if k["id"] in retired and k.get("origin") == "secrets.key"]
        ring["keys"] = [k for k in ring["keys"] if k["id"] not in retired]; save(ring)
        for k in legacy:   # the old single-key file in the data directory goes with its key
            try:
                if os.path.exists(LEGACY_FILE) and kid_for(_ub64(open(LEGACY_FILE).read().strip())) == k["id"]: os.remove(LEGACY_FILE)
            except (OSError, ValueError): pass
    return retired

def status():
    ring = load()
    return {"key_dir": key_dir(), "outside_data_dir": outside_data_dir(), "legacy_file": os.path.exists(LEGACY_FILE), "primary": ring["primary"], "write_format": write_format(),
            "keys": [{k2: v for k2, v in k.items() if k2 != "key"} for k in ring["keys"]]}

# ---------------- escrow (keep the keys somewhere other than the server and its backups) ----------------
def _escrow_key(pp, salt): return PBKDF2HMAC(hashes.SHA256(), 32, salt, ESCROW_ITER).derive(pp.encode())
def export_escrow(passphrase: str) -> bytes:
    """All keys, encrypted with PBKDF2-HMAC-SHA256 (600k) + AES-256-GCM under a passphrase the operator keeps separately."""
    if len(passphrase or "") < 16: raise ValueError("escrow passphrase must be at least 16 characters")
    ring = load(); body = json.dumps({"format": "mmit-key-escrow-1", "created": _now(), "primary": ring["primary"], "keys": ring["keys"]}).encode()
    salt, n = os.urandom(16), os.urandom(12)
    return ESCROW_MAGIC + salt + n + AESGCM(_escrow_key(passphrase, salt)).encrypt(n, body, ESCROW_MAGIC)

def _merge(keys, origin):
    ring = load(); have = {k["id"] for k in ring["keys"]}; added = []
    for k in keys:
        m = _ub64(k["key"])
        if len(m) != 32 or kid_for(m) in have: continue
        e = _entry(m, origin, "retired"); ring["keys"].append(e); have.add(e["id"]); added.append(e["id"])
    if added: save(ring)
    return added

def import_escrow(data: bytes, passphrase: str):
    """Add the escrowed keys this server lacks, as retired (decrypt only). Returns the added key ids."""
    if not data.startswith(ESCROW_MAGIC): raise ValueError("not an MMIT key escrow file")
    salt, n, ct = data[9:25], data[25:37], data[37:]
    try: body = json.loads(AESGCM(_escrow_key(passphrase or "", salt)).decrypt(n, ct, ESCROW_MAGIC))
    except Exception: raise ValueError("wrong passphrase or damaged escrow file")
    return _merge(body.get("keys") or [], "escrow")

def keys_from_backup_files(files: dict):
    """Key entries carried by a backup/HA archive (files/keyring.json, or files/secrets.key from backups made before CR-02)."""
    out = []
    if files.get("files/" + RING_NAME):
        try: out += json.loads(files["files/" + RING_NAME]).get("keys") or []
        except ValueError: pass
    if files.get("files/secrets.key"):
        try: out.append({"key": _b64(_ub64(files["files/secrets.key"].decode().strip()))})
        except (ValueError, UnicodeDecodeError): pass
    return out

def merge_backup_keys(files: dict, origin="backup"): return _merge(keys_from_backup_files(files), origin)

import contextlib
@contextlib.contextmanager
def _probing(extra_keys):
    """Temporarily let this server's ring also hold extra_keys (decrypt probes only; nothing is saved)."""
    ring = load(); saved = (_CACHE["stamp"], _CACHE["ring"], _CACHE["objs"])
    tmp = {"format": 1, "primary": ring["primary"], "keys": list(ring["keys"]) + [_entry(_ub64(k["key"]), "probe", "retired") for k in extra_keys if k.get("key")]}
    with _LOCK:
        try:
            _CACHE.update(ring=tmp, objs={}); _CACHE["stamp"] = saved[0]; yield
        finally: _CACHE.update(stamp=saved[0], ring=saved[1], objs=saved[2])

def missing_for_db(db_path, extra_keys=()):
    """Number of secrets in a database file that neither this server's keys nor extra_keys can open."""
    with _probing(extra_keys): return sum(n for (f, kid), n in inventory(db_path).items() if kid is None)

def missing_for_files(files: dict, extra_keys=()):
    """Same for the encrypted key files carried by a backup (files/certauto_ca/*.enc: the internal lab CA keys)."""
    n = 0
    with _probing(extra_keys):
        for name, body in files.items():
            if name.startswith("files/certauto_ca/") and name.endswith(".enc"):
                for m in TOKEN_RX.finditer(body.decode("utf-8", "replace")):
                    if token_info(m.group(1))[1] is None: n += 1
    return n

# ---------------- config redaction key (stable across rotations) ----------------
def _redaction_key():
    import hmac
    p = os.path.join(key_dir(), REDACT_NAME)
    if os.path.exists(p): return open(p, "rb").read()
    ring = load(); k = next((x for x in ring["keys"] if x.get("origin") == "secrets.key"), None) or _key(ring, ring["primary"])
    raw = hmac.new(k["key"].encode(), b"mmit-cfg-redact-v1", hashlib.sha256).digest()   # same derivation as before CR-02: existing markers stay identical
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(raw)
    return raw
def redaction_key(): return _redaction_key()

def adopt_redaction_key(raw: bytes):
    """HA standby: take the primary's config-redaction key so redaction markers stay identical after a failover."""
    if len(raw) != 32: raise ValueError("bad redaction key")
    p = os.path.join(key_dir(), REDACT_NAME); os.makedirs(key_dir(), exist_ok=True); tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(raw); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, p)
    try:
        from .p4 import cfgredact; cfgredact._KEY = None
    except ImportError: pass
