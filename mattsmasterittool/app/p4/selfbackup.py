"""Backup / restore / HA for MMIT itself.
* Backups: consistent SQLite snapshot (online backup API, integrity-checked) + the data directory (session secret, CA and
  certificate keys, evidence, attachments, content). The master key ring (keyring.json / secrets.key / cfgredact.key) is NEVER included
  (CR-02): keep the key escrow file (Admin -> Crypto & keys) separately. Restore refuses a backup whose secrets no key here can open.
  The HA snapshot is the exception: the standby must decrypt the primary's secrets, so it carries the key ring (encrypted with the HA token) in a tar.gz with a SHA-256 manifest; optionally encrypted with a passphrase
  (PBKDF2-HMAC-SHA256 600k -> AES-256-GCM, header MMITBK2; the older scrypt -> Fernet header MMITBK1 still restores). Scheduled (sb_hours, default 24 h), retention (sb_keep), files 0600 in DATA_DIR/backups.
* One-click restore (Admin + password re-entry): the archive is validated first (whitelisted paths only, hashes, integrity_check, at least
  one local Admin), a pre-restore safety backup is taken, then the database is copied into the live file with the SQLite backup API.
* Postgres option: after each backup the whole database can be mirrored into a PostgreSQL schema `mmit` (built in `mmit_new`, swapped
  in one transaction) for reporting / off-box DR copy.
* HA (warm standby): the primary serves /ha/snapshot to a standby holding a token (token hash stored on the primary). The standby pulls every
  N seconds, restores, keeps its own HA settings, and refuses changes (read-only) until an Admin promotes it. /ha/health returns 200 only on
  the active primary, for keepalived / a load balancer health check."""
import os, io, json, time, tarfile, hashlib, secrets, sqlite3, threading, tempfile, base64, re
import httpx
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from .. import security as sec
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File, HTTPException, Header
from fastapi.responses import Response, JSONResponse, HTMLResponse
from fastapi.concurrency import run_in_threadpool
from .. import db as DB
from .. import db_backend   # B-90: engine-aware (SQLCipher-safe) file connections for snapshots, validation and restore
from ..db import q, ex, now, checkpw, DATA_DIR
from ..isolation import check_data_dir
from ..main import user, require, render, audit, app
from ..main_p2 import go, setting, setset
from .. import cloud, keyvault
router = APIRouter()
SCHEMA = "CREATE TABLE IF NOT EXISTS sb_log(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, name TEXT, size INTEGER, who TEXT, ok INTEGER, note TEXT);"
def migrate(): pass
LOCK = threading.Lock()
MAGIC = b"MMITBK1\n"
SKIP_DIRS = {"backups", "mmit-backups", "cis-staging", "__pycache__"}
def bdir():
    d = setting("sb_dir", "") or os.path.join(DATA_DIR, "mmit-backups"); os.makedirs(d, exist_ok=True); return d
MAGIC2 = b"MMITBK2\n"   # MAGIC2 | iterations (u32 BE) | salt 16 | nonce 12 | AES-256-GCM(ciphertext | tag); AAD = everything before the nonce
PBKDF2_ITER = 600_000
MMITBK1_FIPS = ("this is an older MMITBK1 backup (scrypt + Fernet) and scrypt is not available on a FIPS-mode host: restore it on a "
                "non-FIPS MMIT, then take a new backup there (new backups are MMITBK2: PBKDF2 + AES-256-GCM)")
def _kdf(pp, salt): return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(pp.encode()))   # v1 (read only)
def _kdf2(pp, salt, iters): return PBKDF2HMAC(hashes.SHA256(), 32, salt, iters).derive(pp.encode())
def cipher_mode():
    """'aesgcm' (PBKDF2 + AES-256-GCM, default) or 'legacy' (scrypt + Fernet, readable by MMIT versions before B-20). FIPS-strict forces aesgcm,
    and so does a FIPS-mode host even with strict off: its OpenSSL has no scrypt, so a legacy backup could not even be written there."""
    from .. import fips
    v = os.environ.get("MMIT_BACKUP_CIPHER") or setting("backup_cipher", "auto") or "auto"
    return "legacy" if v == "legacy" and not fips.strict_enabled() and not fips.host_fips() else "aesgcm"
def set_cipher(v):
    if v not in ("auto", "legacy"): raise ValueError("backup cipher must be auto or legacy")
    setset("backup_cipher", v)
def encrypt(raw, pp, iters=PBKDF2_ITER):
    if cipher_mode() == "legacy": salt = os.urandom(16); return MAGIC + salt + Fernet(_kdf(pp, salt)).encrypt(raw)
    salt, nonce = os.urandom(16), os.urandom(12); hdr = MAGIC2 + iters.to_bytes(4, "big") + salt
    return hdr + nonce + AESGCM(_kdf2(pp, salt, iters)).encrypt(nonce, raw, hdr)
def decrypt(raw, pp):
    if raw.startswith(MAGIC2):
        if not pp: raise ValueError("this backup is encrypted: passphrase required")
        try:
            iters = int.from_bytes(raw[8:12], "big"); salt = raw[12:28]; nonce = raw[28:40]
            if not (10_000 <= iters <= 10_000_000): raise ValueError
            return AESGCM(_kdf2(pp, salt, iters)).decrypt(nonce, raw[40:], raw[:28])
        except Exception: raise ValueError("wrong passphrase or damaged backup")
    if not raw.startswith(MAGIC): return raw
    if not pp: raise ValueError("this backup is encrypted: passphrase required")
    try: key = _kdf(pp, raw[8:24])
    except UnsupportedAlgorithm: raise ValueError(MMITBK1_FIPS)   # scrypt is not in an OpenSSL FIPS provider (seen live on Rocky 9.9 FIPS)
    try: return Fernet(key).decrypt(raw[24:])
    except Exception: raise ValueError("wrong passphrase or damaged backup")
def passphrase(): return (cloud.dec(setting("sb_pass_enc", "")) or {}).get("p", "")

def _is_key_file(rel):
    kd = os.path.relpath(keyvault.key_dir(), DATA_DIR)
    return rel in keyvault.KEY_FILES or rel.startswith(keyvault.RING_NAME) or (not kd.startswith("..") and kd != "." and (rel == kd or rel.startswith(kd + os.sep)))

def build_archive(include_keys=False):
    """Returns tar.gz bytes of a consistent snapshot. Key files only with include_keys (HA snapshot)."""
    ring = keyvault.load()
    buf = io.BytesIO(); man = {"created": now(), "format": 1, "files": {}, "keys_included": bool(include_keys), "key_ids": [k["id"] for k in ring["keys"]]}
    with tempfile.TemporaryDirectory() as td:
        snap = os.path.join(td, "itops.db"); db_backend.backup_file(DB.DB_PATH, snap)
        chk = db_backend.integrity_check(snap)
        if chk != "ok": raise RuntimeError("live database failed integrity_check: " + chk)
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            def add(path, arc):
                h = hashlib.sha256(open(path, "rb").read()).hexdigest(); man["files"][arc] = h; tar.add(path, arc, recursive=False)
            add(snap, "itops.db")
            for root, dirs, files in os.walk(DATA_DIR):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (root == DATA_DIR and os.path.join(root, d) == bdir())]
                for f in files:
                    p = os.path.join(root, f); rel = os.path.relpath(p, DATA_DIR)
                    if rel.startswith("itops.db") or f.endswith(".log") or not os.path.isfile(p) or os.path.islink(p): continue
                    if _is_key_file(rel): continue
                    add(p, "files/" + rel)
            if include_keys:
                add(keyvault.ring_path(), "files/" + keyvault.RING_NAME)
                keyvault.redaction_key(); add(os.path.join(keyvault.key_dir(), keyvault.REDACT_NAME), "files/" + keyvault.REDACT_NAME)   # same redaction markers after a failover
            mb = json.dumps(man, indent=1).encode(); ti = tarfile.TarInfo("manifest.json"); ti.size = len(mb); ti.mtime = time.time(); tar.addfile(ti, io.BytesIO(mb))
    return buf.getvalue()
def make_backup(who="schedule", kind="auto"):

    import os as _os
    if _os.environ.get("MMIT_E2E") == "1" or _os.environ.get("MMIT_REQUIRE_ISOLATED") == "1":
        check_data_dir(DATA_DIR, label="selfbackup DATA_DIR")
    with LOCK:
        try:
            raw = build_archive(); pp = passphrase()
            data = encrypt(raw, pp) if pp else raw
            name = f"mmit-{time.strftime('%Y%m%d-%H%M%S')}-{kind}.{'mmitbk' if pp else 'tar.gz'}"; path = os.path.join(bdir(), name)
            fd = os.open(path + ".part", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f: f.write(data)
            os.replace(path + ".part", path)
            note = ""
            notes = []
            if setting("sb_pg_enc", ""):
                try: notes.append(pg_mirror())
                except Exception as e: notes.append(f"Postgres mirror failed: {type(e).__name__}: {e}"[:180])
            offbox_id = int(setting("sb_offbox_dest_id", "0") or 0)
            if offbox_id > 0:
                try:
                    from . import cfgexport
                    pfx = "/".join(cfgexport.prefix_parts(setting("sb_offbox_prefix", "mmit-self-backups"))) or "mmit-self-backups"
                    notes.append(cfgexport.push_file_to_dest(offbox_id, f"{pfx}/{name}", data))
                except Exception as e:
                    notes.append(f"Off-box push failed: {type(e).__name__}: {e}"[:180])
            note = "; ".join(n for n in notes if n)[:250]
            ex("INSERT INTO sb_log(ts,kind,name,size,who,ok,note) VALUES(?,?,?,?,?,1,?)", (now(), kind, name, len(data), who, note))
            setset("sb_last", str(time.time())); prune(); return name
        except Exception as e:
            ex("INSERT INTO sb_log(ts,kind,name,size,who,ok,note) VALUES(?,?,?,0,?,0,?)", (now(), kind, "", who, f"{type(e).__name__}: {e}"[:250])); raise
def listing():
    d = bdir(); out = []
    for f in sorted(os.listdir(d), reverse=True):
        if re.fullmatch(r"mmit-(\d{8}-\d{6}-[a-z\-]+\.(mmitbk|tar\.gz)|full-\d{8}-\d{6}\.mmitbk)", f): st = os.stat(os.path.join(d, f)); out.append({"name": f, "size": st.st_size, "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))})
    return out
def prune():
    keep = max(1, int(setting("sb_keep", "14") or 14))
    for b in listing()[keep:]: os.remove(os.path.join(bdir(), b["name"]))

def validate(raw, pp):
    """Returns (tar members dict arc->bytes, manifest). Raises ValueError on anything unexpected."""
    tb = decrypt(raw, pp); files = {}
    try: tar = tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz")
    except Exception: raise ValueError("not an MMIT backup (bad archive)")
    for m in tar.getmembers():
        n = m.name
        if not m.isfile() or n.startswith("/") or ".." in n.split("/") or not (n in ("manifest.json", "itops.db") or n.startswith("files/")): raise ValueError(f"unexpected entry in archive: {n!r}")
        files[n] = tar.extractfile(m).read()
    if "manifest.json" not in files or "itops.db" not in files: raise ValueError("manifest or database missing")
    man = json.loads(files.pop("manifest.json"))
    if set(man["files"]) != set(files): raise ValueError("manifest does not match archive contents")
    for n, b in files.items():
        if hashlib.sha256(b).hexdigest() != man["files"][n]: raise ValueError(f"checksum mismatch: {n}")
    with tempfile.NamedTemporaryFile(suffix=".db") as t:
        t.write(files["itops.db"]); t.flush(); c = db_backend.connect_file(t.name)
        try:
            if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok": raise ValueError("database in backup failed integrity_check")
            adm = c.execute("SELECT COUNT(*) FROM users WHERE (','||groups||',') LIKE '%,Admin,%' AND COALESCE(source,'local')='local' AND pw_hash IS NOT NULL").fetchone()[0]
        except db_backend.database_errors() as e: raise ValueError(f"database in backup unreadable: {e}")
        finally: c.close()
        if not adm: raise ValueError("backup has no local Admin account; restoring it would lock everyone out")
        _bk = keyvault.keys_from_backup_files(files)
        miss = keyvault.missing_for_db(t.name, _bk) + keyvault.missing_for_files(files, _bk)   # database secrets and the lab CA key files
        if miss: raise ValueError(f"{miss} secret(s) in this backup were encrypted with a key this server does not hold - import the key escrow file first (Admin -> Crypto & keys), then restore")
    return files, man
HA_KEEP = ("ha_role", "ha_primary_url", "ha_token_enc", "ha_interval", "ha_verify", "ha_last_sync", "ha_last_error")
def restore(raw, pp, who, safety=True, keep_ha=False):

    import os as _os
    if _os.environ.get("MMIT_E2E") == "1" or _os.environ.get("MMIT_REQUIRE_ISOLATED") == "1":
        check_data_dir(DATA_DIR, label="selfbackup DATA_DIR")
    files, man = validate(raw, pp)
    with LOCK:
        kept = {}
        if keep_ha:
            for k in HA_KEEP:
                v = setting(k, None)
                if v is not None: kept[k] = cloud.dec(v)["t"] if k == "ha_token_enc" and v else v
    if safety: make_backup(who, "pre-restore")
    with LOCK:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "r.db"); open(p, "wb").write(files.pop("itops.db"))
            db_backend.backup_file(p, DB.DB_PATH, timeout=60)
        keyvault.merge_backup_keys(files, "ha" if keep_ha else "backup")   # keys never overwrite this server's ring; they are added decrypt-only
        if keep_ha and files.get("files/" + keyvault.REDACT_NAME):   # HA sync only: the standby uses the primary's redaction key
            try: keyvault.adopt_redaction_key(files["files/" + keyvault.REDACT_NAME])
            except ValueError: pass
        for arc, b in files.items():
            if _is_key_file(arc[len("files/"):]): continue
            dest = os.path.join(DATA_DIR, arc[len("files/"):]); real = os.path.realpath(dest)
            if not real.startswith(os.path.realpath(DATA_DIR) + os.sep): continue
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            fd = os.open(dest + ".rst", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f: f.write(b)
            os.replace(dest + ".rst", dest)
        for k, v in kept.items(): setset(k, cloud.enc({"t": v}) if k == "ha_token_enc" else v)
    if not keep_ha: ex("INSERT INTO sb_log(ts,kind,name,size,who,ok,note) VALUES(?,?,?,?,?,1,?)", (now(), "restore", man.get("created", ""), len(raw), who, f"restored backup created {man.get('created')}"))
    return man

def _sb_ident(name):
    """Double-quote a SQLite identifier read back from sqlite_master (embedded quotes doubled)."""
    return '"' + str(name).replace('"', '""') + '"'
_SB_SELECT_ALL_FROM = "SELECT * FROM "
_SB_SELECT_COUNT_FROM = "SELECT COUNT(*) FROM "

# ---------------- Postgres mirror ----------------
def pg_mirror():
    import psycopg
    url = cloud.dec(setting("sb_pg_enc", ""))["url"]; src = db_backend.connect_file(DB.DB_PATH, timeout=30); n = rows = 0
    try:
        with psycopg.connect(url, connect_timeout=15) as pg:
            with pg.cursor() as cur:
                cur.execute("DROP SCHEMA IF EXISTS mmit_new CASCADE"); cur.execute("CREATE SCHEMA mmit_new")
                for (t,) in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
                    cols = src.execute("SELECT * FROM pragma_table_info(?)", (t,)).fetchall(); data = src.execute(_SB_SELECT_ALL_FROM + _sb_ident(t)).fetchall()
                    types = []
                    for i, c in enumerate(cols):
                        d = (c[2] or "").upper(); ty = "BIGINT" if "INT" in d else "DOUBLE PRECISION" if any(x in d for x in ("REAL", "FLOA", "DOUB")) else "TEXT"
                        if ty == "BIGINT" and any(r[i] is not None and not isinstance(r[i], int) for r in data): ty = "DOUBLE PRECISION"
                        if ty == "DOUBLE PRECISION" and any(r[i] is not None and not isinstance(r[i], (int, float)) for r in data): ty = "TEXT"
                        types.append(ty)
                    cur.execute(f'CREATE TABLE mmit_new."{t}" (' + ", ".join(f'"{c[1]}" {ty}' for c, ty in zip(cols, types)) + ")")
                    conv = lambda v, ty: None if v is None else (v.hex() if isinstance(v, bytes) else str(v) if ty == "TEXT" else v)
                    with cur.copy(f'COPY mmit_new."{t}" (' + ", ".join(f'"{c[1]}"' for c in cols) + ") FROM STDIN") as cp:
                        for r in data: cp.write_row([conv(v, ty) for v, ty in zip(r, types)])
                    n += 1; rows += len(data)
                cur.execute("DROP SCHEMA IF EXISTS mmit CASCADE"); cur.execute("ALTER SCHEMA mmit_new RENAME TO mmit")
    finally: src.close()
    return f"Postgres mirror: {n} tables, {rows} rows"

# ---------------- HA ----------------
_role = {"v": None, "t": 0}
def role():
    if time.time() - _role["t"] > 3: _role.update(v=setting("ha_role", "primary") or "primary", t=time.time())
    return _role["v"]
RO_ALLOW = ("/login", "/logout", "/settings/backup/ha", "/settings/backup/promote", "/ha/")
@app.middleware("http")
async def standby_readonly(request: Request, call_next):
    # role() may read SQLite; never on the event loop (a restore holding the DB would freeze every request)
    if request.method not in ("GET", "HEAD", "OPTIONS") and not request.url.path.startswith(RO_ALLOW) and await run_in_threadpool(role) == "standby":
        return HTMLResponse("<h1>Standby node (read-only)</h1><p>This MMIT server is a warm standby. Make changes on the primary, or promote this node in Settings → Backup &amp; HA.</p>", 503)
    return await call_next(request)
def _tok_ok(auth):
    h = setting("ha_token_hash", "")
    return bool(h) and auth.startswith("Bearer ") and secrets.compare_digest(hashlib.sha256(auth[7:].encode()).hexdigest(), h)
@router.get("/ha/snapshot")
def snapshot(authorization: str = Header("")):
    if role() != "primary" or not _tok_ok(authorization):
        raise HTTPException(403, "HA snapshot: this is a machine endpoint for the warm standby. It needs the standby's bearer token and answers only on the primary node; it is not a page for signed-in users.")
    data = encrypt(build_archive(include_keys=True), authorization[7:]); ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "ha-standby", "HA snapshot served to standby"))
    return Response(data, media_type="application/octet-stream")
@router.get("/ha/health")
def health():
    if _ha_busy.locked():   # a sync is restoring this node right now: answer from the cached role, never wait on the DB
        r0 = _role["v"] or "primary"; return JSONResponse({"role": r0, "ok": r0 == "primary", "syncing": True}, 200 if r0 == "primary" else 503)
    try: q("SELECT 1")
    except Exception: return JSONResponse({"role": role(), "ok": False}, 503)
    return JSONResponse({"role": role(), "ok": role() == "primary"}, 200 if role() == "primary" else 503)
def status():
    """Full HA detail (role, last sync, lag, last error) — for the Backup & HA page and authenticated callers only."""
    ls = setting("ha_last_sync", ""); lag = round(time.time() - float(ls), 1) if ls else None; err = setting("ha_last_error", "")
    try: q("SELECT 1"); db_ok = True
    except Exception: db_ok = False
    if role() == "standby":
        iv = max(30, int(setting("ha_interval", "300") or 300)); ok = db_ok and not err and lag is not None and lag <= 3 * iv
    else: ok = db_ok
    return {"ok": ok, "role": role(), "last_sync": ls, "lag_s": lag, "last_error": err}
def _status_authorized(request, authorization):
    """Details need either the HA bearer token (primary: token hash; standby: its stored token) or a signed-in global administrator."""
    if authorization.startswith("Bearer "):
        if _tok_ok(authorization): return True
        mine = (cloud.dec(setting("ha_token_enc", "")) or {}).get("t", "")
        if mine and secrets.compare_digest(authorization[7:], mine): return True
    try:
        uid = request.session.get("uid")
        r = q("SELECT COALESCE(platform_admin,0) pa, COALESCE(active,1) act FROM users WHERE id=?", (uid,), one=True) if uid else None
        return bool(r and r["pa"] and r["act"])
    except Exception: return False
@router.get("/ha/status")
def status_route(request: Request, authorization: str = Header("")):
    """Unauthenticated callers (monitoring probes) get only {"ok": true|false}; role, sync times and errors need auth or the HA token."""
    st = status()
    if not _status_authorized(request, authorization): return JSONResponse({"ok": st["ok"]}, 200 if st["ok"] else 503)
    return JSONResponse(st, 200 if st["ok"] else 503)
def sync_once():
    url = setting("ha_primary_url", ""); tok = (cloud.dec(setting("ha_token_enc", "")) or {}).get("t", "")
    if not url or not tok: raise RuntimeError("standby not configured")
    r = httpx.get(url.rstrip("/") + "/ha/snapshot", headers={"Authorization": "Bearer " + tok}, timeout=300, verify=setting("ha_verify", "on") == "on")
    r.raise_for_status(); restore(r.content, tok, "ha-standby", safety=False, keep_ha=True)
    setset("ha_last_sync", str(time.time())); setset("ha_last_error", "")
_ha_busy = threading.Lock()
def _sync_bg():
    if not _ha_busy.acquire(blocking=False): return
    try: sync_once()
    except Exception as e: setset("ha_last_error", f"{now()} {type(e).__name__}: {e}"[:250])
    finally: _ha_busy.release()
def tick():
    h = float(setting("sb_hours", "24") or 0)
    if h > 0 and time.time() - float(setting("sb_last", "0") or 0) >= h * 3600 and not LOCK.locked() and role() == "primary":
        threading.Thread(target=lambda: _safe(make_backup), daemon=True).start()
    if role() == "standby":
        iv = max(30, int(setting("ha_interval", "300") or 300)); ls = float(setting("ha_last_sync", "0") or 0); le = setting("ha_last_error", "")
        if time.time() - ls >= iv and not _ha_busy.locked(): threading.Thread(target=_sync_bg, daemon=True).start()
def _safe(f):
    try: f()
    except Exception: pass

# ---------------- web ----------------
@router.get("/settings/backup")
def page(request: Request, u=Depends(user)):
    require(u, "Admin")
    offbox_dests = q("SELECT id, label, kind FROM cfg_export_dests WHERE enabled=1 AND kind!='git' ORDER BY lower(label)")
    return render(request, "selfbackup.html", u, msg=request.query_params.get("msg"), backups=listing(), log=q("SELECT * FROM sb_log ORDER BY id DESC LIMIT 15"),
                  c={"hours": setting("sb_hours", "24"), "keep": setting("sb_keep", "14"), "dir": bdir(),
                     "offbox_dest_id": int(setting("sb_offbox_dest_id", "0") or 0), "offbox_prefix": setting("sb_offbox_prefix", "mmit-self-backups")},
                  offbox_dests=offbox_dests, has_pass=bool(setting("sb_pass_enc", "")),
                  has_pg=bool(setting("sb_pg_enc", "")), role=role(), ha=status(), primary_url=setting("ha_primary_url", ""), interval=setting("ha_interval", "300"),
                  has_token=bool(setting("ha_token_hash", "")), new_token=request.session.pop("ha_new_token", None))
@router.post("/settings/backup/settings")
def save(u=Depends(user), hours: str = Form("24"), keep: str = Form("14"), passphrase_new: str = Form(""), clear_pass: str = Form(""), pg_url: str = Form(""), clear_pg: str = Form(""), offbox_dest_id: str = Form("0"), offbox_prefix: str = Form("mmit-self-backups")):
    require(u, "Admin")
    setset("sb_hours", str(max(0.0, float(hours or 0)))); setset("sb_keep", str(max(1, int(keep or 14))))
    setset("sb_offbox_dest_id", str(max(0, int(offbox_dest_id or 0))))
    setset("sb_offbox_prefix", (offbox_prefix or "mmit-self-backups").strip()[:120] or "mmit-self-backups")
    if clear_pass: setset("sb_pass_enc", "")
    elif passphrase_new:
        if len(passphrase_new) < 12: return go("/settings/backup", "Passphrase must be at least 12 characters")
        setset("sb_pass_enc", cloud.enc({"p": passphrase_new}))
    if clear_pg: setset("sb_pg_enc", "")
    elif pg_url.strip():
        if not pg_url.startswith(("postgresql://", "postgres://")): return go("/settings/backup", "Postgres URL must start with postgresql://")
        setset("sb_pg_enc", cloud.enc({"url": pg_url.strip()}))
    audit(u, "backup settings changed"); return go("/settings/backup", "Saved")
@router.post("/settings/backup/run")
def run(u=Depends(user)):
    require(u, "Admin")
    try: n = make_backup(u["username"], "manual")
    except Exception as e: return go("/settings/backup", f"Backup failed: {e}"[:200])
    audit(u, f"backup created {n}"); return go("/settings/backup", f"Backup created: {n}")
def _bpath(name):
    if not re.fullmatch(r"mmit-(\d{8}-\d{6}-[a-z\-]+\.(mmitbk|tar\.gz)|full-\d{8}-\d{6}\.mmitbk)", name): raise HTTPException(404)
    p = os.path.join(bdir(), name)
    if not os.path.exists(p): raise HTTPException(404)
    return p
@router.get("/settings/backup/download/{name}")
def download(name: str, u=Depends(user)):
    require(u, "Admin"); p = _bpath(name); audit(u, f"backup DOWNLOADED {name}")
    return Response(open(p, "rb").read(), media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={name}"})
@router.post("/settings/backup/delete/{name}")
def delete(name: str, u=Depends(user)):
    require(u, "Admin"); os.remove(_bpath(name)); audit(u, f"backup deleted {name}"); return go("/settings/backup", "Deleted")
def _reauth(u, password):
    row = q("SELECT pw_hash FROM users WHERE id=?", (u["id"],), one=True)
    if not row or not checkpw(password, row["pw_hash"] or ""):
        audit(u, "restore refused: password re-entry failed"); raise HTTPException(403, "Password re-entry failed")
@router.post("/settings/backup/restore/{name}")
def restore_one(name: str, u=Depends(user), password: str = Form(...), passphrase_in: str = Form(""), confirm: str = Form("")):
    require(u, "Admin"); _reauth(u, password)
    if confirm != "RESTORE": return go("/settings/backup", "Type RESTORE to confirm")
    try: man = restore(open(_bpath(name), "rb").read(), passphrase_in or passphrase(), u["username"])
    except ValueError as e: audit(u, f"restore of {name} refused: {e}"); return go("/settings/backup", f"Restore refused: {e}")
    audit(u, f"RESTORED backup {name} (created {man.get('created')})"); return go("/settings/backup", f"Restored {name}. A pre-restore backup was taken first.")
@router.post("/settings/backup/upload-restore")
async def upload_restore(u=Depends(user), password: str = Form(...), passphrase_in: str = Form(""), confirm: str = Form(""), file: UploadFile = File(...)):
    require(u, "Admin"); _reauth(u, password)
    if confirm != "RESTORE": return go("/settings/backup", "Type RESTORE to confirm")
    try: man = restore(await sec.read_upload_limited(file, max_bytes=int(os.environ.get('MMIT_MAX_BACKUP_UPLOAD_BYTES', str(512*1024*1024)))), passphrase_in or passphrase(), u["username"])
    except ValueError as e: audit(u, f"uploaded restore refused: {e}"); return go("/settings/backup", f"Restore refused: {e}")
    audit(u, f"RESTORED uploaded backup {file.filename} (created {man.get('created')})"); return go("/settings/backup", "Restored uploaded backup. A pre-restore backup was taken first.")
@router.post("/settings/backup/ha")
def ha_cfg(request: Request, u=Depends(user), mode: str = Form(...), primary_url: str = Form(""), token: str = Form(""), interval: str = Form("300"), verify: str = Form("")):
    require(u, "Admin")
    if mode == "primary-token":
        t = secrets.token_urlsafe(32); setset("ha_token_hash", hashlib.sha256(t.encode()).hexdigest()); request.session["ha_new_token"] = t
        audit(u, "HA: new standby token issued"); return go("/settings/backup", "New standby token issued (shown once)")
    if mode == "standby":
        if not re.match(r"^https?://", primary_url) or not token: return go("/settings/backup", "Primary URL and token required")
        setset("ha_primary_url", primary_url.strip()); setset("ha_token_enc", cloud.enc({"t": token.strip()})); setset("ha_interval", str(max(30, int(interval or 300))))
        setset("ha_verify", "on" if verify else "off"); setset("ha_role", "standby"); _role["t"] = 0
        audit(u, f"HA: this node set to STANDBY of {primary_url}"); return go("/settings/backup", "This node is now a read-only standby; first sync starts within a minute")
    raise HTTPException(400)
@router.post("/settings/backup/ha/sync")
def ha_sync(u=Depends(user)):
    require(u, "Admin")
    if not _ha_busy.acquire(timeout=600): return go("/settings/backup", "A sync is already running; try again in a minute")
    try: sync_once()
    except Exception as e: setset("ha_last_error", f"{now()} {type(e).__name__}: {e}"[:250]); return go("/settings/backup", f"Sync failed: {e}"[:200])
    finally: _ha_busy.release()
    return go("/settings/backup", "Synced from primary")
@router.post("/settings/backup/promote")
def promote(u=Depends(user), password: str = Form(...)):
    require(u, "Admin"); _reauth(u, password); setset("ha_role", "primary"); _role["t"] = 0
    audit(u, "HA: standby PROMOTED to primary"); return go("/settings/backup", "Promoted: this node is now the primary (point DNS / VIP here; demote the old primary)")
# ---------- FortiGate-style one-click full backup + restore preview ----------
@router.post("/settings/backup/download-full")
def download_full(u=Depends(user), passphrase_new: str = Form(""), use_saved: str = Form("")):
    """One-click password-encrypted full backup download (DB + data files + keys). Always encrypted."""
    require(u, "Admin")
    pp = passphrase() if use_saved else ""
    if passphrase_new.strip():
        if len(passphrase_new.strip()) < 12: return go("/settings/backup", "Passphrase must be at least 12 characters")
        pp = passphrase_new.strip()
    if not pp:
        return go("/settings/backup", "Enter a passphrase (or check use saved passphrase) — full backups are always encrypted")
    raw = build_archive()
    data = encrypt(raw, pp)
    name = f"mmit-full-{time.strftime('%Y%m%d-%H%M%S')}.mmitbk"
    path = os.path.join(bdir(), name)
    fd = os.open(path + ".part", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(data)
    os.replace(path + ".part", path)
    ex("INSERT INTO sb_log(ts,kind,name,size,who,ok,note) VALUES(?,?,?,?,?,1,?)", (now(), "full-download", name, len(data), u["username"], "encrypted full backup downloaded"))
    audit(u, f"full backup DOWNLOADED {name} (master key ring not included - keep the key escrow separately)")
    return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={name}"})

def preview_backup(raw, pp):
    """Validate and return a human summary dict without restoring. Raises ValueError."""
    files, man = validate(raw, pp)
    with tempfile.NamedTemporaryFile(suffix=".db") as t:
        t.write(files["itops.db"]); t.flush(); c = db_backend.connect_file(t.name)
        try:
            tnames = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            tables = {}
            for tn in tnames:
                try: tables[tn] = c.execute(_SB_SELECT_COUNT_FROM + _sb_ident(tn)).fetchone()[0]
                except Exception: tables[tn] = -1
            users = tables.get("users", 0)
            assets = tables.get("assets", 0)
            cols = [x[1] for x in c.execute("PRAGMA table_info(users)")]
            if "platform_admin" in cols:
                admins = c.execute("SELECT COUNT(*) FROM users WHERE platform_admin=1").fetchone()[0]
            else:
                admins = c.execute("SELECT COUNT(*) FROM users WHERE (','||groups||',') LIKE '%,Admin,%'").fetchone()[0]
        finally:
            c.close()
    return {"created": man.get("created"), "files": sorted(man.get("files", {}).keys()), "n_files": len(man.get("files", {})),
            "tables": tables, "users": users, "assets": assets, "admins": admins,
            "schema_hint": man.get("schema_version") or man.get("version") or ""}

@router.post("/settings/backup/restore-preview")
async def restore_preview(request: Request, u=Depends(user), password: str = Form(...), passphrase_in: str = Form(""),
                          file: UploadFile = File(None), name: str = Form("")):
    require(u, "Admin"); _reauth(u, password)
    if name:
        raw = open(_bpath(name), "rb").read(); src = name
    elif file and file.filename:
        raw = await sec.read_upload_limited(file, max_bytes=int(os.environ.get('MMIT_MAX_BACKUP_UPLOAD_BYTES', str(512*1024*1024)))); src = file.filename
    else:
        return go("/settings/backup", "Choose a backup file or existing backup name")
    try:
        summary = preview_backup(raw, passphrase_in or passphrase())
    except ValueError as e:
        audit(u, f"restore preview refused: {e}")
        return go("/settings/backup", f"Restore preview refused: {e}")
    tok = secrets.token_urlsafe(16)
    prev_dir = os.path.join(bdir(), ".preview"); os.makedirs(prev_dir, exist_ok=True)
    open(os.path.join(prev_dir, tok + ".bin"), "wb").write(raw)
    open(os.path.join(prev_dir, tok + ".json"), "w").write(json.dumps({"src": src, "summary": summary, "who": u["username"], "ts": now()}))
    audit(u, f"restore preview ready {src}")
    return render(request, "selfbackup_restore_preview.html", u, tok=tok, src=src, summary=summary)

@router.post("/settings/backup/restore-confirm")
def restore_confirm(u=Depends(user), password: str = Form(...), passphrase_in: str = Form(""),
                    confirm: str = Form(""), tok: str = Form(...), restart: str = Form("1")):
    require(u, "Admin"); _reauth(u, password)
    if confirm != "RESTORE": return go("/settings/backup", "Type RESTORE to confirm")
    if not re.fullmatch(r"[A-Za-z0-9_-]{10,64}", tok): raise HTTPException(400)
    prev_dir = os.path.join(bdir(), ".preview")
    bin_p = os.path.join(prev_dir, tok + ".bin"); meta_p = os.path.join(prev_dir, tok + ".json")
    if not os.path.exists(bin_p): return go("/settings/backup", "Preview expired — upload again")
    raw = open(bin_p, "rb").read()
    try:
        man = restore(raw, passphrase_in or passphrase(), u["username"], safety=True)
    except ValueError as e:
        audit(u, f"restore confirm refused: {e}"); return go("/settings/backup", f"Restore refused: {e}")
    finally:
        for pth in (bin_p, meta_p):
            try: os.remove(pth)
            except Exception: pass
    audit(u, f"RESTORED via preview (created {man.get('created')})")
    note = "Restored. A pre-restore backup was taken first."
    if restart == "1":
        note += " Restart the mmit service to ensure all workers reload (sudo systemctl restart mmit)."
    return go("/settings/backup", note)

def roundtrip_test_restore(raw, pp) -> dict:
    """Safest design: validate + materialize into a temporary tree only — never touch live DATA_DIR."""
    files, man = validate(raw, pp)
    with tempfile.TemporaryDirectory() as td:
        dbp = os.path.join(td, "itops.db"); open(dbp, "wb").write(files["itops.db"])
        c = db_backend.connect_file(dbp)
        try:
            if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("temp restore integrity_check failed")
            n_users = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        finally:
            c.close()
        for arc, b in files.items():
            if not arc.startswith("files/"): continue
            dest = os.path.join(td, arc[len("files/"):])
            os.makedirs(os.path.dirname(dest) or td, exist_ok=True)
            open(dest, "wb").write(b)
    return {"ok": True, "created": man.get("created"), "users": n_users, "mode": "temp-only"}

JINJA = {}


def audit_self_backup_resilience(
    max_interval_hours: int = 48,
    min_retention_copies: int = 7,
    max_backup_age_hours: int = 72,
) -> dict:
    """NIST SP 800-53 CP-9 / CP-9(1) / CP-6, SOC 2 A1.2 & ISO 27001 A.8.13 Platform Self-Backup Schedule, Retention & Integrity Auditor."""
    from datetime import datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_interval_hours = max(1, min(int(max_interval_hours or 48), 720))
    min_retention_copies = max(1, min(int(min_retention_copies or 7), 365))
    max_backup_age_hours = max(1, min(int(max_backup_age_hours or 72), 2160))

    try:
        sb_hours = int(float(setting("sb_hours", "24") or 24))
    except Exception:
        sb_hours = 24
    try:
        sb_keep = int(float(setting("sb_keep", "14") or 14))
    except Exception:
        sb_keep = 14

    try:
        logs = q("SELECT id, ts, kind, name, size, ok, note FROM sb_log ORDER BY id DESC LIMIT 50")
    except Exception:
        logs = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    if sb_hours <= 0 or sb_hours > max_interval_hours:
        _add(
            "high",
            "NIST CP-9 / SOC 2 A1.2",
            "SELFBACKUP_SCHEDULE_STALE_OR_DISABLED",
            "settings:sb_hours",
            f"Scheduled self-backup interval is {sb_hours}h (must be 1..{max_interval_hours}h).",
            f"Enable automated MMIT self-backups at least every {max_interval_hours} hours (recommended 24h).",
        )

    if sb_keep < min_retention_copies:
        _add(
            "medium",
            "NIST CP-9(1) / ISO 27001 A.8.13",
            "SELFBACKUP_LOW_RETENTION",
            "settings:sb_keep",
            f"Self-backup retention count is {sb_keep} (minimum recommended {min_retention_copies} copies).",
            f"Increase sb_keep to at least {min_retention_copies} snapshots to protect against delayed ransomware detection.",
        )

    failed_runs = [r for r in logs if int(r.get("ok") or 0) == 0]
    for r in failed_runs[:5]:
        _add(
            "critical",
            "NIST CP-9 / CP-9(1)",
            "SELFBACKUP_RECENT_FAILURE",
            f"sb_log:{r.get('id')}",
            f"Self-backup run #{r.get('id')} ({r.get('kind') or 'backup'}) failed at {r.get('ts')}: {r.get('note') or 'no detail'}.",
            "Investigate disk space, database lock, or passphrase settings and run a verified manual backup.",
        )

    zero_byte = [r for r in logs if int(r.get("ok") or 0) == 1 and int(r.get("size") or 0) <= 0]
    for r in zero_byte[:5]:
        _add(
            "high",
            "NIST CP-9(1)",
            "SELFBACKUP_ZERO_BYTE_ARTIFACT",
            f"sb_log:{r.get('id')}",
            f"Self-backup artifact '{r.get('name') or r.get('id')}' reported ok=1 with size {r.get('size') or 0} bytes.",
            "Verify backup archive SHA-256 manifest and storage mount integrity.",
        )

    ok_runs = [r for r in logs if int(r.get("ok") or 0) == 1]
    last_ok_age_h = None
    if ok_runs:
        ts_raw = str(ok_runs[0].get("ts") or "").strip().replace("Z", "+00:00")
        try:
            dt_ok = datetime.fromisoformat(ts_raw)
            if dt_ok.tzinfo is None:
                dt_ok = dt_ok.replace(tzinfo=timezone.utc)
            last_ok_age_h = round(max(0.0, (now_dt - dt_ok).total_seconds() / 3600.0), 1)
            if last_ok_age_h > max_backup_age_hours:
                _add(
                    "high",
                    "NIST CP-9 / SOC 2 A1.2",
                    "SELFBACKUP_STALE_LAST_SUCCESS",
                    f"sb_log:{ok_runs[0].get('id')}",
                    f"Last successful self-backup is {last_ok_age_h}h old (max allowed {max_backup_age_hours}h).",
                    "Verify the background self-backup scheduler and trigger a fresh integrity-checked snapshot.",
                )
        except Exception:
            pass

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 CP-9 / CP-9(1) / CP-6",
            "SOC 2 A1.2 Availability & Recovery",
            "ISO 27001 A.8.13 Information Backup",
        ],
        "thresholds": {
            "max_interval_hours": max_interval_hours,
            "min_retention_copies": min_retention_copies,
            "max_backup_age_hours": max_backup_age_hours,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "schedule_hours": sb_hours,
            "retention_copies": sb_keep,
            "recent_runs_checked": len(logs),
            "failed_runs": len(failed_runs),
            "last_success_age_hours": last_ok_age_h,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _self_backup_resilience_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Platform Self-Backup Schedule, Retention & Integrity Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Policy:** schedule={s['schedule_hours']}h, retention={s['retention_copies']} copies, failed_runs={s['failed_runs']}, last_success_age_h={s['last_success_age_hours']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | CP-9 / A1.2 | CLEAN | selfbackup | Zero platform self-backup schedule, retention, or integrity findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/self-backup-resilience-audit")
def api_self_backup_resilience_audit(
    request: Request,
    max_interval_hours: int = 48,
    min_retention_copies: int = 7,
    max_backup_age_hours: int = 72,
    format: str = "json",
):
    from fastapi.responses import PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_self_backup_resilience(
        max_interval_hours=max_interval_hours,
        min_retention_copies=min_retention_copies,
        max_backup_age_hours=max_backup_age_hours,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_self_backup_resilience_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
