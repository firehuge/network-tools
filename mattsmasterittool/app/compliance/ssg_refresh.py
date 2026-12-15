"""SCAP Security Guide content refresh (LS-10), offline first.

Normal path: an operator (or the nightly drop-folder check) imports a content bundle - scap-security-guide-*.zip from the ComplianceAsCode release, or a single
ssg-*-ds.xml - into DATA_DIR/ssg. Nothing is downloaded unless an administrator turns on the online refresh (off by default; it uses the existing
content.update_ssg GitHub release fetch). Every import is validated, written atomically, keeps the replaced datastream under DATA_DIR/ssg/previous,
clears MMIT's rule cache and is logged with the bundle SHA-256 and the SSG version/date it carries. The scan code needs no change: it already
searches DATA_DIR/ssg before the OS package directory."""
from __future__ import annotations
import hashlib, io, os, re, shutil, zipfile, logging, datetime as dt
from ..db import q, ex, now, conn, DATA_DIR
from . import linux_scans

log = logging.getLogger("mmit.ssg")
SSG_DIR = os.path.join(DATA_DIR, "ssg")
DROP_DIR = os.path.join(DATA_DIR, "ssg-import")
OS_DIR = "/usr/share/xml/scap/ssg/content"
DS_RX = re.compile(r"^ssg-[A-Za-z0-9._-]+-ds\.xml$")
MAX_MEMBER = 400 * 1024 * 1024    # a single datastream
MAX_TOTAL = 2 * 1024 * 1024 * 1024
SETTINGS = {"ssg_refresh_online": "0", "ssg_refresh_days": "7"}   # online fetch is OFF unless an administrator turns it on
SCHEMA = """CREATE TABLE IF NOT EXISTS ssg_content_log(id INTEGER PRIMARY KEY, ts TEXT, action TEXT, source TEXT, who TEXT, sha256 TEXT, files TEXT, version TEXT, detail TEXT);"""
_ready = False
def ensure():
    global _ready
    if _ready: return
    with conn() as c: c.executescript(SCHEMA)
    _ready = True

def setting(k): return (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v") or SETTINGS[k]
def set_setting(k, v): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
def online_enabled(): return setting("ssg_refresh_online") == "1"
def refresh_days():
    try: return max(1, min(90, int(setting("ssg_refresh_days"))))
    except ValueError: return 7

def _log(action, source, who, sha="", files="", version="", detail=""):
    ensure(); ex("INSERT INTO ssg_content_log(ts,action,source,who,sha256,files,version,detail) VALUES(?,?,?,?,?,?,?,?)", (now(), action, source, who, sha, files, version, detail[:500]))

def inventory():
    """Every datastream MMIT can scan with: name, where it lives, SSG version, generation date, age in days, active (the copy a scan would pick)."""
    rows, seen = [], set()
    for base, label in ((SSG_DIR, "MMIT content (imported)"), (OS_DIR, "OS package")):
        if not os.path.isdir(base): continue
        for f in sorted(os.listdir(base)):
            if not DS_RX.match(f): continue
            p = os.path.join(base, f); m = linux_scans.ssg_meta(p); age = None
            try: age = (dt.date.today() - dt.date.fromisoformat(m["date"])).days
            except (KeyError, ValueError): pass
            rows.append(dict(name=f, key=f[4:-7], where=label, path=p, version=m.get("version", ""), date=m.get("date", ""), age_days=age, size=os.path.getsize(p), active=f not in seen))
            seen.add(f)
    return sorted(rows, key=lambda r: (r["name"], not r["active"]))

def log_rows(limit=15):
    ensure(); return q("SELECT * FROM ssg_content_log ORDER BY id DESC LIMIT ?", (limit,))

def _clear_caches():
    from .. import scanner
    scanner._BENCH.clear(); linux_scans._META.clear()

def _valid_head(data):
    head = data[:200_000].decode("utf-8", "replace")
    return "data-stream-collection" in head

def _install(name, data):
    """Atomically place one datastream; the datastream it replaces is kept under previous/. Returns (name, old_version, new_meta)."""
    os.makedirs(SSG_DIR, exist_ok=True); dst = os.path.join(SSG_DIR, name); old = None
    tmp = dst + ".tmp"
    with open(tmp, "wb") as f: f.write(data)
    new = linux_scans.ssg_meta(tmp)
    if os.path.exists(dst):
        old = linux_scans.ssg_meta(dst).get("version", "?"); pv = os.path.join(SSG_DIR, "previous"); os.makedirs(pv, exist_ok=True)
        shutil.copyfile(dst, os.path.join(pv, f"{name[:-7]}-{old}-ds.xml"))
        keep = sorted((x for x in os.listdir(pv) if x.startswith(name[:-7] + "-")), key=lambda x: os.path.getmtime(os.path.join(pv, x)), reverse=True)
        for x in keep[2:]: os.remove(os.path.join(pv, x))
    os.replace(tmp, dst); return name, old, new

def import_bundle(data, filename="upload", who="system", expect_sha256="", source="upload"):
    """Import a scap-security-guide-*.zip or one ssg-*-ds.xml. Raises ValueError (nothing changed) on a bad bundle / checksum / contents.
    Returns {'files': [...], 'version': str, 'sha256': str}."""
    sha = hashlib.sha256(data).hexdigest()
    if expect_sha256 and expect_sha256.strip().lower() != sha: raise ValueError(f"SHA-256 mismatch: the file is {sha}, expected {expect_sha256.strip().lower()} - nothing imported")
    members = []   # (name, bytes)
    if data[:2] == b"PK":
        try: z = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile: raise ValueError("not a valid zip file")
        total = 0
        for zi in z.infolist():
            nm = os.path.basename(zi.filename)   # never trust paths in the archive
            if not zi.filename.endswith("-ds.xml") or not DS_RX.match(nm) or "previous" in zi.filename: continue
            total += zi.file_size
            if zi.file_size > MAX_MEMBER or total > MAX_TOTAL: raise ValueError("bundle is larger than the allowed size")
            members.append((nm, z.read(zi)))
    else:
        nm = os.path.basename(filename or "")
        if not DS_RX.match(nm): raise ValueError("upload a scap-security-guide-*.zip or a single ssg-<product>-ds.xml file")
        if len(data) > MAX_MEMBER: raise ValueError("datastream is larger than the allowed size")
        members.append((nm, data))
    if not members: raise ValueError("no ssg-*-ds.xml datastreams found in the bundle")
    for nm, b in members:
        if not _valid_head(b): raise ValueError(f"{nm} is not a SCAP datastream collection - nothing imported")
    done, versions = [], set()
    for nm, b in members:
        n, old, new = _install(nm, b); done.append(n); versions.add(new.get("version", "?"))
        _log("import", source, who, sha, n, new.get("version", ""), f"{new.get('date', '')}; replaced {old}" if old else f"{new.get('date', '')}; new")
    _clear_caches()
    return dict(files=sorted(done), version=", ".join(sorted(versions)), sha256=sha)

def scan_drop_dir(who="system"):
    """Import every bundle in DATA_DIR/ssg-import (an operator copies the release there; no network involved), then move it to imported/ or rejected/."""
    out = []
    if not os.path.isdir(DROP_DIR): return out
    for f in sorted(os.listdir(DROP_DIR)):
        p = os.path.join(DROP_DIR, f)
        if not os.path.isfile(p) or not (re.match(r"^scap-security-guide-[\w.-]+\.zip$", f) or DS_RX.match(f)): continue
        try:
            r = import_bundle(open(p, "rb").read(), f, who, source="drop folder"); dest, res = "imported", f"imported {len(r['files'])} datastream(s), SSG {r['version']}"
        except Exception as e:
            dest, res = "rejected", f"rejected: {e}"; _log("reject", "drop folder", who, detail=f"{f}: {e}")
        os.makedirs(os.path.join(DROP_DIR, dest), exist_ok=True); shutil.move(p, os.path.join(DROP_DIR, dest, f)); out.append((f, res))
    return out

def online_refresh(who="system", progress=None):
    """Optional: the existing GitHub release fetch (content.update_ssg). Only runs when an administrator enabled it."""
    from .. import content
    if not online_enabled(): return {"skipped": "online refresh is off"}
    r = content.update_ssg(progress=progress); _clear_caches()
    _log("online", "GitHub release", who, files=str(r.get("files", "")), version=str(r.get("version", "")), detail=r.get("note", "downloaded")); return r

def _due(key, seconds):
    last = (q("SELECT v FROM settings WHERE k=?", (key,), one=True) or {}).get("v")
    try: return (dt.datetime.now() - dt.datetime.fromisoformat(last)).total_seconds() >= seconds
    except (TypeError, ValueError): return True

def tick():
    """Called by the Phase 4 scheduler (every few seconds); self-throttled: drop folder once a day, online refresh every refresh_days when enabled."""
    if _due("ssg_last_drop_check", 86400):
        set_setting("ssg_last_drop_check", dt.datetime.now().isoformat(timespec="seconds"))
        try: scan_drop_dir()
        except Exception: log.exception("SSG drop folder check")
    if online_enabled() and _due("ssg_last_online", refresh_days() * 86400):
        set_setting("ssg_last_online", dt.datetime.now().isoformat(timespec="seconds"))
        try: online_refresh()
        except Exception as e: _log("online", "GitHub release", "system", detail=f"failed: {type(e).__name__}: {str(e)[:200]}"); log.exception("SSG online refresh")
