"""Log retention profile for OMB M-26-14 (May 22, 2026; rescinded M-21-31): logs searchable for 6 months and retrievable for
1 year. Older-than-searchable log rows are moved, one whole day at a time, into gzip JSON-lines archives
(DATA_DIR/log-archive/YYYY/logs-YYYY-MM-DD[-n].jsonl.gz) with a SHA-256 manifest, then removed from the search table.
Archives are deleted after the archive period. A storage estimate warns before the disk fills.
Settings: syslog_retention_days (searchable, default 183) and log_archive_days (retrievable, default 365; 0 = no archive)."""
from __future__ import annotations
import json
import os, re, gzip, json, time, shutil, hashlib, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from ..db import q, ex, now, conn, DATA_DIR
from ..main import user, require, render, audit
from ..main_p2 import go, setting
from . import tenancy as ten

router = APIRouter()
M2614_SEARCH, M2614_ARCHIVE = 183, 365
NAME = re.compile(r"^logs-(\d{4}-\d{2}-\d{2})(?:-\d+)?\.jsonl\.gz$")
VIEW = ("ISSO", "Auditor", "Network", "Server")

def adir():
    d = setting("log_archive_dir", "") or os.path.join(DATA_DIR, "log-archive"); os.makedirs(d, exist_ok=True); return d

def days():
    s = int(setting("syslog_retention_days", str(M2614_SEARCH)) or M2614_SEARCH)
    a = int(setting("log_archive_days", str(M2614_ARCHIVE)) or 0)
    return max(1, s), max(0, a)

def compliant():
    s, a = days(); return s >= M2614_SEARCH and (a >= M2614_ARCHIVE)

def _manifest(rec):
    with open(os.path.join(adir(), "manifest.jsonl"), "a") as f: f.write(json.dumps(rec) + "\n")

def manifest():
    p = os.path.join(adir(), "manifest.jsonl")
    if not os.path.isfile(p): return []
    out = []
    for line in open(p):
        try: out.append(json.loads(line))
        except Exception: pass
    return out

def archive_day(day):
    """Move one day's rows (rx on that date) into an archive file. Returns rows moved. Rows are deleted only after the file is written and verified."""
    nxt = (dt.date.fromisoformat(day) + dt.timedelta(days=1)).isoformat()
    rows = ten.q_raw("""SELECT l.*, a.org_id FROM logs l LEFT JOIN assets a ON a.id=l.asset_id WHERE l.rx >= ? AND l.rx < ? ORDER BY l.id""", (day, nxt))
    if not rows: return 0
    y = os.path.join(adir(), day[:4]); os.makedirs(y, exist_ok=True)
    base = os.path.join(y, f"logs-{day}.jsonl.gz"); path, n = base, 1
    while os.path.exists(path): path = os.path.join(y, f"logs-{day}-{n}.jsonl.gz"); n += 1
    tmp = path + ".tmp"
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        for r in rows: f.write(json.dumps(r, default=str) + "\n")
    with gzip.open(tmp, "rt", encoding="utf-8") as f: cnt = sum(1 for _ in f)
    if cnt != len(rows): os.remove(tmp); raise IOError("archive verify failed")
    os.replace(tmp, path); os.chmod(path, 0o640)
    h = hashlib.sha256(open(path, "rb").read()).hexdigest()
    ids = [r["id"] for r in rows]
    with conn() as c:
        for i in range(0, len(ids), 500): c.execute("DELETE FROM logs WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps([int(x) for x in ids[i:i + 500]]),))
    _manifest({"ts": now(), "action": "archived", "file": os.path.relpath(path, adir()), "day": day, "rows": len(rows), "sha256": h, "bytes": os.path.getsize(path)})
    return len(rows)

def prune_archives(today=None):
    _, a = days(); today = today or dt.date.today()
    if a <= 0: return 0
    cut = (today - dt.timedelta(days=a)).isoformat(); n = 0
    for root, _, files in os.walk(adir()):
        for fn in files:
            m = NAME.match(fn)
            if m and m.group(1) < cut:
                p = os.path.join(root, fn); os.remove(p); n += 1
                _manifest({"ts": now(), "action": "deleted (past archive period)", "file": os.path.relpath(p, adir()), "day": m.group(1)})
    return n

def run(max_days=7, today=None):
    """Archive (or delete, when archiving is off) rows older than the searchable period; prune old archives."""
    s, a = days(); today = today or dt.date.today()
    cut = (today - dt.timedelta(days=s)).isoformat()   # whole days before this date leave search
    moved = deleted = 0
    if a > s:
        for r in ten.q_raw("SELECT DISTINCT substr(rx,1,10) d FROM logs WHERE rx < ? ORDER BY d LIMIT ?", (cut, max_days)):
            moved += archive_day(r["d"])
    else:
        with conn() as c: deleted = c.execute("DELETE FROM logs WHERE rx < ?", (cut,)).rowcount
    return {"archived": moved, "deleted": deleted, "pruned": prune_archives(today)}

_last = {"t": 0.0}
def tick():
    if time.time() - _last["t"] < 3600: return
    _last["t"] = time.time(); run()

def storage():
    """Projected storage for the current settings vs free disk. Rough: average bytes per row and rows per day over the last 7 days."""
    s, a = days()
    week = (dt.datetime.now() - dt.timedelta(days=7)).replace(microsecond=0).isoformat(sep=" ")
    r = ten.q_raw("SELECT COUNT(*) n, COALESCE(SUM(LENGTH(msg)+LENGTH(COALESCE(host,''))+LENGTH(COALESCE(app,''))),0) b FROM logs WHERE rx >= ?", (week,))[0]
    per_day = r["n"] / 7.0; row_bytes = (r["b"] / r["n"] + 120) if r["n"] else 300
    search_b = per_day * s * row_bytes * 1.6          # table + indexes
    arch_b = per_day * max(0, a - s) * row_bytes * 0.15 # gzip JSON lines
    used_arch = sum(os.path.getsize(os.path.join(rt, f)) for rt, _, fs in os.walk(adir()) for f in fs if f.endswith(".gz"))
    du = shutil.disk_usage(DATA_DIR)
    need = search_b + arch_b
    level = "ok" if need < du.free * 0.5 else "warn" if need < du.free * 0.9 else "danger"
    return {"per_day": round(per_day), "search_bytes": int(search_b), "archive_bytes": int(arch_b), "archive_used": used_arch, "free": du.free, "total": du.total, "level": level}

def human(b):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024: return f"{b:.0f} {u}" if u == "B" else f"{b:.1f} {u}"
        b /= 1024
    return f"{b:.1f} PB"

def _files():
    out = []
    for rt, _, fs in os.walk(adir()):
        for f in fs:
            m = NAME.match(f)
            if m: out.append({"name": f, "day": m.group(1), "bytes": os.path.getsize(os.path.join(rt, f))})
    man = {os.path.basename(x["file"]): x for x in manifest() if x.get("action") == "archived"}
    for f in out: f.update(rows=(man.get(f["name"]) or {}).get("rows"), sha256=(man.get(f["name"]) or {}).get("sha256"))
    return sorted(out, key=lambda x: x["name"], reverse=True)

def _path(name):
    m = NAME.match(name or "")
    if not m: raise HTTPException(404)
    p = os.path.join(adir(), m.group(1)[:4], name)
    if not os.path.isfile(p): raise HTTPException(404)
    return p

def _gov():
    try:
        from . import profiles; return profiles.governed("syslog_retention_days")
    except Exception: return None

@router.get("/logs/retention", response_class=HTMLResponse)
def page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    s, a = days(); st = storage()
    oldest = (ten.q_raw("SELECT MIN(rx) m FROM logs")[0] or {}).get("m")
    return render(request, "log_retention.html", u, s=s, a=a, st=st, human=human, files=_files()[:400], oldest=oldest, ok=compliant(), msg=msg,
                  fwd=setting("syslog_fwd_hec") == "1" or bool(setting("syslog_fwd_host")), M_S=M2614_SEARCH, M_A=M2614_ARCHIVE, gov=_gov())


def _check_fti_floor(s: int, a: int):
    try:
        from . import crosswalks as _cw
        if _cw.any_fti_org() and max(s, a) < _cw.FTI_RETENTION_DAYS:
            raise HTTPException(
                400,
                f"IRS Pub 1075 FTI mode requires at least {_cw.FTI_RETENTION_DAYS} days (7 years) of audit log retention.",
            )
    except HTTPException:
        raise
    except Exception:
        pass

@router.post("/logs/retention")
def save(u=Depends(user), searchable_days: str = Form(...), archive_days: str = Form(...)):
    require(u)   # global administrator
    try: s, a = int(searchable_days), int(archive_days)
    except ValueError: raise HTTPException(400, "Days must be whole numbers")
    if s < 1 or s > 3650 or a < 0 or a > 3650: raise HTTPException(400, "Days must be 1-3650 (archive 0 = off)")
    if a and a <= s: raise HTTPException(400, "Archive period must be longer than the searchable period (or 0 for no archive)")
    _check_fti_floor(s, a)
    for k, v in (("syslog_retention_days", s), ("log_archive_days", a)): ex("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, str(v)))
    try:
        from . import profiles; profiles.note_change("syslog_retention_days")
    except Exception: pass
    audit(u, f"log retention: searchable {s} days, archive {a} days" + ("" if s >= M2614_SEARCH and a >= M2614_ARCHIVE else " (below M-26-14)"))
    return go("/logs/retention", "Saved." + ("" if s >= M2614_SEARCH and a >= M2614_ARCHIVE else " Note: this is shorter than M-26-14 (6 months searchable, 1 year retrievable)."))

@router.post("/logs/retention/m2614")
def use_m2614(u=Depends(user)):
    require(u)
    _check_fti_floor(M2614_SEARCH, M2614_ARCHIVE)
    for k, v in (("syslog_retention_days", M2614_SEARCH), ("log_archive_days", M2614_ARCHIVE)): ex("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, str(v)))
    audit(u, "log retention: set to M-26-14 defaults (183 days searchable, 365 days archive)")
    return go("/logs/retention", "Set to M-26-14: 6 months searchable, 1 year retrievable.")

@router.post("/logs/retention/run")
def run_now(u=Depends(user)):
    require(u)
    r = run(max_days=60); audit(u, f"log retention run: {r}")
    return go("/logs/retention", f"Done. Archived {r['archived']} rows, deleted {r['deleted']} rows, removed {r['pruned']} expired archive files.")

@router.get("/logs/archive/{name}")
def download(name: str, u=Depends(user)):
    require(u)   # whole-day files hold every customer's logs: global administrator only
    p = _path(name); audit(u, f"downloaded log archive {name}")
    return FileResponse(p, filename=name, media_type="application/gzip")

@router.get("/logs/archive/{name}/search")
def search(name: str, q: str = "", limit: int = 500, u=Depends(user)):
    """Find lines in one archived day. Tenant users only get rows for their own customers' devices."""
    require(u, *VIEW)
    p = _path(name); ql = (q or "").lower(); out = []
    allowed = None if u.get("is_platform_admin") else ((ten.scope_for_user(u["username"]) or {}).get("allowed") or set())
    with gzip.open(p, "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if allowed is not None and r.get("org_id") not in allowed: continue
            if ql and ql not in (f"{r.get('host')} {r.get('app')} {r.get('msg')}").lower(): continue
            out.append({k: r.get(k) for k in ("ts", "rx", "host", "src_ip", "severity", "app", "msg")})
            if len(out) >= min(limit, 5000): break
    audit(u, f"searched log archive {name} for '{q[:60]}' ({len(out)} rows)")
    return JSONResponse(out)
