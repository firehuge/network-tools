"""Linux OpenSCAP scan results per (asset, profile) - LS-06.

asset_scan keeps one row per asset (the latest scan, used by the asset card and the HTML report link). That row alone made a CIS scan overwrite the STIG result.
This module keeps the latest result of EVERY profile scanned on an asset, a per-profile history, and the set of failing rules per profile, so
the combined failing-rule view (STIG + CIS L1 + CIS L2 ...) and the findings auto-close stay correct when profiles are scanned in different jobs.
The evidence tables (linux_evid_*) and the sign-off route are untouched."""
from __future__ import annotations
import json, os, re, hashlib, shutil
from ..db import q, ex, now, conn, DATA_DIR

SCHEMA = """
CREATE TABLE IF NOT EXISTS linux_scan_profiles(asset_id INTEGER, profile_id TEXT, profile_title TEXT, datastream TEXT, last_scan TEXT, last_job INTEGER,
  passed INTEGER, failed INTEGER, notchecked INTEGER, score INTEGER, fail_rules TEXT, summary TEXT, ssg_version TEXT, ssg_date TEXT, bench_score REAL, PRIMARY KEY(asset_id, profile_id));
CREATE TABLE IF NOT EXISTS linux_scan_history(id INTEGER PRIMARY KEY, asset_id INTEGER, profile_id TEXT, profile_title TEXT, ts TEXT, job_id INTEGER,
  passed INTEGER, failed INTEGER, notchecked INTEGER, score INTEGER, bench_score REAL);
CREATE TABLE IF NOT EXISTS linux_scan_artifacts(id INTEGER PRIMARY KEY, asset_id INTEGER, job_id INTEGER, profile_id TEXT, kind TEXT, fname TEXT, path TEXT, sha256 TEXT, size INTEGER, ts TEXT, ssg_version TEXT, ssg_date TEXT);
CREATE INDEX IF NOT EXISTS ix_linux_scan_art ON linux_scan_artifacts(asset_id, profile_id, job_id);
CREATE INDEX IF NOT EXISTS ix_linux_scan_hist ON linux_scan_history(asset_id, profile_id, id);
"""
_ready = False
def ensure():
    global _ready
    if _ready: return
    with conn() as c:
        c.executescript(SCHEMA)
        for tbl, cols in (("linux_scan_profiles", ("ssg_version", "ssg_date", "bench_score")), ("linux_scan_history", ("bench_score",))):   # tables created by an earlier revision
            have = {r[1] for r in c.execute(f"PRAGMA table_info({tbl})")}
            for col in cols:
                if col not in have: c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} " + ("REAL" if col == "bench_score" else "TEXT"))
    _ready = True

# Findings that describe the scan itself (not a rule): closed by job, as before. Every other oscap finding is a rule.
JOB_SCOPED_REFS = ("scap-not-applicable", "oscap-sce-missing")
HISTORY_KEEP = 200   # per asset+profile

def wanted_profiles(opts):
    """job.opts['profiles'] (list or comma/space separated string) or the single 'profile'; [None] = MMIT's default pick."""
    raw = (opts or {}).get("profiles") or (opts or {}).get("profile") or ""
    if isinstance(raw, str): raw = re.split(r"[,\s]+", raw)
    return [w for w in (str(x).strip() for x in raw) if w] or [None]

def record(asset_id, job_id, pid, title, ds, passed, failed, notchecked, score, fail_rules, summary="", ssg=None, bench=None):
    ensure(); ts = now(); ssg = ssg or {}
    ex("INSERT OR REPLACE INTO linux_scan_profiles(asset_id,profile_id,profile_title,datastream,last_scan,last_job,passed,failed,notchecked,score,fail_rules,summary,ssg_version,ssg_date,bench_score) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
       (asset_id, pid, title, ds, ts, job_id, passed, failed, notchecked, score, json.dumps(sorted(set(fail_rules))), summary, ssg.get("version", ""), ssg.get("date", ""), bench))
    ex("INSERT INTO linux_scan_history(asset_id,profile_id,profile_title,ts,job_id,passed,failed,notchecked,score,bench_score) VALUES(?,?,?,?,?,?,?,?,?,?)",
       (asset_id, pid, title, ts, job_id, passed, failed, notchecked, score, bench))
    ex("DELETE FROM linux_scan_history WHERE asset_id=? AND profile_id=? AND id NOT IN (SELECT id FROM linux_scan_history WHERE asset_id=? AND profile_id=? ORDER BY id DESC LIMIT ?)",
       (asset_id, pid, asset_id, pid, HISTORY_KEEP))

def profile_rows(asset_id=None):
    ensure()
    rows = (
        q("SELECT p.*, a.name AS asset FROM linux_scan_profiles p JOIN assets a ON a.id=p.asset_id WHERE p.asset_id=? ORDER BY a.name COLLATE NOCASE, p.profile_title COLLATE NOCASE", (asset_id,))
        if asset_id else
        q("SELECT p.*, a.name AS asset FROM linux_scan_profiles p JOIN assets a ON a.id=p.asset_id ORDER BY a.name COLLATE NOCASE, p.profile_title COLLATE NOCASE")
    )
    for r in rows: r["fail_list"] = json.loads(r["fail_rules"] or "[]")
    return rows

def history(asset_id, limit=30):
    ensure()
    return q("SELECT * FROM linux_scan_history WHERE asset_id=? ORDER BY id DESC LIMIT ?", (asset_id, limit))

def failing_union(asset_id):
    """{rule_short: [profile titles that currently fail it]} from the latest result of each profile."""
    out = {}
    for r in profile_rows(asset_id):
        for k in r["fail_list"]: out.setdefault(k, []).append(r["profile_title"])
    return out

def combined(asset_id):
    """Rows for the combined failing-rules view, alphabetical by title: the open oscap finding (if any) joined to the profiles that fail the rule."""
    union = failing_union(asset_id); fnd = {f["ref"]: f for f in q("SELECT id,ref,title,severity,status FROM findings WHERE asset_id=? AND source='oscap'", (asset_id,))}
    rows = [dict(rule=k, profiles=sorted(p), title=(fnd.get(k) or {}).get("title") or k, severity=(fnd.get(k) or {}).get("severity") or "", finding_id=(fnd.get(k) or {}).get("id"),
                 status=(fnd.get(k) or {}).get("status") or "") for k, p in union.items()]
    return sorted(rows, key=lambda r: (r["title"].lower(), r["rule"]))

def close_stale(asset_id, job_id):
    """Replacement for the per-job auto-close of oscap findings. A rule finding stays open while ANY profile's latest result fails it; scan-level findings
    (not-applicable / missing engine) are still closed when the current job did not raise them. Same fields as scanner.auto_close. Returns the number closed."""
    ensure(); union = failing_union(asset_id); n = 0
    for f in q("SELECT id,ref,last_job FROM findings WHERE asset_id=? AND source='oscap' AND status IN ('Open','Pending Verification') AND fkey IS NOT NULL", (asset_id,)):
        stale = (f["last_job"] != job_id) if f["ref"] in JOB_SCOPED_REFS else (f["ref"] not in union)
        if stale:
            ex("UPDATE findings SET status='Fixed', fixed_ts=?, status_note=? WHERE id=?", (now(), f"auto-closed / verified: not found by re-scan job #{job_id}", f["id"])); n += 1
    return n

# ---- LS-07: keep the OpenSCAP XCCDF results + HTML report of every profile scan (SHA-256, SSG content version) ----
ART_DIR = os.path.join(DATA_DIR, "scan-artifacts")
ART_KEEP = 10   # scans kept per asset + profile (older files and rows are pruned)
_META = {}

def ssg_meta(ds):
    """{'version': '0.1.83', 'date': '2026-12-13'} of a SCAP Security Guide datastream: the ComplianceAsCode benchmark version and the datastream generation date.
    Reads only the head/benchmark header of the file; {} when unreadable."""
    try: st = os.stat(ds)
    except OSError: return {}
    key = (ds, st.st_mtime, st.st_size)
    if key in _META: return _META[key]
    out = {}
    try:
        with open(ds, "rb") as f:
            buf = b""
            for _ in range(4):   # the benchmark header sits within the first few MB; stop as soon as both fields are known
                chunk = f.read(2_000_000)
                if not chunk: break
                buf += chunk; txt = buf.decode("utf-8", "replace")
                m = re.search(r'<(?:[\w.-]+:)?data-stream\b[^>]*\btimestamp="(\d{4}-\d{2}-\d{2})', txt)
                if m: out["date"] = m.group(1)
                m = re.search(r'<(?:[\w.-]+:)?version\s+update="[^"]*ComplianceAsCode[^"]*"[^>]*>\s*([^<\s]+)\s*<', txt)
                if m: out["version"] = m.group(1)
                if "version" in out and "date" in out: break
            if "date" not in out:
                m = re.search(r'<(?:[\w.-]+:)?status\s+date="(\d{4}-\d{2}-\d{2})"', buf.decode("utf-8", "replace"))
                if m: out["date"] = m.group(1)
    except OSError: return {}
    _META[key] = out; return out

def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()

def store_artifacts(asset_id, job_id, pid, ds_path, files):
    """files: {'xccdf': results.xml path, 'html': report.html path}. Copies each into DATA_DIR/scan-artifacts/<asset>/<job>/ with its SHA-256 and the SSG version/date.
    Returns [artifact ids]. Existing rows for the same job+profile+kind are replaced."""
    ensure(); meta = ssg_meta(ds_path); short = pid.split("_profile_")[-1]; d = os.path.join(ART_DIR, str(int(asset_id)), str(int(job_id))); ids = []
    for kind, src in files.items():
        if not src or not os.path.exists(src): continue
        os.makedirs(d, exist_ok=True); fname = f"{short}-{'results.xml' if kind == 'xccdf' else 'report.html'}"; dst = os.path.join(d, fname); shutil.copyfile(src, dst)
        ex("DELETE FROM linux_scan_artifacts WHERE asset_id=? AND job_id=? AND profile_id=? AND kind=?", (asset_id, job_id, pid, kind))
        ids.append(ex("INSERT INTO linux_scan_artifacts(asset_id,job_id,profile_id,kind,fname,path,sha256,size,ts,ssg_version,ssg_date) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (asset_id, job_id, pid, kind, fname, dst, _sha256_file(dst), os.path.getsize(dst), now(), meta.get("version", ""), meta.get("date", ""))))
    prune_artifacts(asset_id, pid); return ids

def prune_artifacts(asset_id, pid, keep=ART_KEEP):
    jobs = [r["job_id"] for r in q("SELECT DISTINCT job_id FROM linux_scan_artifacts WHERE asset_id=? AND profile_id=? ORDER BY job_id DESC", (asset_id, pid))]
    for jid in jobs[keep:]:
        for r in q("SELECT id,path FROM linux_scan_artifacts WHERE asset_id=? AND profile_id=? AND job_id=?", (asset_id, pid, jid)):
            try: os.remove(r["path"])
            except OSError: pass
            ex("DELETE FROM linux_scan_artifacts WHERE id=?", (r["id"],))

def artifacts(asset_id=None, limit=60):
    ensure()
    return (
        q("SELECT x.*, a.name AS asset, p.profile_title FROM linux_scan_artifacts x JOIN assets a ON a.id=x.asset_id LEFT JOIN linux_scan_profiles p ON p.asset_id=x.asset_id AND p.profile_id=x.profile_id WHERE x.asset_id=? ORDER BY x.id DESC LIMIT ?", (asset_id, limit))
        if asset_id else
        q("SELECT x.*, a.name AS asset, p.profile_title FROM linux_scan_artifacts x JOIN assets a ON a.id=x.asset_id LEFT JOIN linux_scan_profiles p ON p.asset_id=x.asset_id AND p.profile_id=x.profile_id ORDER BY x.id DESC LIMIT ?", (limit,))
    )

def artifact(aid):
    ensure(); r = q("SELECT * FROM linux_scan_artifacts WHERE id=?", (aid,), one=True)
    if not r: return None
    root = os.path.realpath(ART_DIR); p = os.path.realpath(r["path"])
    return r if p.startswith(root + os.sep) and os.path.exists(p) else None

def finding_artifacts(asset_id):
    """The most recent results/report pair per profile for the asset (shown on rule findings)."""
    ensure(); seen, out = set(), []
    for r in q("SELECT x.*, p.profile_title FROM linux_scan_artifacts x LEFT JOIN linux_scan_profiles p ON p.asset_id=x.asset_id AND p.profile_id=x.profile_id WHERE x.asset_id=? ORDER BY x.id DESC", (asset_id,)):
        if (r["profile_id"], r["kind"]) in seen: continue
        seen.add((r["profile_id"], r["kind"])); out.append(r)
    return sorted(out, key=lambda r: ((r["profile_title"] or r["profile_id"]).lower(), r["kind"]))
