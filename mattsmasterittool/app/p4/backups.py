"""Backup job monitoring: Veeam B&R (REST v1), Commvault (Command Center REST), Rubrik CDM (REST v1) and a generic connector
(pull a JSON URL, or push to /api/backups/report). Normalises jobs → status/last run/last success, flags failures and RPO misses,
raises an alert + one ticket per failure episode, and auto-closes the episode on the next success."""
import os, json, base64, secrets, datetime as dt, httpx
from fastapi import APIRouter, Request, Form, HTTPException, Depends, Header
from fastapi.responses import HTMLResponse
from ..db import q, ex, now
from .. import alerts, scanner
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset, _new_ticket
from . import tenancy as ten

SCHEMA = """
CREATE TABLE IF NOT EXISTS backup_sources(id INTEGER PRIMARY KEY, name TEXT, vendor TEXT, url TEXT, cred_id INTEGER, verify_tls INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1,
  poll_min INTEGER DEFAULT 30, last_poll TEXT, last_error TEXT, created TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS backup_jobs(id INTEGER PRIMARY KEY, source_id INTEGER, ext_id TEXT, name TEXT, target TEXT, asset_id INTEGER, status TEXT, last_run TEXT,
  last_success TEXT, detail TEXT, rpo_hours INTEGER DEFAULT 26, failing_since TEXT, ticket_id INTEGER, updated TEXT, org_id INTEGER, UNIQUE(source_id, ext_id));
CREATE TABLE IF NOT EXISTS backup_runs(id INTEGER PRIMARY KEY, job_id INTEGER, ts TEXT, status TEXT, detail TEXT, UNIQUE(job_id, ts));
"""
router = APIRouter()
VENDORS = {"veeam": "Veeam Backup & Replication (REST v1)", "commvault": "Commvault Command Center", "rubrik": "Rubrik CDM", "generic": "Generic JSON (pull URL or push API)"}
ROLES = ("Server", "Network", "ISSO")
JINJA = {"BACKUP_VENDORS": VENDORS}

def _migrate_cols():
    for tbl, col, decl in (("backup_sources", "org_id", "INTEGER"), ("backup_jobs", "org_id", "INTEGER")):
        try: ten._ensure_col(tbl, col, decl)
        except Exception: pass

def _orgs_for(u):
    if u.get("is_platform_admin"):
        return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict): return []
    allowed = sc.get("allowed") or set()
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in allowed]

def _ts(v):
    if v in (None, "", 0): return None
    if isinstance(v, (int, float)) or str(v).isdigit():
        v = float(v); v = v / 1000 if v > 1e11 else v
        return dt.datetime.fromtimestamp(v).replace(microsecond=0).isoformat(sep=" ")
    try:
        d = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        if d.tzinfo: d = d.astimezone().replace(tzinfo=None)
        return d.replace(microsecond=0).isoformat(sep=" ")
    except Exception: return str(v)[:19].replace("T", " ")

def _norm(s):
    s = (s or "").lower()
    if s in ("success", "succeeded", "completed", "ok", "successful"): return "Success"
    if "warn" in s or "error" in s and "completed" in s: return "Warning"
    if s in ("running", "working", "active", "queued", "pending", "inprogress", "in progress", "waiting"): return "Running"
    if not s or s in ("none", "unknown"): return "Unknown"
    return "Failed"

# ---- parsers: vendor payload → [{ext_id,name,target,status,ts,detail}] ----
def parse_veeam(d):
    return [{"ext_id": j.get("id"), "name": j.get("name"), "target": j.get("name"), "status": "Running" if (j.get("status") or "").lower() == "running" else _norm(j.get("lastResult")),
             "ts": _ts(j.get("lastRun")), "detail": j.get("lastResult") or j.get("status")} for j in d.get("data", [])]
def parse_commvault(d):
    out = {}
    for j in d.get("jobs", []):
        s = j.get("jobSummary", j); key = f"{s.get('destClientName') or (s.get('subclient') or {}).get('clientName')}/{(s.get('subclient') or {}).get('subclientName', 'default')}"
        ts = _ts(s.get("jobEndTime") or s.get("jobStartTime"))
        if key not in out or (ts or "") > (out[key]["ts"] or ""):
            out[key] = {"ext_id": key, "name": key, "target": s.get("destClientName") or key.split("/")[0], "status": _norm(s.get("status")), "ts": ts, "detail": f"job {s.get('jobId')}: {s.get('status')}"}
    return list(out.values())
def parse_rubrik(d):
    out = []
    for e in d.get("data", []):
        ev = e.get("latestEvent", e); st = ev.get("eventStatus") or ev.get("status")
        out.append({"ext_id": ev.get("objectId") or ev.get("objectName"), "name": ev.get("objectName"), "target": ev.get("objectName"), "status": _norm(st), "ts": _ts(ev.get("time")),
                    "detail": (json.loads(ev["eventInfo"]).get("message") if isinstance(ev.get("eventInfo"), str) and ev["eventInfo"].startswith("{") else st)})
    return out
def parse_generic(d):
    rows = d if isinstance(d, list) else d.get("jobs", [])
    return [{"ext_id": str(j.get("id") or j.get("name")), "name": j.get("name"), "target": j.get("target") or j.get("host") or j.get("name"), "status": _norm(j.get("status")),
             "ts": _ts(j.get("last_run") or j.get("time")), "detail": j.get("message") or j.get("status")} for j in rows]
PARSERS = {"veeam": parse_veeam, "commvault": parse_commvault, "rubrik": parse_rubrik, "generic": parse_generic}

def fetch(src):
    fx = os.environ.get("ITOPS_BACKUP_FIXTURE_DIR")  # lab/test hook: {dir}/{vendor}.json instead of calling the appliance
    if fx and os.path.exists(os.path.join(fx, f"{src['vendor']}.json")): return json.load(open(os.path.join(fx, f"{src['vendor']}.json")))
    cr = scanner.cred_get(src["cred_id"]) if src["cred_id"] else {}; vt = bool(src["verify_tls"]); base = (src["url"] or "").rstrip("/")
    with httpx.Client(verify=vt, timeout=60) as h:
        if src["vendor"] == "veeam":
            hd = {"x-api-version": "1.1-rev1"}
            t = h.post(f"{base}/api/oauth2/token", data={"grant_type": "password", "username": cr.get("username"), "password": cr.get("secret")}, headers=hd).json()["access_token"]
            r = h.get(f"{base}/api/v1/jobs/states", params={"limit": 1000}, headers={**hd, "Authorization": f"Bearer {t}"})
        elif src["vendor"] == "commvault":
            t = h.post(f"{base}/webconsole/api/Login", json={"username": cr.get("username"), "password": base64.b64encode((cr.get("secret") or "").encode()).decode()},
                       headers={"Accept": "application/json"}).json()["token"]
            r = h.get(f"{base}/webconsole/api/Job", params={"completedJobLookupTime": 172800}, headers={"Authtoken": t, "Accept": "application/json"})
        elif src["vendor"] == "rubrik":
            r = h.get(f"{base}/api/v1/event/latest", params={"event_type": "Backup", "limit": 500}, headers={"Authorization": f"Bearer {cr.get('secret')}"})
        else:
            r = h.get(base, headers={"Authorization": f"Bearer {cr.get('secret')}"} if cr else {})
        r.raise_for_status(); return r.json()

def ingest(src_id, jobs, org_id=None):
    n = 0
    src = q("SELECT org_id FROM backup_sources WHERE id=?", (src_id,), one=True) or {}
    oid = org_id if org_id is not None else src.get("org_id")
    for j in jobs:
        if not j.get("ext_id"): continue
        n += 1; st = j["status"]; ts = j.get("ts") or now()
        a = q("SELECT id, org_id FROM assets WHERE lower(name)=lower(?)", ((j.get("target") or "").split(".")[0],), one=True) or q("SELECT id, org_id FROM assets WHERE lower(name)=lower(?)", (j.get("target") or "",), one=True)
        # Only attach asset when it matches the source org (no cross-tenant link)
        aid = None
        if a and (oid is None or a.get("org_id") is None or int(a["org_id"]) == int(oid)):
            if oid is None or a.get("org_id") is None or int(a["org_id"]) == int(oid):
                aid = a["id"]
            if oid is not None and a.get("org_id") is not None and int(a["org_id"]) != int(oid):
                aid = None
        cur = q("SELECT * FROM backup_jobs WHERE source_id=? AND ext_id=?", (src_id, str(j["ext_id"])), one=True)
        if not cur:
            jid = ex("INSERT INTO backup_jobs(source_id,ext_id,name,target,asset_id,status,last_run,detail,updated,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                     (src_id, str(j["ext_id"]), j.get("name"), j.get("target"), aid, st, ts, j.get("detail"), now(), oid))
        else:
            jid = cur["id"]; ex("UPDATE backup_jobs SET name=?, target=?, asset_id=COALESCE(asset_id,?), status=?, last_run=?, detail=?, updated=?, org_id=COALESCE(org_id,?) WHERE id=?",
                                (j.get("name"), j.get("target"), aid, st, ts, j.get("detail"), now(), oid, jid))
        if st in ("Success", "Warning"): ex("UPDATE backup_jobs SET last_success=MAX(COALESCE(last_success,''),?) WHERE id=?", (ts, jid))
        try: ex("INSERT INTO backup_runs(job_id,ts,status,detail) VALUES(?,?,?,?)", (jid, ts, st, (j.get("detail") or "")[:500]))
        except Exception: pass
    return n

def evaluate():
    for j in q("SELECT b.*, s.name AS src FROM backup_jobs b JOIN backup_sources s ON s.id=b.source_id"):
        rpo_miss = j["rpo_hours"] and (j["last_success"] or "") < (dt.datetime.now() - dt.timedelta(hours=j["rpo_hours"])).isoformat(sep=" ")
        bad = j["status"] == "Failed" or (rpo_miss and j["status"] != "Running")
        if bad and not j["failing_since"]:
            why = "failed" if j["status"] == "Failed" else f"has no successful backup within RPO {j['rpo_hours']} h (last success {j['last_success'] or 'never'})"
            tid = None
            if setting("backup_tickets") != "0":
                tid = _new_ticket(f"Backup {why.split(' ')[0] if j['status']=='Failed' else 'RPO missed'}: {j['name']} ({j['src']})",
                                  f"Backup job '{j['name']}' on {j['src']} {why}.\nLast run: {j['last_run']} — {j['detail'] or ''}\nThis ticket auto-notes when the job succeeds again.",
                                  "P2", setting("backup_group") or "Server", "backup-monitor", j["asset_id"])
            ex("UPDATE backup_jobs SET failing_since=?, ticket_id=? WHERE id=?", (now(), tid, j["id"]))
            alerts.fire("backup-failed", "High", f"Backup job '{j['name']}' ({j['src']}) {why}" + (f" — ticket #{tid}" if tid else ""))
        elif not bad and j["failing_since"]:
            ex("UPDATE backup_jobs SET failing_since=NULL WHERE id=?", (j["id"],))
            if j["ticket_id"]:
                from ..main_p3 import _sysnote; _sysnote(j["ticket_id"], "backup-monitor", f"Backup job '{j['name']}' succeeded again at {j['last_success']} — recovered.")

def poll(src):
    try:
        n = ingest(src["id"], PARSERS[src["vendor"]](fetch(src))); ex("UPDATE backup_sources SET last_poll=?, last_error=NULL WHERE id=?", (now(), src["id"])); return n, None
    except Exception as e:
        ex("UPDATE backup_sources SET last_poll=?, last_error=? WHERE id=?", (now(), f"{type(e).__name__}: {e}"[:400], src["id"]))
        alerts.fire("backup-source", "Medium", f"Backup source '{src['name']}' poll failed: {type(e).__name__}"); return 0, str(e)

def tick():
    # Enumerate unscoped; poll inside the source org so asset/ticket writes stay in-tenant.
    for s in ten.q_raw("SELECT * FROM backup_sources WHERE enabled=1 AND (vendor!='generic' OR (vendor='generic' AND url!=''))"):
        if not s["last_poll"] or s["last_poll"] <= (dt.datetime.now() - dt.timedelta(minutes=s["poll_min"] or 30)).isoformat(sep=" "):
            with ten.as_org_scope(s.get("org_id")):
                poll(s)
    with ten.as_org_scope(None):
        evaluate()

@router.get("/backups", response_class=HTMLResponse)
def b_home(request: Request, msg: str = "", qsearch: str = "", org: int = 0, u=Depends(user)):
    _migrate_cols()
    require(u, *ROLES)
    jobs = q("SELECT b.*, s.name AS src, s.vendor, a.name AS asset FROM backup_jobs b JOIN backup_sources s ON s.id=b.source_id LEFT JOIN assets a ON a.id=b.asset_id ORDER BY (b.failing_since IS NULL), b.name")
    if qsearch:
        qs = qsearch.lower()
        jobs = [j for j in jobs if qs in (j.get("name") or "").lower() or qs in (j.get("target") or "").lower() or qs in (j.get("src") or "").lower()]
    if org and u.get("is_platform_admin"):
        jobs = [j for j in jobs if j.get("org_id") == org]
    sources = q("SELECT * FROM backup_sources ORDER BY name")
    if org and u.get("is_platform_admin"):
        sources = [s for s in sources if s.get("org_id") == org]
    stats = {k: sum(1 for j in jobs if j["status"] == k) for k in ("Success", "Warning", "Failed", "Running", "Unknown")}; stats["rpo"] = sum(1 for j in jobs if j["failing_since"])
    return render(request, "backups.html", u, jobs=jobs, sources=sources, creds=q("SELECT id,name FROM vault_creds ORDER BY name"),
                  stats=stats, token_set=bool(setting("backup_push_token")), msg=msg, orgs=_orgs_for(u),
                  qsearch=qsearch, filter_org=org or 0)

@router.post("/backups/sources")
def b_add(u=Depends(user), name: str = Form(...), vendor: str = Form(...), url: str = Form(""), cred_id: str = Form(""), verify_tls: str = Form(""), poll_min: int = Form(30), org_id: str = Form("")):
    require(u, *ROLES)
    if vendor not in VENDORS: raise HTTPException(400)
    oid = ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else (int(org_id) if str(org_id).isdigit() else None)
    if not u.get("is_platform_admin") and oid is None:
        raise HTTPException(400, "org_id is required")
    # vault cred must be in scope (rewrite) when provided
    cid = int(cred_id) if cred_id.isdigit() else None
    if cid and not q("SELECT id FROM vault_creds WHERE id=?", (cid,), one=True):
        raise HTTPException(404, "Credential not found")
    sid = ex("INSERT INTO backup_sources(name,vendor,url,cred_id,verify_tls,poll_min,created,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (name, vendor, url.strip(), cid, 1 if verify_tls else 0, max(5, poll_min), now(), oid))
    audit(u, f"Backups: added source '{name}' ({vendor}) org={oid}"); return go("/backups", f"Source added (#{sid})")

@router.post("/backups/sources/{sid}/poll")
def b_poll(sid: int, u=Depends(user)):
    require(u, *ROLES); s = ten.object_or_404(q("SELECT * FROM backup_sources WHERE id=?", (sid,), one=True))
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, s.get("org_id"), write=True)
    n, err = poll(s); evaluate(); return go("/backups", f"Poll failed: {err[:200]}" if err else f"Polled {s['name']}: {n} jobs")

@router.post("/backups/sources/{sid}/delete")
def b_del(sid: int, u=Depends(user)):
    require(u, "ISSO")
    s = ten.object_or_404(q("SELECT * FROM backup_sources WHERE id=?", (sid,), one=True))
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, s.get("org_id"), write=True)
    ex("DELETE FROM backup_runs WHERE job_id IN (SELECT id FROM backup_jobs WHERE source_id=?)", (sid,)); ex("DELETE FROM backup_jobs WHERE source_id=?", (sid,)); ex("DELETE FROM backup_sources WHERE id=?", (sid,))
    audit(u, f"Backups: deleted source #{sid}"); return go("/backups", "Source deleted")

@router.post("/backups/jobs/{jid}/rpo")
def b_rpo(jid: int, u=Depends(user), rpo_hours: int = Form(26)):
    require(u, *ROLES)
    j = ten.object_or_404(q("SELECT * FROM backup_jobs WHERE id=?", (jid,), one=True))
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, j.get("org_id"), write=True)
    ex("UPDATE backup_jobs SET rpo_hours=? WHERE id=?", (max(0, rpo_hours), jid)); return go(f"/backups/jobs/{jid}", "RPO saved")

@router.get("/backups/jobs/{jid}", response_class=HTMLResponse)
def b_job(request: Request, jid: int, msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    j = ten.object_or_404(q("SELECT b.*, s.name AS src, a.name AS asset FROM backup_jobs b JOIN backup_sources s ON s.id=b.source_id LEFT JOIN assets a ON a.id=b.asset_id WHERE b.id=?", (jid,), one=True))
    return render(request, "backup_job.html", u, j=j, runs=q("SELECT * FROM backup_runs WHERE job_id=? ORDER BY ts DESC LIMIT 100", (jid,)), msg=msg)

@router.get("/backups/jobs/{jid}/history")
def b_history(jid: int, u=Depends(user)):
    """JSON history for a job (tenant-scoped). No device restore."""
    require(u, *ROLES)
    j = ten.object_or_404(q("SELECT id, name, org_id FROM backup_jobs WHERE id=?", (jid,), one=True))
    runs = q("SELECT ts, status, detail FROM backup_runs WHERE job_id=? ORDER BY ts DESC LIMIT 200", (jid,))
    return {"job_id": j["id"], "name": j["name"], "runs": runs}

@router.get("/backups/jobs/{jid}/download")
def b_download(jid: int, u=Depends(user)):
    """Download last-known job status snapshot (metadata only — not a device config restore)."""
    require(u, *ROLES)
    j = ten.object_or_404(q("SELECT * FROM backup_jobs WHERE id=?", (jid,), one=True))
    from fastapi.responses import JSONResponse
    body = {k: j.get(k) for k in ("id", "name", "target", "status", "last_run", "last_success", "detail", "rpo_hours", "org_id")}
    return JSONResponse(body, headers={"Content-Disposition": f'attachment; filename="backup-job-{jid}.json"'})

@router.post("/backups/jobs/{jid}/restore")
def b_restore_authorize(jid: int, u=Depends(user)):
    """Authorize a restore request only — does NOT push config to any device or mutate backups.

    Returns a dry-run acknowledgement for change-control. Readonly roles are denied.
    """
    require(u, *ROLES)
    j = ten.object_or_404(q("SELECT * FROM backup_jobs WHERE id=?", (jid,), one=True))
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, j.get("org_id"), write=True)
    audit(u, f"Backups: restore AUTHORIZED (not executed) job #{jid} '{j.get('name')}'")
    return go(f"/backups/jobs/{jid}", "Restore authorized but not executed (no device write; use change control)")

@router.post("/backups/token", response_class=HTMLResponse)
def b_token(request: Request, u=Depends(user)):
    ten.require_platform(u)
    t = secrets.token_urlsafe(24); setset("backup_push_token", t); audit(u, "Backups: generated push API token")
    r = b_home(request, msg=f"Push token (shown once, not kept in the URL): {t}", u=u); r.headers["Cache-Control"] = "no-store"; return r

@router.post("/api/backups/report")
async def b_push(request: Request, x_backup_token: str = Header("")):
    """Push ingest for generic sources. Token is platform-global.

    Updates existing sources only when found; new sources are created with org_id NULL
    (invisible to tenants). Never invents tenant ownership from the push body.
    """
    tok = setting("backup_push_token")
    if not tok or not secrets.compare_digest(x_backup_token, tok): raise HTTPException(401, "bad X-Backup-Token")
    d = await request.json(); src = (d.get("source") if isinstance(d, dict) else None) or "push"
    s = ten.q_raw("SELECT id, org_id FROM backup_sources WHERE name=? AND vendor='generic'", (src,))
    if s:
        sid, oid = s[0]["id"], s[0].get("org_id")
    else:
        sid = ex("INSERT INTO backup_sources(name,vendor,url,created,org_id) VALUES(?,?,?,?,?)", (src, "generic", "", now(), None))
        oid = None
    with ten.as_org_scope(oid):
        n = ingest(sid, parse_generic(d), org_id=oid)
        ex("UPDATE backup_sources SET last_poll=? WHERE id=?", (now(), sid))
        evaluate()
    return {"ok": True, "jobs": n}


# ── Pillar 81: Enterprise Backup Job SLA & Run-Health Auditor ──────────────────
def audit_backup_job_health(org_id: int | None = None) -> dict:
    from datetime import datetime, timezone
    from app import db as _db
    now = datetime.now(timezone.utc)
    if org_id is not None:
        sources = _db.q("SELECT id, name, vendor, url, verify_tls, enabled, last_poll, last_error FROM backup_sources WHERE org_id=? OR org_id IS NULL", (org_id,))
        jobs = _db.q("SELECT id, source_id, name, target, status, last_run, last_success, rpo_hours, failing_since FROM backup_jobs WHERE org_id=? OR org_id IS NULL", (org_id,))
    else:
        sources = _db.q("SELECT id, name, vendor, url, verify_tls, enabled, last_poll, last_error FROM backup_sources")
        jobs = _db.q("SELECT id, source_id, name, target, status, last_run, last_success, rpo_hours, failing_since FROM backup_jobs")
    runs = _db.q("SELECT id, job_id, ts, status FROM backup_runs ORDER BY id DESC LIMIT 500")

    insecure_tls_sources = 0
    errored_sources = 0
    failing_jobs = 0
    rpo_breach_jobs = 0
    failed_runs = 0
    findings = []

    for s in sources:
        if int(s.get("enabled") or 0) == 0:
            continue
        if int(s.get("verify_tls") if s.get("verify_tls") is not None else 1) == 0:
            insecure_tls_sources += 1
            findings.append({"severity": "high", "control": "NIST SC-8 / CIS 11.2",
                             "item": f"backup-source:{s.get('name') or s.get('id')}",
                             "issue": "Backup source has TLS certificate verification disabled"})
        if (s.get("last_error") or "").strip():
            errored_sources += 1
            findings.append({"severity": "medium", "control": "NIST CP-9",
                             "item": f"backup-source:{s.get('name') or s.get('id')}",
                             "issue": f"Backup source poll error: {(s.get('last_error') or '')[:80]}"})

    for j in jobs:
        st = (j.get("status") or "").lower()
        if st in ("fail", "failed", "error", "critical") or (j.get("failing_since") or "").strip():
            failing_jobs += 1
            findings.append({"severity": "critical", "control": "NIST CP-9 / CIS 11.2",
                             "item": f"backup-job:{j.get('name') or j.get('id')}",
                             "issue": f"Backup job in failing state ({j.get('status') or 'failing'})"})
        rpo_h = int(j.get("rpo_hours") or 26)
        ls = (j.get("last_success") or "").strip()
        if ls:
            try:
                dt = datetime.fromisoformat(ls.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_h = (now - dt).total_seconds() / 3600.0
                if age_h > rpo_h:
                    rpo_breach_jobs += 1
                    findings.append({"severity": "high", "control": "NIST CP-9 / ISO A.8.13",
                                     "item": f"backup-job:{j.get('name') or j.get('id')}",
                                     "issue": f"Backup job breached RPO ({int(age_h)}h > {rpo_h}h)"})
            except Exception:
                pass

    for r in runs:
        if (r.get("status") or "").lower() in ("fail", "failed", "error"):
            failed_runs += 1

    score = max(0, 100 - failing_jobs * 20 - rpo_breach_jobs * 15 - insecure_tls_sources * 15 - errored_sources * 10 - min(failed_runs, 5) * 3)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "backup_job_health",
        "score": score,
        "grade": grade,
        "controls": ["NIST CP-9", "NIST SC-8", "CIS v8 11.2", "ISO 27001 A.8.13"],
        "summary": {
            "total_sources": len(sources),
            "total_jobs": len(jobs),
            "total_runs_checked": len(runs),
            "insecure_tls_sources": insecure_tls_sources,
            "errored_sources": errored_sources,
            "failing_jobs": failing_jobs,
            "rpo_breach_jobs": rpo_breach_jobs,
            "failed_runs": failed_runs,
        },
        "findings": findings[:50],
    }


def _backup_job_health_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Enterprise Backup Job SLA & Run-Health Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Sources: {s['total_sources']} (insecure TLS: {s['insecure_tls_sources']}, errors: {s['errored_sources']})",
        f"- Jobs: {s['total_jobs']} (failing: {s['failing_jobs']}, RPO breaches: {s['rpo_breach_jobs']})",
        f"- Failed recent runs: {s['failed_runs']} / {s['total_runs_checked']}",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/backup-job-health-audit")
def api_v1_backup_job_health_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_backup_job_health(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_backup_job_health_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
