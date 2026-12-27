"""Report catalogue search and favourites, the built-in reports that are not table exports, and the read API for the catalogue,
schedules and run history.

The catalogue page (GET /reports) keeps its search box, category filter and grouping. This module adds, on the same page:
live (as-you-type) filtering, category pills, a star on every report, and a Favourites section at the top. A favourite belongs to one
user in one organisation (report_favorites: username, org_id, report_key), so the same person in another organisation, or another
person, never sees it.

Built-in reports that are pages rather than table exports (the ISO/IEC 20000 evidence index, the executive summary and the customer
report) are listed in the catalogue and can be scheduled like every registry report. Their output is built here from the same functions
the pages use, under the schedule owner's permissions and tenant scope.

Read API (/api/v1, scope reports:read): catalogue, schedules and runs, paged 100 by default and 1000 at most, limited to the customers
the key may see. Schedules with no organisation (ownerless or platform-wide migrated ones) are never returned to an API key."""
from __future__ import annotations
import csv, datetime as dt, io, json, logging
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import RedirectResponse, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit
from .. import exports, reportreg, nav
from . import tenancy as ten

log = logging.getLogger("mmit.repcatalog")
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS report_favorites(username TEXT NOT NULL, org_id INTEGER NOT NULL DEFAULT 0, report_key TEXT NOT NULL, created TEXT,
  PRIMARY KEY(username, org_id, report_key));
"""

# ---------------- built-in page reports ----------------
DOCS = {
    "iso_index": dict(title="ISO/IEC 20000 evidence index", category="Compliance", audience="Compliance and audit", tags=("ISO20000-1",), href="/reports/iso"),
    "executive_summary": dict(title="Executive summary", category="Compliance", audience="Executives and managers", tags=("QBR",), href="/reports/qbr"),
    "customer_report": dict(title="Customer report", category="ITSM", audience="Customer administrators", tags=("customer",), href="/reports/customer"),
}

def is_doc(key): return key in DOCS

def doc_allowed(key, u):
    """Same people who may open the page."""
    if not u or nav.is_customer_only(u) or nav.is_business_only(u): return False
    g = set(u.get("group_list") or [])
    if key == "executive_summary":
        from .cmppack import CDRL_VIEW
        return bool(u.get("is_platform_admin") or u.get("is_admin") or (g & set(CDRL_VIEW)))
    if key == "customer_report":
        return bool(u.get("is_platform_admin") or ten.admin_orgs(u)) and bool(u.get("is_platform_admin") or u.get("is_admin") or g & {"Network", "ISSO", "Server", "PM", "Finance", "Admin"})
    return True

def docs_for(u):
    return [dict(key=k, **v) for k, v in DOCS.items() if doc_allowed(k, u)]

def _rows_for(key, params, org_id):
    params = params or {}
    if key == "iso_index":
        from . import cmppack
        cl, itil, summ = cmppack.iso_index()
        return ["clause", "title", "status", "evidence_items", "evidence_present"], [[c["clause"], c["title"], c["status"], len(c["ev"]), sum(1 for e in c["ev"] if e["n"])] for c in cl]
    if key == "executive_summary":
        from . import cmppack
        org = str(params.get("org") or (org_id if org_id else ""))
        org, since, until = cmppack._qbr_args(org, str(params.get("since") or ""), str(params.get("until") or ""), str(params.get("period") or "30d"))
        r = cmppack.build_qbr(org, since, until)
        rows = []
        for k, v in r.items():
            if isinstance(v, dict):
                for kk, vv in v.items(): rows.append([k, str(kk), vv if not isinstance(vv, (list, dict)) else json.dumps(vv, default=str)])
            elif isinstance(v, list):
                for i, item in enumerate(v, 1): rows.append([k, str(i), ", ".join(str(x) for x in item) if isinstance(item, (list, tuple)) else json.dumps(item, default=str) if isinstance(item, dict) else str(item)])
            else: rows.append([k, "", v])
        return ["section", "item", "value"], rows
    if key == "customer_report":
        from . import custreport
        org = org_id or (int(params["org"]) if str(params.get("org") or "").isdigit() else None)
        if not org: raise HTTPException(400, "The customer report needs an organisation: choose one on the schedule")
        today = dt.date.today()
        fr = str(params.get("date_from") or (today - dt.timedelta(days=30)).isoformat()); to = str(params.get("date_to") or today.isoformat())
        fr, to = custreport._parse_range(fr, to)
        data = custreport.build_report(int(org), fr, to)
        rows = []
        for sec, val in data.items():
            if isinstance(val, list):
                for item in val:
                    rows.append([sec, json.dumps(dict(item), default=str, sort_keys=True) if isinstance(item, dict) or hasattr(item, "keys") else str(item)])
            elif isinstance(val, dict): rows.append([sec, json.dumps(val, default=str, sort_keys=True)])
            else: rows.append([sec, "" if val is None else str(val)])
        return ["section", "detail"], rows
    raise HTTPException(404, "unknown report")

def doc_export(key, fmt, params=None, who="system", org_id=None):
    """Same response shape as exports.export (rows and SHA-256 in the headers)."""
    cols, rows = _rows_for(key, params, org_id)
    return exports.export(key, fmt, data=(cols, rows), title=DOCS[key]["title"], params={}, who=who)

# ---------------- favourites ----------------
def fav_org(u):
    """The organisation a favourite belongs to: the user's current organisation, else their only one, else 0 (platform)."""
    from . import repsched
    cur = u.get("org_id")
    if isinstance(cur, int) and cur: return cur
    try:
        mine = repsched.my_orgs(u)
    except Exception: mine = []
    if len(mine) == 1: return int(mine[0]["id"])
    sc = ten.current()
    if isinstance(sc, dict) and sc.get("org"): return int(sc["org"])
    return 0

def favorites(u):
    return {r["report_key"] for r in q("SELECT report_key FROM report_favorites WHERE username=? AND org_id=?", (u["username"], fav_org(u)))}

def catalog_for(u):
    """Every report this user may open: registry reports plus the built-in page reports."""
    out = [dict(key=d.key, title=d.title, audience=d.audience, category=d.category, tags=list(d.tags), href=d.href or f"/reports/view/{d.key}", doc=False) for d in reportreg.all_for(u)]
    if not nav.is_customer_only(u):
        out += [dict(d, tags=list(d["tags"]), doc=True) for d in docs_for(u)]
    return sorted(out, key=lambda d: (d["title"].lower(), d["key"]))

def matches(d, rq):
    h = " ".join([d["title"], d["key"], d["audience"], d["category"], " ".join(d["tags"])]).lower()
    return all(w in h for w in rq.lower().split())

def _back(msg=""):
    from urllib.parse import quote
    return RedirectResponse("/reports" + ("?msg=" + quote(msg) if msg else ""), 303)

@router.post("/reports/favorites/{key}")
def favorite_toggle(key: str, request: Request, u=Depends(user)):
    if nav.is_customer_only(u): raise HTTPException(403, "Reports are for staff accounts")
    if key not in {d["key"] for d in catalog_for(u)}: raise HTTPException(404, "unknown report")
    org = fav_org(u)
    had = q("SELECT 1 FROM report_favorites WHERE username=? AND org_id=? AND report_key=?", (u["username"], org, key), one=True)
    if had: ex("DELETE FROM report_favorites WHERE username=? AND org_id=? AND report_key=?", (u["username"], org, key)); on = False
    else: ex("INSERT OR IGNORE INTO report_favorites(username,org_id,report_key,created) VALUES(?,?,?,?)", (u["username"], org, key, now())); on = True
    audit(u, f"report: favourite {'added' if on else 'removed'} key={key} org={org}")
    if "application/json" in (request.headers.get("accept") or ""): return JSONResponse({"key": key, "favorite": on})
    return _back()

@router.get("/reports/catalog.json")
def catalog_json(rq: str = "", cat: str = "", fav: int = 0, u=Depends(user)):
    if nav.is_customer_only(u): raise HTTPException(403, "Reports are for staff accounts")
    favs = favorites(u); rq = " ".join(rq.split())[:100]
    rows = [dict(d, favorite=d["key"] in favs) for d in catalog_for(u) if (not cat or d["category"] == cat) and (not rq or matches(d, rq)) and (not fav or d["key"] in favs)]
    return {"reports": rows, "count": len(rows)}

# ---------------- schedule delivery options (webhook, alert on failure) ----------------
@router.post("/reports/schedules/{sid:int}/delivery")
async def delivery_save(sid: int, request: Request, u=Depends(user)):
    from . import repsched as rs
    from urllib.parse import quote
    s = rs._row(u, sid, edit=True)
    f = await request.form()
    url = str(f.get("webhook_url") or "").strip()[:500]
    alert = 1 if f.get("alert_on_failure") else 0
    if url:
        try: ten.validate_webhook_url(url)
        except ValueError as e: return RedirectResponse(f"/reports/schedules/{sid}?msg=" + quote("Webhook: " + str(e)[:160]), 303)
    ex("UPDATE rs_schedules SET webhook_url=?, alert_on_failure=?, updated=? WHERE id=?", (url, alert, now(), sid))
    audit(u, f"report: schedule delivery changed sched={sid} webhook={'set' if url else 'off'} alert_on_failure={alert}")
    return RedirectResponse(f"/reports/schedules/{sid}?msg=" + quote("Delivery options saved"), 303)

@router.get("/reports/runs", response_class=__import__("fastapi").responses.HTMLResponse)
def runs_page(request: Request, status: str = "", u=Depends(user)):
    from . import repsched as rs
    rs._need_staff(u)
    scheds = {s["id"]: s for s in q("SELECT * FROM rs_schedules") if rs.visible(u, s)}
    rows = []
    for r in q("SELECT * FROM rs_runs ORDER BY id DESC LIMIT 2000"):
        s = scheds.get(r["sched_id"])
        if s is None:
            # a deleted schedule: its runs stay with the owner, the organisation's admin or a platform admin
            if not (u.get("is_platform_admin") or r["owner"] == u["username"] or (r["org_id"] and int(r["org_id"]) in ten.admin_orgs(u))): continue
            if not r["org_id"] and not u.get("is_platform_admin") and r["owner"] != u["username"]: continue
        if status and r["status"] != status: continue
        r = dict(r); r["started_local"] = rs.local_str(r["started"]); r["duration_ms"] = duration_ms(r["started"], r["finished"])
        r["title"] = title_of(r["report_key"]); rows.append(r)
        if len(rows) >= 500: break
    return render(request, "report_runs.html", u, rows=rows, status=status)

def title_of(key):
    if key in DOCS: return DOCS[key]["title"]
    d = reportreg.REGISTRY.get(key)
    return d.title if d else key

def duration_ms(a, b):
    try: return int((dt.datetime.fromisoformat(b) - dt.datetime.fromisoformat(a)).total_seconds() * 1000)
    except Exception: return None

# ---------------- read API ----------------
def _org_filter(tok, col="org_id"):
    ids = ",".join(str(int(i)) for i in sorted(tok.get("allowed") or [])) or "NULL"
    return f"{col} IN ({ids})"

COLS_CATALOG = [("id", "Number", "int"), ("key", "Report key"), ("title", "Title"), ("category", "Category"), ("audience", "Who it is for"),
                ("tags", "Tags"), ("formats", "Formats"), ("schedulable", "Can be scheduled", "bool"), ("href", "Page")]
COLS_SCHED = [("id", "ID", "int"), ("name", "Name"), ("org_id", "Organisation", "int"), ("owner", "Owner"), ("report_key", "Report"), ("fmt", "Format"),
              ("freq", "Repeat"), ("cron", "Cron"), ("tz", "Time zone"), ("enabled", "Active", "bool"), ("paused_reason", "Paused reason"), ("needs_review", "Needs review", "bool"),
              ("next_run", "Next run", "datetime"), ("last_run", "Last run", "datetime"), ("last_status", "Last status"), ("fail_count", "Failures in a row", "int"),
              ("to_email", "Email", "bool"), ("to_archive", "Archive", "bool"), ("webhook", "Webhook set", "bool"), ("alert_on_failure", "Alert on failure", "bool"), ("created", "Created", "datetime")]
COLS_RUNS = [("id", "ID", "int"), ("schedule_id", "Schedule", "int"), ("schedule_name", "Schedule name"), ("org_id", "Organisation", "int"), ("report_key", "Report"),
             ("fmt", "Format"), ("triggered_by", "Triggered by"), ("ran_at", "Started", "datetime"), ("finished", "Finished", "datetime"), ("duration_ms", "Duration (ms)", "int"),
             ("status", "Status"), ("row_count", "Rows", "int"), ("size", "Bytes", "int"), ("artifact_hash", "SHA-256"), ("artifact_available", "Download available", "bool"),
             ("email", "Email"), ("webhook", "Webhook"), ("alert_recorded", "Failure alert recorded", "bool"), ("error_summary", "Error")]

@router.get("/api/v1/reports/catalog")
def api_catalog(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "reports:read")
    reportreg.sync_legacy()
    rows = []
    for d in sorted(reportreg.REGISTRY.values(), key=lambda d: d.key):
        if d.scope == "platform": continue   # platform-wide reports are not customer data
        rows.append(dict(key=d.key, title=d.title, category=d.category, audience=d.audience, tags=", ".join(d.tags), formats=", ".join(d.formats), schedulable=True, href=d.href or f"/reports/view/{d.key}"))
    for k, v in DOCS.items():
        rows.append(dict(key=k, title=v["title"], category=v["category"], audience=v["audience"], tags=", ".join(v["tags"]), formats=", ".join(reportreg.FORMATS), schedulable=True, href=v["href"]))
    for i, r in enumerate(sorted(rows, key=lambda r: r["key"]), 1): r["id"] = i
    return apiq.listing_py(request, tok, "report catalog", rows, COLS_CATALOG, tuple(c[0] for c in COLS_CATALOG))

@router.get("/api/v1/reports/schedules")
def api_schedules(request: Request):
    from . import apiq
    from . import repsched
    repsched.migrate()
    tok = ten.api_auth(request, "reports:read")
    sql = " ".join((
        "SELECT id, name, org_id, owner, report_key, fmt, freq, cron, tz, enabled, paused_reason, COALESCE(needs_review,0) needs_review, next_run, last_run, last_status, fail_count,",
        "to_email, to_archive, CASE WHEN COALESCE(webhook_url,'')<>'' THEN 1 ELSE 0 END webhook, COALESCE(alert_on_failure,1) alert_on_failure, created",
        "FROM rs_schedules WHERE org_id IS NOT NULL AND",
        _org_filter(tok),
    ))
    return apiq.listing(request, tok, "report schedules", sql, [], COLS_SCHED)

@router.get("/api/v1/reports/runs")
def api_runs(request: Request):
    from . import apiq
    from . import repsched
    repsched.migrate()
    tok = ten.api_auth(request, "reports:read")
    rows = q(" ".join(("SELECT * FROM rs_runs WHERE org_id IS NOT NULL AND", _org_filter(tok), "ORDER BY id")))
    out = [dict(id=r["id"], schedule_id=r["sched_id"], schedule_name=r["sched_name"], org_id=r["org_id"], report_key=r["report_key"], fmt=r["fmt"], triggered_by=r["trigger"],
                ran_at=r["started"], finished=r["finished"], duration_ms=duration_ms(r["started"], r["finished"]), status=r["status"], row_count=r["rows"], size=r["size"],
                artifact_hash=r["sha256"], artifact_available=bool(r["path"]) and not r["purged"], email=r["email"], webhook=r.get("webhook"), alert_recorded=bool(r.get("alert_recorded")),
                error_summary=r["error"]) for r in rows]
    return apiq.listing_py(request, tok, "report runs", out, COLS_RUNS, tuple(c[0] for c in COLS_RUNS))

def migrate():
    from . import repsched
    repsched.migrate()
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(rs_schedules)")}
        for col, decl in (("webhook_url", "TEXT NOT NULL DEFAULT ''"), ("alert_on_failure", "INTEGER NOT NULL DEFAULT 1")):
            if col not in have: c.execute(f"ALTER TABLE rs_schedules ADD COLUMN {col} {decl}")
        hr = {r[1] for r in c.execute("PRAGMA table_info(rs_runs)")}
        for col, decl in (("webhook", "TEXT"), ("alert_recorded", "INTEGER NOT NULL DEFAULT 0")):
            if col not in hr: c.execute(f"ALTER TABLE rs_runs ADD COLUMN {col} {decl}")


# ── Pillar 177: Report Catalog Governance & Operational Alert Delivery ───────
def audit_report_catalog_governance() -> dict:
    from ..db import q as _q

    findings = []
    try:
        favs = _q("SELECT username, org_id, report_key FROM report_favorites")
    except Exception:
        favs = []
    try:
        alerts = _q("SELECT id, kind, severity, delivered FROM alerts ORDER BY id DESC LIMIT 100")
    except Exception:
        alerts = []

    undelivered_crit = [
        a for a in alerts
        if str(a.get("severity") or "").strip().lower() in ("critical", "high")
        and not str(a.get("delivered") or "").strip()
    ]
    bad_favs = [f for f in favs if not str(f.get("username") or "").strip() or not str(f.get("report_key") or "").strip()]
    unscoped_favs = [f for f in favs if int(f.get("org_id") or 0) == 0]

    if undelivered_crit:
        findings.append({
            "id": "RCAT-001", "severity": "high",
            "title": f"{len(undelivered_crit)} High/Critical operational alerts were never delivered to a channel",
            "detail": f"Alert IDs: {', '.join(str(a.get('id')) for a in undelivered_crit[:5])}",
            "recommendation": "Verify webhook/SMTP/Slack alert routing so critical telemetry reaches on-call responders.",
        })
    if bad_favs:
        findings.append({
            "id": "RCAT-002", "severity": "medium",
            "title": f"{len(bad_favs)} report catalog favorite entries have blank username or report_key",
            "detail": f"Count: {len(bad_favs)}",
            "recommendation": "Prune malformed report_favorites rows to maintain catalog integrity.",
        })
    if unscoped_favs:
        findings.append({
            "id": "RCAT-003", "severity": "low",
            "title": f"{len(unscoped_favs)} report catalog favorites are scoped to org_id=0 (global/unscoped)",
            "detail": f"Keys: {', '.join(sorted({str(f.get('report_key')) for f in unscoped_favs})[:5])}",
            "recommendation": "Scope executive report bookmarks to explicit tenant org_id boundaries.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "report_catalog_governance",
        "title": "Report Catalog Governance & Operational Alert Delivery",
        "framework": "SOC 2 CC7.2 / NIST AU-5 / Multi-Tenant Reporting",
        "score": score, "grade": grade,
        "summary": {
            "report_favorites": len(favs),
            "undelivered_high_alerts": len(undelivered_crit),
            "malformed_favorites": len(bad_favs),
            "unscoped_org0_favorites": len(unscoped_favs),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_report_catalog_governance_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. Report catalog governance and alert delivery are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/report-catalog-governance-audit")
def api_report_catalog_governance_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_report_catalog_governance()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_report_catalog_governance_md(res), media_type="text/markdown")
    return JSONResponse(res)
