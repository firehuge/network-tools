"""Federal Contractor & ISO/IEC 20000-1:2018 (+ Amd 1:2024) / ITIL (Version 5) Compliance Pack (the Compliance Hub).
* POA&M & Risk Register (/compliance/poam): POAM-YYYY-NNNN items, auto-feed from live findings (failed hardening checks, pending security
  patches, past-EOL assets, expiring certificates, open problems; idempotent through source_ref), federal CSV / XLSX export.
* CDRL / contract deliverables (/compliance/cdrl): Draft -> Internal Review -> Submitted -> Customer Accepted, e-signed acceptance
  (staff on behalf, or the customer in the portal at /portal/deliverables), recurring deliverables roll forward.
* ISO/IEC 20000-1 + ITIL clause-to-evidence index (/reports/iso) with live counts, printable offline export; audit calendar (/compliance/calendar).
* DR / service continuity plans + failover / tabletop test log (/compliance/dr, clause 8.7.2); failed tests raise a CAPA.
* Periodic access reviews (/compliance/access-reviews): anomaly flags, row decisions, e-signed completion, 1-click access REQ.
* 1-click customer monthly / QBR executive report (/reports/qbr), offline HTML, snapshots attachable to a CDRL.
* Audit log hash chain verification API (/api/audit/verify) on top of app.p4.auditlog (NIST AU-9).
* CAPA register (/compliance/capa, clause 10) with verifier != owner separation of duties.
* Policy & security training sign-offs (/compliance/policies, NIST AT-2 / PL-4): e-signed acknowledgements, compliance % and overdue list.
Tenancy: NULL org_id = internal record (staff); customer-owned rows follow in_scope(org_id). CDRLs and QBR snapshots are strictly org-scoped.
Customers get 403 on every /compliance page and see only their own submitted, customer-visible deliverables in the portal."""
import csv, io, re, json, hashlib, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response
from ..db import q, ex, now
from ..main import user, require, render, audit
from .. import nav as _nav
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
STAFF_W = ("ISSO", "Network", "Server", "PM")          # may edit POA&M / CAPA / DR
CDRL_VIEW = ("ISSO", "Auditor", "PM", "Finance")
CDRL_W = ("ISSO", "PM")
AR_VIEW = ("ISSO", "Auditor")
POAM_STATUS = ["Closed", "Delayed", "In Progress", "Open", "Risk Accepted"]
POAM_SOURCES = ["Audit", "CAPA", "DR test", "EOL asset", "Expiring certificate", "Hardening check", "Manual", "Patching", "Problem", "Scan"]
LEVELS = ["Critical", "High", "Moderate", "Low"]
CDRL_FLOW = ["Draft", "Internal Review", "Submitted", "Customer Accepted"]
FREQ = ["Annual", "Monthly", "One-time", "Quarterly", "Weekly"]
TEST_TYPES = ["Live Failover", "Simulated", "Tabletop"]
TIERS = ["Tier 0 (mission critical)", "Tier 1", "Tier 2", "Tier 3"]
AR_DECISIONS = ["Adjust", "Approve / Retain", "Revoke / Flag for IT"]
CAPA_KINDS = ["Continual Improvement", "Corrective", "Preventive"]
CAPA_STATUS = ["Implementing", "Open", "Pending Verification", "Verified & Closed"]
CAPA_LINKS = ["DR test", "Incident", "Internal audit", "POA&M", "Problem"]
STALE_DAYS = 90
SEED_POLICIES = [("Acceptable Use Policy", "Policy"), ("Annual Security Awareness", "Training"), ("Incident Response Refresher", "Training"), ("Rules of Behavior", "Policy")]

SCHEMA = """
CREATE TABLE IF NOT EXISTS cmp_poam(id INTEGER PRIMARY KEY, org_id INTEGER, poam_key TEXT, title TEXT NOT NULL, weakness TEXT, source_type TEXT, source_ref TEXT,
  control_ref TEXT, severity TEXT DEFAULT 'Moderate', likelihood TEXT DEFAULT 'Moderate', impact TEXT DEFAULT 'Moderate', owner_person_id INTEGER, owner TEXT,
  scheduled_completion TEXT, status TEXT DEFAULT 'Open', milestones TEXT, mitigation TEXT, comments TEXT, created TEXT, updated TEXT, who TEXT, closed_ts TEXT);
CREATE TABLE IF NOT EXISTS cmp_cdrl(id INTEGER PRIMARY KEY, org_id INTEGER, cdrl_no TEXT NOT NULL, title TEXT NOT NULL, contract TEXT, frequency TEXT DEFAULT 'Monthly',
  due_date TEXT, owner TEXT, link_url TEXT, status TEXT DEFAULT 'Draft', customer_visible INTEGER DEFAULT 1, internal_notes TEXT, snapshot_id INTEGER,
  submitted_ts TEXT, accepted_ts TEXT, accepted_by TEXT, esign_id INTEGER, created TEXT, updated TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS cmp_cdrl_log(id INTEGER PRIMARY KEY, cdrl_id INTEGER NOT NULL, ts TEXT, who TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS cmp_dr_plans(id INTEGER PRIMARY KEY, org_id INTEGER, service_id INTEGER, name TEXT NOT NULL, rto_min INTEGER, rpo_min INTEGER, tier TEXT,
  kb_article_id INTEGER, failover_steps TEXT, owner TEXT, review_days INTEGER DEFAULT 365, last_reviewed TEXT, created TEXT, updated TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS cmp_dr_tests(id INTEGER PRIMARY KEY, plan_id INTEGER NOT NULL, test_date TEXT, test_type TEXT, actual_rto_min INTEGER, actual_rpo_min INTEGER,
  result TEXT, findings TEXT, capa_id INTEGER, poam_id INTEGER, tester TEXT, witness TEXT, ts TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS cmp_ar_campaigns(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT NOT NULL, period TEXT, due_date TEXT, status TEXT DEFAULT 'Open',
  created TEXT, who TEXT, completed_ts TEXT, completed_by TEXT, esign_id INTEGER);
CREATE TABLE IF NOT EXISTS cmp_ar_items(id INTEGER PRIMARY KEY, campaign_id INTEGER NOT NULL, username TEXT, person_id INTEGER, person_name TEXT, person_status TEXT,
  department TEXT, groups TEXT, orgs TEXT, last_login TEXT, flags TEXT, reviewer TEXT, decision TEXT, note TEXT, decided_by TEXT, decided_ts TEXT, req_ticket_id INTEGER);
CREATE TABLE IF NOT EXISTS cmp_capa(id INTEGER PRIMARY KEY, org_id INTEGER, capa_key TEXT, kind TEXT DEFAULT 'Corrective', title TEXT NOT NULL, link_kind TEXT, link_ref TEXT,
  root_cause TEXT, action_plan TEXT, owner TEXT, due_date TEXT, status TEXT DEFAULT 'Open', effectiveness_check TEXT, verifier TEXT, verified_ts TEXT, verify_note TEXT,
  created TEXT, updated TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS cmp_policies(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT NOT NULL, kind TEXT DEFAULT 'Policy', version TEXT DEFAULT '1.0', effective_date TEXT,
  renewal_days INTEGER DEFAULT 365, summary TEXT, required_groups TEXT, active INTEGER DEFAULT 1, created TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS cmp_policy_acks(id INTEGER PRIMARY KEY, policy_id INTEGER NOT NULL, username TEXT NOT NULL, version TEXT, ts TEXT, esign_id INTEGER);
CREATE TABLE IF NOT EXISTS cmp_audit_dates(id INTEGER PRIMARY KEY, org_id INTEGER, title TEXT NOT NULL, due_date TEXT NOT NULL, kind TEXT DEFAULT 'Audit', notes TEXT, ts TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS cmp_qbr_snapshots(id INTEGER PRIMARY KEY, org_id INTEGER, title TEXT, period_from TEXT, period_to TEXT, html TEXT, sha256 TEXT, cdrl_id INTEGER, created TEXT, who TEXT);
"""

def migrate():
    from ..db import conn
    with conn() as c:
        c.executescript(SCHEMA)
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_cmp_poam_src ON cmp_poam(source_ref) WHERE source_ref IS NOT NULL")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_cmp_poam_key ON cmp_poam(poam_key)")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_cmp_capa_key ON cmp_capa(capa_key)")
        if not c.execute("SELECT 1 FROM cmp_policies LIMIT 1").fetchone():
            for n, k in SEED_POLICIES:
                c.execute("INSERT INTO cmp_policies(org_id, name, kind, version, effective_date, renewal_days, summary, created, who) VALUES(NULL,?,?,'1.0',?,365,?,?,'system')",
                          (n, k, dt.date.today().isoformat(), f"Annual {k.lower()} acknowledgement (edit the text and version to match your organization)", now()))

# ---------- helpers ----------
def staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "The Compliance Hub is for IT staff.")
def has(u, groups): return bool(u.get("is_platform_admin") or u.get("is_admin") or (set(groups) & set(u.get("group_list") or [])))
def need(u, groups, what="change this"):
    staff(u)
    if not has(u, groups): raise HTTPException(403, f"Needs one of groups: {', '.join(groups)} to {what}")
def _date(s, required=False):
    s = (s or "").strip()
    if not s:
        if required: raise HTTPException(400, "A date (YYYY-MM-DD) is required")
        return None
    try: return dt.date.fromisoformat(s[:10]).isoformat()
    except ValueError: raise HTTPException(400, "Dates must be YYYY-MM-DD")
def _int(s):
    s = str(s or "").strip(); return int(s) if s.lstrip("-").isdigit() else None
def today(): return dt.date.today().isoformat()
def _cnt(sql, args=()):
    try: return int((q(sql, args, one=True) or {}).get("n") or 0)
    except Exception: return 0
def _rows(sql, args=()):
    try: return q(sql, args)
    except Exception: return []
_colcache = {}
def cols(t):
    if t not in _colcache: _colcache[t] = {r["name"] for r in ten.q_raw(f"PRAGMA table_info({t})")}
    return _colcache[t]
def org_choices(u):
    allo = ten.q_raw("SELECT id, name FROM orgs ORDER BY lower(name)")
    if u.get("is_platform_admin"): return allo
    allowed = (ten.scope_for_user(u["username"]) or {}).get("allowed") or set()
    return [o for o in allo if o["id"] in allowed]
def org_for_write(u, org_id):
    oid = _int(org_id)
    if oid and not u.get("is_platform_admin"): ten.require_org_access(u, oid, write=True)
    return oid or None
def orgname(oid):
    if not oid: return "Internal"
    r = ten.q_raw("SELECT name FROM orgs WHERE id=?", (oid,)); return r[0]["name"] if r else f"Customer #{oid}"
_NEXT_KEY_SQL = {
    ("cmp_poam", "poam_key"): "SELECT poam_key k FROM cmp_poam WHERE poam_key LIKE ?",
    ("cmp_capa", "capa_key"): "SELECT capa_key k FROM cmp_capa WHERE capa_key LIKE ?",
}
def next_key(prefix, table, col):
    y = dt.date.today().year; pat = f"{prefix}-{y}-"
    rows = ten.q_raw(_NEXT_KEY_SQL[(table, col)], (pat + "%",))
    n = max([int(r["k"].rsplit("-", 1)[1]) for r in rows if r["k"] and r["k"].rsplit("-", 1)[1].isdigit()] or [0]) + 1
    return f"{pat}{n:04d}"
def people_opts(): return _rows("SELECT id, full_name, username FROM people WHERE status NOT IN ('Offboarded') ORDER BY lower(full_name)")
def logins(): return [r["username"] for r in ten.q_raw("SELECT username FROM users WHERE COALESCE(active,1)=1 ORDER BY lower(username)")]
_GET_SQL = {
    "cmp_poam": "SELECT * FROM cmp_poam WHERE id=?",
    "cmp_cdrl": "SELECT * FROM cmp_cdrl WHERE id=?",
    "cmp_qbr_snapshots": "SELECT * FROM cmp_qbr_snapshots WHERE id=?",
    "cmp_dr_plans": "SELECT * FROM cmp_dr_plans WHERE id=?",
    "cmp_ar_campaigns": "SELECT * FROM cmp_ar_campaigns WHERE id=?",
    "cmp_capa": "SELECT * FROM cmp_capa WHERE id=?",
    "cmp_policies": "SELECT * FROM cmp_policies WHERE id=?",
}
def _get(table, rid, label):
    r = q(_GET_SQL[table], (rid,), one=True)
    if not r: raise HTTPException(404, f"{label} not found")
    return r
def _guard_row(u, r):
    if r.get("org_id") and not u.get("is_platform_admin"): ten.require_org_access(u, r["org_id"], write=True)

# ======================= POA&M & Risk Register =======================
def _feed_candidates():
    """Live findings not yet tracked -> [{source_ref, source_type, title, weakness, severity, control_ref, org_id, href}] (tenant-scoped reads)."""
    out, d = [], dt.date.today()
    def add(**k): out.append(k)
    a_has_org = "org_id" in cols("assets")
    if a_has_org:
        hard_sql = "SELECT a.id, a.name, a.org_id org_id, COUNT(*) n FROM compliance c JOIN assets a ON a.id=c.asset_id WHERE lower(c.status) IN ('fail','failed','open') GROUP BY a.id, a.name ORDER BY a.name"
    else:
        hard_sql = "SELECT a.id, a.name, NULL org_id, COUNT(*) n FROM compliance c JOIN assets a ON a.id=c.asset_id WHERE lower(c.status) IN ('fail','failed','open') GROUP BY a.id, a.name ORDER BY a.name"
    for r in _rows(hard_sql):
        add(source_ref=f"hardening:{r['id']}", source_type="Hardening check", title=f"{r['n']} failed hardening / benchmark checks on {r['name']}", weakness="Configuration baseline deviations",
            severity="High" if r["n"] >= 10 else "Moderate", control_ref="NIST 800-53 CM-6 / CM-7", org_id=r["org_id"], href=f"/assets/{r['id']}")
    for r in _rows("SELECT id, asset_id, status, ts FROM harden_runs WHERE status='Failed' ORDER BY id DESC LIMIT 200"):
        add(source_ref=f"hardenrun:{r['id']}", source_type="Hardening check", title=f"Hardening run #{r['id']} failed on asset #{r['asset_id']}", weakness="Automated hardening did not apply",
            severity="Moderate", control_ref="NIST 800-53 CM-6", org_id=None, href=f"/harden/{r['asset_id']}")
    if a_has_org:
        patch_sql = "SELECT a.id, a.name, a.org_id org_id, p.pending_security n FROM asset_patch_status p JOIN assets a ON a.id=p.asset_id WHERE COALESCE(p.pending_security,0) > 0 ORDER BY a.name"
    else:
        patch_sql = "SELECT a.id, a.name, NULL org_id, p.pending_security n FROM asset_patch_status p JOIN assets a ON a.id=p.asset_id WHERE COALESCE(p.pending_security,0) > 0 ORDER BY a.name"
    for r in _rows(patch_sql):
        add(source_ref=f"patch:{r['id']}", source_type="Patching", title=f"{r['n']} pending security update(s) on {r['name']}", weakness="Overdue security patches",
            severity="High", control_ref="NIST 800-53 SI-2", org_id=r["org_id"], href="/patching")
    if a_has_org:
        eol_sql = "SELECT id, name, eol_date, org_id org_id FROM assets WHERE eol_date IS NOT NULL AND eol_date<>'' AND substr(eol_date,1,10) < ? ORDER BY name"
    else:
        eol_sql = "SELECT id, name, eol_date, NULL org_id FROM assets WHERE eol_date IS NOT NULL AND eol_date<>'' AND substr(eol_date,1,10) < ? ORDER BY name"
    for r in _rows(eol_sql, (d.isoformat(),)):
        add(source_ref=f"eol:{r['id']}", source_type="EOL asset", title=f"{r['name']} is past end of life ({r['eol_date'][:10]})", weakness="Unsupported hardware / software",
            severity="High", control_ref="NIST 800-53 SA-22", org_id=r["org_id"], href=f"/assets/{r['id']}")
    if "org_id" in cols("certs"):
        cert_sql = "SELECT id, name, host, not_after, org_id org_id FROM certs WHERE not_after IS NOT NULL AND not_after<>'' AND substr(not_after,1,10) <= ? ORDER BY not_after"
    else:
        cert_sql = "SELECT id, name, host, not_after, NULL org_id FROM certs WHERE not_after IS NOT NULL AND not_after<>'' AND substr(not_after,1,10) <= ? ORDER BY not_after"
    for r in _rows(cert_sql, ((d + dt.timedelta(days=30)).isoformat(),)):
        add(source_ref=f"cert:{r['id']}", source_type="Expiring certificate", title=f"Certificate {r['name'] or r['host']} expires {r['not_after'][:10]}", weakness="Certificate expiring or expired",
            severity="Moderate", control_ref="NIST 800-53 SC-12 / SC-17", org_id=r["org_id"], href=f"/certs/{r['id']}")
    for r in _rows("SELECT id, problem_key, title, priority, org_id FROM problems WHERE status NOT IN ('Resolved','Closed') ORDER BY id"):
        add(source_ref=f"problem:{r['id']}", source_type="Problem", title=f"{r['problem_key'] or 'PRB'} {r['title']}", weakness="Open problem (known error / root cause pending)",
            severity="High" if r["priority"] in ("P1", "P2") else "Moderate", control_ref="ISO/IEC 20000-1 8.6.3", org_id=r["org_id"], href=f"/problems/{r['id']}")
    tracked = {r["source_ref"] for r in ten.q_raw("SELECT source_ref FROM cmp_poam WHERE source_ref IS NOT NULL")}
    return [c for c in out if c["source_ref"] not in tracked]

def poam_insert(u, v):
    key = next_key("POAM", "cmp_poam", "poam_key")
    try:
        pid = ex("INSERT INTO cmp_poam(org_id, poam_key, title, weakness, source_type, source_ref, control_ref, severity, likelihood, impact, owner_person_id, owner, scheduled_completion, status, milestones, mitigation, comments, created, updated, who) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (v.get("org_id"), key, v["title"][:300], v.get("weakness", "")[:2000], v.get("source_type") or "Manual", v.get("source_ref"),
                 v.get("control_ref", "")[:200], v.get("severity") or "Moderate", v.get("likelihood") or "Moderate", v.get("impact") or "Moderate", v.get("owner_person_id"), v.get("owner") or "",
                 v.get("scheduled_completion"), v.get("status") or "Open", v.get("milestones", ""), v.get("mitigation", ""), v.get("comments", ""), now(), now(), u["username"]))
    except Exception as e:
        if "UNIQUE" in str(e): return None
        raise
    return pid

def import_feed(u, refs=None):
    """Import selected (or all) untracked live findings. Idempotent: source_ref is unique, re-running adds nothing."""
    n = 0; due = (dt.date.today() + dt.timedelta(days=90)).isoformat()
    for c in _feed_candidates():
        if refs is not None and c["source_ref"] not in refs: continue
        if c.get("org_id") and not u.get("is_platform_admin") and not ten.can_write_tenant(u, c["org_id"]): continue
        if poam_insert(u, dict(c, scheduled_completion=due, comments=f"Auto-fed from {c['href']}", milestones=f"{due} Remediate and verify")): n += 1
    return n

def _poam_vals(u, f):
    t = (f.get("title") or "").strip()
    if not t: raise HTTPException(400, "A title is required")
    st = f.get("status") or "Open"
    if st not in POAM_STATUS: raise HTTPException(400, "Unknown status")
    lv = lambda k: f.get(k) if f.get(k) in LEVELS else "Moderate"
    opid = _int(f.get("owner_person_id")); owner = (f.get("owner") or "").strip()
    if opid:
        p = q("SELECT full_name FROM people WHERE id=?", (opid,), one=True)
        if not p: raise HTTPException(400, "Owner not found in the People Directory")
        owner = owner or p["full_name"]
    return dict(title=t, weakness=(f.get("weakness") or "").strip(), source_type=f.get("source_type") if f.get("source_type") in POAM_SOURCES else "Manual",
                control_ref=(f.get("control_ref") or "").strip(), severity=lv("severity"), likelihood=lv("likelihood"), impact=lv("impact"), owner_person_id=opid, owner=owner[:120],
                scheduled_completion=_date(f.get("scheduled_completion")), status=st, milestones=(f.get("milestones") or "").strip()[:4000],
                mitigation=(f.get("mitigation") or "").strip()[:4000], comments=(f.get("comments") or "").strip()[:4000])

@router.get("/compliance/poam", response_class=HTMLResponse)
def poam_page(request: Request, status: str = "", sev: str = "", msg: str = "", u=Depends(user)):
    staff(u)
    sql, a = "SELECT * FROM cmp_poam WHERE 1=1", []
    if status: sql += " AND status=?"; a.append(status)
    else: sql += " AND status<>'Closed'"
    if sev: sql += " AND severity=?"; a.append(sev)
    rows = q(sql + " ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Moderate' THEN 2 ELSE 3 END, COALESCE(scheduled_completion,'9999'), poam_key", tuple(a))
    for r in rows:
        r["org"] = orgname(r["org_id"]); r["overdue"] = bool(r["scheduled_completion"] and r["scheduled_completion"] < today() and r["status"] not in ("Closed", "Risk Accepted"))
    kpi = {s: _cnt("SELECT COUNT(*) n FROM cmp_poam WHERE status=?", (s,)) for s in POAM_STATUS}
    return render(request, "cmp_poam.html", u, rows=rows, feed=_feed_candidates() if has(u, STAFF_W) else [], kpi=kpi, status=status, sev=sev, msg=msg,
                  statuses=POAM_STATUS, sources=POAM_SOURCES, levels=LEVELS, people=people_opts(), orgs=org_choices(u), can_w=has(u, STAFF_W))

@router.post("/compliance/poam/new")
async def poam_new(request: Request, u=Depends(user)):
    need(u, STAFF_W, "add POA&M items"); f = dict(await request.form())
    v = _poam_vals(u, f); v["org_id"] = org_for_write(u, f.get("org_id"))
    pid = poam_insert(u, v); audit(u, f"compliance: POA&M item #{pid} created")
    return go(f"/compliance/poam/{pid}", "POA&M item created")

@router.post("/compliance/poam/feed")
async def poam_feed(request: Request, u=Depends(user)):
    need(u, STAFF_W, "import findings"); f = await request.form()
    refs = None if f.get("all") else set(f.getlist("ref"))
    n = import_feed(u, refs); audit(u, f"compliance: POA&M auto-feed imported {n} item(s)")
    return go("/compliance/poam", f"Imported {n} finding(s) into the POA&M (already-tracked findings are skipped)")

@router.get("/compliance/poam/{pid:int}", response_class=HTMLResponse)
def poam_item(request: Request, pid: int, msg: str = "", u=Depends(user)):
    staff(u); r = _get("cmp_poam", pid, "POA&M item"); r["org"] = orgname(r["org_id"])
    return render(request, "cmp_poam_item.html", u, r=r, crumb=r["poam_key"], msg=msg, statuses=POAM_STATUS, sources=POAM_SOURCES, levels=LEVELS, people=people_opts(), can_w=has(u, STAFF_W))

@router.post("/compliance/poam/{pid:int}/save")
async def poam_save(request: Request, pid: int, u=Depends(user)):
    need(u, STAFF_W, "edit POA&M items"); r = _get("cmp_poam", pid, "POA&M item"); _guard_row(u, r)
    v = _poam_vals(u, dict(await request.form()))
    ex("UPDATE cmp_poam SET title=?, weakness=?, source_type=?, control_ref=?, severity=?, likelihood=?, impact=?, owner_person_id=?, owner=?, scheduled_completion=?, status=?, milestones=?, mitigation=?, comments=?, updated=?, closed_ts=? WHERE id=?",
       (v["title"], v["weakness"], v["source_type"], v["control_ref"], v["severity"], v["likelihood"], v["impact"], v["owner_person_id"], v["owner"], v["scheduled_completion"], v["status"],
        v["milestones"], v["mitigation"], v["comments"], now(), now() if v["status"] == "Closed" else None, pid))
    audit(u, f"compliance: POA&M item #{pid} updated ({v['status']})"); return go(f"/compliance/poam/{pid}", "Saved")

POAM_EXPORT_COLS = ["ID", "Weakness", "Control", "Severity", "Source", "Owner", "Milestones", "Scheduled Completion", "Status", "Comments"]
def poam_export_rows(include_closed=True):
    if include_closed:
        rows = q("SELECT * FROM cmp_poam ORDER BY poam_key")
    else:
        rows = q("SELECT * FROM cmp_poam WHERE status<>'Closed' ORDER BY poam_key")
    return [[r["poam_key"], (r["title"] + (f": {r['weakness']}" if r["weakness"] else "")), r["control_ref"] or "", r["severity"] or "", r["source_type"] or "", r["owner"] or "",
             (r["milestones"] or "").replace("\r", ""), r["scheduled_completion"] or "", r["status"], " | ".join(x for x in (r["mitigation"], r["comments"]) if x)] for r in rows]

@router.get("/compliance/poam/export.csv")
def poam_csv(closed: int = 1, u=Depends(user)):
    staff(u); b = io.StringIO(); w = csv.writer(b); w.writerow(POAM_EXPORT_COLS)
    for r in poam_export_rows(bool(closed)): w.writerow(r)
    audit(u, "compliance: POA&M exported (CSV)")
    return Response(b.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=poam-{today()}.csv"})

@router.get("/compliance/poam/export.xlsx")
def poam_xlsx(closed: int = 1, u=Depends(user)):
    staff(u)
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    wb = Workbook(); ws = wb.active; ws.title = "POA&M"
    ws.append([f"Plan of Action & Milestones (generated {today()})"]); ws["A1"].font = Font(bold=True, size=13); ws.append([])
    ws.append(POAM_EXPORT_COLS)
    for c in ws[3]: c.font = Font(bold=True, color="FFFFFF"); c.fill = PatternFill("solid", fgColor="1F3A5F")
    for r in poam_export_rows(bool(closed)): ws.append(r)
    for i, wdt in enumerate([16, 50, 22, 11, 20, 20, 40, 14, 14, 40], 1): ws.column_dimensions[chr(64 + i)].width = wdt
    for row in ws.iter_rows(min_row=4):
        for c in row: c.alignment = Alignment(wrap_text=True, vertical="top")
    ws.freeze_panes = "A4"; b = io.BytesIO(); wb.save(b); audit(u, "compliance: POA&M exported (XLSX)")
    return Response(b.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": f"attachment; filename=poam-{today()}.xlsx"})

# ======================= CDRL =======================
def _cdrl_log(cid, who, action, detail=""): ex("INSERT INTO cmp_cdrl_log(cdrl_id, ts, who, action, detail) VALUES(?,?,?,?,?)", (cid, now(), who, action, detail[:500]))
def _roll(d, freq):
    d = dt.date.fromisoformat(d) if d else dt.date.today()
    if freq == "Weekly": return (d + dt.timedelta(days=7)).isoformat()
    m = {"Monthly": 1, "Quarterly": 3, "Annual": 12}.get(freq)
    if not m: return None
    y, mo = divmod(d.month - 1 + m, 12); import calendar
    return dt.date(d.year + y, mo + 1, min(d.day, calendar.monthrange(d.year + y, mo + 1)[1])).isoformat()

def accept_cdrl(u, c, password, comment, customer=False):
    if c["status"] != "Submitted": return "Only a submitted deliverable can be accepted"
    from . import approvals
    rec, err = approvals.sign(u, password, "cdrl", c["id"], "Accepted", comment, force=True)
    if err: return err
    ex("UPDATE cmp_cdrl SET status='Customer Accepted', accepted_ts=?, accepted_by=?, esign_id=?, updated=? WHERE id=?", (now(), u["username"], rec["id"], now(), c["id"]))
    _cdrl_log(c["id"], u["username"], "Customer Accepted", f"e-sign #{rec['id']} {rec['hash'][:12]}" + (" (customer portal)" if customer else " (recorded by staff)") + (f": {comment}" if comment else ""))
    nd = _roll(c["due_date"], c["frequency"])
    if nd:
        nid = ex("INSERT INTO cmp_cdrl(org_id, cdrl_no, title, contract, frequency, due_date, owner, link_url, status, customer_visible, internal_notes, created, updated, who) VALUES(?,?,?,?,?,?,?,?,'Draft',?,?,?,?,?)",
                 (c["org_id"], c["cdrl_no"], c["title"], c["contract"], c["frequency"], nd, c["owner"], c["link_url"], c["customer_visible"], c["internal_notes"], now(), now(), "system"))
        _cdrl_log(nid, "system", "Draft", f"next {c['frequency'].lower()} instance after acceptance of #{c['id']}")
    audit(u, f"compliance: CDRL #{c['id']} accepted (e-sign #{rec['id']})"); return None

@router.get("/compliance/cdrl", response_class=HTMLResponse)
def cdrl_page(request: Request, status: str = "", msg: str = "", u=Depends(user)):
    need(u, CDRL_VIEW, "view deliverables")
    if status:
        rows = q("SELECT * FROM cmp_cdrl WHERE status=? ORDER BY COALESCE(due_date,'9999'), cdrl_no", (status,))
    else:
        rows = q("SELECT * FROM cmp_cdrl ORDER BY COALESCE(due_date,'9999'), cdrl_no")
    for r in rows: r["org"] = orgname(r["org_id"]); r["overdue"] = bool(r["due_date"] and r["due_date"] < today() and r["status"] in ("Draft", "Internal Review"))
    return render(request, "cmp_cdrl.html", u, rows=rows, status=status, msg=msg, flow=CDRL_FLOW, freqs=FREQ, orgs=org_choices(u), users=logins(), can_w=has(u, CDRL_W),
                  links=[("/compliance/capa", "CAPA register"), ("/compliance/dr", "DR & continuity"), ("/compliance/poam", "POA&M & risks"), ("/monitoring", "Monitoring"), ("/reports/iso", "ISO/ITIL evidence index"), ("/reports/qbr", "QBR report")])

@router.post("/compliance/cdrl/new")
def cdrl_new(u=Depends(user), cdrl_no: str = Form(...), title: str = Form(...), org_id: str = Form(""), contract: str = Form(""), frequency: str = Form("Monthly"),
             due_date: str = Form(""), owner: str = Form(""), link_url: str = Form(""), customer_visible: str = Form(""), internal_notes: str = Form("")):
    need(u, CDRL_W, "add deliverables"); oid = org_for_write(u, org_id)
    if not cdrl_no.strip() or not title.strip(): raise HTTPException(400, "CDRL number and title are required")
    if link_url and not link_url.startswith("/"): raise HTTPException(400, "Linked view must be an MMIT page path such as /reports/qbr")
    cid = ex("INSERT INTO cmp_cdrl(org_id, cdrl_no, title, contract, frequency, due_date, owner, link_url, status, customer_visible, internal_notes, created, updated, who) VALUES(?,?,?,?,?,?,?,?,'Draft',?,?,?,?,?)",
             (oid, cdrl_no.strip()[:20], title.strip()[:200], contract.strip()[:200], frequency if frequency in FREQ else "Monthly", _date(due_date), owner.strip()[:80], link_url.strip()[:300],
              1 if customer_visible else 0, internal_notes.strip()[:4000], now(), now(), u["username"]))
    _cdrl_log(cid, u["username"], "Draft", "created"); audit(u, f"compliance: CDRL #{cid} created"); return go(f"/compliance/cdrl/{cid}", "Deliverable created")

@router.get("/compliance/cdrl/{cid:int}", response_class=HTMLResponse)
def cdrl_item(request: Request, cid: int, msg: str = "", u=Depends(user)):
    need(u, CDRL_VIEW, "view deliverables"); c = _get("cmp_cdrl", cid, "Deliverable"); c["org"] = orgname(c["org_id"])
    return render(request, "cmp_cdrl_item.html", u, c=c, crumb=c["cdrl_no"], msg=msg, flow=CDRL_FLOW, log=q("SELECT * FROM cmp_cdrl_log WHERE cdrl_id=? ORDER BY id", (cid,)), can_w=has(u, CDRL_W),
                  snaps=q("SELECT id, title, created FROM cmp_qbr_snapshots WHERE (org_id IS ? OR org_id=?) ORDER BY id DESC LIMIT 20", (c["org_id"], c["org_id"])))

@router.post("/compliance/cdrl/{cid:int}/advance")
def cdrl_advance(cid: int, u=Depends(user), to: str = Form(...), note: str = Form(""), password: str = Form("")):
    need(u, CDRL_W, "move deliverables"); c = _get("cmp_cdrl", cid, "Deliverable"); _guard_row(u, c)
    if to == "Customer Accepted":
        err = accept_cdrl(u, c, password, note); return go(f"/compliance/cdrl/{cid}", err or "Acceptance recorded (e-signed)")
    if to not in CDRL_FLOW[:3]: raise HTTPException(400, "Unknown step")
    cur, nxt = CDRL_FLOW.index(c["status"]), CDRL_FLOW.index(to)
    if not (nxt == cur + 1 or nxt < cur): return go(f"/compliance/cdrl/{cid}", f"Move one step at a time: {c['status']} -> {CDRL_FLOW[min(cur + 1, 3)]}")
    ex("UPDATE cmp_cdrl SET status=?, submitted_ts=CASE WHEN ?='Submitted' THEN ? ELSE submitted_ts END, updated=? WHERE id=?", (to, to, now(), now(), cid))
    _cdrl_log(cid, u["username"], to, note); audit(u, f"compliance: CDRL #{cid} -> {to}"); return go(f"/compliance/cdrl/{cid}", f"Moved to {to}")

@router.post("/compliance/cdrl/{cid:int}/attach")
def cdrl_attach(cid: int, u=Depends(user), snapshot_id: int = Form(...)):
    need(u, CDRL_W, "attach reports"); c = _get("cmp_cdrl", cid, "Deliverable"); _guard_row(u, c); s = _get("cmp_qbr_snapshots", snapshot_id, "Snapshot")
    ex("UPDATE cmp_cdrl SET snapshot_id=?, updated=? WHERE id=?", (s["id"], now(), cid)); ex("UPDATE cmp_qbr_snapshots SET cdrl_id=? WHERE id=?", (cid, s["id"]))
    _cdrl_log(cid, u["username"], "Attached report", f"QBR snapshot #{s['id']} sha256 {s['sha256'][:12]}"); return go(f"/compliance/cdrl/{cid}", "Report snapshot attached")

# ---------- customer portal ----------
def portal_deliverables():
    return _rows("SELECT id, cdrl_no, title, contract, due_date, status, submitted_ts, accepted_ts, accepted_by, snapshot_id, org_id FROM cmp_cdrl WHERE customer_visible=1 AND org_id IS NOT NULL AND status IN ('Submitted','Customer Accepted') ORDER BY COALESCE(due_date,'9999') DESC")

def _portal_cdrl(u, cid):
    c = q("SELECT * FROM cmp_cdrl WHERE id=? AND customer_visible=1 AND org_id IS NOT NULL AND status IN ('Submitted','Customer Accepted')", (cid,), one=True)
    if not c: raise HTTPException(404, "Deliverable not found")
    if not u.get("is_platform_admin"): ten.require_org_access(u, c["org_id"], write=False)
    return c

@router.get("/portal/deliverables", response_class=HTMLResponse)
def portal_list(request: Request, msg: str = "", u=Depends(user)):
    return render(request, "portal_deliverables.html", u, rows=portal_deliverables(), c=None, msg=msg)

@router.get("/portal/deliverables/{cid:int}", response_class=HTMLResponse)
def portal_item(request: Request, cid: int, msg: str = "", u=Depends(user)):
    c = _portal_cdrl(u, cid)
    log = q("SELECT ts, who, action FROM cmp_cdrl_log WHERE cdrl_id=? AND action IN ('Submitted','Customer Accepted','Attached report') ORDER BY id", (cid,))
    return render(request, "portal_deliverables.html", u, c={k: c[k] for k in c if k != "internal_notes"}, log=log, rows=None, msg=msg,
                  can_sign=bool(u.get("is_platform_admin") or ten.can_write_tenant(u, c["org_id"])))

@router.get("/portal/deliverables/{cid:int}/report", response_class=HTMLResponse)
def portal_report(cid: int, u=Depends(user)):
    c = _portal_cdrl(u, cid)
    s = q("SELECT html FROM cmp_qbr_snapshots WHERE id=? AND org_id=?", (c["snapshot_id"] or 0, c["org_id"]), one=True)
    if not s: raise HTTPException(404, "No report attached")
    return HTMLResponse(s["html"])

@router.post("/portal/deliverables/{cid:int}/accept")
def portal_accept(cid: int, u=Depends(user), password: str = Form(""), comment: str = Form("")):
    c = _portal_cdrl(u, cid)
    if not (u.get("is_platform_admin") or ten.can_write_tenant(u, c["org_id"])): raise HTTPException(403, "Read-only accounts can't sign acceptance")
    err = accept_cdrl(u, c, password, comment.strip()[:500], customer=True)
    return go(f"/portal/deliverables/{cid}", err or "Accepted. Thank you, your e-signature is recorded.")

# ======================= DR / Service continuity =======================
@router.get("/compliance/dr", response_class=HTMLResponse)
def dr_page(request: Request, msg: str = "", u=Depends(user)):
    staff(u)
    plans = q("SELECT p.*, s.name service_name, k.title kb_title FROM cmp_dr_plans p LEFT JOIN services s ON s.id=p.service_id LEFT JOIN kb_articles k ON k.id=p.kb_article_id ORDER BY lower(p.name)")
    for p in plans:
        p["tests"] = q("SELECT * FROM cmp_dr_tests WHERE plan_id=? ORDER BY test_date DESC, id DESC", (p["id"],))
        p["last"] = p["tests"][0] if p["tests"] else None
        base = p["last_reviewed"] or (p["last"]["test_date"] if p["last"] else None) or (p["created"] or today())[:10]
        p["next_review"] = (dt.date.fromisoformat(base[:10]) + dt.timedelta(days=p["review_days"] or 365)).isoformat()
        p["org"] = orgname(p["org_id"])
    return render(request, "cmp_dr.html", u, plans=plans, msg=msg, tiers=TIERS, types=TEST_TYPES, orgs=org_choices(u), can_w=has(u, STAFF_W), users=logins(),
                  services=_rows("SELECT id, name FROM services ORDER BY lower(name)"), kbs=_rows("SELECT id, title FROM kb_articles ORDER BY lower(title) LIMIT 500"))

@router.post("/compliance/dr/new")
def dr_new(u=Depends(user), name: str = Form(...), service_id: str = Form(""), org_id: str = Form(""), rto_min: str = Form(""), rpo_min: str = Form(""), tier: str = Form(""),
           kb_article_id: str = Form(""), failover_steps: str = Form(""), owner: str = Form(""), review_days: str = Form("365")):
    need(u, STAFF_W, "add continuity plans"); oid = org_for_write(u, org_id)
    if not name.strip(): raise HTTPException(400, "A plan name is required")
    pid = ex("INSERT INTO cmp_dr_plans(org_id, service_id, name, rto_min, rpo_min, tier, kb_article_id, failover_steps, owner, review_days, created, updated, who) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (oid, _int(service_id), name.strip()[:200], _int(rto_min), _int(rpo_min), tier if tier in TIERS else None, _int(kb_article_id), failover_steps.strip()[:8000], owner.strip()[:80],
              _int(review_days) or 365, now(), now(), u["username"]))
    audit(u, f"compliance: DR plan #{pid} created"); return go("/compliance/dr", "Continuity plan created")

@router.post("/compliance/dr/{pid:int}/test")
def dr_test(pid: int, u=Depends(user), test_date: str = Form(...), test_type: str = Form("Tabletop"), actual_rto_min: str = Form(""), actual_rpo_min: str = Form(""),
            result: str = Form(""), findings: str = Form(""), tester: str = Form(""), witness: str = Form(""), raise_capa: str = Form("")):
    need(u, STAFF_W, "log DR tests"); p = _get("cmp_dr_plans", pid, "Continuity plan"); _guard_row(u, p)
    rto, rpo = _int(actual_rto_min), _int(actual_rpo_min)
    if result not in ("Pass", "Fail"):
        result = "Fail" if (p["rto_min"] and rto is not None and rto > p["rto_min"]) or (p["rpo_min"] and rpo is not None and rpo > p["rpo_min"]) else "Pass"
    tid = ex("INSERT INTO cmp_dr_tests(plan_id, test_date, test_type, actual_rto_min, actual_rpo_min, result, findings, tester, witness, ts, who) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
             (pid, _date(test_date, True), test_type if test_type in TEST_TYPES else "Tabletop", rto, rpo, result, findings.strip()[:4000], tester.strip()[:80], witness.strip()[:80], now(), u["username"]))
    ex("UPDATE cmp_dr_plans SET last_reviewed=?, updated=? WHERE id=?", (_date(test_date), now(), pid))
    msg = f"Test logged: {result}"
    if result == "Fail" and raise_capa:
        cid = capa_insert(u, dict(org_id=p["org_id"], kind="Corrective", title=f"DR test failed: {p['name']}", link_kind="DR test", link_ref=str(tid),
                                  root_cause=findings.strip()[:2000], owner=p["owner"] or u["username"], due_date=(dt.date.today() + dt.timedelta(days=30)).isoformat()))
        ex("UPDATE cmp_dr_tests SET capa_id=? WHERE id=?", (cid, tid)); msg += f" · CAPA raised"
    audit(u, f"compliance: DR test #{tid} on plan #{pid}: {result}"); return go("/compliance/dr", msg)

# ======================= Access reviews =======================
def last_logins():
    return {r["who"]: r["ts"] for r in ten.q_raw("SELECT who, MAX(ts) ts FROM audit WHERE action='login' GROUP BY who")}

def build_items(cid, org_id):
    if org_id: users = ten.q_raw("SELECT u.* FROM users u JOIN org_members m ON m.username=u.username WHERE m.org_id=? AND COALESCE(u.active,1)=1 ORDER BY lower(u.username)", (org_id,))
    else: users = ten.q_raw("SELECT * FROM users WHERE COALESCE(active,1)=1 ORDER BY lower(username)")
    ll = last_logins(); stale = (dt.datetime.now() - dt.timedelta(days=STALE_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
    prev = {}
    for r in ten.q_raw("SELECT i.username, i.department FROM cmp_ar_items i WHERE i.campaign_id=(SELECT MAX(id) FROM cmp_ar_campaigns WHERE id<? AND COALESCE(org_id,0)=?)", (cid, org_id or 0)):
        prev[r["username"]] = r["department"]
    om = {}
    for r in ten.q_raw("SELECT m.username, o.name FROM org_members m JOIN orgs o ON o.id=m.org_id ORDER BY lower(o.name)"): om.setdefault(r["username"], []).append(r["name"])
    n = 0
    for usr in users:
        p = (ten.q_raw("SELECT * FROM people WHERE username=?", (usr["username"],)) or [None])[0]
        flags = []
        if p and p["status"] in ("Offboarding", "Offboarded"): flags.append(f"Person is {p['status']}")
        if p and p["status"] == "On Leave": flags.append("Person is On Leave")
        if p and usr["username"] in prev and (prev[usr["username"]] or "") != (p["department"] or ""): flags.append("Department changed since last review (transfer)")
        if p and p.get("end_date") and p["end_date"] <= today(): flags.append("End date passed")
        if not p and not usr.get("platform_admin"): flags.append("No People Directory record")
        last = ll.get(usr["username"])
        if not last: flags.append("Never signed in")
        elif last < stale: flags.append(f"Stale login ({STALE_DAYS}+ days)")
        mgr = (ten.q_raw("SELECT username FROM people WHERE id=?", (p["manager_id"],)) or [{}])[0].get("username") if p and p.get("manager_id") else None
        ex("INSERT INTO cmp_ar_items(campaign_id, username, person_id, person_name, person_status, department, groups, orgs, last_login, flags, reviewer) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           (cid, usr["username"], p["id"] if p else None, p["full_name"] if p else (usr.get("name") or ""), p["status"] if p else "", (p or {}).get("department") or "",
            usr.get("groups") or "", ", ".join(om.get(usr["username"], [])), last, "; ".join(flags), mgr)); n += 1
    return n

def _campaign(u, cid):
    c = _get("cmp_ar_campaigns", cid, "Campaign")
    reviewer = bool(ten.q_raw("SELECT 1 FROM cmp_ar_items WHERE campaign_id=? AND reviewer=?", (cid, u["username"])))
    staff(u)
    if not (has(u, AR_VIEW) or reviewer): raise HTTPException(403, "Access reviews are for ISSO, Auditors and assigned reviewers")
    return c, reviewer

@router.get("/compliance/access-reviews", response_class=HTMLResponse)
def ar_page(request: Request, msg: str = "", u=Depends(user)):
    need(u, AR_VIEW, "view access reviews")
    rows = q("SELECT c.*, (SELECT COUNT(*) FROM cmp_ar_items i WHERE i.campaign_id=c.id) n, (SELECT COUNT(*) FROM cmp_ar_items i WHERE i.campaign_id=c.id AND i.decision IS NOT NULL) done, "
             "(SELECT COUNT(*) FROM cmp_ar_items i WHERE i.campaign_id=c.id AND COALESCE(i.flags,'')<>'') flagged FROM cmp_ar_campaigns c ORDER BY c.id DESC")
    for r in rows: r["org"] = orgname(r["org_id"])
    return render(request, "cmp_ar.html", u, rows=rows, msg=msg, orgs=org_choices(u), can_w=has(u, ("ISSO",)), c=None)

@router.post("/compliance/access-reviews/new")
def ar_new(u=Depends(user), name: str = Form(...), period: str = Form(""), org_id: str = Form(""), due_date: str = Form("")):
    need(u, ("ISSO",), "start access reviews"); oid = org_for_write(u, org_id)
    if not name.strip(): raise HTTPException(400, "A campaign name is required")
    cid = ex("INSERT INTO cmp_ar_campaigns(org_id, name, period, due_date, status, created, who) VALUES(?,?,?,?,'Open',?,?)",
             (oid, name.strip()[:200], period.strip()[:40], _date(due_date) or (dt.date.today() + dt.timedelta(days=30)).isoformat(), now(), u["username"]))
    n = build_items(cid, oid); audit(u, f"compliance: access review campaign #{cid} started ({n} accounts)")
    return go(f"/compliance/access-reviews/{cid}", f"Campaign started with {n} account(s) to review")

@router.get("/compliance/access-reviews/{cid:int}", response_class=HTMLResponse)
def ar_campaign(request: Request, cid: int, flagged: int = 0, msg: str = "", u=Depends(user)):
    c, reviewer = _campaign(u, cid); c["org"] = orgname(c["org_id"])
    sql, a = "SELECT * FROM cmp_ar_items WHERE campaign_id=?", [cid]
    if not has(u, AR_VIEW): sql += " AND reviewer=?"; a.append(u["username"])
    if flagged: sql += " AND COALESCE(flags,'')<>''"
    items = q(sql + " ORDER BY CASE WHEN COALESCE(flags,'')<>'' THEN 0 ELSE 1 END, lower(username)", tuple(a))
    return render(request, "cmp_ar.html", u, c=c, crumb=c["name"], items=items, msg=msg, flagged=flagged, decisions=AR_DECISIONS, can_w=has(u, ("ISSO",)), rows=None,
                  pending=_cnt("SELECT COUNT(*) n FROM cmp_ar_items WHERE campaign_id=? AND decision IS NULL", (cid,)))

@router.post("/compliance/access-reviews/{cid:int}/items/{iid:int}")
def ar_decide(cid: int, iid: int, u=Depends(user), decision: str = Form(...), note: str = Form("")):
    c, reviewer = _campaign(u, cid)
    if c["status"] != "Open": raise HTTPException(400, "This campaign is complete")
    it = q("SELECT * FROM cmp_ar_items WHERE id=? AND campaign_id=?", (iid, cid), one=True)
    if not it: raise HTTPException(404, "Row not found")
    if not (has(u, ("ISSO",)) or it["reviewer"] == u["username"]): raise HTTPException(403, "Only the assigned reviewer or ISSO decides this row")
    if decision not in AR_DECISIONS: raise HTTPException(400, "Unknown decision")
    if decision == "Adjust" and not note.strip(): return go(f"/compliance/access-reviews/{cid}", "Adjust needs a note describing the change")
    ex("UPDATE cmp_ar_items SET decision=?, note=?, decided_by=?, decided_ts=? WHERE id=?", (decision, note.strip()[:500], u["username"], now(), iid))
    audit(u, f"compliance: access review #{cid} row #{iid}: {decision}"); return go(f"/compliance/access-reviews/{cid}", f"{it['username']}: {decision}")

@router.post("/compliance/access-reviews/{cid:int}/items/{iid:int}/req")
def ar_req(cid: int, iid: int, u=Depends(user)):
    c, _r = _campaign(u, cid); need(u, ("ISSO",), "raise access requests")
    it = q("SELECT * FROM cmp_ar_items WHERE id=? AND campaign_id=?", (iid, cid), one=True)
    if not it or it["decision"] not in ("Revoke / Flag for IT", "Adjust"): raise HTTPException(400, "Raise a REQ only for a Revoke or Adjust decision")
    if it["req_ticket_id"]: return go(f"/compliance/access-reviews/{cid}", "A REQ already exists for this row")
    from ..main import SLA_HOURS
    created = dt.datetime.now().replace(microsecond=0)
    kind = "Offboarding / access removal" if it["decision"].startswith("Revoke") else "Access adjustment"
    desc = (f"Access review '{c['name']}' ({c['period'] or ''}) decided: {it['decision']} for MMIT login {it['username']}.\nCurrent roles: {it['groups']}\nCustomers: {it['orgs'] or '-'}\n"
            f"Flags: {it['flags'] or '-'}\nReviewer note: {it['note'] or '-'}\nPlease action the change and close this request.")
    tid = ex("INSERT INTO tickets(title, description, requester, group_name, priority, status, created, due, org_id, ticket_type, source, updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
             (f"{kind}: {it['username']}"[:150], desc, u["username"], "Help Desk", "P3", "New", str(created), str(created + dt.timedelta(hours=SLA_HOURS.get("P3", 72))), c["org_id"], "Service Request", "access-review", u["username"]))
    ex("UPDATE cmp_ar_items SET req_ticket_id=? WHERE id=?", (tid, iid)); audit(u, f"compliance: access review #{cid} row #{iid} -> ticket #{tid}")
    return go(f"/compliance/access-reviews/{cid}", "Access REQ raised")

@router.post("/compliance/access-reviews/{cid:int}/complete")
def ar_complete(cid: int, u=Depends(user), password: str = Form(""), comment: str = Form("")):
    c, _r = _campaign(u, cid); need(u, ("ISSO",), "complete access reviews")
    if c["status"] != "Open": return go(f"/compliance/access-reviews/{cid}", "Already complete")
    if _cnt("SELECT COUNT(*) n FROM cmp_ar_items WHERE campaign_id=? AND decision IS NULL", (cid,)): return go(f"/compliance/access-reviews/{cid}", "Decide every row before signing the campaign")
    from . import approvals
    rec, err = approvals.sign(u, password, "accessreview", cid, "Completed", comment, force=True)
    if err: return go(f"/compliance/access-reviews/{cid}", err)
    ex("UPDATE cmp_ar_campaigns SET status='Completed', completed_ts=?, completed_by=?, esign_id=? WHERE id=?", (now(), u["username"], rec["id"], cid))
    audit(u, f"compliance: access review #{cid} completed (e-sign #{rec['id']})"); return go(f"/compliance/access-reviews/{cid}", "Campaign completed and e-signed")

# ======================= CAPA =======================
def capa_insert(u, v):
    key = next_key("CAPA", "cmp_capa", "capa_key")
    return ex("INSERT INTO cmp_capa(org_id, capa_key, kind, title, link_kind, link_ref, root_cause, action_plan, owner, due_date, status, effectiveness_check, created, updated, who) VALUES(?,?,?,?,?,?,?,?,?,?,'Open',?,?,?,?)",
              (v.get("org_id"), key, v.get("kind") or "Corrective", v["title"][:300], v.get("link_kind"), v.get("link_ref"), v.get("root_cause", ""), v.get("action_plan", ""), v.get("owner") or "",
               v.get("due_date"), v.get("effectiveness_check", ""), now(), now(), u["username"]))

@router.get("/compliance/capa", response_class=HTMLResponse)
def capa_page(request: Request, status: str = "", msg: str = "", u=Depends(user)):
    staff(u)
    if status:
        rows = q("SELECT * FROM cmp_capa WHERE status=? ORDER BY COALESCE(due_date,'9999'), capa_key", (status,))
    else:
        rows = q("SELECT * FROM cmp_capa WHERE status<>'Verified & Closed' ORDER BY COALESCE(due_date,'9999'), capa_key")
    for r in rows: r["org"] = orgname(r["org_id"]); r["overdue"] = bool(r["due_date"] and r["due_date"] < today())
    kpi = {s: _cnt("SELECT COUNT(*) n FROM cmp_capa WHERE status=?", (s,)) for s in CAPA_STATUS}
    return render(request, "cmp_capa.html", u, rows=rows, kpi=kpi, status=status, msg=msg, kinds=CAPA_KINDS, statuses=CAPA_STATUS, links=CAPA_LINKS, orgs=org_choices(u), users=logins(), can_w=has(u, STAFF_W))

@router.post("/compliance/capa/new")
def capa_new(u=Depends(user), title: str = Form(...), kind: str = Form("Corrective"), org_id: str = Form(""), link_kind: str = Form(""), link_ref: str = Form(""), root_cause: str = Form(""),
             action_plan: str = Form(""), owner: str = Form(""), due_date: str = Form(""), effectiveness_check: str = Form("")):
    need(u, STAFF_W, "add CAPAs")
    if not title.strip(): raise HTTPException(400, "A title is required")
    cid = capa_insert(u, dict(org_id=org_for_write(u, org_id), kind=kind if kind in CAPA_KINDS else "Corrective", title=title.strip(), link_kind=link_kind if link_kind in CAPA_LINKS else None,
                              link_ref=link_ref.strip()[:40] or None, root_cause=root_cause.strip()[:4000], action_plan=action_plan.strip()[:4000], owner=owner.strip()[:80],
                              due_date=_date(due_date), effectiveness_check=effectiveness_check.strip()[:2000]))
    audit(u, f"compliance: CAPA #{cid} created"); return go("/compliance/capa", "CAPA created")

@router.post("/compliance/capa/{cid:int}/status")
def capa_status(cid: int, u=Depends(user), to: str = Form(...), note: str = Form("")):
    need(u, STAFF_W, "update CAPAs"); c = _get("cmp_capa", cid, "CAPA"); _guard_row(u, c)
    allowed = {"Open": ["Implementing"], "Implementing": ["Pending Verification"], "Pending Verification": ["Implementing"], "Verified & Closed": []}
    if to not in allowed.get(c["status"], []): return go("/compliance/capa", f"{c['capa_key']}: {c['status']} can't move to {to}")
    ex("UPDATE cmp_capa SET status=?, updated=?, verify_note=COALESCE(?, verify_note) WHERE id=?", (to, now(), note.strip()[:500] or None, cid))
    audit(u, f"compliance: CAPA #{cid} -> {to}"); return go("/compliance/capa", f"{c['capa_key']} -> {to}")

@router.post("/compliance/capa/{cid:int}/verify")
def capa_verify(cid: int, u=Depends(user), effective: str = Form(...), note: str = Form("")):
    need(u, ("ISSO", "PM", "Network", "Server"), "verify CAPAs"); c = _get("cmp_capa", cid, "CAPA"); _guard_row(u, c)
    if c["status"] != "Pending Verification": return go("/compliance/capa", "Only a CAPA pending verification can be verified")
    if c["owner"] and c["owner"] == u["username"]: raise HTTPException(400, "Separation of duties: the CAPA owner can't verify its own effectiveness")
    if not note.strip(): return go("/compliance/capa", "Describe the effectiveness evidence")
    if effective == "yes":
        ex("UPDATE cmp_capa SET status='Verified & Closed', verifier=?, verified_ts=?, verify_note=?, updated=? WHERE id=?", (u["username"], now(), note.strip()[:1000], now(), cid))
        msg = "verified effective and closed"
    else:
        ex("UPDATE cmp_capa SET status='Implementing', verify_note=?, updated=? WHERE id=?", (("Not effective: " + note.strip())[:1000], now(), cid)); msg = "not effective; back to Implementing"
    audit(u, f"compliance: CAPA #{cid} {msg}"); return go("/compliance/capa", f"{c['capa_key']} {msg}")

# ======================= Policies & training =======================
def population(p):
    req = {g.strip() for g in (p.get("required_groups") or "").split(",") if g.strip()}
    out = []
    for r in ten.q_raw("SELECT username, groups, platform_admin FROM users WHERE COALESCE(active,1)=1 ORDER BY lower(username)"):
        if _nav.is_customer_only({"username": r["username"], "groups": r["groups"] or "", "platform_admin": r["platform_admin"]}): continue
        from ..db import canon_groups
        if req and not (req & set(canon_groups(r["groups"] or ""))) and not r["platform_admin"]: continue
        out.append(r["username"])
    return out

def policy_status(p):
    """-> dict(pop, current: {username: ack}, overdue: [username], pct)"""
    cutoff = (dt.datetime.now() - dt.timedelta(days=p["renewal_days"] or 365)).strftime("%Y-%m-%d %H:%M:%S")
    acks = {}
    for a in q("SELECT username, version, MAX(ts) ts FROM cmp_policy_acks WHERE policy_id=? AND version=? GROUP BY username", (p["id"], p["version"])):
        if a["ts"] >= cutoff: acks[a["username"]] = a
    pop = population(p); over = [x for x in pop if x not in acks]
    return {"pop": pop, "current": acks, "overdue": over, "pct": round(100 * (len(pop) - len(over)) / len(pop)) if pop else 100}

@router.get("/compliance/policies", response_class=HTMLResponse)
def policies_page(request: Request, msg: str = "", u=Depends(user)):
    staff(u)
    pols = q("SELECT * FROM cmp_policies WHERE active=1 ORDER BY lower(name)")
    for p in pols:
        s = policy_status(p); p.update(pct=s["pct"], overdue=s["overdue"], n_pop=len(s["pop"]), mine=s["current"].get(u["username"]), required=u["username"] in s["pop"])
        p["renew_by"] = (dt.datetime.fromisoformat(p["mine"]["ts"]) + dt.timedelta(days=p["renewal_days"] or 365)).date().isoformat() if p["mine"] else None
    return render(request, "cmp_policies.html", u, pols=pols, msg=msg, can_w=has(u, ("ISSO",)))

@router.post("/compliance/policies/new")
def policy_new(u=Depends(user), name: str = Form(...), kind: str = Form("Policy"), version: str = Form("1.0"), effective_date: str = Form(""), renewal_days: str = Form("365"),
               summary: str = Form(""), required_groups: str = Form("")):
    need(u, ("ISSO",), "manage policies")
    if not name.strip(): raise HTTPException(400, "A name is required")
    pid = ex("INSERT INTO cmp_policies(org_id, name, kind, version, effective_date, renewal_days, summary, required_groups, created, who) VALUES(NULL,?,?,?,?,?,?,?,?,?)",
             (name.strip()[:200], kind if kind in ("Policy", "Training") else "Policy", version.strip()[:20] or "1.0", _date(effective_date) or today(), _int(renewal_days) or 365,
              summary.strip()[:4000], required_groups.strip()[:200], now(), u["username"]))
    audit(u, f"compliance: policy #{pid} created"); return go("/compliance/policies", "Policy / training added")

@router.post("/compliance/policies/{pid:int}/version")
def policy_version(pid: int, u=Depends(user), version: str = Form(...), summary: str = Form("")):
    need(u, ("ISSO",), "manage policies"); p = _get("cmp_policies", pid, "Policy")
    if not version.strip() or version.strip() == p["version"]: return go("/compliance/policies", "Enter a new version number")
    ex("UPDATE cmp_policies SET version=?, effective_date=?, summary=COALESCE(NULLIF(?,''), summary) WHERE id=?", (version.strip()[:20], today(), summary.strip()[:4000], pid))
    audit(u, f"compliance: policy #{pid} new version {version.strip()[:20]}"); return go("/compliance/policies", f"{p['name']} is now version {version.strip()} (everyone re-acknowledges)")

@router.post("/compliance/policies/{pid:int}/ack")
def policy_ack(pid: int, u=Depends(user), password: str = Form("")):
    staff(u); p = _get("cmp_policies", pid, "Policy")
    from . import approvals
    rec, err = approvals.sign(u, password, "policyack", pid, "Acknowledged", f"version {p['version']}", force=True)
    if err: return go("/compliance/policies", err)
    ex("INSERT INTO cmp_policy_acks(policy_id, username, version, ts, esign_id) VALUES(?,?,?,?,?)", (pid, u["username"], p["version"], now(), rec["id"]))
    audit(u, f"compliance: policy #{pid} v{p['version']} acknowledged (e-sign #{rec['id']})"); return go("/compliance/policies", f"Thank you: {p['name']} v{p['version']} acknowledged (e-signed)")

# ======================= Calendar =======================
def calendar_events(horizon=120, past=60):
    t0, t1 = (dt.date.today() - dt.timedelta(days=past)).isoformat(), (dt.date.today() + dt.timedelta(days=horizon)).isoformat()
    ev = []
    def add(d, kind, title, href):
        if d and t0 <= d[:10] <= t1: ev.append({"date": d[:10], "kind": kind, "title": title, "href": href, "overdue": d[:10] < today()})
    for r in _rows("SELECT id, poam_key, title, scheduled_completion, milestones FROM cmp_poam WHERE status NOT IN ('Closed','Risk Accepted')"):
        add(r["scheduled_completion"], "POA&M", f"{r['poam_key']} scheduled completion: {r['title']}", f"/compliance/poam/{r['id']}")
        for line in (r["milestones"] or "").splitlines():
            m = re.match(r"\s*(\d{4}-\d{2}-\d{2})\s*[-:]?\s*(.*)", line)
            if m: add(m.group(1), "POA&M milestone", f"{r['poam_key']}: {m.group(2) or 'milestone'}", f"/compliance/poam/{r['id']}")
    for r in _rows("SELECT id, cdrl_no, title, due_date, status FROM cmp_cdrl WHERE status<>'Customer Accepted'"):
        add(r["due_date"], "CDRL", f"{r['cdrl_no']} {r['title']} ({r['status']})", f"/compliance/cdrl/{r['id']}")
    for r in _rows("SELECT id, name, due_date FROM cmp_ar_campaigns WHERE status='Open'"): add(r["due_date"], "Access review", r["name"], f"/compliance/access-reviews/{r['id']}")
    for r in _rows("SELECT id, capa_key, title, due_date FROM cmp_capa WHERE status<>'Verified & Closed'"): add(r["due_date"], "CAPA", f"{r['capa_key']} {r['title']}", "/compliance/capa")
    for p in _rows("SELECT id, name, review_days, last_reviewed, created FROM cmp_dr_plans"):
        base = (p["last_reviewed"] or (p["created"] or today()))[:10]
        add((dt.date.fromisoformat(base) + dt.timedelta(days=p["review_days"] or 365)).isoformat(), "DR test / review", f"DR plan review: {p['name']}", "/compliance/dr")
    for p in _rows("SELECT id, name, renewal_days FROM cmp_policies WHERE active=1"):
        for a in _rows("SELECT username, MAX(ts) ts FROM cmp_policy_acks WHERE policy_id=? GROUP BY username", (p["id"],)):
            add((dt.datetime.fromisoformat(a["ts"]) + dt.timedelta(days=p["renewal_days"] or 365)).date().isoformat(), "Policy / training renewal", f"{p['name']}: {a['username']}", "/compliance/policies")
    for r in _rows("SELECT id, title, next_review FROM kb_articles WHERE status='Published' AND next_review IS NOT NULL"): add(r["next_review"], "KB review", r["title"], f"/kb/{r['id']}")
    for r in _rows("SELECT id, name, host, not_after FROM certs WHERE not_after IS NOT NULL"): add(r["not_after"], "Certificate renewal", r["name"] or r["host"], f"/certs/{r['id']}")
    for r in _rows("SELECT id, name, renewal_date FROM contracts WHERE renewal_date IS NOT NULL"): add(r["renewal_date"], "Contract renewal", r["name"], "/licenses")
    for r in _rows("SELECT id, name, end_date FROM fin_customer_contracts WHERE end_date IS NOT NULL"): add(r["end_date"], "Contract renewal", r["name"], "/finance")
    for r in _rows("SELECT id, title, due_date, kind FROM cmp_audit_dates"): add(r["due_date"], r["kind"] or "Audit", r["title"], "/compliance/calendar")
    return sorted(ev, key=lambda e: (e["date"], e["kind"], e["title"]))

@router.get("/compliance/calendar", response_class=HTMLResponse)
def calendar_page(request: Request, kind: str = "", msg: str = "", u=Depends(user)):
    staff(u); ev = calendar_events(); kinds = sorted({e["kind"] for e in ev}, key=str.lower)
    if kind: ev = [e for e in ev if e["kind"] == kind]
    months = {}
    for e in ev: months.setdefault(e["date"][:7], []).append(e)
    return render(request, "cmp_calendar.html", u, months=months, kinds=kinds, kind=kind, msg=msg, n=len(ev), n_over=sum(1 for e in ev if e["overdue"]), can_w=has(u, STAFF_W), orgs=org_choices(u))

@router.post("/compliance/calendar/new")
def calendar_new(u=Depends(user), title: str = Form(...), due_date: str = Form(...), kind: str = Form("Audit"), notes: str = Form(""), org_id: str = Form("")):
    need(u, STAFF_W, "add audit dates")
    if not title.strip(): raise HTTPException(400, "A title is required")
    ex("INSERT INTO cmp_audit_dates(org_id, title, due_date, kind, notes, ts, who) VALUES(?,?,?,?,?,?,?)", (org_for_write(u, org_id), title.strip()[:200], _date(due_date, True), (kind.strip() or "Audit")[:40], notes.strip()[:1000], now(), u["username"]))
    audit(u, "compliance: audit date added"); return go("/compliance/calendar", "Audit date added")

# ======================= ISO/IEC 20000-1 + ITIL evidence index =======================
def _ev(label, sql, href, args=()): return {"label": label, "sql": sql, "href": href, "args": args}
def iso_clauses():
    T = today()
    return [
        ("4", "Context of the organization & SMS scope", [_ev("Services in the catalogue", "SELECT COUNT(*) n FROM services", "/services"), _ev("Customers / interested parties", "SELECT COUNT(*) n FROM orgs", "/orgs")]),
        ("5", "Leadership: service management policy, roles & responsibilities", [_ev("Active policies", "SELECT COUNT(*) n FROM cmp_policies WHERE active=1", "/compliance/policies"), _ev("People with roles in the directory", "SELECT COUNT(*) n FROM people WHERE status<>'Offboarded'", "/people")]),
        ("6.1", "Planning: actions to address risks & opportunities", [_ev("POA&M / risk register items", "SELECT COUNT(*) n FROM cmp_poam", "/compliance/poam")]),
        ("7.2", "Support: competence & awareness (training sign-offs)", [_ev("Policy / training acknowledgements", "SELECT COUNT(*) n FROM cmp_policy_acks", "/compliance/policies")]),
        ("7.5", "Support: documented information", [_ev("Published knowledge articles", "SELECT COUNT(*) n FROM kb_articles WHERE status='Published'", "/kb")]),
        ("8.1", "Operational planning & control", [_ev("Projects", "SELECT COUNT(*) n FROM projects", "/projects")]),
        ("8.2", "Service portfolio (catalogue, assets, configuration)", [_ev("Catalogue services", "SELECT COUNT(*) n FROM services", "/services"), _ev("CMDB configuration items", "SELECT COUNT(*) n FROM assets", "/assets")]),
        ("8.3", "Relationship & agreement (business relationship, SLAs, suppliers)", [_ev("Contract deliverables (CDRL)", "SELECT COUNT(*) n FROM cmp_cdrl", "/compliance/cdrl"), _ev("SLA policies", "SELECT COUNT(*) n FROM sla_policies", "/itsm/sla"), _ev("Supplier records", "SELECT COUNT(*) n FROM vendors", "/vendors")]),
        ("8.4", "Supply & demand: budgeting & accounting", [_ev("Purchase orders", "SELECT COUNT(*) n FROM fin_orders", "/finance/procurement")]),
        ("8.5", "Service design, build & transition: change & release", [_ev("Change records", "SELECT COUNT(*) n FROM changes", "/changes")]),
        ("8.6", "Resolution & fulfilment: incident, service request & problem", [_ev("Incidents", "SELECT COUNT(*) n FROM tickets WHERE COALESCE(ticket_type,'Incident')='Incident'", "/tickets"),
                                                                                _ev("Service requests", "SELECT COUNT(*) n FROM tickets WHERE ticket_type='Service Request'", "/tickets"), _ev("Problem records (PRB)", "SELECT COUNT(*) n FROM problems", "/problems")]),
        ("8.7.1", "Service availability management", [_ev("Monitored assets", "SELECT COUNT(*) n FROM assets WHERE status IN ('up','down','warn')", "/monitoring")]),
        ("8.7.2", "Service continuity management (DR)", [_ev("Continuity plans", "SELECT COUNT(*) n FROM cmp_dr_plans", "/compliance/dr"), _ev("Passed failover / tabletop tests", "SELECT COUNT(*) n FROM cmp_dr_tests WHERE result='Pass'", "/compliance/dr")]),
        ("8.7.3", "Information security management", [_ev("Completed access reviews", "SELECT COUNT(*) n FROM cmp_ar_campaigns WHERE status='Completed'", "/compliance/access-reviews"), _ev("Security findings tracked", "SELECT COUNT(*) n FROM findings", "/findings")]),
        ("9.1", "Monitoring, measurement, analysis & evaluation", [_ev("Saved QBR / monthly report snapshots", "SELECT COUNT(*) n FROM cmp_qbr_snapshots", "/reports/qbr")]),
        ("9.2", "Internal audit", [_ev("Audit log entries (hash-chained)", "SELECT COUNT(*) n FROM audit WHERE hash IS NOT NULL", "/audit"), _ev("Scheduled audit dates", "SELECT COUNT(*) n FROM cmp_audit_dates", "/compliance/calendar")]),
        ("9.3", "Management review", [_ev("Accepted contract deliverables", "SELECT COUNT(*) n FROM cmp_cdrl WHERE status='Customer Accepted'", "/compliance/cdrl")]),
        ("9.4", "Service reporting", [_ev("Submitted / accepted deliverables", "SELECT COUNT(*) n FROM cmp_cdrl WHERE status IN ('Submitted','Customer Accepted')", "/compliance/cdrl")]),
        ("10.1", "Nonconformity & corrective action (CAPA)", [_ev("Corrective / preventive actions", "SELECT COUNT(*) n FROM cmp_capa WHERE kind IN ('Corrective','Preventive')", "/compliance/capa"), _ev("Verified effective", "SELECT COUNT(*) n FROM cmp_capa WHERE status='Verified & Closed'", "/compliance/capa")]),
        ("10.2", "Continual improvement", [_ev("Continual improvement initiatives", "SELECT COUNT(*) n FROM cmp_capa WHERE kind='Continual Improvement'", "/compliance/capa")]),
    ]
ITIL = [("Change enablement", "8.5"), ("Continual improvement", "10.2"), ("Incident management", "8.6"), ("Information security management", "8.7.3"), ("IT asset management", "8.2"),
        ("Knowledge management", "7.5"), ("Monitoring & event management", "8.7.1"), ("Problem management", "8.6"), ("Relationship management", "8.3"), ("Risk management", "6.1"),
        ("Service catalogue management", "8.2"), ("Service continuity management", "8.7.2"), ("Service level management", "8.3"), ("Service request management", "8.6"),
        ("Supplier management", "8.3"), ("Workforce & talent management", "7.2")]

def iso_index():
    out = []
    for cid, title, evs in iso_clauses():
        items = [dict(label=e["label"], href=e["href"], n=_cnt(e["sql"], e["args"])) for e in evs]
        have = sum(1 for i in items if i["n"]); st = "Evidenced" if have == len(items) else "Partial" if have else "Gap"
        out.append({"clause": cid, "title": title, "ev": items, "status": st})
    by = {c["clause"]: c for c in out}
    itil = [{"practice": p, "clause": c, "status": by[c]["status"], "ev": by[c]["ev"]} for p, c in ITIL]
    summ = {s: sum(1 for c in out if c["status"] == s) for s in ("Evidenced", "Partial", "Gap")}
    return out, itil, summ

@router.get("/reports/iso", response_class=HTMLResponse)
def iso_page(request: Request, u=Depends(user)):
    staff(u); cl, itil, summ = iso_index()
    return render(request, "cmp_iso.html", u, clauses=cl, itil=itil, summ=summ, can_verify=has(u, ("ISSO", "Auditor")))

@router.get("/reports/iso/export.html")
def iso_export(request: Request, u=Depends(user)):
    staff(u); cl, itil, summ = iso_index()
    from ..main import T
    html = T.get_template("cmp_iso_export.html").render(clauses=cl, itil=itil, summ=summ, generated=now(), who=u["username"])
    audit(u, "compliance: ISO/ITIL evidence index exported")
    return Response(html, media_type="text/html", headers={"Content-Disposition": f"attachment; filename=iso20000-evidence-index-{today()}.html"})

# ======================= QBR / monthly executive report =======================
def _ow(table, org):
    """org: '' = all in scope, 'internal' = NULL org, digits = that org. -> (sql fragment, args)"""
    if "org_id" not in cols(table) or org == "": return "", ()
    if org == "internal": return " AND org_id IS NULL", ()
    return " AND org_id=?", (int(org),)

def _org_mode(table, org):
    """Same three cases as _ow: 'all' (no filter), 'internal' (NULL org), 'org' (one org id)."""
    if "org_id" not in cols(table) or org == "": return "all", ()
    if org == "internal": return "internal", ()
    return "org", (int(org),)

def build_qbr(org, since, until):
    w = lambda t: _org_mode(t, org)
    tm, ta = w("tickets"); rng = (since, until + " 23:59:59")
    tickets = _cnt({
        "all": "SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ?",
        "internal": "SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ? AND org_id IS NULL",
        "org": "SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ? AND org_id=?",
    }[tm], rng + ta)
    inc = _cnt({
        "all": "SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ? AND COALESCE(ticket_type,'Incident')='Incident'",
        "internal": "SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ? AND COALESCE(ticket_type,'Incident')='Incident' AND org_id IS NULL",
        "org": "SELECT COUNT(*) n FROM tickets WHERE created BETWEEN ? AND ? AND COALESCE(ticket_type,'Incident')='Incident' AND org_id=?",
    }[tm], rng + ta)
    resolved = _rows({
        "all": "SELECT created, resolved_ts, due FROM tickets WHERE resolved_ts IS NOT NULL AND resolved_ts BETWEEN ? AND ?",
        "internal": "SELECT created, resolved_ts, due FROM tickets WHERE resolved_ts IS NOT NULL AND resolved_ts BETWEEN ? AND ? AND org_id IS NULL",
        "org": "SELECT created, resolved_ts, due FROM tickets WHERE resolved_ts IS NOT NULL AND resolved_ts BETWEEN ? AND ? AND org_id=?",
    }[tm], rng + ta)
    hrs = [(dt.datetime.fromisoformat(r["resolved_ts"][:19]) - dt.datetime.fromisoformat(r["created"][:19])).total_seconds() / 3600 for r in resolved if r["created"]]
    met = sum(1 for r in resolved if not r["due"] or r["resolved_ts"][:19] <= r["due"][:19])
    am, aa = w("assets")
    mon = _rows({
        "all": "SELECT status FROM assets WHERE status IN ('up','down','warn')",
        "internal": "SELECT status FROM assets WHERE status IN ('up','down','warn') AND org_id IS NULL",
        "org": "SELECT status FROM assets WHERE status IN ('up','down','warn') AND org_id=?",
    }[am], aa)
    up = sum(1 for r in mon if r["status"] in ("up", "warn"))
    pend = _rows({
        "all": "SELECT p.pending_security FROM asset_patch_status p JOIN assets a ON a.id=p.asset_id WHERE 1=1",
        "internal": "SELECT p.pending_security FROM asset_patch_status p JOIN assets a ON a.id=p.asset_id WHERE 1=1 AND a.org_id IS NULL",
        "org": "SELECT p.pending_security FROM asset_patch_status p JOIN assets a ON a.id=p.asset_id WHERE 1=1 AND a.org_id=?",
    }[am], aa)
    comp = _rows({
        "all": "SELECT lower(c.status) s, COUNT(*) n FROM compliance c JOIN assets a ON a.id=c.asset_id WHERE 1=1 GROUP BY lower(c.status)",
        "internal": "SELECT lower(c.status) s, COUNT(*) n FROM compliance c JOIN assets a ON a.id=c.asset_id WHERE 1=1 AND a.org_id IS NULL GROUP BY lower(c.status)",
        "org": "SELECT lower(c.status) s, COUNT(*) n FROM compliance c JOIN assets a ON a.id=c.asset_id WHERE 1=1 AND a.org_id=? GROUP BY lower(c.status)",
    }[am], aa)
    cpass = sum(r["n"] for r in comp if r["s"] in ("pass", "passed", "compliant")); ctot = sum(r["n"] for r in comp)
    cm, ca = w("changes")
    chg = _rows({
        "all": "SELECT status, COUNT(*) n FROM changes WHERE COALESCE(start, '') BETWEEN ? AND ? GROUP BY status ORDER BY status",
        "internal": "SELECT status, COUNT(*) n FROM changes WHERE COALESCE(start, '') BETWEEN ? AND ? AND org_id IS NULL GROUP BY status ORDER BY status",
        "org": "SELECT status, COUNT(*) n FROM changes WHERE COALESCE(start, '') BETWEEN ? AND ? AND org_id=? GROUP BY status ORDER BY status",
    }[cm], rng + ca)
    pm, pa = w("projects")
    projects = _rows({
        "all": "SELECT id, name, status, finish FROM projects WHERE COALESCE(status,'') NOT IN ('Closed','Done','Cancelled','Complete') ORDER BY lower(name) LIMIT 15",
        "internal": "SELECT id, name, status, finish FROM projects WHERE COALESCE(status,'') NOT IN ('Closed','Done','Cancelled','Complete') AND org_id IS NULL ORDER BY lower(name) LIMIT 15",
        "org": "SELECT id, name, status, finish FROM projects WHERE COALESCE(status,'') NOT IN ('Closed','Done','Cancelled','Complete') AND org_id=? ORDER BY lower(name) LIMIT 15",
    }[pm], pa)
    h90 = (dt.date.today() + dt.timedelta(days=90)).isoformat(); ren = []
    for r in _rows({
        "all": "SELECT name, eol_date d FROM assets WHERE eol_date IS NOT NULL AND eol_date<>'' AND substr(eol_date,1,10) <= ? ORDER BY eol_date LIMIT 15",
        "internal": "SELECT name, eol_date d FROM assets WHERE eol_date IS NOT NULL AND eol_date<>'' AND substr(eol_date,1,10) <= ? AND org_id IS NULL ORDER BY eol_date LIMIT 15",
        "org": "SELECT name, eol_date d FROM assets WHERE eol_date IS NOT NULL AND eol_date<>'' AND substr(eol_date,1,10) <= ? AND org_id=? ORDER BY eol_date LIMIT 15",
    }[am], (h90,) + aa): ren.append(("End of life", r["name"], r["d"][:10]))
    ccm, cca = w("certs")
    for r in _rows({
        "all": "SELECT COALESCE(name, host) name, not_after d FROM certs WHERE not_after IS NOT NULL AND substr(not_after,1,10) <= ? ORDER BY not_after LIMIT 15",
        "internal": "SELECT COALESCE(name, host) name, not_after d FROM certs WHERE not_after IS NOT NULL AND substr(not_after,1,10) <= ? AND org_id IS NULL ORDER BY not_after LIMIT 15",
        "org": "SELECT COALESCE(name, host) name, not_after d FROM certs WHERE not_after IS NOT NULL AND substr(not_after,1,10) <= ? AND org_id=? ORDER BY not_after LIMIT 15",
    }[ccm], (h90,) + cca): ren.append(("Certificate", r["name"], r["d"][:10]))
    for r in _rows("SELECT name, renewal_date d FROM contracts WHERE renewal_date IS NOT NULL AND substr(renewal_date,1,10) <= ? ORDER BY renewal_date LIMIT 10", (h90,)) if org in ("", "internal") else []: ren.append(("Contract", r["name"], r["d"][:10]))
    fm, fa = w("fin_customer_contracts")
    for r in _rows({
        "all": "SELECT name, end_date d FROM fin_customer_contracts WHERE end_date IS NOT NULL AND substr(end_date,1,10) <= ? ORDER BY end_date LIMIT 10",
        "internal": "SELECT name, end_date d FROM fin_customer_contracts WHERE end_date IS NOT NULL AND substr(end_date,1,10) <= ? AND org_id IS NULL ORDER BY end_date LIMIT 10",
        "org": "SELECT name, end_date d FROM fin_customer_contracts WHERE end_date IS NOT NULL AND substr(end_date,1,10) <= ? AND org_id=? ORDER BY end_date LIMIT 10",
    }[fm], (h90,) + fa): ren.append(("Customer contract", r["name"], r["d"][:10]))
    qm, qa = w("cmp_poam")
    poam = {r["severity"]: r["n"] for r in _rows({
        "all": "SELECT severity, COUNT(*) n FROM cmp_poam WHERE status NOT IN ('Closed','Risk Accepted') GROUP BY severity",
        "internal": "SELECT severity, COUNT(*) n FROM cmp_poam WHERE status NOT IN ('Closed','Risk Accepted') AND org_id IS NULL GROUP BY severity",
        "org": "SELECT severity, COUNT(*) n FROM cmp_poam WHERE status NOT IN ('Closed','Risk Accepted') AND org_id=? GROUP BY severity",
    }[qm], qa)}
    dm, da = w("cmp_cdrl")
    cdrl = {r["status"]: r["n"] for r in _rows({
        "all": "SELECT status, COUNT(*) n FROM cmp_cdrl WHERE 1=1 GROUP BY status",
        "internal": "SELECT status, COUNT(*) n FROM cmp_cdrl WHERE 1=1 AND org_id IS NULL GROUP BY status",
        "org": "SELECT status, COUNT(*) n FROM cmp_cdrl WHERE 1=1 AND org_id=? GROUP BY status",
    }[dm], da)}
    return {"org": "All customers in scope" if org == "" else "Internal" if org == "internal" else orgname(int(org)), "since": since, "until": until, "generated": now(),
            "tickets": tickets, "incidents": inc, "resolved": len(resolved), "mttr": round(sum(hrs) / len(hrs), 1) if hrs else None,
            "sla": round(100 * met / len(resolved), 1) if resolved else None, "uptime": round(100 * up / len(mon), 1) if mon else None, "monitored": len(mon),
            "patch_assets": len(pend), "patch_current": sum(1 for r in pend if not r["pending_security"]), "patch_pending": sum((r["pending_security"] or 0) for r in pend),
            "harden_pct": round(100 * cpass / ctot, 1) if ctot else None, "harden_total": ctot, "changes": chg, "n_changes": sum(r["n"] for r in chg), "projects": projects,
            "renewals": sorted(ren, key=lambda x: x[2]), "poam": {s: poam.get(s, 0) for s in LEVELS}, "cdrl": {s: cdrl.get(s, 0) for s in CDRL_FLOW}}

def _qbr_args(org, since, until, period):
    d = dt.date.today()
    if period == "quarter":
        qs = dt.date(d.year, 3 * ((d.month - 1) // 3) + 1, 1); since, until = since or qs.isoformat(), until or d.isoformat()
    since = _date(since) or (d - dt.timedelta(days=30)).isoformat(); until = _date(until) or d.isoformat()
    if org not in ("", "internal") and not org.isdigit(): org = ""
    return org, since, until

_PII_BLOCK = re.compile(r"<(section|div|tr|p|table)\b[^>]*\bdata-pii\b[^>]*>.*?</\1>", re.S | re.I)

def snapshot_html(s, pii: bool) -> str:
    """The one view of a saved report, used by the screen and by GET /api/v1/reports/{id}: secrets masked (cfgredact), and personal-detail sections
    (data-pii, plus 'Prepared by') only when pii is True."""
    import html as _h
    from . import cfgredact
    raw = s.get("html") or ""
    if not pii: raw = _PII_BLOCK.sub("", raw)
    out = cfgredact.redact(raw)
    if not pii: return out
    who = f'<section data-pii="1" class="qbr-prepared"><h2>Prepared by</h2><p>{_h.escape(s.get("who") or "")} · {_h.escape(s.get("created") or "")}</p></section>'
    return out.replace("</body>", who + "</body>", 1) if "</body>" in out else out + who

def qbr_html(r):
    from ..main import T
    return T.get_template("cmp_qbr_export.html").render(r=r)

def _qbr_guard(u, org):
    need(u, CDRL_VIEW, "run executive reports")
    if org.isdigit() and not u.get("is_platform_admin"): ten.require_org_access(u, int(org), write=False)

@router.get("/reports/qbr", response_class=HTMLResponse)
def qbr_page(request: Request, org: str = "", since: str = "", until: str = "", period: str = "30d", msg: str = "", u=Depends(user)):
    org, since, until = _qbr_args(org, since, until, period); _qbr_guard(u, org); r = build_qbr(org, since, until)
    return render(request, "cmp_qbr.html", u, r=r, org=org, since=since, until=until, period=period, orgs=org_choices(u), msg=msg, can_w=has(u, CDRL_W),
                  snaps=q("SELECT id, title, org_id, created, sha256, cdrl_id FROM cmp_qbr_snapshots ORDER BY id DESC LIMIT 10"),
                  cdrls=q("SELECT id, cdrl_no, title FROM cmp_cdrl WHERE status IN ('Draft','Internal Review') ORDER BY cdrl_no") if has(u, CDRL_W) else [])

@router.get("/reports/qbr/export.html")
def qbr_export(org: str = "", since: str = "", until: str = "", period: str = "30d", u=Depends(user)):
    org, since, until = _qbr_args(org, since, until, period); _qbr_guard(u, org)
    audit(u, "compliance: QBR report exported")
    return Response(qbr_html(build_qbr(org, since, until)), media_type="text/html", headers={"Content-Disposition": f"attachment; filename=executive-report-{since}-to-{until}.html"})

@router.post("/reports/qbr/snapshot")
def qbr_snapshot(u=Depends(user), org: str = Form(""), since: str = Form(""), until: str = Form(""), cdrl_id: str = Form("")):
    org, since, until = _qbr_args(org, since, until, ""); _qbr_guard(u, org); need(u, CDRL_W, "save report snapshots")
    r = build_qbr(org, since, until); html = qbr_html(r); oid = int(org) if org.isdigit() else None
    if oid and not u.get("is_platform_admin"): ten.require_org_access(u, oid, write=True)
    sid = ex("INSERT INTO cmp_qbr_snapshots(org_id, title, period_from, period_to, html, sha256, created, who) VALUES(?,?,?,?,?,?,?,?)",
             (oid, f"Executive report: {r['org']} {since} to {until}", since, until, html, hashlib.sha256(html.encode()).hexdigest(), now(), u["username"]))
    msg = "Snapshot saved"
    if _int(cdrl_id):
        c = _get("cmp_cdrl", int(cdrl_id), "Deliverable"); _guard_row(u, c)
        if (c["org_id"] or None) != oid: return go("/reports/qbr", "Snapshot saved, but not attached: the deliverable belongs to a different customer")
        ex("UPDATE cmp_cdrl SET snapshot_id=?, updated=? WHERE id=?", (sid, now(), c["id"])); ex("UPDATE cmp_qbr_snapshots SET cdrl_id=? WHERE id=?", (c["id"], sid))
        _cdrl_log(c["id"], u["username"], "Attached report", f"QBR snapshot #{sid}"); msg += f" and attached to {c['cdrl_no']}"
    audit(u, f"compliance: QBR snapshot #{sid} saved"); return go("/reports/qbr", msg)

@router.get("/reports/qbr/snapshots/{sid:int}", response_class=HTMLResponse)
def qbr_snap_view(sid: int, u=Depends(user)):
    need(u, CDRL_VIEW, "view report snapshots"); s = _get("cmp_qbr_snapshots", sid, "Snapshot"); return HTMLResponse(snapshot_html(dict(s), pii=True))

# ======================= Audit integrity API =======================
def audit_verify_result():
    from . import auditlog
    v = auditlog.verify()
    bad = v["first_bad_row"] or v.get("missing_id")
    st = "VALID" if v["ok"] and not v.get("missing_id") else "BROKEN"
    msg = f"VALID ({v['rows_checked']} chained entries verified)" if st == "VALID" else (
        f"BROKEN: first tampered / broken row id {bad}" if bad else f"BROKEN: signed chain head #{v['first_bad_anchor']} does not match")
    return {"status": st, "message": msg, "entries_verified": v["rows_checked"], "first_broken_row": bad, "pending": v["pending"],
            "anchors_ok": v["anchors_ok"], "anchors_bad": v["anchors_bad"], "head": v["head"], "checked_at": v["checked_at"], "algorithm": "SHA-256(prev_hash|id|ts|who|action)"}

@router.api_route("/api/audit/verify", methods=["GET", "POST"])
async def api_audit_verify(request: Request, u=Depends(user)):
    staff(u); require(u, "ISSO", "Auditor")
    if request.method == "POST":   # CSRFMiddleware enforces this too; kept as defense in depth for a browser-only endpoint
        import hmac
        from ..security import CSRF_SESSION_KEY
        got = request.headers.get("x-csrf-token") or request.headers.get("x-csrftoken")
        if not got:
            try: got = (await request.form()).get("csrf_token")
            except Exception: got = None
        exp = request.session.get(CSRF_SESSION_KEY)
        if not (got and exp and hmac.compare_digest(str(got), str(exp))): raise HTTPException(403, "CSRF validation failed")
    r = audit_verify_result(); audit(u, f"Audit integrity verified via API: {r['status']}")
    return JSONResponse(r)

# ======================= Hub overview =======================
def hub_kpis(u):
    """The KPI numbers of the Compliance Hub page; the compliance workspace (B-17) reads the same function."""
    return {"poam_open": _cnt("SELECT COUNT(*) n FROM cmp_poam WHERE status NOT IN ('Closed','Risk Accepted')"),
         "poam_over": _cnt("SELECT COUNT(*) n FROM cmp_poam WHERE status NOT IN ('Closed','Risk Accepted') AND scheduled_completion < ?", (today(),)),
         "capa_open": _cnt("SELECT COUNT(*) n FROM cmp_capa WHERE status<>'Verified & Closed'"),
         "cdrl_due": _cnt("SELECT COUNT(*) n FROM cmp_cdrl WHERE status IN ('Draft','Internal Review')"),
         "dr_plans": _cnt("SELECT COUNT(*) n FROM cmp_dr_plans"), "ar_open": _cnt("SELECT COUNT(*) n FROM cmp_ar_campaigns WHERE status='Open'"),
         "feed": len(_feed_candidates()) if has(u, STAFF_W) else 0}

# /compliance/hub is now the ISSO roll-up (B-72, app/p4/issorollup.py); hub_kpis below still feeds the compliance workspace.

# ======================= e-sign snapshots + search =======================
def snapshot(kind, ref):
    if kind == "cdrl": return dict(q("SELECT id, org_id, cdrl_no, title, contract, due_date, status, snapshot_id, submitted_ts FROM cmp_cdrl WHERE id=?", (ref,), one=True) or {})
    if kind == "accessreview":
        c = dict(q("SELECT id, org_id, name, period, status FROM cmp_ar_campaigns WHERE id=?", (ref,), one=True) or {})
        c["items"] = [dict(r) for r in q("SELECT username, decision, decided_by FROM cmp_ar_items WHERE campaign_id=? ORDER BY id", (ref,))]; return c
    if kind == "policyack": return dict(q("SELECT id, name, version, effective_date FROM cmp_policies WHERE id=?", (ref,), one=True) or {})
    return {}

def search(u, like, K, add):
    if _nav.is_customer_only(u): return
    for r in _rows("SELECT id, poam_key, title, status FROM cmp_poam WHERE title LIKE ? OR poam_key=? OR poam_key LIKE ? ORDER BY id DESC LIMIT 6", (like, K, K + "%")):
        add("POA&M", f"{r['poam_key']} {r['title']}", r["status"], f"/compliance/poam/{r['id']}")
    for r in _rows("SELECT id, capa_key, title, status FROM cmp_capa WHERE title LIKE ? OR capa_key=? OR capa_key LIKE ? ORDER BY id DESC LIMIT 6", (like, K, K + "%")):
        add("CAPA", f"{r['capa_key']} {r['title']}", r["status"], "/compliance/capa")
    if has(u, CDRL_VIEW):
        for r in _rows("SELECT id, cdrl_no, title, status FROM cmp_cdrl WHERE title LIKE ? OR cdrl_no=? OR contract LIKE ? ORDER BY id DESC LIMIT 6", (like, K, like)):
            add("Deliverable (CDRL)", f"{r['cdrl_no']} {r['title']}", r["status"], f"/compliance/cdrl/{r['id']}")
    for r in _rows("SELECT id, name, tier FROM cmp_dr_plans WHERE name LIKE ? ORDER BY lower(name) LIMIT 6", (like,)):
        add("DR plan", r["name"], r["tier"] or "Continuity plan", "/compliance/dr")
    for r in _rows("SELECT id, name, kind, version FROM cmp_policies WHERE active=1 AND name LIKE ? ORDER BY lower(name) LIMIT 6", (like,)):
        add("Policy", r["name"], f"{r['kind']} v{r['version']}", "/compliance/policies")

JINJA = {"cmp_portal_deliverables": portal_deliverables}


# ── Pillar 118: POA&M Remediation & Disaster Recovery Plan Currency Auditor ───

def audit_poam_dr_plan_currency(*, top_n: int = 25) -> dict:
    """Audit cmp_poam and cmp_dr_plans for overdue open POA&M items, unowned POA&Ms, and overdue DR plan reviews."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    today = now.date().isoformat()
    try:
        poams = [dict(r) for r in q("SELECT id, poam_key, title, severity, owner, scheduled_completion, status FROM cmp_poam WHERE lower(COALESCE(status,'')) NOT IN ('closed','completed','mitigated') LIMIT 500")]
    except Exception:
        poams = []
    try:
        dr_plans = [dict(r) for r in q("SELECT id, name, rto_min, rpo_min, owner, review_days, last_reviewed FROM cmp_dr_plans LIMIT 500")]
    except Exception:
        dr_plans = []
    overdue_poam = [x for x in poams if (x.get("scheduled_completion") or "").strip() and (x.get("scheduled_completion") or "")[:10] < today]
    unowned_poam = [x for x in poams if not (x.get("owner") or "").strip()]
    overdue_dr = []
    for dr in dr_plans:
        rd = int(dr.get("review_days") or 365)
        cutoff = (now - timedelta(days=rd)).date().isoformat()
        if not (dr.get("last_reviewed") or "").strip() or (dr.get("last_reviewed") or "")[:10] < cutoff:
            overdue_dr.append(dr)
    findings = []
    for x in overdue_poam[:top_n]:
        findings.append({
            "severity": "high",
            "category": "overdue_open_poam",
            "poam_id": x.get("id"),
            "detail": f"Open POA&M '{x.get('poam_key') or x.get('title')}' missed scheduled completion ({x.get('scheduled_completion')}).",
        })
    for x in unowned_poam[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "unowned_open_poam",
            "poam_id": x.get("id"),
            "detail": f"Open POA&M '{x.get('poam_key') or x.get('title')}' has no assigned owner.",
        })
    for dr in overdue_dr[:top_n]:
        findings.append({
            "severity": "high",
            "category": "dr_plan_review_overdue",
            "dr_plan_id": dr.get("id"),
            "detail": f"DR plan '{dr.get('name')}' last reviewed '{dr.get('last_reviewed') or 'never'}' exceeds {dr.get('review_days') or 365}d cadence.",
        })
    score = 100
    score -= min(40, len(overdue_poam) * 15)
    score -= min(35, len(overdue_dr) * 15)
    score -= min(25, len(unowned_poam) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.poam_dr_plan_currency.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "open_poams": len(poams),
            "overdue_poams": len(overdue_poam),
            "unowned_poams": len(unowned_poam),
            "total_dr_plans": len(dr_plans),
            "overdue_dr_plans": len(overdue_dr),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/poam-dr-plan-currency-audit")
def api_poam_dr_plan_currency_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_poam_dr_plan_currency(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# POA&M Remediation & Disaster Recovery Plan Currency ({data['grade']} / {data['score']})",
            f"- Open POA&Ms: {sm['open_poams']} (overdue {sm['overdue_poams']}, unowned {sm['unowned_poams']}) | DR Plans: {sm['total_dr_plans']} (overdue review {sm['overdue_dr_plans']})",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
