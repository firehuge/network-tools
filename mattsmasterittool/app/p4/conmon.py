"""Continuous monitoring: FedRAMP ConMon monthly package per RMF system (Integrated Inventory Workbook, scan summary, POA&M open/closed,
POA&M deltas vs prior month, deviation requests, OSCAL POA&M) and the NIST SP 800-171 Rev 2 / CMMC L2 SPRS calculator using the DoD
Assessment Methodology v1.2.1 weights (5/3/1; 3.5.3 and 3.13.11 partial credit 3; 3.12.4 SSP required), with history."""
import io, os, json, zipfile, calendar, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import StreamingResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting
from . import grc
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS conmon_dr(id INTEGER PRIMARY KEY, system_id INTEGER, finding_id INTEGER, dr_type TEXT, justification TEXT, adjusted_risk TEXT,
  status TEXT DEFAULT 'Pending', requested_by TEXT, ts TEXT, decided_by TEXT, decided_ts TEXT, decision_note TEXT);
CREATE TABLE IF NOT EXISTS conmon_runs(id INTEGER PRIMARY KEY, system_id INTEGER, month TEXT, ts TEXT, by TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS sprs_assess(id INTEGER PRIMARY KEY, system_id INTEGER, name TEXT, ts TEXT, by TEXT, answers TEXT, score INTEGER, has_ssp INTEGER,
  confidence TEXT DEFAULT 'Basic', notes TEXT, poam_date TEXT);
"""
def migrate(): pass
REQS = json.load(open(os.path.join(os.path.dirname(__file__), "data", "sprs_800171r2.json")))
DR_TYPES = {"FP": "False Positive", "RA": "Risk Adjustment", "OR": "Operational Requirement", "VD": "Vendor Dependency"}
from . import remedpolicy as RP   # deadlines come from the system's remediation policy (no hard-coded windows)

# ---------------- SPRS ----------------
def sprs_score(ans, has_ssp=True):
    """ans: {req_id: 'met'|'not'|'partial'|'na'}. Returns (score or None if no SSP, deductions list)."""
    if not has_ssp: return None, [{"id": "3.12.4", "pts": None, "why": "No system security plan — assessment cannot be completed (DFARS 252.204-7012)"}]
    score, ded = 110, []
    for r in REQS:
        a = ans.get(r["id"], "not")
        if r["w"] == "R" or a in ("met", "na"): continue
        if r["w"] in ("S", "F"): pts = 3 if a == "partial" else 5
        else: pts = int(r["w"])
        score -= pts; ded.append({"id": r["id"], "title": r["title"], "pts": pts, "why": a})
    return score, ded

SPRS_VIEW = tuple(grc.VIEW) + ("Executive",)   # B-70 ruling: Executive reads the SPRS score (read-only); saving stays ISSO. FSO, Contracts and DFARS are unchanged

@router.get("/sprs")
def sprs_page(request: Request, msg: str = "", base: int = 0, u=Depends(user)):
    require(u, *SPRS_VIEW)
    hist = q("SELECT id, name, ts, by, score, has_ssp, system_id FROM sprs_assess ORDER BY id")
    prev = q("SELECT * FROM sprs_assess WHERE id=?", (base,), one=True) if base else (q("SELECT * FROM sprs_assess ORDER BY id DESC LIMIT 1", one=True))
    ans = json.loads(prev["answers"]) if prev else {}
    return render(request, "sprs.html", u, reqs=REQS, ans=ans, prev=prev, hist=hist, msg=msg, base=bool(base and prev), systems=q("SELECT id,name FROM grc_systems WHERE kind='system' ORDER BY name"))

@router.post("/sprs")
async def sprs_save(request: Request, u=Depends(user)):
    require(u, "ISSO"); f = await request.form()
    ans = {r["id"]: f.get("r_" + r["id"], "not") for r in REQS}
    if any(v not in ("met", "not", "partial", "na") for v in ans.values()): raise HTTPException(400)
    for r in REQS:
        if ans[r["id"]] == "partial" and r["w"] not in ("S", "F"): ans[r["id"]] = "not"   # partial credit only where the methodology allows it
    has_ssp = f.get("has_ssp") == "1"; score, ded = sprs_score(ans, has_ssp)
    sid = int(f.get("system_id") or 0) or None
    aid = ex("INSERT INTO sprs_assess(system_id,name,ts,by,answers,score,has_ssp,notes,poam_date) VALUES(?,?,?,?,?,?,?,?,?)",
             (sid, f.get("name") or "Self-assessment", now(), u["username"], json.dumps(ans), score, int(has_ssp), f.get("notes", ""), f.get("poam_date", "")))
    audit(u, f"SPRS: assessment #{aid} saved, score {score if score is not None else 'n/a (no SSP)'}")
    return go(f"/sprs/{aid}", f"Saved — SPRS score {score}" if score is not None else "Saved — no SSP, score cannot be computed")

@router.get("/sprs/{aid}")
def sprs_view(request: Request, aid: int, u=Depends(user)):
    require(u, *SPRS_VIEW); a = q("SELECT * FROM sprs_assess WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    score, ded = sprs_score(json.loads(a["answers"]), bool(a["has_ssp"]))
    prev = q("SELECT * FROM sprs_assess WHERE id<? ORDER BY id DESC LIMIT 1", (aid,), one=True)
    chg = []
    if prev:
        pa, na = json.loads(prev["answers"]), json.loads(a["answers"])
        chg = [{"id": k, "was": pa.get(k), "now": v} for k, v in na.items() if pa.get(k) != v]
    return render(request, "sprs_view.html", u, a=a, score=score, ded=ded, prev=prev, chg=chg, hist=q("SELECT id,ts,score FROM sprs_assess ORDER BY id"), msg=request.query_params.get("msg", ""))

@router.get("/sprs/{aid}/export.xlsx")
def sprs_xlsx(aid: int, u=Depends(user)):
    require(u, *SPRS_VIEW); a = q("SELECT * FROM sprs_assess WHERE id=?", (aid,), one=True); ans = json.loads(a["answers"]); score, _ = sprs_score(ans, bool(a["has_ssp"]))
    w = {"met": "Implemented", "not": "Not implemented", "partial": "Partially implemented", "na": "Not applicable"}
    body = grc._xlsx([("Summary", ["Field", "Value"], [["Assessment", a["name"]], ["Date", a["ts"]], ["Assessor", a["by"]], ["SSP", "Yes" if a["has_ssp"] else "No"], ["SPRS score", score], ["Confidence", a["confidence"]], ["POA&M completion date", a["poam_date"] or ""], ["Method", "NIST SP 800-171 DoD Assessment Methodology v1.2.1"]]),
                      ("Requirements", ["Requirement", "Title", "Weight", "Status", "Points deducted"], [[r["id"], r["title"], {"S": "5/3", "F": "5/3", "R": "SSP"}.get(r["w"], r["w"]), w[ans.get(r["id"], "not")],
                       0 if r["w"] == "R" or ans.get(r["id"]) in ("met", "na") else (3 if ans.get(r["id"]) == "partial" else 5) if r["w"] in "SF" else int(r["w"])] for r in REQS])])
    audit(u, f"SPRS: export assessment #{aid}")
    return StreamingResponse(iter([body]), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": f"attachment; filename=sprs_{aid}.xlsx"})

# ---------------- ConMon ----------------
def month_bounds(m):
    y, mo = map(int, m.split("-")); return f"{m}-01", f"{m}-{calendar.monthrange(y, mo)[1]:02d}"
def prev_month(m):
    y, mo = map(int, m.split("-")); return f"{y - 1}-12" if mo == 1 else f"{y}-{mo - 1:02d}"

def boundary_findings(sid):
    id_set = {a["id"] for a in grc.sys_assets(sid)}
    if not id_set: return []
    return [r for r in q("SELECT f.*, a.name asset, a.ip FROM findings f JOIN assets a ON a.id=f.asset_id") if r["asset_id"] in id_set]

def open_at(f, day):
    fs = (f["first_seen"] or f["ts"] or "")[:10]
    if not fs or fs > day: return False
    fx = (f["fixed_ts"] or "")[:10]
    if f["status"] in ("Fixed", "Closed") and (not fx or fx <= day): return False
    if (f["status"] or "") in ("False Positive",) or f["disposition"] == "False Positive": return False
    return True

def summary(sid, month):
    start, end = month_bounds(month); _, pend = month_bounds(prev_month(month)); F = boundary_findings(sid)
    S = q("SELECT * FROM grc_systems WHERE id=?", (sid,), one=True) or {}
    sev = lambda s: "High" if s in ("Critical", "High") else "Moderate" if s in ("Medium", "Moderate", "Unknown") else "Low"
    out = {"month": month, "by_sev": {k: {"open": 0, "new": 0, "closed": 0, "overdue": 0} for k in ("High", "Moderate", "Low")}}
    now_open, prev_open, overdue = [], [], []
    for f in F:
        s = sev(f["severity"]); b = out["by_sev"][s]; fs = (f["first_seen"] or f["ts"] or "")[:10]
        if open_at(f, end):
            b["open"] += 1; now_open.append(f["id"])
            due, why = RP.due(S, dict(f)) if fs else (end, "")
            if due and due < end and f["disposition"] not in ("Risk Acceptance",): b["overdue"] += 1; overdue.append({"id": f["id"], "title": f["title"], "asset": f["asset"], "sev": s, "due": due, "why": why})
        if open_at(f, pend): prev_open.append(f["id"])
        if start <= fs <= end: b["new"] += 1
        if start <= (f["fixed_ts"] or "")[:10] <= end: b["closed"] += 1
    po = set(prev_open); no = set(now_open); byid = {f["id"]: f for f in F}
    out["delta"] = {"opened": sorted(no - po), "closed": sorted(po - no), "carried": len(no & po), "prev_open": len(po), "now_open": len(no)}
    out["overdue"] = overdue; out["assets"] = len(grc.sys_assets(sid)); out["policy"] = RP.label(S); out["policy_key"] = S.get("remed_policy") or "bod2604"
    out["drs"] = q("SELECT * FROM conmon_dr WHERE system_id=? ORDER BY id", (sid,))
    out["titles"] = {i: f"{byid[i]['title']} ({byid[i]['asset']})" for i in no | po}
    return out

IIW = ["UNIQUE ASSET IDENTIFIER", "IPv4 or IPv6 Address", "Virtual", "Public", "DNS Name or URL", "NetBIOS Name", "MAC Address", "Authenticated Scan", "Baseline Configuration Name",
       "OS Name and Version", "Location", "Asset Type", "Hardware Make/Model", "In Latest Scan", "Software/ Database Vendor", "Software/ Database Name & Version", "Patch Level",
       "Diagram Label", "Comments", "Serial #/Asset Tag#", "VLAN/ Network ID", "System Administrator/ Owner", "Application Administrator/ Owner", "Function"]
FR_POAM = ["POAM ID", "Controls", "Weakness Name", "Weakness Description", "Weakness Detector Source", "Weakness Source Identifier", "Asset Identifier", "Point of Contact",
           "Resources Required", "Overall Remediation Plan", "Original Detection Date", "Scheduled Completion Date", "Planned Milestones", "Milestone Changes", "Status Date",
           "Vendor Dependency", "Last Vendor Check-in Date", "Vendor Dependent Product Name", "Original Risk Rating", "Adjusted Risk Rating", "Risk Adjustment", "False Positive",
           "Operational Requirement", "Deviation Rationale", "Supporting Documents", "Comments", "Auto-Approve"]

def package(sid, month, u):
    s = grc._sys(sid); sm = summary(sid, month); _, end = month_bounds(month); A = grc.sys_assets(sid)
    def g(a, k): return a.get(k) if hasattr(a, "get") else None
    inv = [[a["name"], a.get("ip") or "", "Yes" if (a.get("type") or "") in ("VM", "Virtual Machine", "Container") else "No", "No", a.get("hostname") or a.get("fqdn") or "", "", a.get("mac") or "",
            "Yes" if a.get("snmp_v3") or a.get("snmp_cred_id") or a.get("cred_id") else "No", "", a.get("os") or "", a.get("site") or "", a.get("type") or "", " ".join(x for x in (a.get("vendor"), a.get("model")) if x),
            "Yes" if q("SELECT 1 FROM findings WHERE asset_id=? AND substr(last_seen,1,7)=?", (a["id"], month), one=True) else "No", "", "", "", "", "", a.get("serial") or "", "", a.get("owner") or "", "", a.get("role") or ""] for a in A]
    drs = {d["finding_id"]: d for d in sm["drs"] if d["status"] == "Approved"}
    rows_open, rows_closed = [], []
    for f in boundary_findings(sid):
        fs = (f["first_seen"] or f["ts"] or "")[:10]
        if not fs or fs > end: continue
        d = drs.get(f["id"]); sched = RP.due(s, dict(f))[0] or "Next system upgrade"
        row = [f"V-{f['id']}", grc.ctrl_for(f), f["title"][:250], (f["evidence"] or f["title"])[:2000], f"{f['source']} scan", f["ref"] or f["cve"] or "", f"{f['asset']} {f['ip'] or ''}".strip(),
               s["isso"] or "", "Staff time", (f["solution"] or "")[:2000], fs, sched, f"Remediate and rescan by {sched}", "", end, "No", "", "",
               {"Critical": "High", "Medium": "Moderate"}.get(f["severity"], f["severity"]), (d or {}).get("adjusted_risk") or "", "Yes" if d and d["dr_type"] == "RA" else "No",
               "Yes" if d and d["dr_type"] == "FP" else "No", "Yes" if d and d["dr_type"] == "OR" else "No", (d or {}).get("justification") or "", "", f["status_note"] or "", "No"]
        (rows_open if open_at(f, end) else rows_closed if (f["fixed_ts"] or "")[:7] <= month else rows_open).append(row)
    bs = sm["by_sev"]
    summ = [[k, v["open"], v["new"], v["closed"], v["overdue"]] for k, v in bs.items()] + [["Total", *[sum(v[x] for v in bs.values()) for x in ("open", "new", "closed", "overdue")]]]
    dl = [["Opened", i, sm["titles"].get(i, "")] for i in sm["delta"]["opened"]] + [["Closed", i, sm["titles"].get(i, "")] for i in sm["delta"]["closed"]]
    z = io.BytesIO(); tag = (s["acronym"] or s["name"]).replace(" ", "_")
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{tag}_{month}_01_Integrated_Inventory.xlsx", grc._xlsx([("Inventory", IIW, inv)]))
        zf.writestr(f"{tag}_{month}_02_Scan_Summary.xlsx", grc._xlsx([("Summary", ["Risk", "Open (month end)", "New this month", "Closed this month", "Overdue"], summ),
                                                                       ("Overdue", ["ID", "Weakness", "Asset", "Risk", "Due"], [[f"V-{o['id']}", o["title"], o["asset"], o["sev"], o["due"]] for o in sm["overdue"]])]))
        zf.writestr(f"{tag}_{month}_03_POAM.xlsx", grc._xlsx([("Open POA&M Items", FR_POAM, rows_open), ("Closed POA&M Items", FR_POAM, rows_closed)]))
        zf.writestr(f"{tag}_{month}_04_POAM_Deltas.xlsx", grc._xlsx([("Deltas", ["Change", "POAM ID", "Weakness"], [[a, f"V-{b}", c] for a, b, c in dl]),
                     ("Totals", ["Previous month open", "Opened", "Closed", "Carried over", "Month-end open"], [[sm["delta"]["prev_open"], len(sm["delta"]["opened"]), len(sm["delta"]["closed"]), sm["delta"]["carried"], sm["delta"]["now_open"]]])]))
        zf.writestr(f"{tag}_{month}_05_Deviation_Requests.xlsx", grc._xlsx([("Deviation Requests", ["DR ID", "POAM ID", "Type", "Justification", "Adjusted risk", "Status", "Requested by", "Requested", "Decided by", "Decided"],
                     [[f"DR-{d['id']}", f"V-{d['finding_id']}", DR_TYPES.get(d["dr_type"], d["dr_type"]), d["justification"], d["adjusted_risk"] or "", d["status"], d["requested_by"], d["ts"], d["decided_by"] or "", d["decided_ts"] or ""] for d in sm["drs"]])]))
        zf.writestr(f"{tag}_{month}_06_OSCAL_POAM.json", json.dumps(grc.oscal_poam(sid), indent=1))
        zf.writestr("README.txt", f"FedRAMP continuous monitoring package — {s['name']} — {month}\nGenerated {now()} UTC by {u['username']} (MMIT). Review before submitting; nothing was sent to any agency or 3PAO.\n"
                    f"Assets in boundary: {len(A)}. Month-end open: {sm['delta']['now_open']} (opened {len(sm['delta']['opened'])}, closed {len(sm['delta']['closed'])}). Overdue: {len(sm['overdue'])}.\n")
    ex("INSERT INTO conmon_runs(system_id,month,ts,by,summary) VALUES(?,?,?,?,?)", (sid, month, now(), u["username"], json.dumps({k: sm[k] for k in ("by_sev", "delta")})))
    return z.getvalue(), f"{tag}_ConMon_{month}.zip"

@router.get("/conmon")
def conmon_home(request: Request, sid: int = 0, month: str = "", msg: str = "", u=Depends(user)):
    require(u, *grc.VIEW)
    systems = q("SELECT id,name,acronym FROM grc_systems WHERE kind='system' ORDER BY name"); sid = sid or (systems[0]["id"] if systems else 0)
    month = month or (dt.date.today().replace(day=1) - dt.timedelta(days=1)).strftime("%Y-%m")
    sm = summary(sid, month) if sid else None
    drs = q("SELECT d.*, f.title, a.name asset FROM conmon_dr d LEFT JOIN findings f ON f.id=d.finding_id LEFT JOIN assets a ON a.id=f.asset_id WHERE d.system_id=? ORDER BY d.id DESC", (sid,)) if sid else []
    opn = [f for f in boundary_findings(sid) if f["status"] in ("Open", "Pending Verification")] if sid else []
    return render(request, "conmon.html", u, systems=systems, sid=sid, month=month, sm=sm, drs=drs, opn=opn, DR_TYPES=DR_TYPES, msg=msg,
                  runs=q("SELECT * FROM conmon_runs WHERE system_id=? ORDER BY id DESC LIMIT 12", (sid,)), sprs=q("SELECT id,ts,score,name FROM sprs_assess ORDER BY ts DESC LIMIT 5"))

@router.get("/conmon/{sid}/package/{month}")
def conmon_pkg(sid: int, month: str, u=Depends(user)):
    require(u, *grc.VIEW)
    try: month_bounds(month)
    except Exception: raise HTTPException(400, "month must be YYYY-MM")
    body, name = package(sid, month, u); audit(u, f"ConMon: package {month} for system #{sid}")
    return StreamingResponse(iter([body]), media_type="application/zip", headers={"Content-Disposition": f"attachment; filename={name}"})

@router.post("/conmon/{sid}/dr")
def dr_new(sid: int, u=Depends(user), finding_id: int = Form(...), dr_type: str = Form(...), justification: str = Form(...), adjusted_risk: str = Form("")):
    require(u, "ISSO", "Network", "Server"); grc._sys(sid)
    if dr_type not in DR_TYPES or len(justification.strip()) < 10: return go(f"/conmon?sid={sid}", "Pick a type and give a justification (10+ characters)")
    did = ex("INSERT INTO conmon_dr(system_id,finding_id,dr_type,justification,adjusted_risk,requested_by,ts) VALUES(?,?,?,?,?,?,?)", (sid, finding_id, dr_type, justification.strip(), adjusted_risk, u["username"], now()))
    audit(u, f"ConMon: deviation request DR-{did} ({DR_TYPES[dr_type]}) for finding #{finding_id}")
    try:
        from . import approvals; approvals.open_request("dr", did, f"Deviation request DR-{did}: {DR_TYPES[dr_type]} for finding #{finding_id}", u)
    except ImportError: pass
    return go(f"/conmon?sid={sid}", f"DR-{did} submitted for approval")

@router.post("/conmon/dr/{did}/decide")
def dr_decide(did: int, u=Depends(user), decision: str = Form(...), note: str = Form(""), password: str = Form("")):
    require(u, "ISSO"); d = q("SELECT * FROM conmon_dr WHERE id=?", (did,), one=True)
    if not d: raise HTTPException(404)
    if d["status"] != "Pending": return go(f"/conmon?sid={d['system_id']}", "Already decided")
    if d["requested_by"] == u["username"]: return go(f"/conmon?sid={d['system_id']}", "Separation of duties: you can't approve your own deviation request")
    if decision not in ("approve", "reject"): raise HTTPException(400)
    try: from . import approvals as _ap
    except ImportError: _ap = None
    if _ap:
        _sig, _err = _ap.sign(u, password, "dr", did, decision, note)
        if _err: return go(f"/conmon?sid={d['system_id']}", _err)
    dr_decided(did, decision == "approve", u["username"], note); audit(u, f"ConMon: DR-{did} {decision}d")
    return go(f"/conmon?sid={d['system_id']}", f"DR-{did} {decision}d")

def dr_decided(did, approved, who, note=""):
    """Called by the approvals workflow once the e-signed decision is final."""
    d = q("SELECT * FROM conmon_dr WHERE id=?", (did,), one=True)
    ex("UPDATE conmon_dr SET status=?, decided_by=?, decided_ts=?, decision_note=? WHERE id=?", ("Approved" if approved else "Rejected", who, now(), note, did))
    if approved and d:
        disp = {"FP": "False Positive", "RA": "Risk Acceptance", "OR": "Risk Acceptance", "VD": "POA&M"}[d["dr_type"]]
        ex("UPDATE findings SET disposition=?, disp_just=?, disp_by=?, disp_ts=? WHERE id=?", (disp, d["justification"], who, now(), d["finding_id"]))

def tick(): pass
JINJA = {}


# ==============================================================================
# FedRAMP / NIST SP 800-53 CA-7 Continuous Monitoring (ConMon) Readiness
# ==============================================================================

import csv
import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import csvsafe, db as _db, exports_pdf
from ..listquery import Col
from . import apiq, tenancy as ten
from .apiq import ApiError

csvsafe.install()

CONMON_READ_ROLES = frozenset({"Admin", "ISSO", "Auditor", "Server", "Network"})
VALID_PILLARS = ("poam", "evidence", "backup_restore", "findings")
PILLAR_LABELS = {
    "poam": "Overdue POA&Ms",
    "evidence": "Expiring / Stale Evidence",
    "backup_restore": "CP-9 Backup Restore Health",
    "findings": "Open High / Critical Findings",
}
VALID_SEVERITIES = ("critical", "high", "medium", "low")
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_CLOSED_POAM_STATUSES = frozenset({"completed", "closed", "cancelled", "canceled", "mitigated", "resolved"})
_CLOSED_FINDING_STATUSES = frozenset({"closed", "fixed", "remediated", "resolved", "false_positive", "accepted"})

COLS_CONMON = (
    ("pillar", "ConMon Pillar", "text"),
    ("control", "NIST Control", "text"),
    ("severity", "Severity", "text"),
    ("status", "Status", "text"),
    ("title", "Title", "text"),
    ("detail", "Detail", "text"),
    ("due_or_observed_at", "Due / Observed At", "text"),
    ("source_ref", "Source Reference", "text"),
)
KEEP_CONMON = ("pillar", "severity", "stale_days", "org_id", "q")


def _formula_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _DANGEROUS_PREFIXES:
        return "'" + s
    return s


def _clamp_stale_days(val: Any) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        n = 30
    return max(7, min(365, n))


def _parse_iso_dt(raw: Any) -> Optional[datetime]:
    s = str(raw or "").strip()
    if not s:
        return None
    if len(s) >= 10:
        cand = s.replace("Z", "+00:00")
        try:
            d = datetime.fromisoformat(cand)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.astimezone(timezone.utc)
        except ValueError:
            pass
        try:
            d = datetime.strptime(s[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return d
        except ValueError:
            return None
    return None


def _norm_severity(raw: Any, default: str = "medium") -> str:
    s = str(raw or "").strip().lower()
    if s in ("critical", "very high", "very_high", "cat i", "cat1"):
        return "critical"
    if s in ("high", "cat ii", "cat2"):
        return "high"
    if s in ("medium", "moderate", "cat iii", "cat3"):
        return "medium"
    if s in ("low", "info", "informational"):
        return "low"
    return default


def _safe_query(conn: sqlite3.Connection, sql: str, params: tuple[Any, ...]) -> list[Any]:
    try:
        cur = conn.execute(sql, params)
        return list(cur.fetchall())
    except sqlite3.OperationalError:
        return []


def _row_get(row: Any, key: str, idx: int, default: Any = "") -> Any:
    try:
        v = row[key]
    except (KeyError, IndexError, TypeError):
        try:
            v = row[idx]
        except (IndexError, TypeError):
            return default
    return default if v is None else v


def _conmon_active_org(u: dict[str, Any]) -> int:
    require(u, *CONMON_READ_ROLES)
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        allowed = sorted({int(r["id"]) for r in rows} or {1})
    else:
        allowed = sorted({int(o) for o in (ten.view_orgs(u) or ())})
    if not allowed:
        raise HTTPException(status_code=403, detail="No organization access")
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


def build_conmon_readiness(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    stale_days: int = 30,
    as_of: Optional[str] = None,
) -> dict[str, Any]:
    """Deterministic org-scoped FedRAMP / NIST SP 800-53 CA-7 ConMon readiness rollup.

    Uses pure read-only static SQL probes with strict org_id isolation and gracefully
    handles empty or absent optional tables.
    """
    oid = int(org_id)
    stale_d = _clamp_stale_days(stale_days)
    as_of_dt = _parse_iso_dt(as_of) if as_of else datetime.now(timezone.utc)
    if as_of_dt is None:
        as_of_dt = datetime.now(timezone.utc)
    as_of_date = as_of_dt.strftime("%Y-%m-%d")
    as_of_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    expiring_soon_date = (as_of_dt + timedelta(days=14)).strftime("%Y-%m-%d")

    org_rows = _safe_query(conn, "SELECT name FROM orgs WHERE id=?", (oid,))
    org_name = str(_row_get(org_rows[0], "name", 0, f"Org #{oid}")) if org_rows else f"Org #{oid}"

    items: list[dict[str, Any]] = []

    # ---- Pillar 1: Overdue POA&Ms (CA-5 / CA-7) ----
    poam_open_total = 0
    poam_overdue_total = 0
    poam_overdue_by_sev = {k: 0 for k in VALID_SEVERITIES}

    for r in _safe_query(
        conn,
        "SELECT id, item_key, weakness, security_control, scheduled_completion, risk_level, status "
        "FROM poam_items WHERE org_id=? ORDER BY id ASC",
        (oid,),
    ):
        rid = int(_row_get(r, "id", 0, 0))
        ikey = str(_row_get(r, "item_key", 1, f"POAM-{rid}") or f"POAM-{rid}")
        weakness = str(_row_get(r, "weakness", 2, "") or "").strip()
        ctrl = str(_row_get(r, "security_control", 3, "") or "").strip() or "CA-5"
        sched = str(_row_get(r, "scheduled_completion", 4, "") or "").strip()
        sev = _norm_severity(_row_get(r, "risk_level", 5, "medium"), "medium")
        st = str(_row_get(r, "status", 6, "Ongoing") or "Ongoing").strip()
        if st.lower() in _CLOSED_POAM_STATUSES:
            continue
        poam_open_total += 1
        due_dt = _parse_iso_dt(sched)
        if due_dt is not None and due_dt.strftime("%Y-%m-%d") < as_of_date:
            days_over = max(1, (as_of_dt.date() - due_dt.date()).days)
            poam_overdue_total += 1
            poam_overdue_by_sev[sev] += 1
            items.append({
                "pillar": "poam",
                "control": ctrl,
                "severity": sev,
                "status": "overdue",
                "title": f"Overdue POA&M {ikey}: {(weakness or 'Open weakness')[:120]}",
                "detail": f"Scheduled completion {due_dt.strftime('%Y-%m-%d')} is {days_over}d past {as_of_date} (status: {st})",
                "due_or_observed_at": due_dt.strftime("%Y-%m-%d"),
                "source_ref": f"poam_items:{rid}",
            })

    for r in _safe_query(
        conn,
        "SELECT id, poam_key, title, weakness, control_ref, severity, scheduled_completion, status "
        "FROM cmp_poam WHERE org_id=? ORDER BY id ASC",
        (oid,),
    ):
        rid = int(_row_get(r, "id", 0, 0))
        pkey = str(_row_get(r, "poam_key", 1, f"CMP-{rid}") or f"CMP-{rid}")
        title_txt = str(_row_get(r, "title", 2, "") or "").strip()
        weakness = str(_row_get(r, "weakness", 3, "") or "").strip()
        ctrl = str(_row_get(r, "control_ref", 4, "") or "").strip() or "CA-5"
        sev = _norm_severity(_row_get(r, "severity", 5, "medium"), "medium")
        sched = str(_row_get(r, "scheduled_completion", 6, "") or "").strip()
        st = str(_row_get(r, "status", 7, "Open") or "Open").strip()
        if st.lower() in _CLOSED_POAM_STATUSES:
            continue
        poam_open_total += 1
        due_dt = _parse_iso_dt(sched)
        if due_dt is not None and due_dt.strftime("%Y-%m-%d") < as_of_date:
            days_over = max(1, (as_of_dt.date() - due_dt.date()).days)
            poam_overdue_total += 1
            poam_overdue_by_sev[sev] += 1
            label = title_txt or weakness or "Open weakness"
            items.append({
                "pillar": "poam",
                "control": ctrl,
                "severity": sev,
                "status": "overdue",
                "title": f"Overdue POA&M {pkey}: {label[:120]}",
                "detail": f"Scheduled completion {due_dt.strftime('%Y-%m-%d')} is {days_over}d past {as_of_date} (status: {st})",
                "due_or_observed_at": due_dt.strftime("%Y-%m-%d"),
                "source_ref": f"cmp_poam:{rid}",
            })

    # ---- Pillar 2: Expiring / Stale Evidence Artifacts (CA-7 / AU-11) ----
    evidence_total = 0
    evidence_stale_count = 0
    evidence_expiring_count = 0
    evidence_integrity_failed = 0

    for r in _safe_query(
        conn,
        "SELECT id, title, filename, control_id, uploaded_ts, verified_ok "
        "FROM evidence_vault_artifacts WHERE org_id=? ORDER BY uploaded_ts ASC, id ASC",
        (oid,),
    ):
        evidence_total += 1
        rid = int(_row_get(r, "id", 0, 0))
        title_txt = str(_row_get(r, "title", 1, "") or _row_get(r, "filename", 2, f"Artifact #{rid}")).strip()
        ctrl = str(_row_get(r, "control_id", 3, "") or "").strip() or "CA-7"
        up_ts = str(_row_get(r, "uploaded_ts", 4, "") or "").strip()
        verified_ok = int(_row_get(r, "verified_ok", 5, 1))
        up_dt = _parse_iso_dt(up_ts)
        age_days = (as_of_dt.date() - up_dt.date()).days if up_dt is not None else 0

        if verified_ok == 0:
            evidence_integrity_failed += 1
            items.append({
                "pillar": "evidence",
                "control": ctrl,
                "severity": "high",
                "status": "integrity_failed",
                "title": f"Evidence integrity failed: {title_txt[:120]}",
                "detail": f"Artifact #{rid} failed SHA-256 verification (uploaded {up_ts[:10] or 'unknown'})",
                "due_or_observed_at": up_ts[:10] if up_ts else as_of_date,
                "source_ref": f"evidence_vault_artifacts:{rid}",
            })
        elif up_dt is not None and age_days > stale_d:
            evidence_stale_count += 1
            sev = "high" if age_days >= stale_d * 2 else "medium"
            items.append({
                "pillar": "evidence",
                "control": ctrl,
                "severity": sev,
                "status": "stale",
                "title": f"Stale evidence artifact: {title_txt[:120]}",
                "detail": f"Uploaded {up_dt.strftime('%Y-%m-%d')} ({age_days}d old; threshold {stale_d}d)",
                "due_or_observed_at": up_dt.strftime("%Y-%m-%d"),
                "source_ref": f"evidence_vault_artifacts:{rid}",
            })

    for r in _safe_query(
        conn,
        "SELECT id, control_id, title, next_due_ts FROM class_c_captures WHERE org_id=? ORDER BY next_due_ts ASC, id ASC",
        (oid,),
    ):
        rid = int(_row_get(r, "id", 0, 0))
        ctrl = str(_row_get(r, "control_id", 1, "") or "").strip() or "AU-11"
        title_txt = str(_row_get(r, "title", 2, f"Evidence capture #{rid}") or f"Evidence capture #{rid}").strip()
        due_raw = str(_row_get(r, "next_due_ts", 3, "") or "").strip()
        due_dt = _parse_iso_dt(due_raw)
        if due_dt is None:
            continue
        due_str = due_dt.strftime("%Y-%m-%d")
        if due_str <= as_of_date:
            evidence_expiring_count += 1
            items.append({
                "pillar": "evidence",
                "control": ctrl,
                "severity": "high",
                "status": "expired",
                "title": f"Expired evidence capture: {title_txt[:120]}",
                "detail": f"Renewal due {due_str} has passed as of {as_of_date}",
                "due_or_observed_at": due_str,
                "source_ref": f"class_c_captures:{rid}",
            })
        elif due_str <= expiring_soon_date:
            evidence_expiring_count += 1
            items.append({
                "pillar": "evidence",
                "control": ctrl,
                "severity": "medium",
                "status": "expiring_soon",
                "title": f"Evidence expiring soon: {title_txt[:120]}",
                "detail": f"Renewal due {due_str} within 14 days of {as_of_date}",
                "due_or_observed_at": due_str,
                "source_ref": f"class_c_captures:{rid}",
            })

    # ---- Pillar 3: Backup Restore Verification Health (CP-9) ----
    sched_rows = _safe_query(
        conn,
        "SELECT enabled, cadence, last_run_at, next_run_at, last_status "
        "FROM backup_restore_schedules WHERE org_id=?",
        (oid,),
    )
    schedule_enabled = False
    schedule_cadence = "disabled"
    schedule_last_status = ""
    if sched_rows:
        sr = sched_rows[0]
        schedule_enabled = bool(int(_row_get(sr, "enabled", 0, 0)))
        schedule_cadence = str(_row_get(sr, "cadence", 1, "disabled") or "disabled")
        schedule_last_status = str(_row_get(sr, "last_status", 4, "") or "").strip().lower()

    restore_rows = _safe_query(
        conn,
        "SELECT id, backup_name, status, integrity_ok, parity_status, audit_chain_status, created_at "
        "FROM backup_restore_tests WHERE org_id=? ORDER BY id DESC LIMIT 50",
        (oid,),
    )
    restore_total_runs = len(restore_rows)
    restore_failed_recent = 0
    latest_restore_status = "none"
    latest_restore_at = ""
    latest_restore_failed = False

    for idx, r in enumerate(restore_rows):
        rid = int(_row_get(r, "id", 0, 0))
        bname = str(_row_get(r, "backup_name", 1, f"backup-{rid}") or f"backup-{rid}")
        st = str(_row_get(r, "status", 2, "fail") or "fail").strip().lower()
        int_ok = int(_row_get(r, "integrity_ok", 3, 0))
        parity = str(_row_get(r, "parity_status", 4, "fail") or "fail")
        achain = str(_row_get(r, "audit_chain_status", 5, "empty") or "empty")
        created_at = str(_row_get(r, "created_at", 6, "") or "").strip()
        created_dt = _parse_iso_dt(created_at)

        if idx == 0:
            latest_restore_status = st
            latest_restore_at = created_at
            latest_restore_failed = st != "pass"

        if st != "pass":
            within_window = True
            if created_dt is not None:
                within_window = (as_of_dt.date() - created_dt.date()).days <= stale_d
            if idx == 0 or within_window:
                restore_failed_recent += 1
                items.append({
                    "pillar": "backup_restore",
                    "control": "CP-9",
                    "severity": "critical" if idx == 0 else "high",
                    "status": "failed",
                    "title": f"Backup restore verification failed: {bname[:100]}",
                    "detail": f"integrity_ok={int_ok}, parity={parity}, audit_chain={achain}",
                    "due_or_observed_at": created_at[:10] if created_at else as_of_date,
                    "source_ref": f"backup_restore_tests:{rid}",
                })

    if not restore_rows and schedule_enabled and schedule_last_status == "fail":
        restore_failed_recent += 1
        latest_restore_status = "fail"
        latest_restore_failed = True
        items.append({
            "pillar": "backup_restore",
            "control": "CP-9",
            "severity": "high",
            "status": "failed",
            "title": "Scheduled backup restore verification failed",
            "detail": f"Schedule cadence={schedule_cadence} reported last_status=fail",
            "due_or_observed_at": as_of_date,
            "source_ref": f"backup_restore_schedules:{oid}",
        })

    # ---- Pillar 4: Open High / Critical Findings (RA-5 / SI-2 / SC-7) ----
    findings_critical = 0
    findings_high = 0

    for r in _safe_query(
        conn,
        "SELECT id, provider, account_or_project, region, resource_type, resource_id, "
        "rule_id, domain, severity, nist_controls, summary, evaluated_at "
        "FROM cloud_inv_posture_findings "
        "WHERE org_id=? AND lower(status)='fail' AND lower(severity) IN ('critical', 'high') "
        "ORDER BY id DESC LIMIT 200",
        (oid,),
    ):
        rid = int(_row_get(r, "id", 0, 0))
        prov = str(_row_get(r, "provider", 1, "cloud") or "cloud").upper()
        acct = str(_row_get(r, "account_or_project", 2, "") or "")
        reg = str(_row_get(r, "region", 3, "") or "")
        rtype = str(_row_get(r, "resource_type", 4, "") or "")
        resid = str(_row_get(r, "resource_id", 5, "") or "")
        rule_id = str(_row_get(r, "rule_id", 6, "") or "")
        domain = str(_row_get(r, "domain", 7, "") or "")
        sev = _norm_severity(_row_get(r, "severity", 8, "high"), "high")
        nist_raw = str(_row_get(r, "nist_controls", 9, "") or "")
        ctrl = nist_raw.split(",")[0].strip() if nist_raw.strip() else "SC-7"
        summ = str(_row_get(r, "summary", 10, "") or "").strip()
        eval_at = str(_row_get(r, "evaluated_at", 11, "") or "").strip()
        if sev == "critical":
            findings_critical += 1
        else:
            findings_high += 1
        items.append({
            "pillar": "findings",
            "control": ctrl,
            "severity": sev,
            "status": "open",
            "title": f"[{prov}] {rule_id}: {rtype} {resid}"[:140],
            "detail": summ or f"{domain} failure ({acct or reg or prov})",
            "due_or_observed_at": eval_at[:10] if eval_at else as_of_date,
            "source_ref": f"cloud_inv_posture_findings:{rid}",
        })

    for r in _safe_query(
        conn,
        "SELECT f.id, f.source, f.ref, f.title, f.severity, f.status, f.cve, f.ts, a.name AS asset_name "
        "FROM findings f JOIN assets a ON a.id = f.asset_id "
        "WHERE a.org_id=? AND lower(COALESCE(f.severity, '')) IN ('critical', 'high') "
        "ORDER BY f.id DESC LIMIT 200",
        (oid,),
    ):
        st = str(_row_get(r, "status", 5, "open") or "open").strip().lower()
        if st in _CLOSED_FINDING_STATUSES:
            continue
        rid = int(_row_get(r, "id", 0, 0))
        src = str(_row_get(r, "source", 1, "scan") or "scan")
        ref = str(_row_get(r, "ref", 2, "") or "")
        ftitle = str(_row_get(r, "title", 3, "") or ref or f"Finding #{rid}")
        sev = _norm_severity(_row_get(r, "severity", 4, "high"), "high")
        cve = str(_row_get(r, "cve", 6, "") or "")
        fts = str(_row_get(r, "ts", 7, "") or "")
        aname = str(_row_get(r, "asset_name", 8, "") or "")
        if sev == "critical":
            findings_critical += 1
        else:
            findings_high += 1
        items.append({
            "pillar": "findings",
            "control": "RA-5" if cve else "SI-2",
            "severity": sev,
            "status": st or "open",
            "title": f"[{src}] {ftitle}"[:140],
            "detail": f"Asset: {aname}" + (f" ({cve})" if cve else ""),
            "due_or_observed_at": fts[:10] if fts else as_of_date,
            "source_ref": f"findings:{rid}",
        })

    for r in _safe_query(
        conn,
        "SELECT v.id, v.cve, v.vuln_id, v.pkg, v.cvss, v.priority, v.status, v.last_seen, a.name AS asset_name "
        "FROM vs_findings v JOIN assets a ON a.id = v.asset_id "
        "WHERE a.org_id=? ORDER BY v.id DESC LIMIT 200",
        (oid,),
    ):
        st = str(_row_get(r, "status", 6, "open") or "open").strip().lower()
        if st in _CLOSED_FINDING_STATUSES:
            continue
        cvss_raw = _row_get(r, "cvss", 4, 0.0)
        try:
            cvss = float(cvss_raw or 0.0)
        except (TypeError, ValueError):
            cvss = 0.0
        prio = str(_row_get(r, "priority", 5, "") or "").strip().lower()
        if prio == "critical" or cvss >= 9.0:
            sev = "critical"
        elif prio == "high" or cvss >= 7.0:
            sev = "high"
        else:
            continue
        rid = int(_row_get(r, "id", 0, 0))
        cve = str(_row_get(r, "cve", 1, "") or _row_get(r, "vuln_id", 2, f"VULN-{rid}"))
        pkg = str(_row_get(r, "pkg", 3, "") or "")
        seen = str(_row_get(r, "last_seen", 7, "") or "")
        aname = str(_row_get(r, "asset_name", 8, "") or "")
        if sev == "critical":
            findings_critical += 1
        else:
            findings_high += 1
        items.append({
            "pillar": "findings",
            "control": "RA-5",
            "severity": sev,
            "status": st or "open",
            "title": f"[vuln] {cve} ({pkg})"[:140] if pkg else f"[vuln] {cve}"[:140],
            "detail": f"Asset: {aname} (CVSS {cvss:.1f})",
            "due_or_observed_at": seen[:10] if seen else as_of_date,
            "source_ref": f"vs_findings:{rid}",
        })

    # ---- Deterministic scoring (0..100) ----
    poam_ded = min(
        35,
        (poam_overdue_by_sev["critical"] + poam_overdue_by_sev["high"]) * 10
        + (poam_overdue_by_sev["medium"] + poam_overdue_by_sev["low"]) * 5,
    )
    evid_high = sum(1 for it in items if it["pillar"] == "evidence" and it["status"] in ("integrity_failed", "expired"))
    evid_other = sum(1 for it in items if it["pillar"] == "evidence" and it["status"] not in ("integrity_failed", "expired"))
    evid_ded = min(25, evid_high * 8 + evid_other * 4)

    restore_ded = 0
    if latest_restore_failed:
        restore_ded = min(25, 20 + max(0, restore_failed_recent - 1) * 5)
    elif restore_failed_recent > 0:
        restore_ded = min(25, restore_failed_recent * 5)

    findings_ded = min(30, findings_critical * 8 + findings_high * 4)

    total_ded = poam_ded + evid_ded + restore_ded + findings_ded
    readiness_score = max(0, min(100, 100 - total_ded))

    critical_count = sum(1 for it in items if it["severity"] == "critical")
    if readiness_score < 60:
        readiness_status = "not_ready"
    elif readiness_score >= 85 and critical_count == 0 and not latest_restore_failed:
        readiness_status = "ready"
    else:
        readiness_status = "attention_required"

    items.sort(key=lambda it: (_SEV_RANK.get(it["severity"], 9), it["pillar"], it["source_ref"]))

    summary = {
        "org_id": oid,
        "org_name": org_name,
        "as_of": as_of_iso,
        "as_of_date": as_of_date,
        "stale_days": stale_d,
        "readiness_score": readiness_score,
        "readiness_status": readiness_status,
        "total_items": len(items),
        "deductions": {
            "poam": poam_ded,
            "evidence": evid_ded,
            "backup_restore": restore_ded,
            "findings": findings_ded,
            "total": total_ded,
        },
        "pillars": {
            "poam": {
                "open_total": poam_open_total,
                "overdue_total": poam_overdue_total,
                "overdue_by_severity": poam_overdue_by_sev,
            },
            "evidence": {
                "total_artifacts": evidence_total,
                "stale_count": evidence_stale_count,
                "expiring_or_expired_count": evidence_expiring_count,
                "integrity_failed_count": evidence_integrity_failed,
                "actionable_total": evidence_stale_count + evidence_expiring_count + evidence_integrity_failed,
            },
            "backup_restore": {
                "schedule_enabled": schedule_enabled,
                "schedule_cadence": schedule_cadence,
                "total_runs": restore_total_runs,
                "failed_recent_runs": restore_failed_recent,
                "latest_status": latest_restore_status,
                "latest_run_at": latest_restore_at,
            },
            "findings": {
                "open_critical": findings_critical,
                "open_high": findings_high,
                "open_total": findings_critical + findings_high,
            },
        },
    }

    return {
        "org_id": oid,
        "org_name": org_name,
        "as_of": as_of_iso,
        "stale_days": stale_d,
        "readiness_score": readiness_score,
        "readiness_status": readiness_status,
        "summary": summary,
        "items": items,
    }


def _filter_conmon_items(
    items: list[dict[str, Any]],
    *,
    pillar: str = "",
    severity: str = "",
    q_text: str = "",
) -> list[dict[str, Any]]:
    p = pillar.strip().lower()
    s = severity.strip().lower()
    qt = q_text.strip().lower()
    out = []
    for it in items:
        if p and it["pillar"] != p:
            continue
        if s and it["severity"] != s:
            continue
        if qt:
            hay = f"{it['pillar']} {it['control']} {it['severity']} {it['status']} {it['title']} {it['detail']} {it['source_ref']}".lower()
            if qt not in hay:
                continue
        out.append(it)
    return out


def get_conmon_readiness(
    org_id: int,
    *,
    stale_days: int = 30,
    as_of: Optional[str] = None,
    pillar: str = "",
    severity: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    with _db.conn() as c:
        res = build_conmon_readiness(c, org_id, stale_days=stale_days, as_of=as_of)
    res["items"] = _filter_conmon_items(res["items"], pillar=pillar, severity=severity, q_text=q_text)
    return res


def build_conmon_csv(
    org_id: int,
    *,
    stale_days: int = 30,
    as_of: Optional[str] = None,
    pillar: str = "",
    severity: str = "",
    q_text: str = "",
) -> bytes:
    res = get_conmon_readiness(org_id, stale_days=stale_days, as_of=as_of, pillar=pillar, severity=severity, q_text=q_text)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([c[1] for c in COLS_CONMON])
    for it in res["items"]:
        w.writerow([_formula_safe(it.get(c[0], "")) for c in COLS_CONMON])
    return buf.getvalue().encode("utf-8")


def build_conmon_json(
    org_id: int,
    *,
    stale_days: int = 30,
    as_of: Optional[str] = None,
    pillar: str = "",
    severity: str = "",
    q_text: str = "",
) -> bytes:
    res = get_conmon_readiness(org_id, stale_days=stale_days, as_of=as_of, pillar=pillar, severity=severity, q_text=q_text)
    body_obj = {
        "schema": "mmit.conmon.readiness.export.v1",
        "org_id": res["org_id"],
        "org_name": res["org_name"],
        "as_of": res["as_of"],
        "stale_days": res["stale_days"],
        "readiness_score": res["readiness_score"],
        "readiness_status": res["readiness_status"],
        "summary": res["summary"],
        "count": len(res["items"]),
        "items": res["items"],
    }
    canonical = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body_obj["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return (json.dumps(body_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def build_conmon_pdf(
    org_id: int,
    actor: str,
    *,
    stale_days: int = 30,
    as_of: Optional[str] = None,
    pillar: str = "",
    severity: str = "",
    q_text: str = "",
) -> bytes:
    from .. import main as _main

    res = get_conmon_readiness(org_id, stale_days=stale_days, as_of=as_of, pillar=pillar, severity=severity, q_text=q_text)
    csv_bytes = build_conmon_csv(org_id, stale_days=stale_days, as_of=as_of, pillar=pillar, severity=severity, q_text=q_text)
    digest = hashlib.sha256(csv_bytes).hexdigest()
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    cols = [
        Col("pillar", "Pillar", "text", width=72),
        Col("control", "Control", "text", width=48),
        Col("severity", "Severity", "text", width=48),
        Col("status", "Status", "text", width=58),
        Col("title", "Title", "text", width=155),
        Col("detail", "Detail", "text", width=165),
        Col("due_or_observed_at", "Date", "text", width=62),
        Col("source_ref", "Source", "text", width=85),
    ]
    rows = [
        {k: _formula_safe(it.get(k, "")) for k, _, _ in COLS_CONMON}
        for it in res["items"]
    ]
    p_sum = res["summary"]["pillars"]
    filters_desc = [
        f"Org: {res['org_name']} (#{res['org_id']})",
        f"Score: {res['readiness_score']}/100 ({res['readiness_status']})",
        f"Stale threshold: {res['stale_days']}d",
        f"Overdue POA&Ms: {p_sum['poam']['overdue_total']}",
        f"Stale/Expiring Evidence: {p_sum['evidence']['actionable_total']}",
        f"Failed CP-9 Restores: {p_sum['backup_restore']['failed_recent_runs']}",
        f"Open High/Crit Findings: {p_sum['findings']['open_total']}",
    ]
    if pillar:
        filters_desc.append(f"Pillar={pillar}")
    if severity:
        filters_desc.append(f"Severity={severity}")
    if q_text:
        filters_desc.append(f"Query={q_text[:40]}")

    meta = {
        "title": "FedRAMP / NIST SP 800-53 CA-7 Monthly ConMon Readiness",
        "key": f"conmon-readiness-org{res['org_id']}",
        "version": getattr(_main, "VERSION", "0.55.0-beta.1"),
        "build": getattr(_main, "BUILD", "dev"),
        "user": actor,
        "generated_utc": now_utc,
        "generated_local": now_utc,
        "filters": filters_desc,
        "count": len(rows),
        "truncated": False,
        "marking": "",
        "digest": digest,
    }
    return exports_pdf.build(cols, rows, meta)


# ---------------- UI Routes (/compliance/conmon) ----------------

@router.get("/compliance/conmon", response_class=HTMLResponse)
def ui_conmon_readiness(
    request: Request,
    pillar: str = "",
    severity: str = "",
    stale_days: int = 30,
    q: str = "",
    u=Depends(user),
):
    org_id = _conmon_active_org(u)
    p_clean = pillar.strip().lower() if pillar.strip().lower() in VALID_PILLARS else ""
    s_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    sd_clean = _clamp_stale_days(stale_days)
    q_clean = q.strip()[:120]

    data = get_conmon_readiness(
        org_id,
        stale_days=sd_clean,
        pillar=p_clean,
        severity=s_clean,
        q_text=q_clean,
    )
    return render(
        request,
        "conmon_readiness.html",
        u,
        readiness=data,
        summary=data["summary"],
        items=data["items"],
        pillar_labels=PILLAR_LABELS,
        filter_pillar=p_clean,
        filter_severity=s_clean,
        filter_stale_days=sd_clean,
        filter_q=q_clean,
    )


@router.get("/compliance/conmon/export.csv")
def ui_conmon_export_csv(
    pillar: str = "",
    severity: str = "",
    stale_days: int = 30,
    q: str = "",
    u=Depends(user),
):
    org_id = _conmon_active_org(u)
    p_clean = pillar.strip().lower() if pillar.strip().lower() in VALID_PILLARS else ""
    s_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    sd_clean = _clamp_stale_days(stale_days)
    q_clean = q.strip()[:120]
    data = build_conmon_csv(org_id, stale_days=sd_clean, pillar=p_clean, severity=s_clean, q_text=q_clean)
    audit(u, f"Exported CA-7 ConMon readiness CSV (org {org_id})")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-conmon-readiness-org{org_id}.csv"'},
    )


@router.get("/compliance/conmon/export.json")
def ui_conmon_export_json(
    pillar: str = "",
    severity: str = "",
    stale_days: int = 30,
    q: str = "",
    u=Depends(user),
):
    org_id = _conmon_active_org(u)
    p_clean = pillar.strip().lower() if pillar.strip().lower() in VALID_PILLARS else ""
    s_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    sd_clean = _clamp_stale_days(stale_days)
    q_clean = q.strip()[:120]
    data = build_conmon_json(org_id, stale_days=sd_clean, pillar=p_clean, severity=s_clean, q_text=q_clean)
    audit(u, f"Exported CA-7 ConMon readiness JSON (org {org_id})")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-conmon-readiness-org{org_id}.json"'},
    )


@router.get("/compliance/conmon/export.pdf")
def ui_conmon_export_pdf(
    pillar: str = "",
    severity: str = "",
    stale_days: int = 30,
    q: str = "",
    u=Depends(user),
):
    org_id = _conmon_active_org(u)
    p_clean = pillar.strip().lower() if pillar.strip().lower() in VALID_PILLARS else ""
    s_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    sd_clean = _clamp_stale_days(stale_days)
    q_clean = q.strip()[:120]
    actor = str(u.get("username") or "unknown")
    data = build_conmon_pdf(org_id, actor, stale_days=sd_clean, pillar=p_clean, severity=s_clean, q_text=q_clean)
    audit(u, f"Exported CA-7 ConMon readiness PDF (org {org_id})")
    return Response(
        data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="mmit-conmon-readiness-org{org_id}.pdf"'},
    )


# ---------------- Integrator REST API (/api/v1/compliance/conmon) ----------------

@router.get("/api/v1/compliance/conmon")
def api_compliance_conmon(
    request: Request,
    pillar: Optional[str] = None,
    severity: Optional[str] = None,
    stale_days: Optional[int] = None,
    org_id: Optional[int] = None,
    q: Optional[str] = None,
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    p_clean = (pillar or "").strip().lower()
    if p_clean and p_clean not in VALID_PILLARS:
        raise ApiError(400, "invalid_parameter", "pillar must be 'poam', 'evidence', 'backup_restore', or 'findings'")
    s_clean = (severity or "").strip().lower()
    if s_clean and s_clean not in VALID_SEVERITIES:
        raise ApiError(400, "invalid_parameter", "severity must be 'critical', 'high', 'medium', or 'low'")
    sd_clean = _clamp_stale_days(30 if stale_days is None else stale_days)
    q_clean = (q or "").strip()[:120]

    res = get_conmon_readiness(
        target_org,
        stale_days=sd_clean,
        pillar=p_clean,
        severity=s_clean,
        q_text=q_clean,
    )
    resp = apiq.listing_py(request, tok, "conmon", res["items"], COLS_CONMON, KEEP_CONMON)
    payload = json.loads(resp.body)
    payload["readiness_score"] = res["readiness_score"]
    payload["readiness_status"] = res["readiness_status"]
    payload["summary"] = res["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)
