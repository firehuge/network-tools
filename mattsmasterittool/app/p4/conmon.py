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
CREATE TABLE IF NOT EXISTS conmon_sla_policies(
  org_id INTEGER PRIMARY KEY,
  critical_days INTEGER NOT NULL DEFAULT 15,
  high_days INTEGER NOT NULL DEFAULT 30,
  medium_days INTEGER NOT NULL DEFAULT 90,
  auto_promote_enabled INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT DEFAULT '',
  updated_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS conmon_poam_links(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  source_key TEXT NOT NULL,
  source_table TEXT NOT NULL,
  source_id TEXT NOT NULL,
  poam_id INTEGER NOT NULL,
  severity TEXT NOT NULL DEFAULT 'high',
  title TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  promoted_by TEXT DEFAULT '',
  promoted_at TEXT DEFAULT '',
  cleared_at TEXT DEFAULT '',
  closed_at TEXT DEFAULT '',
  UNIQUE(org_id, source_key)
);
CREATE INDEX IF NOT EXISTS ix_conmon_poam_links_org_status ON conmon_poam_links(org_id, status);
"""
def migrate():
    with _db.conn() as c:
        _ensure_action_loop_schema(c)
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
    msg: str = "",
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
    with _db.conn() as c:
        _ensure_action_loop_schema(c)
        suggestions = detect_poam_closure_suggestions(c, org_id)
        sla_status = build_conmon_sla_status(c, org_id)
    raw_groups = u.get("groups") or ()
    u_groups = {g.strip() for g in raw_groups.split(",") if g.strip()} if isinstance(raw_groups, str) else {str(g).strip() for g in raw_groups}
    can_manage = bool(u.get("is_platform_admin") or (u_groups & CONMON_WRITE_ROLES))
    return render(
        request,
        "conmon_readiness.html",
        u,
        readiness=data,
        summary=data["summary"],
        items=data["items"],
        sla_status=sla_status,
        closure_suggestions=suggestions,
        can_manage_conmon=can_manage,
        msg=msg,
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


# ==============================================================================
# ConMon Action Loop: Finding-to-POA&M Auto-Promotion & SLA Tracker
# ==============================================================================

from pydantic import BaseModel, Field

CONMON_WRITE_ROLES = frozenset({"Admin", "ISSO"})
DEFAULT_SLA_CRITICAL_DAYS = 15
DEFAULT_SLA_HIGH_DAYS = 30
DEFAULT_SLA_MEDIUM_DAYS = 90
SLA_APPROACHING_DAYS = 5
_CLEARED_FINDING_STATUSES = _CLOSED_FINDING_STATUSES | frozenset({"pass", "passed", "not_a_finding", "notafinding", "not_applicable", "na"})
_OPEN_COMPLIANCE_STATUSES = frozenset({"fail", "open", "non_compliant", "non-compliant"})

_ACTION_LOOP_DDL = """
CREATE TABLE IF NOT EXISTS conmon_sla_policies(
  org_id INTEGER PRIMARY KEY,
  critical_days INTEGER NOT NULL DEFAULT 15,
  high_days INTEGER NOT NULL DEFAULT 30,
  medium_days INTEGER NOT NULL DEFAULT 90,
  auto_promote_enabled INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT DEFAULT '',
  updated_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS conmon_poam_links(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  source_key TEXT NOT NULL,
  source_table TEXT NOT NULL,
  source_id TEXT NOT NULL,
  poam_id INTEGER NOT NULL,
  severity TEXT NOT NULL DEFAULT 'high',
  title TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  promoted_by TEXT DEFAULT '',
  promoted_at TEXT DEFAULT '',
  cleared_at TEXT DEFAULT '',
  closed_at TEXT DEFAULT '',
  UNIQUE(org_id, source_key)
);
CREATE INDEX IF NOT EXISTS ix_conmon_poam_links_org_status ON conmon_poam_links(org_id, status);
"""

COLS_CONMON_PROMOTE = (
    ("org_id", "Organization ID", "int"),
    ("dry_run", "Dry Run Preview", "bool"),
    ("severities", "Severities Scanned", "text"),
    ("promoted", "POA&M Items Created", "int"),
    ("would_promote", "Candidate Items Count", "int"),
    ("skipped_existing", "Already Linked Findings Skipped", "int"),
    ("closure_suggestions", "Closure Suggestions Detected", "int"),
    ("items", "Promoted or Candidate Items", "text"),
)


class ConmonPromotePoamIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID within token scope")
    severities: list[str] = Field(
        default_factory=lambda: ["critical", "high"],
        description="Finding severities to promote (critical, high, medium)",
    )
    dry_run: bool = Field(default=False, description="Preview candidates without creating POA&M items")


def _ensure_action_loop_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(_ACTION_LOOP_DDL)


def _clamp_sla_days(val: Any, default: int) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        n = default
    return max(1, min(365, n))


def _sla_days_for_severity(policy: dict[str, Any], severity: str) -> int:
    sev = _norm_severity(severity, "medium")
    if sev == "critical":
        return int(policy["critical_days"])
    if sev == "high":
        return int(policy["high_days"])
    return int(policy["medium_days"])


def _poam_risk_label(severity: str) -> str:
    sev = _norm_severity(severity, "high")
    if sev == "critical":
        return "Critical"
    if sev == "high":
        return "High"
    if sev == "medium":
        return "Med"
    return "Low"


def _record_conmon_audit(conn: sqlite3.Connection, org_id: int, actor: str, action: str, ts_iso: str) -> None:
    try:
        conn.execute(
            "INSERT INTO audit(ts, who, action, org_id) VALUES(?,?,?,?)",
            (ts_iso, str(actor or "system"), action, int(org_id)),
        )
    except sqlite3.OperationalError:
        try:
            conn.execute(
                "INSERT INTO audit(ts, who, action) VALUES(?,?,?)",
                (ts_iso, str(actor or "system"), action),
            )
        except sqlite3.OperationalError:
            pass


def get_conmon_sla_policy(conn: sqlite3.Connection, org_id: int) -> dict[str, Any]:
    oid = int(org_id)
    rows = _safe_query(
        conn,
        "SELECT org_id, critical_days, high_days, medium_days, auto_promote_enabled, updated_by, updated_at "
        "FROM conmon_sla_policies WHERE org_id=?",
        (oid,),
    )
    if not rows:
        return {
            "org_id": oid,
            "critical_days": DEFAULT_SLA_CRITICAL_DAYS,
            "high_days": DEFAULT_SLA_HIGH_DAYS,
            "medium_days": DEFAULT_SLA_MEDIUM_DAYS,
            "auto_promote_enabled": False,
            "updated_by": "",
            "updated_at": "",
        }
    r = rows[0]
    return {
        "org_id": oid,
        "critical_days": _clamp_sla_days(_row_get(r, "critical_days", 1, DEFAULT_SLA_CRITICAL_DAYS), DEFAULT_SLA_CRITICAL_DAYS),
        "high_days": _clamp_sla_days(_row_get(r, "high_days", 2, DEFAULT_SLA_HIGH_DAYS), DEFAULT_SLA_HIGH_DAYS),
        "medium_days": _clamp_sla_days(_row_get(r, "medium_days", 3, DEFAULT_SLA_MEDIUM_DAYS), DEFAULT_SLA_MEDIUM_DAYS),
        "auto_promote_enabled": bool(int(_row_get(r, "auto_promote_enabled", 4, 0))),
        "updated_by": str(_row_get(r, "updated_by", 5, "") or ""),
        "updated_at": str(_row_get(r, "updated_at", 6, "") or ""),
    }


def save_conmon_sla_policy(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    critical_days: Any = DEFAULT_SLA_CRITICAL_DAYS,
    high_days: Any = DEFAULT_SLA_HIGH_DAYS,
    medium_days: Any = DEFAULT_SLA_MEDIUM_DAYS,
    auto_promote_enabled: bool = False,
    updated_by: str = "system",
    as_of: Optional[str] = None,
) -> dict[str, Any]:
    _ensure_action_loop_schema(conn)
    oid = int(org_id)
    c_days = _clamp_sla_days(critical_days, DEFAULT_SLA_CRITICAL_DAYS)
    h_days = _clamp_sla_days(high_days, DEFAULT_SLA_HIGH_DAYS)
    m_days = _clamp_sla_days(medium_days, DEFAULT_SLA_MEDIUM_DAYS)
    auto_flag = 1 if auto_promote_enabled else 0
    ts_dt = _parse_iso_dt(as_of) if as_of else datetime.now(timezone.utc)
    if ts_dt is None:
        ts_dt = datetime.now(timezone.utc)
    ts_iso = ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    actor = str(updated_by or "system")
    conn.execute(
        "INSERT INTO conmon_sla_policies(org_id, critical_days, high_days, medium_days, auto_promote_enabled, updated_by, updated_at) "
        "VALUES(?,?,?,?,?,?,?) "
        "ON CONFLICT(org_id) DO UPDATE SET "
        "critical_days=excluded.critical_days, high_days=excluded.high_days, medium_days=excluded.medium_days, "
        "auto_promote_enabled=excluded.auto_promote_enabled, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (oid, c_days, h_days, m_days, auto_flag, actor, ts_iso),
    )
    _record_conmon_audit(
        conn,
        oid,
        actor,
        f"ConMon SLA policy updated (critical={c_days}d high={h_days}d medium={m_days}d auto_promote={bool(auto_flag)})",
        ts_iso,
    )
    return get_conmon_sla_policy(conn, oid)


def _collect_open_findings(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    severities: tuple[str, ...] = ("critical", "high"),
    as_of_date: str = "",
) -> list[dict[str, Any]]:
    """Collect open org-scoped findings across cloud posture, compliance/scan, vuln scanner, and network/STIG compliance."""
    oid = int(org_id)
    wanted = {_norm_severity(s, "high") for s in severities}
    out: list[dict[str, Any]] = []

    # 1. Cloud inventory posture findings
    for r in _safe_query(
        conn,
        "SELECT id, provider, account_or_project, region, resource_type, resource_id, "
        "rule_id, domain, severity, nist_controls, summary, evaluated_at "
        "FROM cloud_inv_posture_findings "
        "WHERE org_id=? AND lower(COALESCE(status, ''))='fail' "
        "ORDER BY id ASC",
        (oid,),
    ):
        sev = _norm_severity(_row_get(r, "severity", 8, "high"), "high")
        if sev not in wanted:
            continue
        rid = int(_row_get(r, "id", 0, 0))
        prov = str(_row_get(r, "provider", 1, "cloud") or "cloud").upper()
        acct = str(_row_get(r, "account_or_project", 2, "") or "")
        reg = str(_row_get(r, "region", 3, "") or "")
        rtype = str(_row_get(r, "resource_type", 4, "") or "")
        resid = str(_row_get(r, "resource_id", 5, "") or "")
        rule_id = str(_row_get(r, "rule_id", 6, "") or "")
        domain = str(_row_get(r, "domain", 7, "") or "")
        nist_raw = str(_row_get(r, "nist_controls", 9, "") or "")
        ctrl = nist_raw.split(",")[0].strip() if nist_raw.strip() else "SC-7"
        summ = str(_row_get(r, "summary", 10, "") or "").strip()
        obs = str(_row_get(r, "evaluated_at", 11, "") or "").strip() or as_of_date
        out.append({
            "source_key": f"cloud_inv:{rid}",
            "source_table": "cloud_inv_posture_findings",
            "source_id": str(rid),
            "severity": sev,
            "control": ctrl,
            "title": f"[{prov}] {rule_id}: {rtype} {resid}"[:140],
            "detail": summ or f"{domain} failure ({acct or reg or prov})",
            "observed_at": obs,
            "asset_id": None,
            "finding_id": None,
        })

    # 2. Scan / compliance findings
    for r in _safe_query(
        conn,
        "SELECT f.id, f.source, f.ref, f.title, f.severity, f.status, f.cve, f.ts, f.asset_id, a.name AS asset_name "
        "FROM findings f JOIN assets a ON a.id = f.asset_id "
        "WHERE a.org_id=? ORDER BY f.id ASC",
        (oid,),
    ):
        st = str(_row_get(r, "status", 5, "open") or "open").strip().lower()
        if st in _CLEARED_FINDING_STATUSES:
            continue
        sev = _norm_severity(_row_get(r, "severity", 4, "medium"), "medium")
        if sev not in wanted:
            continue
        rid = int(_row_get(r, "id", 0, 0))
        src = str(_row_get(r, "source", 1, "scan") or "scan")
        ref = str(_row_get(r, "ref", 2, "") or "")
        ftitle = str(_row_get(r, "title", 3, "") or ref or f"Finding #{rid}")
        cve = str(_row_get(r, "cve", 6, "") or "")
        fts = str(_row_get(r, "ts", 7, "") or "").strip() or as_of_date
        aid = _row_get(r, "asset_id", 8, None)
        aname = str(_row_get(r, "asset_name", 9, "") or "")
        out.append({
            "source_key": f"finding:{rid}",
            "source_table": "findings",
            "source_id": str(rid),
            "severity": sev,
            "control": "RA-5" if cve else "SI-2",
            "title": f"[{src}] {ftitle}"[:140],
            "detail": f"Asset: {aname}" + (f" ({cve})" if cve else ""),
            "observed_at": fts,
            "asset_id": int(aid) if aid is not None else None,
            "finding_id": rid,
        })

    # 3. Vulnerability scanner findings
    for r in _safe_query(
        conn,
        "SELECT v.id, v.cve, v.vuln_id, v.pkg, v.cvss, v.priority, v.status, v.last_seen, v.asset_id, a.name AS asset_name "
        "FROM vs_findings v JOIN assets a ON a.id = v.asset_id "
        "WHERE a.org_id=? ORDER BY v.id ASC",
        (oid,),
    ):
        st = str(_row_get(r, "status", 6, "open") or "open").strip().lower()
        if st in _CLEARED_FINDING_STATUSES:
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
        elif prio in ("medium", "moderate") or cvss >= 4.0:
            sev = "medium"
        else:
            sev = "low"
        if sev not in wanted:
            continue
        rid = int(_row_get(r, "id", 0, 0))
        cve = str(_row_get(r, "cve", 1, "") or _row_get(r, "vuln_id", 2, f"VULN-{rid}"))
        pkg = str(_row_get(r, "pkg", 3, "") or "")
        seen = str(_row_get(r, "last_seen", 7, "") or "").strip() or as_of_date
        aid = _row_get(r, "asset_id", 8, None)
        aname = str(_row_get(r, "asset_name", 9, "") or "")
        out.append({
            "source_key": f"vs:{rid}",
            "source_table": "vs_findings",
            "source_id": str(rid),
            "severity": sev,
            "control": "RA-5",
            "title": f"[Vuln] {cve}" + (f" ({pkg})" if pkg else "")[:140],
            "detail": f"Asset: {aname} (CVSS {cvss:.1f})",
            "observed_at": seen,
            "asset_id": int(aid) if aid is not None else None,
            "finding_id": None,
        })

    # 4. Network / device compliance findings (compliance + controls)
    for r in _safe_query(
        conn,
        "SELECT r.asset_id, r.control_pk, c.framework, c.control_id, c.title, c.severity, r.status, r.ts, a.name AS asset_name "
        "FROM compliance r "
        "JOIN controls c ON c.id = r.control_pk "
        "JOIN assets a ON a.id = r.asset_id "
        "WHERE a.org_id=? AND lower(COALESCE(r.status, '')) IN ('fail', 'open', 'non_compliant', 'non-compliant') "
        "ORDER BY r.asset_id ASC, r.control_pk ASC",
        (oid,),
    ):
        sev = _norm_severity(_row_get(r, "severity", 5, "high"), "high")
        if sev not in wanted:
            continue
        aid = int(_row_get(r, "asset_id", 0, 0))
        cpk = int(_row_get(r, "control_pk", 1, 0))
        fw = str(_row_get(r, "framework", 2, "Compliance") or "Compliance")
        ctrl_id = str(_row_get(r, "control_id", 3, "") or "CM-6")
        ctitle = str(_row_get(r, "title", 4, "") or ctrl_id)
        rts = str(_row_get(r, "ts", 7, "") or "").strip() or as_of_date
        aname = str(_row_get(r, "asset_name", 8, "") or "")
        out.append({
            "source_key": f"compliance:{aid}:{cpk}",
            "source_table": "compliance",
            "source_id": f"{aid}:{cpk}",
            "severity": sev,
            "control": ctrl_id,
            "title": f"[{fw}] {ctrl_id}: {ctitle}"[:140],
            "detail": f"Device: {aname}",
            "observed_at": rts,
            "asset_id": aid,
            "finding_id": None,
        })

    # 5. Network / STIG checklist findings (checklist + fw_controls)
    for r in _safe_query(
        conn,
        "SELECT k.asset_id, k.control_pk, fc.ctrl_id, fc.title, fc.severity, fc.nist, k.status, k.ts, a.name AS asset_name "
        "FROM checklist k "
        "JOIN fw_controls fc ON fc.id = k.control_pk "
        "JOIN assets a ON a.id = k.asset_id "
        "WHERE a.org_id=? AND lower(COALESCE(k.status, '')) IN ('open', 'fail') "
        "ORDER BY k.asset_id ASC, k.control_pk ASC",
        (oid,),
    ):
        sev = _norm_severity(_row_get(r, "severity", 4, "high"), "high")
        if sev not in wanted:
            continue
        aid = int(_row_get(r, "asset_id", 0, 0))
        cpk = int(_row_get(r, "control_pk", 1, 0))
        ctrl_id = str(_row_get(r, "ctrl_id", 2, "") or "CM-6")
        ctitle = str(_row_get(r, "title", 3, "") or ctrl_id)
        nist_raw = str(_row_get(r, "nist", 5, "") or "")
        ctrl = nist_raw.split(",")[0].strip() if nist_raw.strip() else ctrl_id
        kts = str(_row_get(r, "ts", 7, "") or "").strip() or as_of_date
        aname = str(_row_get(r, "asset_name", 8, "") or "")
        out.append({
            "source_key": f"checklist:{aid}:{cpk}",
            "source_table": "checklist",
            "source_id": f"{aid}:{cpk}",
            "severity": sev,
            "control": ctrl,
            "title": f"[STIG] {ctrl_id}: {ctitle}"[:140],
            "detail": f"Asset: {aname}",
            "observed_at": kts,
            "asset_id": aid,
            "finding_id": None,
        })

    return out


def _is_finding_still_open(conn: sqlite3.Connection, org_id: int, source_table: str, source_id: str) -> bool:
    oid = int(org_id)
    tbl = str(source_table or "").strip()
    sid = str(source_id or "").strip()
    if tbl == "cloud_inv_posture_findings":
        if not sid.isdigit():
            return False
        rows = _safe_query(
            conn,
            "SELECT status FROM cloud_inv_posture_findings WHERE id=? AND org_id=?",
            (int(sid), oid),
        )
        if not rows:
            return False
        return str(_row_get(rows[0], "status", 0, "") or "").strip().lower() == "fail"

    if tbl == "findings":
        if not sid.isdigit():
            return False
        rows = _safe_query(
            conn,
            "SELECT f.status FROM findings f JOIN assets a ON a.id = f.asset_id WHERE f.id=? AND a.org_id=?",
            (int(sid), oid),
        )
        if not rows:
            return False
        st = str(_row_get(rows[0], "status", 0, "") or "").strip().lower()
        return st not in _CLEARED_FINDING_STATUSES

    if tbl == "vs_findings":
        if not sid.isdigit():
            return False
        rows = _safe_query(
            conn,
            "SELECT v.status FROM vs_findings v JOIN assets a ON a.id = v.asset_id WHERE v.id=? AND a.org_id=?",
            (int(sid), oid),
        )
        if not rows:
            return False
        st = str(_row_get(rows[0], "status", 0, "") or "").strip().lower()
        return st not in _CLEARED_FINDING_STATUSES

    if tbl == "compliance":
        parts = sid.split(":", 1)
        if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
            return False
        rows = _safe_query(
            conn,
            "SELECT r.status FROM compliance r JOIN assets a ON a.id = r.asset_id "
            "WHERE r.asset_id=? AND r.control_pk=? AND a.org_id=?",
            (int(parts[0]), int(parts[1]), oid),
        )
        if not rows:
            return False
        st = str(_row_get(rows[0], "status", 0, "") or "").strip().lower()
        return st in _OPEN_COMPLIANCE_STATUSES

    if tbl == "checklist":
        parts = sid.split(":", 1)
        if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
            return False
        rows = _safe_query(
            conn,
            "SELECT k.status FROM checklist k JOIN assets a ON a.id = k.asset_id "
            "WHERE k.asset_id=? AND k.control_pk=? AND a.org_id=?",
            (int(parts[0]), int(parts[1]), oid),
        )
        if not rows:
            return False
        st = str(_row_get(rows[0], "status", 0, "") or "").strip().lower()
        return st in ("open", "fail")

    return False


def _ensure_org_poam_plan(conn: sqlite3.Connection, org_id: int, actor: str, as_of_date: str, as_of_iso: str) -> int:
    oid = int(org_id)
    rows = _safe_query(conn, "SELECT id FROM poam_plans WHERE org_id=? ORDER BY id ASC LIMIT 1", (oid,))
    if rows:
        return int(_row_get(rows[0], "id", 0, 1))
    org_rows = _safe_query(conn, "SELECT name FROM orgs WHERE id=?", (oid,))
    org_name = str(_row_get(org_rows[0], "name", 0, f"Org #{oid}")) if org_rows else f"Org #{oid}"
    cur = conn.execute(
        "INSERT INTO poam_plans(org_id, system_name, org_display, date_this, date_last_update, date_original, created, updated, created_by) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (oid, f"ConMon Auto-POA&M ({org_name})", org_name, as_of_date, as_of_date, as_of_date, as_of_iso, as_of_iso, actor),
    )
    return int(cur.lastrowid)


def detect_poam_closure_suggestions(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    as_of: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Mark active conmon_poam_links as 'closure_suggested' when backing findings clear. Never auto-closes poam_items."""
    _ensure_action_loop_schema(conn)
    oid = int(org_id)
    as_of_dt = _parse_iso_dt(as_of) if as_of else datetime.now(timezone.utc)
    if as_of_dt is None:
        as_of_dt = datetime.now(timezone.utc)
    as_of_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    active_rows = _safe_query(
        conn,
        "SELECT id, source_key, source_table, source_id, poam_id, severity, title "
        "FROM conmon_poam_links WHERE org_id=? AND status='active' ORDER BY id ASC",
        (oid,),
    )
    for r in active_rows:
        lid = int(_row_get(r, "id", 0, 0))
        stbl = str(_row_get(r, "source_table", 2, "") or "")
        sid = str(_row_get(r, "source_id", 3, "") or "")
        if not _is_finding_still_open(conn, oid, stbl, sid):
            conn.execute(
                "UPDATE conmon_poam_links SET status='closure_suggested', cleared_at=? WHERE id=? AND org_id=?",
                (as_of_iso, lid, oid),
            )

    sugg_rows = _safe_query(
        conn,
        "SELECT l.id, l.org_id, l.source_key, l.source_table, l.source_id, l.poam_id, l.severity, l.title, "
        "l.status, l.promoted_by, l.promoted_at, l.cleared_at, "
        "COALESCE(p.item_key, '') AS item_key, COALESCE(p.status, '') AS poam_status "
        "FROM conmon_poam_links l LEFT JOIN poam_items p ON p.id = l.poam_id "
        "WHERE l.org_id=? AND l.status='closure_suggested' ORDER BY l.id ASC",
        (oid,),
    )
    return [
        {
            "id": int(_row_get(r, "id", 0, 0)),
            "org_id": int(_row_get(r, "org_id", 1, oid)),
            "source_key": str(_row_get(r, "source_key", 2, "") or ""),
            "source_table": str(_row_get(r, "source_table", 3, "") or ""),
            "source_id": str(_row_get(r, "source_id", 4, "") or ""),
            "poam_id": int(_row_get(r, "poam_id", 5, 0)),
            "severity": str(_row_get(r, "severity", 6, "high") or "high"),
            "title": str(_row_get(r, "title", 7, "") or ""),
            "status": str(_row_get(r, "status", 8, "closure_suggested") or "closure_suggested"),
            "promoted_by": str(_row_get(r, "promoted_by", 9, "") or ""),
            "promoted_at": str(_row_get(r, "promoted_at", 10, "") or ""),
            "cleared_at": str(_row_get(r, "cleared_at", 11, "") or ""),
            "item_key": str(_row_get(r, "item_key", 12, "") or ""),
            "poam_status": str(_row_get(r, "poam_status", 13, "") or ""),
        }
        for r in sugg_rows
    ]


def accept_poam_closure_suggestion(
    conn: sqlite3.Connection,
    org_id: int,
    link_id: int,
    *,
    actor: str = "system",
    as_of: Optional[str] = None,
) -> dict[str, Any]:
    """Human-approved closure of a linked POA&M item after its backing finding cleared."""
    _ensure_action_loop_schema(conn)
    oid = int(org_id)
    lid = int(link_id)
    as_of_dt = _parse_iso_dt(as_of) if as_of else datetime.now(timezone.utc)
    if as_of_dt is None:
        as_of_dt = datetime.now(timezone.utc)
    as_of_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    rows = _safe_query(
        conn,
        "SELECT id, org_id, source_key, poam_id, status, title FROM conmon_poam_links WHERE id=? AND org_id=?",
        (lid, oid),
    )
    if not rows:
        raise LookupError(f"ConMon POA&M link {lid} not found for org {oid}")
    r = rows[0]
    poam_id = int(_row_get(r, "poam_id", 3, 0))
    source_key = str(_row_get(r, "source_key", 2, "") or "")
    title = str(_row_get(r, "title", 5, "") or "")

    conn.execute(
        "UPDATE poam_items SET status='Completed', completed_ts=?, updated=? WHERE id=? AND org_id=?",
        (as_of_iso, as_of_iso, poam_id, oid),
    )
    conn.execute(
        "UPDATE conmon_poam_links SET status='closed', closed_at=? WHERE id=? AND org_id=?",
        (as_of_iso, lid, oid),
    )
    _record_conmon_audit(
        conn,
        oid,
        actor,
        f"ConMon accepted POA&M closure link={lid} poam_id={poam_id} source={source_key}",
        as_of_iso,
    )
    return {
        "id": lid,
        "org_id": oid,
        "source_key": source_key,
        "poam_id": poam_id,
        "title": title,
        "status": "closed",
        "closed_at": as_of_iso,
    }


def promote_findings_to_poam(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    severities: tuple[str, ...] = ("critical", "high"),
    actor: str = "system",
    dry_run: bool = False,
    as_of: Optional[str] = None,
) -> dict[str, Any]:
    """Opt-in, idempotent promotion of open findings into poam_items deduped by (org_id, source_key)."""
    _ensure_action_loop_schema(conn)
    oid = int(org_id)
    as_of_dt = _parse_iso_dt(as_of) if as_of else datetime.now(timezone.utc)
    if as_of_dt is None:
        as_of_dt = datetime.now(timezone.utc)
    as_of_date = as_of_dt.strftime("%Y-%m-%d")
    as_of_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    sev_list = tuple(dict.fromkeys(_norm_severity(s, "high") for s in (severities or ("critical", "high"))))
    policy = get_conmon_sla_policy(conn, oid)

    if not dry_run:
        suggestions = detect_poam_closure_suggestions(conn, oid, as_of=as_of_iso)
    else:
        existing_sugg = _safe_query(
            conn,
            "SELECT id FROM conmon_poam_links WHERE org_id=? AND status='closure_suggested'",
            (oid,),
        )
        suggestions = [{"id": int(_row_get(r, "id", 0, 0))} for r in existing_sugg]

    existing_keys = {
        str(_row_get(r, "source_key", 0, ""))
        for r in _safe_query(conn, "SELECT source_key FROM conmon_poam_links WHERE org_id=?", (oid,))
    }

    candidates = _collect_open_findings(conn, oid, severities=sev_list, as_of_date=as_of_date)
    skipped_existing = 0
    out_items: list[dict[str, Any]] = []
    plan_id: Optional[int] = None
    next_seq = 0

    for cand in candidates:
        skey = cand["source_key"]
        if skey in existing_keys:
            skipped_existing += 1
            continue
        sev = cand["severity"]
        sla_days = _sla_days_for_severity(policy, sev)
        due_date = (as_of_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")

        if dry_run:
            out_items.append({
                "source_key": skey,
                "source_table": cand["source_table"],
                "source_id": cand["source_id"],
                "severity": sev,
                "control": cand["control"],
                "title": cand["title"],
                "due_date": due_date,
                "sla_days": sla_days,
                "poam_id": None,
                "item_key": "",
                "dry_run": True,
            })
            continue

        if plan_id is None:
            plan_id = _ensure_org_poam_plan(conn, oid, actor, as_of_date, as_of_iso)
            cnt_rows = _safe_query(conn, "SELECT COUNT(*) AS c FROM poam_items WHERE plan_id=?", (plan_id,))
            next_seq = int(_row_get(cnt_rows[0], "c", 0, 0)) if cnt_rows else 0

        next_seq += 1
        item_key = f"POAM-{plan_id}-{next_seq:04d}"
        cur = conn.execute(
            "INSERT INTO poam_items("
            "plan_id, org_id, item_key, weakness, security_control, poc, resources, "
            "scheduled_completion, milestones, identified_by, risk_level, status, comments, "
            "asset_id, finding_id, created, updated, created_by"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                plan_id,
                oid,
                item_key,
                cand["title"],
                cand["control"],
                actor,
                "Remediation team",
                due_date,
                f"Auto-promoted from {skey} (SLA {sla_days}d)",
                "ConMon Action Loop",
                _poam_risk_label(sev),
                "Ongoing",
                cand["detail"],
                cand["asset_id"],
                cand["finding_id"],
                as_of_iso,
                as_of_iso,
                actor,
            ),
        )
        poam_id = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO conmon_poam_links("
            "org_id, source_key, source_table, source_id, poam_id, severity, title, status, promoted_by, promoted_at"
            ") VALUES(?,?,?,?,?,?,?,'active',?,?)",
            (oid, skey, cand["source_table"], cand["source_id"], poam_id, sev, cand["title"], actor, as_of_iso),
        )
        existing_keys.add(skey)
        out_items.append({
            "source_key": skey,
            "source_table": cand["source_table"],
            "source_id": cand["source_id"],
            "severity": sev,
            "control": cand["control"],
            "title": cand["title"],
            "due_date": due_date,
            "sla_days": sla_days,
            "poam_id": poam_id,
            "item_key": item_key,
            "dry_run": False,
        })

    if not dry_run and out_items:
        _record_conmon_audit(
            conn,
            oid,
            actor,
            f"ConMon promoted {len(out_items)} finding(s) to POA&M (skipped={skipped_existing})",
            as_of_iso,
        )

    return {
        "org_id": oid,
        "dry_run": bool(dry_run),
        "severities": list(sev_list),
        "promoted": 0 if dry_run else len(out_items),
        "would_promote": len(out_items),
        "skipped_existing": skipped_existing,
        "closure_suggestions": len(suggestions),
        "items": out_items,
    }


def build_conmon_sla_status(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    as_of: Optional[str] = None,
) -> dict[str, Any]:
    """Compute live SLA posture across open poam_items and unlinked open High/Critical findings."""
    oid = int(org_id)
    as_of_dt = _parse_iso_dt(as_of) if as_of else datetime.now(timezone.utc)
    if as_of_dt is None:
        as_of_dt = datetime.now(timezone.utc)
    as_of_date = as_of_dt.strftime("%Y-%m-%d")
    as_of_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    org_rows = _safe_query(conn, "SELECT name FROM orgs WHERE id=?", (oid,))
    org_name = str(_row_get(org_rows[0], "name", 0, f"Org #{oid}")) if org_rows else f"Org #{oid}"

    policy = get_conmon_sla_policy(conn, oid)

    by_sev: dict[str, dict[str, int]] = {
        "critical": {"sla_days": int(policy["critical_days"]), "open": 0, "within_sla": 0, "approaching_due": 0, "breached": 0},
        "high": {"sla_days": int(policy["high_days"]), "open": 0, "within_sla": 0, "approaching_due": 0, "breached": 0},
        "medium": {"sla_days": int(policy["medium_days"]), "open": 0, "within_sla": 0, "approaching_due": 0, "breached": 0},
    }

    within_sla = 0
    approaching_due = 0
    breached = 0
    ages: list[int] = []
    open_poam_count = 0

    def _bucket_sev(raw_sev: str) -> str:
        s = _norm_severity(raw_sev, "medium")
        return s if s in by_sev else "medium"

    def _classify(sev_bucket: str, due_dt: Optional[datetime], created_dt: Optional[datetime]) -> None:
        nonlocal within_sla, approaching_due, breached
        age = max(0, (as_of_dt.date() - created_dt.date()).days) if created_dt is not None else 0
        ages.append(age)
        sla_d = by_sev[sev_bucket]["sla_days"]
        if due_dt is not None:
            remaining = (due_dt.date() - as_of_dt.date()).days
        else:
            remaining = sla_d - age
        by_sev[sev_bucket]["open"] += 1
        if remaining < 0:
            breached += 1
            by_sev[sev_bucket]["breached"] += 1
        elif remaining <= SLA_APPROACHING_DAYS:
            approaching_due += 1
            by_sev[sev_bucket]["approaching_due"] += 1
        else:
            within_sla += 1
            by_sev[sev_bucket]["within_sla"] += 1

    # 1. Open poam_items for this org
    for r in _safe_query(
        conn,
        "SELECT id, scheduled_completion, risk_level, status, created "
        "FROM poam_items WHERE org_id=? ORDER BY id ASC",
        (oid,),
    ):
        st = str(_row_get(r, "status", 3, "Ongoing") or "Ongoing").strip().lower()
        if st in _CLOSED_POAM_STATUSES:
            continue
        open_poam_count += 1
        sev_b = _bucket_sev(str(_row_get(r, "risk_level", 2, "medium") or "medium"))
        due_dt = _parse_iso_dt(_row_get(r, "scheduled_completion", 1, ""))
        created_dt = _parse_iso_dt(_row_get(r, "created", 4, "")) or as_of_dt
        _classify(sev_b, due_dt, created_dt)

    # 2. Link counts
    active_keys: set[str] = set()
    active_links = 0
    closure_suggestions = 0
    closed_links = 0
    for r in _safe_query(
        conn,
        "SELECT source_key, status FROM conmon_poam_links WHERE org_id=?",
        (oid,),
    ):
        skey = str(_row_get(r, "source_key", 0, "") or "")
        lst = str(_row_get(r, "status", 1, "active") or "active").strip().lower()
        if lst == "active":
            active_links += 1
            active_keys.add(skey)
        elif lst == "closure_suggested":
            closure_suggestions += 1
            active_keys.add(skey)
        elif lst == "closed":
            closed_links += 1

    # 3. Unlinked open High/Critical findings (avoid double-counting already linked findings)
    open_findings = _collect_open_findings(conn, oid, severities=("critical", "high"), as_of_date=as_of_date)
    unlinked_findings = 0
    for f in open_findings:
        if f["source_key"] in active_keys:
            continue
        unlinked_findings += 1
        sev_b = _bucket_sev(f["severity"])
        obs_dt = _parse_iso_dt(f["observed_at"]) or as_of_dt
        due_dt = obs_dt + timedelta(days=by_sev[sev_b]["sla_days"])
        _classify(sev_b, due_dt, obs_dt)

    total_tracked = within_sla + approaching_due + breached
    avg_age = round(sum(ages) / len(ages), 1) if ages else 0.0
    comp_pct = round(((within_sla + approaching_due) / total_tracked) * 100.0, 1) if total_tracked > 0 else 100.0

    return {
        "org_id": oid,
        "org_name": org_name,
        "as_of": as_of_iso,
        "policy": policy,
        "total_tracked": total_tracked,
        "open_poam_count": open_poam_count,
        "open_findings_count": len(open_findings),
        "unlinked_findings_count": unlinked_findings,
        "within_sla_count": within_sla,
        "approaching_due_count": approaching_due,
        "breached_count": breached,
        "average_age_days": avg_age,
        "compliance_pct": comp_pct,
        "by_severity": by_sev,
        "active_links_count": active_links,
        "closure_suggestions_count": closure_suggestions,
        "closed_links_count": closed_links,
    }


# ---------------- Action Loop UI POST Routes ----------------

@router.post("/compliance/conmon/sla")
def ui_conmon_sla_save(
    critical_days: int = Form(DEFAULT_SLA_CRITICAL_DAYS),
    high_days: int = Form(DEFAULT_SLA_HIGH_DAYS),
    medium_days: int = Form(DEFAULT_SLA_MEDIUM_DAYS),
    auto_promote_enabled: str = Form(""),
    u=Depends(user),
):
    require(u, *CONMON_WRITE_ROLES)
    org_id = _conmon_active_org(u)
    auto_on = str(auto_promote_enabled or "").strip().lower() in ("1", "true", "on", "yes")
    actor = str(u.get("username") or "unknown")
    with _db.conn() as c:
        pol = save_conmon_sla_policy(
            c,
            org_id,
            critical_days=critical_days,
            high_days=high_days,
            medium_days=medium_days,
            auto_promote_enabled=auto_on,
            updated_by=actor,
        )
    audit(
        u,
        f"Updated ConMon SLA policy (org {org_id}: critical={pol['critical_days']}d high={pol['high_days']}d medium={pol['medium_days']}d auto={pol['auto_promote_enabled']})",
    )
    return go("/compliance/conmon", "ConMon SLA policy updated")


@router.post("/compliance/conmon/promote-poam")
def ui_conmon_promote_poam(u=Depends(user)):
    require(u, *CONMON_WRITE_ROLES)
    org_id = _conmon_active_org(u)
    actor = str(u.get("username") or "unknown")
    with _db.conn() as c:
        res = promote_findings_to_poam(
            c,
            org_id,
            severities=("critical", "high"),
            actor=actor,
            dry_run=False,
        )
    audit(
        u,
        f"ConMon promoted {res['promoted']} finding(s) to POA&M (org {org_id}, skipped={res['skipped_existing']})",
    )
    return go(
        "/compliance/conmon",
        f"Promoted {res['promoted']} finding(s) to POA&M ({res['skipped_existing']} already linked, {res['closure_suggestions']} closure suggestion(s))",
    )


@router.post("/compliance/conmon/poam-links/{link_id}/close")
def ui_conmon_close_poam_link(link_id: int, u=Depends(user)):
    require(u, *CONMON_WRITE_ROLES)
    org_id = _conmon_active_org(u)
    actor = str(u.get("username") or "unknown")
    with _db.conn() as c:
        try:
            closed = accept_poam_closure_suggestion(c, org_id, link_id, actor=actor)
        except LookupError:
            raise HTTPException(status_code=404, detail="ConMon POA&M link not found")
    audit(u, f"ConMon accepted POA&M closure for link #{link_id} / POA&M #{closed['poam_id']} (org {org_id})")
    return go("/compliance/conmon", f"Closed POA&M #{closed['poam_id']} for cleared finding")


# ---------------- Action Loop Integrator REST API ----------------

@router.get("/api/v1/compliance/conmon/sla")
def api_compliance_conmon_sla(request: Request, org_id: Optional[int] = None):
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

    with _db.conn() as c:
        data = build_conmon_sla_status(c, target_org)
    apiq.log_read(tok, "conmon-sla", 1)
    return JSONResponse(data)


@router.post("/api/v1/compliance/conmon/promote-poam")
def api_compliance_conmon_promote_poam(request: Request, body: ConmonPromotePoamIn):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if body.org_id is not None:
        if int(body.org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(body.org_id)
    else:
        target_org = min(allowed)

    clean_sevs: list[str] = []
    for raw_s in (body.severities or ["critical", "high"]):
        sn = str(raw_s or "").strip().lower()
        if sn not in ("critical", "high", "medium"):
            raise ApiError(400, "invalid_parameter", "severities entries must be 'critical', 'high', or 'medium'")
        if sn not in clean_sevs:
            clean_sevs.append(sn)
    if not clean_sevs:
        raise ApiError(400, "invalid_parameter", "severities must not be empty")

    def _run():
        with _db.conn() as c:
            res = promote_findings_to_poam(
                c,
                target_org,
                severities=tuple(clean_sevs),
                actor=f"api:{tok['client_id']}",
                dry_run=bool(body.dry_run),
            )
        apiq.log_write(
            tok,
            f"conmon: promote-poam org={target_org} dry_run={bool(body.dry_run)} promoted={res['promoted']} skipped={res['skipped_existing']}",
            target_org,
        )
        return 201, res, {"Location": f"/api/v1/compliance/conmon/sla?org_id={target_org}"}

    return apiq.idempotent(request, tok, body.model_dump(), _run)


def audit_fedramp_conmon_cadence(max_dr_pending_days: int = 30, max_conmon_gap_days: int = 45) -> dict:
    """FedRAMP Continuous Monitoring (ConMon), NIST SP 800-137 & CA-7 Monthly Cadence, SLA & Deviation Request SoD Auditor."""
    from datetime import datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_dr_pending_days = max(1, min(int(max_dr_pending_days or 30), 365))
    max_conmon_gap_days = max(7, min(int(max_conmon_gap_days or 45), 365))

    try:
        drs = q("SELECT id, system_id, dr_type, status, requested_by, ts, decided_by FROM conmon_dr")
    except Exception:
        drs = []
    try:
        policies = q("SELECT org_id, critical_days, high_days, medium_days, auto_promote_enabled FROM conmon_sla_policies")
    except Exception:
        policies = []
    try:
        systems = q("SELECT id, name FROM grc_systems WHERE kind='system'")
    except Exception:
        systems = []
    try:
        runs = q("SELECT system_id, MAX(ts) AS last_ts FROM conmon_runs GROUP BY system_id")
    except Exception:
        runs = []

    last_run_by_sys = {r.get("system_id"): str(r.get("last_ts") or "") for r in runs}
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

    def _age_days(ts_str: str) -> int | None:
        if not ts_str:
            return None
        try:
            dt = datetime.fromisoformat(str(ts_str).strip().replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0, int((now_dt - dt).total_seconds() // 86400))
        except Exception:
            return None

    for d in drs:
        did = d.get("id")
        req = str(d.get("requested_by") or "").strip().lower()
        dec = str(d.get("decided_by") or "").strip().lower()
        st = str(d.get("status") or "").strip().lower()
        if req and dec and req == dec:
            _add(
                "critical",
                "FedRAMP ConMon / NIST AC-5",
                "CONMON_DR_SOD_SELF_APPROVAL",
                f"conmon_dr:{did}",
                f"ConMon Deviation Request #{did} ({d.get('dr_type')}) was self-decided by requester '{req}'.",
                "Require independent ISSO/AO review and decision on all Operational Requirement, False Positive, and Risk Adjustment DRs.",
            )
        if st == "pending":
            age = _age_days(str(d.get("ts") or ""))
            if age is not None and age > max_dr_pending_days:
                _add(
                    "high",
                    "FedRAMP ConMon DR SLA",
                    "CONMON_DR_PENDING_OVERDUE",
                    f"conmon_dr:{did}",
                    f"ConMon Deviation Request #{did} has remained Pending for {age} days (limit {max_dr_pending_days}d).",
                    "Approve or reject the pending Deviation Request before the monthly ConMon package submission.",
                )

    for p in policies:
        oid = p.get("org_id")
        cd = int(p.get("critical_days") or 15)
        hd = int(p.get("high_days") or 30)
        if cd > 30 or hd > 30:
            _add(
                "high",
                "FedRAMP 30-Day High/Critical SLA",
                "CONMON_SLA_POLICY_EXCEEDS_FEDRAMP",
                f"conmon_sla_policy:org:{oid}",
                f"Org #{oid} ConMon SLA policy sets critical_days={cd}, high_days={hd} (exceeds FedRAMP 30-day ceiling).",
                "Tighten critical_days and high_days to <= 30 days to align with FedRAMP ConMon remediation SLAs.",
            )

    for s in systems:
        sid = s.get("id")
        sname = str(s.get("name") or f"system-{sid}")
        lts = last_run_by_sys.get(sid, "")
        age = _age_days(lts)
        if not lts or (age is not None and age > max_conmon_gap_days):
            _add(
                "high",
                "NIST SP 800-137 / CA-7",
                "CONMON_MONTHLY_RUN_STALE",
                f"grc_system:{sid}:{sname}",
                f"System '{sname}' has no monthly ConMon run within the last {max_conmon_gap_days} days.",
                "Generate and archive the monthly ConMon POA&M and inventory deliverable package.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "FedRAMP Continuous Monitoring (ConMon) Strategy Guide",
            "NIST SP 800-137 & SP 800-53 CA-7",
            "OMB M-24-15 Federal Authorization ConMon",
        ],
        "thresholds": {
            "max_dr_pending_days": max_dr_pending_days,
            "max_conmon_gap_days": max_conmon_gap_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "systems_audited": len(systems),
            "deviation_requests": len(drs),
            "sla_policies": len(policies),
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _fedramp_conmon_cadence_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# FedRAMP Continuous Monitoring (ConMon) Cadence & DR SoD Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** systems={s['systems_audited']}, deviation_requests={s['deviation_requests']}, sla_policies={s['sla_policies']}",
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
        lines.append("| clean | FedRAMP ConMon / CA-7 | CLEAN | conmon | Zero DR self-approvals, overdue DRs, SLA ceiling violations, or stale monthly ConMon runs |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/fedramp-conmon-cadence-audit")
def api_fedramp_conmon_cadence_audit(request: Request, max_dr_pending_days: int = 30, max_conmon_gap_days: int = 45, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *SPRS_VIEW)

    report = audit_fedramp_conmon_cadence(max_dr_pending_days=max_dr_pending_days, max_conmon_gap_days=max_conmon_gap_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_fedramp_conmon_cadence_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
