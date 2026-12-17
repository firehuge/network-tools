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
    ids = [a["id"] for a in grc.sys_assets(sid)]
    if not ids: return []
    return q(f"SELECT f.*, a.name asset, a.ip FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.asset_id IN ({','.join('?' * len(ids))})", ids)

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
