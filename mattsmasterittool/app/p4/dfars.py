"""E-08: DFARS 252.204-7012 cyber-incident clock and FedRAMP checks for cloud providers that hold CUI (BETA).
MMIT tracks the 72-hour report clock, the 90-day image preservation, the malware submission and the affected contracts. It does NOT submit: reporting happens on DIBNet
with the company's own medium-assurance certificate. Cloud vendors marked holds_cui are matched to FedRAMP Marketplace data imported by the customer (not bundled);
anything below Moderate without equivalence evidence is flagged under 252.204-7012(b)(2)(ii)(D)."""
import csv, datetime as dt, io, json, re
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS dfars_incidents(id INTEGER PRIMARY KEY, org_id INTEGER, system_id INTEGER, mir_id INTEGER, title TEXT, discovered_ts TEXT, report_due_ts TEXT,
  dibnet_report_no TEXT DEFAULT '', reported_ts TEXT DEFAULT '', image_preserved_until TEXT, malware_submitted_ts TEXT DEFAULT '', malware_na INTEGER DEFAULT 0,
  affected_contracts TEXT DEFAULT '[]', cui_involved INTEGER DEFAULT 1, status TEXT DEFAULT 'Open', created_by TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS fedramp_marketplace(name_norm TEXT PRIMARY KEY, name TEXT, package_id TEXT, impact_level TEXT, status TEXT, imported_by TEXT, ts TEXT);
"""
LEVELS = ("High", "Low", "Moderate")
OK_LEVELS = ("High", "Moderate")
READ = ("Auditor", "ISSO"); WRITE = ("ISSO",)
REPORT_HOURS = 72; PRESERVE_DAYS = 90

def migrate():
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(vendors)").fetchall()}
        for col, typ in (("holds_cui", "INTEGER DEFAULT 0"), ("fedramp_status", "TEXT"), ("fedramp_level", "TEXT"), ("fedramp_package_id", "TEXT"), ("fedramp_checked_ts", "TEXT"), ("fedramp_equiv_ref", "TEXT")):
            if col not in have: c.execute(f"ALTER TABLE vendors ADD COLUMN {col} {typ}")
def tick(): pass
def start(): pass

def _t(s):
    s = (s or "").strip().replace("T", " ")
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try: return dt.datetime.strptime(s, f)
        except ValueError: pass
    raise HTTPException(400, "Date and time look like 2026-12-15 09:30")
def _s(d): return d.strftime("%Y-%m-%d %H:%M:%S")

def clock(inc, at=None):
    """-> {'hours_left': float, 'state': 'reported'|'overdue'|'due soon'|'open', 'checklist': [(label, done, due)]} for an incident row."""
    at = at or dt.datetime.now(); due = _t(inc["report_due_ts"]); left = (due - at).total_seconds() / 3600
    state = "reported" if inc["reported_ts"] else "overdue" if left < 0 else "due soon" if left <= 12 else "open"
    keep = inc["image_preserved_until"]
    chk = [("Report on DIBNet within 72 hours", bool(inc["reported_ts"]), inc["report_due_ts"]), ("DIBNet report number recorded", bool(inc["dibnet_report_no"]), ""),
           ("Images of affected systems preserved 90 days", bool(keep) and dt.datetime.strptime(keep[:10], "%Y-%m-%d").date() >= _t(inc["discovered_ts"]).date() + dt.timedelta(days=PRESERVE_DAYS), keep or ""),
           ("Malware submitted to DC3 (or none found)", bool(inc["malware_submitted_ts"]) or bool(inc["malware_na"]), ""), ("Affected contracts listed", json.loads(inc["affected_contracts"] or "[]") != [], "")]
    return {"hours_left": round(left, 1), "state": state, "checklist": chk}

def _inc(u, iid, write=False):
    i = q("SELECT * FROM dfars_incidents WHERE id=?", (iid,), one=True)
    if not i: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, i["org_id"])
        else: ten.require_org_access(u, i["org_id"], write=False)
    return i

@router.get("/dfars/incidents")
def incidents(request: Request, msg: str = "", u=Depends(user)):
    require(u, *READ); view = ten.view_orgs(u)
    rows = [r for r in q("SELECT * FROM dfars_incidents ORDER BY discovered_ts DESC") if view is None or r["org_id"] in view]
    for r in rows: r["clock"] = clock(r); r["contracts"] = json.loads(r["affected_contracts"] or "[]")
    systems = [s for s in q("SELECT id,name,org_id FROM grc_systems WHERE kind='system' ORDER BY name") if view is None or s["org_id"] in view]
    mirs = [m for m in q("SELECT id, short, org_id FROM mirs ORDER BY id DESC LIMIT 100") if view is None or m["org_id"] in view]
    return render(request, "dfars_incidents.html", u, rows=rows, systems=systems, mirs=mirs, msg=msg, can_write=bool(set(WRITE) & set(u.get("group_list") or [])) or bool(u.get("is_platform_admin")))

@router.post("/dfars/incidents")
def incident_new(u=Depends(user), title: str = Form(...), system_id: int = Form(...), discovered: str = Form(""), mir_id: str = Form(""), cui: str = Form("1"), contracts: str = Form("")):
    require(u, *WRITE); s = q("SELECT * FROM grc_systems WHERE id=?", (system_id,), one=True)
    if not s: raise HTTPException(404)
    if not u.get("is_platform_admin"): ten.owned_write(u, s["org_id"])
    d = _t(discovered) if discovered.strip() else dt.datetime.now().replace(microsecond=0)
    mid = int(mir_id) if mir_id.strip().isdigit() else None
    if mid:
        m = q("SELECT org_id FROM mirs WHERE id=?", (mid,), one=True)
        if not m or m["org_id"] != s["org_id"]: raise HTTPException(400, "That MIR belongs to another organization")
    cs = sorted({c.strip()[:60] for c in contracts.replace("\n", ",").split(",") if c.strip()}, key=str.lower)[:50]
    iid = ex("INSERT INTO dfars_incidents(org_id,system_id,mir_id,title,discovered_ts,report_due_ts,image_preserved_until,affected_contracts,cui_involved,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
             (s["org_id"], system_id, mid, title.strip()[:200], _s(d), _s(d + dt.timedelta(hours=REPORT_HOURS)), (d + dt.timedelta(days=PRESERVE_DAYS)).strftime("%Y-%m-%d"), json.dumps(cs), 1 if cui == "1" else 0, u["username"], now()))
    audit(u, f"DFARS: incident #{iid} opened; DIBNet report due {_s(d + dt.timedelta(hours=REPORT_HOURS))}")
    return go("/dfars/incidents", f"Incident #{iid} opened. The 72-hour clock runs from {_s(d)}.")

@router.post("/dfars/incidents/{iid}")
def incident_update(iid: int, u=Depends(user), dibnet_report_no: str = Form(""), reported: str = Form(""), malware_submitted: str = Form(""), malware_na: str = Form(""),
                    image_preserved_until: str = Form(""), contracts: str = Form(""), close: str = Form("")):
    require(u, *WRITE); i = _inc(u, iid, True)
    if i["status"] == "Closed": raise HTTPException(409, "Closed")
    rep = _s(_t(reported)) if reported.strip() else i["reported_ts"]; ms = _s(_t(malware_submitted)) if malware_submitted.strip() else i["malware_submitted_ts"]
    keep = image_preserved_until.strip() or i["image_preserved_until"]
    if keep and dt.datetime.strptime(keep[:10], "%Y-%m-%d") < _t(i["discovered_ts"]).replace(hour=0, minute=0, second=0) + dt.timedelta(days=PRESERVE_DAYS): raise HTTPException(400, f"Images must be kept at least {PRESERVE_DAYS} days from discovery")
    cs = sorted({c.strip()[:60] for c in contracts.replace("\n", ",").split(",") if c.strip()}, key=str.lower)[:50] if contracts.strip() else json.loads(i["affected_contracts"] or "[]")
    ex("UPDATE dfars_incidents SET dibnet_report_no=?, reported_ts=?, malware_submitted_ts=?, malware_na=?, image_preserved_until=?, affected_contracts=? WHERE id=?",
       (dibnet_report_no.strip()[:60] or i["dibnet_report_no"], rep, ms, 1 if malware_na == "1" else i["malware_na"], keep, json.dumps(cs), iid))
    if close == "1":
        c = clock(q("SELECT * FROM dfars_incidents WHERE id=?", (iid,), one=True))
        if i["cui_involved"] and not all(d for _l, d, _x in c["checklist"][:2]): raise HTTPException(409, "Record the DIBNet report time and number before closing")
        ex("UPDATE dfars_incidents SET status='Closed' WHERE id=?", (iid,))
    audit(u, f"DFARS: incident #{iid} updated" + (" and closed" if close == "1" else ""))
    return go("/dfars/incidents", "Saved")

# ---------------- FedRAMP checks for CUI cloud vendors ----------------
def norm(n): return " ".join(re.sub(r"\b(inc|llc|ltd|corp|corporation|co|company)\b|[^a-z0-9]+", " ", (n or "").lower()).split())

def flag(v):
    """'' or the reason a CUI vendor is flagged. v: vendors row."""
    if not v.get("holds_cui"): return ""
    if v.get("fedramp_level") in OK_LEVELS and (v.get("fedramp_status") or "Authorized") in ("Authorized", "FedRAMP Authorized"): return ""
    if v.get("fedramp_equiv_ref"): return ""
    return "Holds CUI without FedRAMP Moderate or equivalence evidence (DFARS 252.204-7012(b)(2)(ii)(D))"

@router.get("/dfars/fedramp")
def fedramp_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *READ); view = ten.view_orgs(u)
    vs = [v for v in q("SELECT * FROM vendors ORDER BY name") if view is None or v["org_id"] in view]
    for v in vs: v["flag"] = flag(v)
    return render(request, "dfars_fedramp.html", u, vendors=vs, levels=LEVELS, msg=msg, market=q("SELECT COUNT(*) n FROM fedramp_marketplace", one=True)["n"], can_write=bool(set(WRITE) & set(u.get("group_list") or [])) or bool(u.get("is_platform_admin")))

@router.post("/dfars/fedramp/import")
async def fedramp_import(u=Depends(user), file: UploadFile = File(...)):
    require(u, *WRITE)
    if not u.get("is_platform_admin"): raise HTTPException(403, "The FedRAMP Marketplace list is shared; a global administrator imports it")
    from .. import security as sec
    body = (await sec.read_upload_limited(file, max_bytes=5_000_000, allow_ext={".json", ".csv", ".txt"})).decode("utf-8", "replace")
    try: data = json.loads(body) if body.lstrip()[:1] in "[{" else list(csv.DictReader(io.StringIO(body)))
    except Exception as e: raise HTTPException(400, f"Unreadable: {e}")
    if isinstance(data, dict): data = data.get("data") or data.get("products") or []
    rows = {}
    for r in data:
        g = lambda *k: next((str(r[x]).strip() for x in k if r.get(x)), "")
        name = g("name", "Cloud_Service_Provider_Name", "csp", "provider", "Package_Name", "product"); lv = g("impact_level", "Impact_Level", "level").title()
        if name and lv in LEVELS: rows[norm(name)] = (name[:200], g("package_id", "Package_ID", "id")[:40], lv, g("status", "Status", "Authorization_Status") or "Authorized")
    if not rows: raise HTTPException(400, "No rows with a name and an impact level (Low, Moderate, High)")
    ex("DELETE FROM fedramp_marketplace")
    for k, (n, p, lv, st) in rows.items(): ex("INSERT INTO fedramp_marketplace(name_norm,name,package_id,impact_level,status,imported_by,ts) VALUES(?,?,?,?,?,?,?)", (k, n, p, lv, st, u["username"], now()))
    audit(u, f"FedRAMP: marketplace list imported ({len(rows)} products)")
    return go("/dfars/fedramp", f"Imported {len(rows)} products")

@router.post("/dfars/fedramp/{vid}")
def fedramp_set(vid: int, u=Depends(user), holds_cui: str = Form(""), equiv_ref: str = Form("")):
    require(u, *WRITE); v = q("SELECT * FROM vendors WHERE id=?", (vid,), one=True)
    if not v: raise HTTPException(404)
    if not u.get("is_platform_admin"): ten.owned_write(u, v["org_id"])
    m = q("SELECT * FROM fedramp_marketplace WHERE name_norm=?", (norm(v["name"]),), one=True)
    ex("UPDATE vendors SET holds_cui=?, fedramp_status=?, fedramp_level=?, fedramp_package_id=?, fedramp_checked_ts=?, fedramp_equiv_ref=? WHERE id=?",
       (1 if holds_cui == "1" else 0, m["status"] if m else None, m["impact_level"] if m else None, m["package_id"] if m else None, now(), equiv_ref.strip()[:200], vid))
    audit(u, f"FedRAMP: vendor {v['name']} holds_cui={'yes' if holds_cui == '1' else 'no'}, matched {m['impact_level'] if m else 'no marketplace entry'}")
    return go("/dfars/fedramp", f"{v['name']}: " + (f"matched {m['impact_level']}" if m else "no marketplace match (exact name after removing Inc/LLC)"))


def audit_dfars_cui_reporting() -> dict:
    """DFARS 252.204-7012(c)-(g), NIST SP 800-171 & FedRAMP Moderate Equivalency Cyber Incident & CUI Cloud Vendor Auditor."""
    from datetime import datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    try:
        incidents = q(
            "SELECT id, title, discovered_ts, report_due_ts, dibnet_report_no, reported_ts, "
            "image_preserved_until, malware_submitted_ts, malware_na, cui_involved, status FROM dfars_incidents"
        )
    except Exception:
        incidents = []

    try:
        cui_vendors = q(
            "SELECT id, name, holds_cui, fedramp_status, fedramp_level, fedramp_equiv_ref FROM vendors WHERE COALESCE(holds_cui, 0) = 1"
        )
    except Exception:
        cui_vendors = []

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

    open_incidents = 0
    for inc in incidents:
        if str(inc.get("status") or "").strip().lower() == "closed":
            continue
        open_incidents += 1
        iid = inc.get("id")
        title = str(inc.get("title") or f"incident-{iid}")
        due = str(inc.get("report_due_ts") or "").strip()
        rep_no = str(inc.get("dibnet_report_no") or "").strip()
        rep_ts = str(inc.get("reported_ts") or "").strip()
        preserved = str(inc.get("image_preserved_until") or "").strip()
        mal_ts = str(inc.get("malware_submitted_ts") or "").strip()
        mal_na = int(inc.get("malware_na") or 0)

        if not rep_no and not rep_ts and due:
            try:
                due_dt = datetime.fromisoformat(due.replace("Z", "+00:00"))
                if due_dt.tzinfo is None:
                    due_dt = due_dt.replace(tzinfo=timezone.utc)
                if now_dt > due_dt:
                    _add(
                        "critical",
                        "DFARS 252.204-7012(c)",
                        "DFARS_72H_DIBNET_OVERDUE",
                        f"dfars_incident:{iid}:{title}",
                        f"Open DFARS cyber incident '{title}' is past its 72-hour DIBNet reporting deadline ({due}) with no report number.",
                        "Submit the rapid cyber incident report to DoD DIBNet immediately and record the DIBNet report number.",
                    )
            except Exception:
                pass

        if not preserved:
            _add(
                "high",
                "DFARS 252.204-7012(e)",
                "DFARS_FORENSIC_PRESERVATION_MISSING",
                f"dfars_incident:{iid}:{title}",
                f"Open DFARS cyber incident '{title}' has no 90-day forensic media preservation expiration recorded.",
                "Preserve images of all known affected systems and monitoring/packet data for at least 90 days.",
            )

        if not mal_na and not mal_ts:
            _add(
                "medium",
                "DFARS 252.204-7012(d)",
                "DFARS_MALWARE_SUBMISSION_PENDING",
                f"dfars_incident:{iid}:{title}",
                f"Open DFARS cyber incident '{title}' has neither a DoD Cyber Crime Center (DC3) malware submission nor N/A attestation.",
                "Isolate and submit discovered malicious software to DoD DC3 or document malware_na=1 if none was found.",
            )

    for v in cui_vendors:
        vid = v.get("id")
        vname = str(v.get("name") or f"vendor-{vid}")
        level = str(v.get("fedramp_level") or "").strip()
        equiv = str(v.get("fedramp_equiv_ref") or "").strip()
        if level not in OK_LEVELS and not equiv:
            _add(
                "critical",
                "DFARS 252.204-7012(b)(2)(ii)(D)",
                "DFARS_CUI_VENDOR_UNVERIFIED_FEDRAMP",
                f"vendor:{vid}:{vname}",
                f"CUI-holding cloud vendor '{vname}' lacks FedRAMP Moderate/High authorization or documented equivalency.",
                "Verify FedRAMP Marketplace Moderate/High authorization or attach an independent 3PAO FedRAMP Equivalency body of evidence.",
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
            "DFARS 252.204-7012(b)-(g) Safeguarding CUI & Cyber Incident Reporting",
            "NIST SP 800-171 / CMMC 2.0 Level 2",
            "FedRAMP Moderate Equivalency Policy",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "incidents_total": len(incidents),
            "open_incidents": open_incidents,
            "cui_vendors_audited": len(cui_vendors),
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _dfars_cui_reporting_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# DFARS 252.204-7012 CUI Cyber Incident Reporting & FedRAMP Equivalency Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** incidents={s['incidents_total']} (open={s['open_incidents']}), cui_vendors={s['cui_vendors_audited']}",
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
        lines.append("| clean | DFARS 252.204-7012 | CLEAN | dfars | Zero overdue 72h DIBNet reports, missing forensic holds, or unverified CUI cloud vendors |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/dfars-cui-reporting-audit")
def api_dfars_cui_reporting_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor")

    report = audit_dfars_cui_reporting()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_dfars_cui_reporting_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
