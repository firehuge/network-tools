"""E-08: CMMC / NIST SP 800-171 Rev 2 program (BETA). Assessments per CUI enclave (a grc system) with a requirement -> objective grid, evidence links, SPRS score
(conmon weights), Level 2 conditional-status / POA&M eligibility, 3-year SPRS expiry and an annual affirmation e-signed by someone who is not the assessor.
Pure rules: app/compliance/cmmc.py + data/cmmc_rules.json. Tenancy follows the CUI system's organization. MMIT tracks; it does not submit to SPRS."""
import json
import datetime as dt, json
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import StreamingResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from . import grc, tenancy as ten
from ..compliance import cmmc as C

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS cmmc_assessments(id INTEGER PRIMARY KEY, system_id INTEGER NOT NULL, org_id INTEGER, name TEXT, level TEXT, basis TEXT, started TEXT, completed TEXT,
  assessor TEXT, score INTEGER, has_ssp INTEGER DEFAULT 0, status TEXT DEFAULT 'In progress', ruleset_version TEXT, partial TEXT DEFAULT '[]', closeout_due TEXT, sprs_id INTEGER);
CREATE TABLE IF NOT EXISTS cmmc_catalog(req_id TEXT, objective TEXT PRIMARY KEY, text TEXT, method TEXT, imported_by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS cmmc_objectives(assessment_id INTEGER NOT NULL, req_id TEXT, objective TEXT, text TEXT, result TEXT DEFAULT '', evidence_ids TEXT DEFAULT '[]', method TEXT DEFAULT '',
  note TEXT DEFAULT '', assessed_by TEXT, ts TEXT, suggested TEXT DEFAULT '', suggested_note TEXT DEFAULT '', suggested_ids TEXT DEFAULT '[]', PRIMARY KEY(assessment_id, objective));
CREATE TABLE IF NOT EXISTS cmmc_affirmations(id INTEGER PRIMARY KEY, assessment_id INTEGER, affirming_official TEXT, date TEXT, next_due TEXT, sprs_entry_ref TEXT, esign_id INTEGER);
"""
READ = ("Auditor", "Executive", "ISSO"); WRITE = ("ISSO",); AFFIRM = ("Executive", "ISSO")   # E-08 RBAC: Executive is the affirming official; ISSO: full. The assessor never affirms

def migrate():
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(sprs_assess)").fetchall()}
        for col, typ in (("assessment_id", "INTEGER"), ("sprs_submitted_ts", "TEXT"), ("expires", "TEXT")):
            if col not in have: c.execute(f"ALTER TABLE sprs_assess ADD COLUMN {col} {typ}")
def tick(): pass
def start(): pass

def _sys(sid):
    s = q("SELECT * FROM grc_systems WHERE id=?", (sid,), one=True)
    if not s: raise HTTPException(404)
    return s

def _assess(u, aid, write=False):
    a = q("SELECT * FROM cmmc_assessments WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, a["org_id"])
        else: ten.require_org_access(u, a["org_id"], write=False)
    return a

def _objs(aid):
    return q("SELECT * FROM cmmc_objectives WHERE assessment_id=?", (aid,))

def _key(r): return [int(x) for x in r.split(".")]

def state(a):
    """Computed view of an assessment: per-requirement answers, score, deductions, POA&M check."""
    by = {}
    for o in _objs(a["id"]): by.setdefault(o["req_id"], []).append(o["result"])
    ans = C.rollup(by, set(json.loads(a["partial"] or "[]")))
    s, ded = C.score({r: ans.get(r, "not") for r in C.BYID}, bool(a["has_ssp"]) or not a["completed"])   # a running assessment previews with an SSP; completion records the answer
    if a["level"] == "L1 Self":
        miss = [r for r in C.scope("L1 Self") if ans.get(r) not in ("met", "na")]
        return {"answers": ans, "score": None, "ded": [], "poam": C.poam("L1 Self", None, [], ans), "met": len(C.scope("L1 Self")) - len(miss), "total": len(C.scope("L1 Self"))}
    return {"answers": ans, "score": s, "ded": ded, "poam": C.poam(a["level"], s, ded, ans), "met": sum(ans.get(r) in ("met", "na") for r in C.BYID), "total": len(C.BYID)}

def snapshot(ref):
    a = q("SELECT id,system_id,name,level,assessor,score,status,completed,ruleset_version FROM cmmc_assessments WHERE id=?", (ref,), one=True)
    return dict(a or {})

def _populate(aid, level):
    cat = {}
    for c in q("SELECT * FROM cmmc_catalog ORDER BY objective"): cat.setdefault(c["req_id"], []).append(c)
    for rid in C.scope(level):
        for o in cat.get(rid) or [{"objective": rid, "text": C.BYID[rid]["title"], "method": ""}]:
            ex("INSERT OR IGNORE INTO cmmc_objectives(assessment_id,req_id,objective,text,method) VALUES(?,?,?,?,?)", (aid, rid, o["objective"], o["text"], o["method"] or ""))

@router.get("/cmmc")
def cmmc_home(request: Request, msg: str = "", u=Depends(user)):
    require(u, *READ); view = ten.view_orgs(u)
    rows = q("SELECT a.*, s.name sname FROM cmmc_assessments a LEFT JOIN grc_systems s ON s.id=a.system_id ORDER BY a.id DESC")
    if view is not None: rows = [r for r in rows if r["org_id"] in view]
    for r in rows:
        st = state(r); r["live_score"] = st["score"]; r["poam_status"] = st["poam"]["status"]
        af = q("SELECT next_due FROM cmmc_affirmations WHERE assessment_id=? ORDER BY id DESC LIMIT 1", (r["id"],), one=True); r["affirm_due"] = af["next_due"] if af else ""
    systems = [s for s in q("SELECT id,name,org_id FROM grc_systems WHERE kind='system' ORDER BY name") if view is None or s["org_id"] in view]
    return render(request, "cmmc.html", u, rows=rows, systems=systems, levels=C.LEVELS, rules=C.RULES, msg=msg, catalog=q("SELECT COUNT(*) n FROM cmmc_catalog", one=True)["n"])

@router.post("/cmmc")
def cmmc_new(u=Depends(user), system_id: int = Form(...), level: str = Form("L2 Self"), name: str = Form("")):
    require(u, *WRITE); s = _sys(system_id)
    if not u.get("is_platform_admin"): ten.owned_write(u, s["org_id"])
    if level not in C.RULES["levels"]: raise HTTPException(400, "Unknown level")
    aid = ex("INSERT INTO cmmc_assessments(system_id,org_id,name,level,basis,started,assessor,ruleset_version) VALUES(?,?,?,?,?,?,?,?)",
             (system_id, s["org_id"], (name or f"{s['name']} {level}")[:120], level, C.RULES["basis"], now(), u["username"], C.RULES["version"]))
    _populate(aid, level); audit(u, f"CMMC: assessment #{aid} started ({level}) for system {s['name']}")
    return go(f"/cmmc/{aid}", "Assessment started")

@router.post("/cmmc/catalog")
async def cmmc_catalog(u=Depends(user), file: UploadFile = File(...)):
    from .. import security as sec
    require(u, *WRITE); body = (await sec.read_upload_limited(file, max_bytes=2_000_000, allow_ext={".csv", ".json", ".txt"})).decode("utf-8", "replace")
    rows, errs = C.parse_catalog(body)
    if errs and not rows: raise HTTPException(400, "; ".join(errs[:5]))
    ex("DELETE FROM cmmc_catalog")
    for r in rows: ex("INSERT INTO cmmc_catalog(req_id,objective,text,method,imported_by,ts) VALUES(?,?,?,?,?,?)", (r["req_id"], r["objective"], r["text"], r["method"], u["username"], now()))
    audit(u, f"CMMC: objective catalog imported ({len(rows)} objectives, {len(errs)} rejected)")
    return go("/cmmc", f"Imported {len(rows)} objectives" + (f"; {len(errs)} rejected: " + "; ".join(errs[:3]) if errs else "") + ". New assessments use them.")

@router.get("/cmmc/{aid}")
def cmmc_view(request: Request, aid: int, msg: str = "", u=Depends(user)):
    require(u, *READ); a = _assess(u, aid); st = state(a); grid = {}
    for o in sorted(_objs(aid), key=lambda o: (_key(o["req_id"]), o["objective"])): grid.setdefault(o["req_id"], []).append(o)
    return render(request, "cmmc_view.html", u, a=a, st=st, grid=grid, reqs=C.BYID, results=C.RESULTS, methods=C.METHODS, partial=set(json.loads(a["partial"] or "[]")), msg=msg,
                  sys=_sys(a["system_id"]), affs=q("SELECT * FROM cmmc_affirmations WHERE assessment_id=? ORDER BY id DESC", (aid,)), can_write=bool(set(WRITE) & set(u.get("group_list") or [])) or bool(u.get("is_platform_admin")),
                  sprs=q("SELECT id,ts,score,expires FROM sprs_assess WHERE assessment_id=? ORDER BY id DESC", (aid,)))

@router.post("/cmmc/{aid}/objective")
def cmmc_objective(aid: int, u=Depends(user), objective: str = Form(...), result: str = Form(""), method: str = Form(""), note: str = Form(""), evidence: str = Form(""), partial: str = Form("")):
    require(u, *WRITE); a = _assess(u, aid, True)
    if a["completed"]: raise HTTPException(409, "Completed assessments are read-only; start a new one")
    o = q("SELECT * FROM cmmc_objectives WHERE assessment_id=? AND objective=?", (aid, objective), one=True)
    if not o: raise HTTPException(404)
    if result not in ("",) + C.RESULTS or method not in ("",) + C.METHODS: raise HTTPException(400)
    ids = sorted({int(x) for x in evidence.replace(",", " ").split() if x.strip().isdigit()})
    if ids:
        ok = {r["id"] for r in q("SELECT e.id FROM linux_evid_results e JOIN grc_sys_assets g ON g.asset_id=e.asset_id WHERE g.system_id=? AND e.id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (a["system_id"], json.dumps([int(x) for x in ids])))}
        if set(ids) - ok: raise HTTPException(400, f"Evidence {sorted(set(ids) - ok)} is not evidence of an asset in this system")
    ex("UPDATE cmmc_objectives SET result=?, method=?, note=?, evidence_ids=?, assessed_by=?, ts=? WHERE assessment_id=? AND objective=?", (result, method, note[:1000], json.dumps(ids), u["username"], now(), aid, objective))
    p = set(json.loads(a["partial"] or "[]"))
    if C.BYID[o["req_id"]]["w"] in ("S", "F"): (p.add if partial == "1" else p.discard)(o["req_id"]); ex("UPDATE cmmc_assessments SET partial=? WHERE id=?", (json.dumps(sorted(p)), aid))
    audit(u, f"CMMC: #{aid} {objective} -> {result or 'unassessed'}")
    return go(f"/cmmc/{aid}#r{o['req_id']}", "Saved")

@router.post("/cmmc/{aid}/complete")
def cmmc_complete(aid: int, u=Depends(user), has_ssp: str = Form("")):
    require(u, *WRITE); a = _assess(u, aid, True)
    if a["completed"]: raise HTTPException(409, "Already completed")
    ex("UPDATE cmmc_assessments SET has_ssp=? WHERE id=?", (1 if has_ssp == "1" else 0, aid)); a = q("SELECT * FROM cmmc_assessments WHERE id=?", (aid,), one=True); st = state(a); p = st["poam"]
    status = p["status"]; day = now()[:10]; due = C.closeout_due(day) if status == "Conditional" else None
    sid = None
    if a["level"] != "L1 Self":
        ans = {r: st["answers"].get(r, "not") for r in C.BYID}
        sid = ex("INSERT INTO sprs_assess(system_id,name,ts,by,answers,score,has_ssp,assessment_id,expires,poam_date) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (a["system_id"], a["name"], now(), u["username"], json.dumps(ans), st["score"], a["has_ssp"], aid, (dt.date.today() + dt.timedelta(days=C.RULES["sprs_valid_days"])).isoformat(), due or ""))
    ex("UPDATE cmmc_assessments SET completed=?, score=?, status=?, closeout_due=?, sprs_id=? WHERE id=?", (now(), st["score"], status, due, sid, aid))
    audit(u, f"CMMC: #{aid} completed: {status}, score {st['score'] if st['score'] is not None else 'n/a'}")
    return go(f"/cmmc/{aid}", f"Completed: {status}")

@router.post("/cmmc/{aid}/affirm")
def cmmc_affirm(aid: int, u=Depends(user), password: str = Form(""), sprs_ref: str = Form("")):
    require(u, *AFFIRM); a = _assess(u, aid, True)
    if not a["completed"]: raise HTTPException(409, "Complete the assessment first")
    if a["assessor"] == u["username"] or u["username"] in {r["by"] for r in q("SELECT DISTINCT by FROM sprs_assess WHERE assessment_id=?", (aid,))}:
        raise HTTPException(403, "The affirming official cannot be the assessor")
    from . import approvals
    rec, err = approvals.sign(u, password, "cmmcaffirm", aid, "approve", f"affirmation of continuous compliance for {a['name']}", force=True)
    if err: return go(f"/cmmc/{aid}", err)
    days = C.RULES["affirmation"]["interval_days"]
    ex("INSERT INTO cmmc_affirmations(assessment_id,affirming_official,date,next_due,sprs_entry_ref,esign_id) VALUES(?,?,?,?,?,?)",
       (aid, u["username"], now()[:10], (dt.date.today() + dt.timedelta(days=days)).isoformat(), sprs_ref[:80], rec["id"]))
    return go(f"/cmmc/{aid}", "Affirmation recorded")

@router.post("/cmmc/{aid}/suggest")
def cmmc_suggest(aid: int, u=Depends(user)):
    """Refresh the evidence suggestions from the shared evidence store (B-10 / B-64 results of the system's assets). Never sets a result."""
    require(u, *WRITE); a = _assess(u, aid, True)
    if a["completed"]: raise HTTPException(409, "Completed assessments are read-only")
    from ..compliance import cmmc_evidence as CE, linux_evidence as le
    sg = CE.suggest(a["system_id"], q, le.effective); ex("UPDATE cmmc_objectives SET suggested='', suggested_note='', suggested_ids='[]' WHERE assessment_id=?", (aid,))
    for rid, s in sg.items():
        ex("UPDATE cmmc_objectives SET suggested=?, suggested_note=?, suggested_ids=? WHERE assessment_id=? AND req_id=?", (s["state"], s["note"], json.dumps(s["ids"]), aid, rid))
    audit(u, f"CMMC: #{aid} evidence suggestions refreshed for {len(sg)} requirement(s)")
    return go(f"/cmmc/{aid}", f"Suggestions refreshed for {len(sg)} requirement(s); confirm each objective yourself")

@router.get("/cmmc/{aid}/summary.json")
def cmmc_json(aid: int, u=Depends(user)):
    require(u, *READ); a = _assess(u, aid); st = state(a)
    return {"id": aid, "system_id": a["system_id"], "level": a["level"], "status": a["status"], "score": st["score"], "met": st["met"], "of": st["total"], "poam": st["poam"]["status"], "ruleset": a["ruleset_version"],
            "evidence": {k: len({o["req_id"] for o in _objs(aid) if o["suggested"] == k}) for k in ("Contradicts", "Pending review", "Supports")}}

@router.get("/cmmc/{aid}/export.xlsx")
def cmmc_xlsx(aid: int, u=Depends(user)):
    require(u, *READ); a = _assess(u, aid); st = state(a)
    rows = [[o["req_id"], o["objective"], o["text"], o["result"] or "Unassessed", o["method"], o["note"], ", ".join(map(str, json.loads(o["evidence_ids"] or "[]"))), o["assessed_by"] or ""]
            for o in sorted(_objs(aid), key=lambda o: (_key(o["req_id"]), o["objective"]))]
    body = grc._xlsx([("Summary", ["Field", "Value"], [["Assessment", a["name"]], ["Level", a["level"]], ["Basis", a["basis"]], ["Status", a["status"]], ["Score", st["score"] if st["score"] is not None else "n/a"], ["Ruleset", a["ruleset_version"]]]),
                      ("Objectives", ["Requirement", "Objective", "Text", "Result", "Method", "Note", "Evidence ids", "Assessed by"], rows)])
    audit(u, f"CMMC: export assessment #{aid}")
    return StreamingResponse(iter([body]), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": f"attachment; filename=cmmc_{aid}.xlsx"})


def audit_cmmc_sprs_readiness(min_conditional_score: int = 88) -> dict:
    """32 CFR Part 170 CMMC 2.0, NIST SP 800-171 Rev 2/3 & SPRS Affirmation Readiness Auditor."""
    from datetime import date, datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    today = now_dt.date()
    min_conditional_score = max(-203, min(int(min_conditional_score or 88), 110))

    try:
        assessments = q(
            "SELECT id, name, level, status, assessor, score, has_ssp, closeout_due, sprs_id FROM cmmc_assessments"
        )
    except Exception:
        assessments = []
    try:
        affirmations = q(
            "SELECT id, assessment_id, affirming_official, date, next_due, sprs_entry_ref FROM cmmc_affirmations"
        )
    except Exception:
        affirmations = []

    assessor_by_id = {a.get("id"): str(a.get("assessor") or "").strip().lower() for a in assessments}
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

    for a in assessments:
        aid = a.get("id")
        aname = str(a.get("name") or f"cmmc-{aid}")
        if not int(a.get("has_ssp") or 0):
            _add(
                "high",
                "32 CFR 170 / NIST 800-171 3.12.4",
                "CMMC_MISSING_SSP",
                f"cmmc_assessment:{aid}:{aname}",
                f"CMMC assessment '{aname}' has no System Security Plan recorded (has_ssp=0).",
                "Attach a current, signed System Security Plan (SSP) before SPRS submission.",
            )
        sc = a.get("score")
        if sc is not None and int(sc) < min_conditional_score:
            _add(
                "high",
                "32 CFR 170.21 Conditional 80% Floor",
                "CMMC_SPRS_BELOW_THRESHOLD",
                f"cmmc_assessment:{aid}:{aname}",
                f"CMMC assessment '{aname}' SPRS score is {sc} (below {min_conditional_score} conditional eligibility threshold).",
                "Close high-weight 5-point and 3-point NIST 800-171 gaps before C3PAO or self-assessment submission.",
            )
        cdue = str(a.get("closeout_due") or "").strip()
        st = str(a.get("status") or "").strip().lower()
        if cdue and st not in ("final", "closed", "certified", "passed"):
            try:
                if today > date.fromisoformat(cdue[:10]):
                    _add(
                        "critical",
                        "32 CFR 170.21 180-Day POA&M Closeout",
                        "CMMC_POAM_CLOSEOUT_OVERDUE",
                        f"cmmc_assessment:{aid}:{aname}",
                        f"CMMC conditional POA&M closeout deadline ({cdue}) for '{aname}' has passed.",
                        "Complete POA&M closeout verification immediately to prevent Conditional CMMC status expiration.",
                    )
            except Exception:
                pass

    for af in affirmations:
        afid = af.get("id")
        aid = af.get("assessment_id")
        off = str(af.get("affirming_official") or "").strip().lower()
        ndue = str(af.get("next_due") or "").strip()
        if off and aid in assessor_by_id and assessor_by_id[aid] and off == assessor_by_id[aid]:
            _add(
                "critical",
                "32 CFR 170.22 Affirming Official SoD",
                "CMMC_ASSESSOR_SELF_AFFIRMATION",
                f"cmmc_affirmation:{afid}",
                f"CMMC affirmation #{afid} was signed by '{off}', who is also the assessment's assessor (SoD violation).",
                "Have a senior Affirming Official independent of the assessor sign and re-submit the SPRS affirmation.",
            )
        if ndue:
            try:
                if today > date.fromisoformat(ndue[:10]):
                    _add(
                        "high",
                        "32 CFR 170.22 Annual Affirmation",
                        "CMMC_ANNUAL_AFFIRMATION_EXPIRED",
                        f"cmmc_affirmation:{afid}",
                        f"Annual CMMC SPRS affirmation #{afid} expired on {ndue}.",
                        "Complete and record the annual executive CMMC affirmation in SPRS.",
                    )
            except Exception:
                pass

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "32 CFR Part 170 CMMC 2.0 Program",
            "NIST SP 800-171 Rev 2/3 & SPRS Scoring",
            "DFARS 252.204-7019 / 7020 / 7021",
        ],
        "thresholds": {
            "min_conditional_score": min_conditional_score,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "assessments_audited": len(assessments),
            "affirmations_audited": len(affirmations),
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _cmmc_sprs_readiness_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# CMMC 2.0 & SPRS Affirmation Readiness Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** assessments={s['assessments_audited']}, affirmations={s['affirmations_audited']}",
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
        lines.append("| clean | 32 CFR 170 | CLEAN | cmmc | Zero missing SSPs, overdue 180-day POA&M closeouts, expired affirmations, or assessor self-affirmations |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/cmmc-sprs-readiness-audit")
def api_cmmc_sprs_readiness_audit(request: Request, min_conditional_score: int = 88, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *READ)

    report = audit_cmmc_sprs_readiness(min_conditional_score=min_conditional_score)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_cmmc_sprs_readiness_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
