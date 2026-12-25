"""CISA BOD 26-04 remediation due dates (replaces the revoked BOD 22-01 / BOD 19-02 KEV-only deadlines).

Due date = start + Table 1 timeline, from four inputs:
  publicly exposed (asset flag), in the KEV (cves.kev), automatable and technical impact (CISA Vulnrichment SSVC, or set by hand).
Start = whichever comes first: CISA added the CVE to the KEV, or MMIT first found it on the asset.
Unknown inputs use the worst case by default (setting bod2604_unknown = worst|best) and are shown as "assumed".
Every change of an item's rule or due date is kept in vuln_due_hist (history is never rewritten).
Table 1 is published by CISA as an image; the rows below were checked against CISA's definitions and a row-by-row
transcription (Nov 2026). CISA re-assesses the table once per fiscal year: update TABLE and TABLE_VERSION when it changes."""
from __future__ import annotations
import csv, io, json, os, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go, setting
from . import tenancy as ten

router = APIRouter()
TABLE_VERSION = "BOD 26-04 Table 1 (June 10, 2026)"
# (publicly exposed, in KEV, automatable, total control) -> (days or None = fix on system upgrade, forensic triage)
TABLE = {
    (1, 1, 1, 1): (3, True), (1, 1, 1, 0): (3, False), (1, 1, 0, 1): (3, True), (1, 1, 0, 0): (14, False),
    (1, 0, 1, 1): (3, False), (1, 0, 1, 0): (14, False), (1, 0, 0, 1): (14, False), (1, 0, 0, 0): (60, False),
    (0, 1, 1, 1): (3, True), (0, 1, 1, 0): (14, False), (0, 1, 0, 1): (14, False), (0, 1, 0, 0): (14, False),
    (0, 0, 1, 1): (60, False), (0, 0, 1, 0): (60, False), (0, 0, 0, 1): (None, False), (0, 0, 0, 0): (None, False),
}
ROW = {k: i + 1 for i, k in enumerate(TABLE)}
SCHEMA = """
CREATE TABLE IF NOT EXISTS vuln_due_hist(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, item_id TEXT, asset_id INTEGER, cve_id TEXT,
  old_rule TEXT, old_due TEXT, new_rule TEXT, new_due TEXT, inputs TEXT, org_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_vuln_due_hist_item ON vuln_due_hist(kind, item_id);
"""
EDIT = ("Network", "Server", "ISSO")
VIEW = ("Network", "Server", "ISSO", "Admin", "Auditor", "PM", "Finance", "Help Desk")
SSVC_URL = "https://cveawg.mitre.org/api/cve/{cve}"

def _cols(c, t): return {r[1] for r in c.execute(f"PRAGMA table_info({t})")}

def migrate():
    with conn() as c:
        add = {"assets": {"public_exposed": "INTEGER", "exposure_note": "TEXT", "exposure_ts": "TEXT", "exposure_by": "TEXT"},
               "cves": {"automatable": "TEXT", "tech_impact": "TEXT", "kev_added": "TEXT", "ssvc_src": "TEXT", "ssvc_ts": "TEXT"},
               "asset_cves": {"first_seen": "TEXT", "bod_due": "TEXT", "bod_rule": "TEXT"},
               "findings": {"bod_due": "TEXT", "bod_rule": "TEXT"}}
        try: c.execute("SELECT 1 FROM vs_findings LIMIT 1"); add["vs_findings"] = {"bod_due": "TEXT", "bod_rule": "TEXT"}
        except Exception: pass
        for t, cols in add.items():
            have = _cols(c, t)
            for k, ty in cols.items():
                if k not in have: c.execute(f"ALTER TABLE {t} ADD COLUMN {k} {ty}")
        # When MMIT first saw the CVE on the asset (the BOD 26-04 clock can start here). Existing rows: upgrade time.
        c.execute("UPDATE asset_cves SET first_seen=? WHERE first_seen IS NULL", (now(),))
        c.execute("""CREATE TRIGGER IF NOT EXISTS trg_asset_cves_first_seen AFTER INSERT ON asset_cves WHEN NEW.first_seen IS NULL
                     BEGIN UPDATE asset_cves SET first_seen=datetime('now','localtime') WHERE asset_id=NEW.asset_id AND cve_id=NEW.cve_id; END""")
        # The KEV feed stored dateAdded in cves.published; copy it once to kev_added.
        c.execute("UPDATE cves SET kev_added=substr(published,1,10) WHERE kev=1 AND kev_added IS NULL AND source='cisa-kev' AND published GLOB '[12][0-9][0-9][0-9]-*'")

# ---------------- rule engine (pure) ----------------
def _b(v):
    if v is None or v == "": return None
    s = str(v).strip().lower()
    if s in ("1", "yes", "y", "true", "on", "total"): return 1
    if s in ("0", "no", "n", "false", "off", "partial"): return 0
    return None

def timeline(exposed, kev, automatable, impact, unknown="worst"):
    """Inputs may be None (unknown). Returns dict(days, triage, row, label, assumed=[...], inputs={...})."""
    worst = unknown != "best"; assumed = []
    vals = {}
    for name, v in (("publicly exposed", _b(exposed)), ("in KEV", _b(kev)), ("automatable", _b(automatable)), ("total control", _b(impact))):
        if v is None:
            v = 1 if worst else 0
            if name != "in KEV": assumed.append(name)
            else: v = 0   # not in the KEV catalog = No (catalog is authoritative)
        vals[name] = v
    key = (vals["publicly exposed"], vals["in KEV"], vals["automatable"], vals["total control"])
    days, triage = TABLE[key]
    label = "Fix on next system upgrade" if days is None else f"{days} days" + (" + forensic triage" if triage else "")
    return {"days": days, "triage": triage, "row": ROW[key], "label": label, "assumed": assumed,
            "inputs": {"exposed": key[0], "kev": key[1], "automatable": key[2], "total": key[3]}}

def start_date(first_seen, kev, kev_added):
    ds = [d[:10] for d in (first_seen, kev_added if _b(kev) else None) if d and len(d) >= 10]
    return min(ds) if ds else dt.date.today().isoformat()

def evaluate(exposed, kev, automatable, impact, first_seen, kev_added, unknown=None):
    t = timeline(exposed, kev, automatable, impact, unknown or setting("bod2604_unknown", "worst"))
    s = start_date(first_seen, kev, kev_added)
    t["start"] = s
    t["due"] = (dt.date.fromisoformat(s) + dt.timedelta(days=t["days"])).isoformat() if t["days"] is not None else None
    t["rule"] = f"BOD 26-04 row {t['row']}: {t['label']}" + (f" (assumed {', '.join(t['assumed'])})" if t["assumed"] else "")
    return t

def overdue(due, status="Open", today=None):
    return bool(due) and (status or "Open") in ("Open", "Patch Scheduled", "Ongoing") and due < (today or dt.date.today().isoformat())

# ---------------- refresh (writes computed due dates + history) ----------------
_ITEMS = {
    "asset_cves": ("""SELECT ac.asset_id||':'||ac.cve_id item, ac.asset_id, ac.cve_id, ac.first_seen, ac.bod_due, ac.bod_rule, a.public_exposed, a.org_id,
                      c.kev, c.kev_added, c.automatable, c.tech_impact FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id JOIN assets a ON a.id=ac.asset_id
                      WHERE ac.status NOT IN ('Patched','False Positive')""",
                   "UPDATE asset_cves SET bod_due=?, bod_rule=? WHERE asset_id=? AND cve_id=?"),
    "vs_findings": ("""SELECT f.id item, f.asset_id, f.cve cve_id, f.first_seen, f.bod_due, f.bod_rule, a.public_exposed, a.org_id,
                      COALESCE(c.kev, f.kev, 0) kev, c.kev_added, c.automatable, c.tech_impact FROM vs_findings f LEFT JOIN assets a ON a.id=f.asset_id
                      LEFT JOIN cves c ON c.cve_id=f.cve WHERE f.cve LIKE 'CVE-%' AND COALESCE(f.status,'Open') NOT IN ('Fixed','Closed','False Positive')""",
                   "UPDATE vs_findings SET bod_due=?, bod_rule=? WHERE id=?"),
    "findings": ("""SELECT f.id item, f.asset_id, f.cve cve_id, COALESCE(f.first_seen, f.ts) first_seen, f.bod_due, f.bod_rule, a.public_exposed, a.org_id,
                      COALESCE(c.kev,0) kev, c.kev_added, c.automatable, c.tech_impact FROM findings f LEFT JOIN assets a ON a.id=f.asset_id
                      LEFT JOIN cves c ON c.cve_id=f.cve WHERE f.cve LIKE 'CVE-%' AND f.status='Open'""",
                   "UPDATE findings SET bod_due=?, bod_rule=? WHERE id=?"),
}

def refresh(asset_id=None, cve_id=None):
    """Recompute BOD 26-04 due dates for open items (optionally one asset / one CVE). Returns number changed."""
    unk = setting("bod2604_unknown", "worst"); changed = 0
    for kind, (sql, upd) in _ITEMS.items():
        cond, args = "", []
        if asset_id: cond += " AND a.id=?"; args.append(asset_id)
        if cve_id: cond += (" AND ac.cve_id=?" if kind == "asset_cves" else " AND f.cve=?"); args.append(cve_id)
        try: rows = ten.q_raw(sql + cond, tuple(args))
        except Exception: continue
        for r in rows:
            e = evaluate(r["public_exposed"], r["kev"], r["automatable"], r["tech_impact"], r["first_seen"], r["kev_added"], unk)
            if e["due"] == r["bod_due"] and e["rule"] == r["bod_rule"]: continue
            with conn() as c:
                if kind == "asset_cves": c.execute(upd, (e["due"], e["rule"], r["asset_id"], r["cve_id"]))
                else: c.execute(upd, (e["due"], e["rule"], r["item"]))
                c.execute("""INSERT INTO vuln_due_hist(ts,kind,item_id,asset_id,cve_id,old_rule,old_due,new_rule,new_due,inputs,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                          (now(), kind, str(r["item"]), r["asset_id"], r["cve_id"], r["bod_rule"], r["bod_due"], e["rule"], e["due"],
                           json.dumps({**e["inputs"], "assumed": e["assumed"], "start": e["start"], "table": TABLE_VERSION}), r["org_id"]))
            changed += 1
    return changed

_last = {"t": 0.0, "ssvc": 0.0}
def tick():
    """Hourly: recompute (dates move as facts change). Daily: fetch CISA SSVC data unless ssvc_auto=off (air-gapped)."""
    import time
    if time.time() - _last["t"] < 3600: return
    _last["t"] = time.time()
    # the last sync time is persisted, so restarts/upgrades do not re-trigger a burst of CVE lookups (this was the
    # "unexplained AWS traffic": cveawg.mitre.org sits behind an AWS load balancer)
    try: last = float(setting("ssvc_last_sync", "0") or 0)
    except ValueError: last = 0.0
    if setting("ssvc_auto", "on") != "off" and time.time() - max(_last["ssvc"], last) > 86400 and not os.environ.get("MMIT_E2E"):
        _last["ssvc"] = time.time()
        ex("INSERT INTO settings(k,v) VALUES('ssvc_last_sync',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(int(time.time())),))
        try: ssvc_sync(); return
        except Exception: pass
    refresh()

# ---------------- SSVC (automatable / technical impact) ----------------
def parse_ssvc(rec):
    """CVE JSON 5 record -> (automatable 'yes'|'no'|None, impact 'total'|'partial'|None, kev dateAdded or None)."""
    auto = imp = added = None
    for a in (rec.get("containers") or {}).get("adp") or []:
        for m in a.get("metrics") or []:
            o = m.get("other") or {}
            if o.get("type") == "ssvc":
                for opt in (o.get("content") or {}).get("options") or []:
                    if "Automatable" in opt: auto = str(opt["Automatable"]).lower()
                    if "Technical Impact" in opt: imp = str(opt["Technical Impact"]).lower()
            if o.get("type") == "kev": added = (o.get("content") or {}).get("dateAdded")
    return auto if auto in ("yes", "no") else None, imp if imp in ("total", "partial") else None, added

def _fetch(cve):
    stub = os.environ.get("ITOPS_SSVC_STUB_DIR")
    if stub:
        p = os.path.join(stub, f"{cve}.json")
        return json.load(open(p)) if os.path.isfile(p) else None
    import httpx
    r = httpx.get(setting("ssvc_url", SSVC_URL).format(cve=cve), timeout=20, follow_redirects=True)
    return r.json() if r.status_code == 200 else None

def ssvc_sync(limit=1500):
    """Fill automatable / technical impact for CVEs found on assets. Never overwrites values set by hand."""
    cves = [r["cve_id"] for r in ten.q_raw("""SELECT DISTINCT c.cve_id FROM cves c WHERE (c.ssvc_src IS NULL OR c.ssvc_src!='manual') AND c.cve_id LIKE 'CVE-%' AND (
        c.cve_id IN (SELECT cve_id FROM asset_cves WHERE status NOT IN ('Patched','False Positive')) OR c.cve_id IN (SELECT cve FROM findings WHERE status='Open' AND cve IS NOT NULL))
        AND COALESCE(c.ssvc_ts,'') < datetime('now','localtime','-7 days')
        ORDER BY COALESCE(c.ssvc_ts,'') LIMIT ?""", (limit,))]   # each CVE is re-checked at most weekly
    got = miss = err = 0
    for cv in cves:
        try: rec = _fetch(cv)
        except Exception:
            err += 1
            if err >= 3 and not got: break   # offline / blocked: stop early, keep the assumed worst case
            continue
        if not rec: miss += 1; ex("UPDATE cves SET ssvc_ts=? WHERE cve_id=?", (now(), cv)); continue
        auto, imp, added = parse_ssvc(rec)
        ex("UPDATE cves SET automatable=COALESCE(?,automatable), tech_impact=COALESCE(?,tech_impact), kev_added=COALESCE(kev_added,?), ssvc_src=?, ssvc_ts=? WHERE cve_id=?",
           (auto, imp, added, "cisa-vulnrichment" if (auto or imp) else "none", now(), cv))
        got += 1 if (auto or imp) else 0; miss += 0 if (auto or imp) else 1
    n = refresh()
    return {"checked": len(cves), "with_ssvc": got, "no_data": miss, "errors": err, "due_changed": n}

# ---------------- asset exposure ----------------
def save_exposure(u, aid, val, note=None):
    """Asset form hook: val '' (unknown) | '1' | '0'."""
    v = _b(val)
    a = q("SELECT id, org_id, public_exposed FROM assets WHERE id=?", (aid,), one=True)
    if not a: return
    if (a["public_exposed"] if a["public_exposed"] is not None else None) == v and note is None: return
    ex("UPDATE assets SET public_exposed=?, exposure_note=COALESCE(?,exposure_note), exposure_ts=?, exposure_by=? WHERE id=?", (v, note, now(), u["username"], aid))
    audit(u, f"BOD 26-04: asset {aid} publicly exposed set to {'Yes' if v == 1 else 'No' if v == 0 else 'Unknown'}")
    refresh(asset_id=aid)

def rows_for(u, f_overdue=False, org_id=None):
    sql = """SELECT ac.asset_id, a.name aname, a.public_exposed, a.org_id, ac.cve_id, ac.status, ac.first_seen, ac.bod_due, ac.bod_rule,
             c.kev, c.kev_due, c.kev_added, c.automatable, c.tech_impact, c.ssvc_src, c.cvss, c.summary
             FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id JOIN assets a ON a.id=ac.asset_id
             WHERE ac.status NOT IN ('Patched','False Positive') AND COALESCE(ac.confidence,'') != 'not affected'"""
    args = []
    if org_id: sql += " AND a.org_id=?"; args.append(org_id)
    sql += " ORDER BY ac.bod_due IS NULL, ac.bod_due, c.kev DESC LIMIT 2000"
    rows = q(sql, tuple(args))
    today = dt.date.today().isoformat()
    for r in rows:
        r["overdue"] = overdue(r["bod_due"], r["status"], today)
        r["days_left"] = (dt.date.fromisoformat(r["bod_due"]) - dt.date.today()).days if r["bod_due"] else None
    return [r for r in rows if r["overdue"]] if f_overdue else rows

# ---------------- routes ----------------
@router.get("/vuln-due", response_class=HTMLResponse)
def page(request: Request, overdue_only: int = 0, msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    rows = rows_for(u, bool(overdue_only))
    allr = rows if not overdue_only else rows_for(u)
    stats = {"open": len(allr), "overdue": sum(1 for r in allr if r["overdue"]), "triage": sum(1 for r in allr if "forensic" in (r["bod_rule"] or "")),
             "assumed": sum(1 for r in allr if "assumed" in (r["bod_rule"] or "")),
             "unknown_exposure": q("SELECT COUNT(*) n FROM assets WHERE public_exposed IS NULL AND COALESCE(demo,0)=0", one=True)["n"]}
    table = [(ROW[k], "Yes" if k[0] else "No", "Yes" if k[1] else "No", "Yes" if k[2] else "No", "Total" if k[3] else "Partial",
              "Fix on next system upgrade" if v[0] is None else f"{v[0]} days" + (" + forensic triage" if v[1] else "")) for k, v in TABLE.items()]
    return render(request, "vuln_due.html", u, rows=rows, stats=stats, table=table, table_version=TABLE_VERSION, msg=msg, overdue_only=overdue_only,
                  unknown=setting("bod2604_unknown", "worst"), can_edit=bool(set(EDIT) & set(u.get("group_list") or [])) or bool(u.get("is_platform_admin")))

@router.post("/vuln-due/ssvc-sync")
def do_sync(u=Depends(user)):
    require(u, *EDIT)
    try: r = ssvc_sync(); m = f"Checked {r['checked']} CVEs: {r['with_ssvc']} have CISA automatable/impact data, {r['no_data']} have none yet. {r['due_changed']} due dates changed."
    except Exception as e: m = f"Could not reach the CVE service ({type(e).__name__}). Due dates use the assumed worst case until data arrives."
    audit(u, "BOD 26-04: " + m); return go("/vuln-due", m)

@router.post("/vuln-due/recalc")
def do_recalc(u=Depends(user)):
    require(u, *EDIT); n = refresh(); audit(u, f"BOD 26-04: recalculated due dates ({n} changed)")
    return go("/vuln-due", f"Recalculated. {n} due dates changed.")

@router.post("/vuln-due/cve/{cve_id}")
def set_cve(cve_id: str, automatable: str = Form(""), tech_impact: str = Form(""), u=Depends(user)):
    """Set automatable / technical impact by hand (for example when CISA has not published SSVC yet)."""
    require(u, "ISSO")
    if not q("SELECT 1 FROM cves WHERE cve_id=?", (cve_id,), one=True): raise HTTPException(404, "CVE not found")
    a = automatable if automatable in ("yes", "no") else None; t = tech_impact if tech_impact in ("total", "partial") else None
    ex("UPDATE cves SET automatable=?, tech_impact=?, ssvc_src=?, ssvc_ts=? WHERE cve_id=?", (a, t, "manual" if (a or t) else None, now(), cve_id))
    audit(u, f"BOD 26-04: {cve_id} automatable={a or 'unknown'} impact={t or 'unknown'} (set by hand)")
    refresh(cve_id=cve_id); return go("/vuln-due", f"{cve_id} updated")

@router.post("/assets/{aid}/exposure")
def set_exposure(aid: int, public_exposed: str = Form(""), note: str = Form(""), u=Depends(user)):
    require(u, *EDIT)
    a = q("SELECT id, org_id FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Asset not found")
    if not u.get("is_platform_admin") and not ten.can_write_tenant(u, a["org_id"]): raise HTTPException(403, "Read-only tenant role")
    save_exposure(u, aid, public_exposed, note.strip()[:300] or None)
    return go(f"/assets/{aid}", "Saved. Due dates updated.")

@router.post("/settings/bod2604")
def set_mode(unknown: str = Form("worst"), u=Depends(user)):
    require(u, "Admin")
    v = "best" if unknown == "best" else "worst"
    ex("INSERT INTO settings(k,v) VALUES('bod2604_unknown',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (v,))
    audit(u, f"BOD 26-04: unknown inputs now use the {v} case"); n = refresh()
    return go("/vuln-due", f"Unknown inputs now use the {v} case. {n} due dates changed.")

@router.get("/vuln-due/history")
def history(request: Request, asset_id: int = 0, cve: str = "", fmt: str = "html", u=Depends(user)):
    require(u, *VIEW)
    sql, args = "SELECT h.* FROM vuln_due_hist h WHERE 1=1", []
    if asset_id: sql += " AND h.asset_id=?"; args.append(asset_id)
    if cve: sql += " AND h.cve_id=?"; args.append(cve)
    rows = q(sql + " ORDER BY h.id DESC LIMIT 1000", tuple(args))   # tenant-scoped through asset_id
    if fmt == "json": return JSONResponse(rows)
    return render(request, "vuln_due_hist.html", u, rows=rows, asset_id=asset_id, cve=cve)

@router.get("/vuln-due.csv")
def export_csv(u=Depends(user)):
    require(u, *VIEW)
    b = io.StringIO(); w = csv.writer(b)
    w.writerow(["asset", "cve", "status", "publicly_exposed", "in_kev", "automatable", "technical_impact", "clock_start", "bod_26_04_due", "rule", "overdue", "cisa_catalog_due"])
    for r in rows_for(u):
        w.writerow([r["aname"], r["cve_id"], r["status"], {1: "yes", 0: "no"}.get(r["public_exposed"], "unknown"), "yes" if r["kev"] else "no",
                    r["automatable"] or "unknown", r["tech_impact"] or "unknown", start_date(r["first_seen"], r["kev"], r["kev_added"]), r["bod_due"] or "next upgrade",
                    r["bod_rule"] or "", "yes" if r["overdue"] else "no", r["kev_due"] or ""])
    audit(u, "BOD 26-04: exported due dates CSV")
    return StreamingResponse(iter([b.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=bod-26-04-due-dates.csv"})


def audit_bod2604_ssvc_sla(max_due_pushbacks: int = 2) -> dict:
    """CISA BOD 26-04, SSVC Vulnerability Remediation SLA & Due-Date Extension Governance Auditor."""
    from datetime import date, datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    today = now_dt.date()
    max_due_pushbacks = max(1, min(int(max_due_pushbacks or 2), 10))

    try:
        hist = q("SELECT id, ts, kind, item_id, asset_id, cve_id, old_rule, old_due, new_rule, new_due FROM vuln_due_hist ORDER BY id DESC LIMIT 500")
    except Exception:
        hist = []
    try:
        open_vulns = q("SELECT id, cve_id, severity, status, due_date, bod_due_date FROM vulns WHERE LOWER(COALESCE(status,'')) NOT IN ('fixed','closed','mitigated','resolved','false_positive')")
    except Exception:
        try:
            open_vulns = q("SELECT id, cve_id, severity, status, due_date FROM vulns WHERE LOWER(COALESCE(status,'')) NOT IN ('fixed','closed','mitigated','resolved','false_positive')")
        except Exception:
            open_vulns = []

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

    pushback_counts: dict[str, int] = {}
    for h in hist:
        od = str(h.get("old_due") or "").strip()[:10]
        nd = str(h.get("new_due") or "").strip()[:10]
        key = f"{h.get('kind') or 'vuln'}:{h.get('item_id') or h.get('cve_id') or h.get('id')}"
        if od and nd and nd > od:
            pushback_counts[key] = pushback_counts.get(key, 0) + 1

    for key, cnt in pushback_counts.items():
        if cnt >= max_due_pushbacks:
            _add(
                "high",
                "CISA BOD 26-04 / RA-5",
                "BOD2604_REPEATED_DUE_EXTENSION",
                f"vuln_due_hist:{key}",
                f"Vulnerability item '{key}' had its remediation due date extended {cnt} times (threshold {max_due_pushbacks}).",
                "Escalate recurring due-date extensions to ISSO/AO and require formal risk acceptance or immediate patching.",
            )

    overdue_count = 0
    for v in open_vulns:
        due_s = str(v.get("bod_due_date") or v.get("due_date") or "").strip()[:10]
        if not due_s:
            continue
        try:
            if today > date.fromisoformat(due_s):
                overdue_count += 1
                sev = "critical" if str(v.get("severity") or "").lower() in ("critical", "high") else "high"
                _add(
                    sev,
                    "CISA BOD 26-04 / SI-2",
                    "BOD2604_SSVC_SLA_OVERDUE",
                    f"vuln:{v.get('id')}:{v.get('cve_id') or 'unknown'}",
                    f"Open vulnerability #{v.get('id')} ({v.get('cve_id') or 'n/a'}, {v.get('severity')}) is past BOD 26-04/SSVC due date {due_s}.",
                    "Patch, mitigate, or isolate the affected host immediately and record closure evidence.",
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
            "CISA BOD 26-04 SSVC Vulnerability Remediation SLA",
            "NIST SP 800-53 RA-5 / SI-2",
            "CISA Stakeholder-Specific Vulnerability Categorization (SSVC)",
        ],
        "thresholds": {
            "max_due_pushbacks": max_due_pushbacks,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "due_history_events": len(hist),
            "open_vulns_audited": len(open_vulns),
            "overdue_vulns": overdue_count,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _bod2604_ssvc_sla_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# CISA BOD 26-04 & SSVC Vulnerability Remediation SLA Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** due_history_events={s['due_history_events']}, open_vulns={s['open_vulns_audited']}, overdue={s['overdue_vulns']}",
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
        lines.append("| clean | BOD 26-04 / SI-2 | CLEAN | bod2604 | Zero overdue SSVC remediation SLAs or repeated due-date pushbacks |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/bod2604-ssvc-sla-audit")
def api_bod2604_ssvc_sla_audit(request: Request, max_due_pushbacks: int = 2, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_bod2604_ssvc_sla(max_due_pushbacks=max_due_pushbacks)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_bod2604_ssvc_sla_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
