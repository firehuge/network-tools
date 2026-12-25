"""E-09 export control (ITAR / EAR) and partner screening (BETA). Items carry a regime and category; access to a controlled item needs an FSO-only record that says
US person or that an authorization is on file (encrypted at rest, same pattern as HR). Everyone else sees only "allowed" or "needs FSO review". Vendors and teaming partners
are screened against the Consolidated Screening List file a global administrator imports (offline; not bundled). Matching is deterministic and local.
No classified data, no SSN, no date of birth, no investigation details; free-text fields are checked by pii_guard."""
import csv, datetime as dt, io, json, re
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from .. import nav as _nav
from . import tenancy as ten, pii_guard, hr

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS ec_items(id INTEGER PRIMARY KEY, org_id INTEGER, kind TEXT, ref_id TEXT, ref_label TEXT, regime TEXT DEFAULT 'Unknown', category TEXT, license_ref TEXT, tcp_ref TEXT, note TEXT, reviewed_by TEXT, reviewed_ts TEXT);
CREATE TABLE IF NOT EXISTS ec_person(username TEXT PRIMARY KEY, us_person_enc TEXT, authorization_enc TEXT, updated_by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS ec_reviews(id INTEGER PRIMARY KEY, org_id INTEGER, item_id INTEGER, username TEXT, reason TEXT, status TEXT DEFAULT 'Open', opened_by TEXT, opened_ts TEXT, resolved_by TEXT, resolved_ts TEXT, resolution TEXT);
CREATE TABLE IF NOT EXISTS csl_entries(id INTEGER PRIMARY KEY, name TEXT, name_norm TEXT, alt_norms TEXT, source TEXT, etype TEXT, countries TEXT);
CREATE INDEX IF NOT EXISTS ix_csl_norm ON csl_entries(name_norm);
CREATE TABLE IF NOT EXISTS csl_screenings(id INTEGER PRIMARY KEY, org_id INTEGER, subject_kind TEXT, subject_id INTEGER, name TEXT, ts TEXT, by TEXT, hit_count INTEGER, hits TEXT, csl_ts TEXT);
"""
KINDS = ("Asset", "Contract", "Data set", "Document", "Project", "Purchase")
REGIMES = ("EAR", "ITAR", "None", "Unknown")
CONTROLLED = ("EAR", "ITAR")
READ = ("Auditor", "FSO", "ISSO", "PM"); WRITE = ("FSO",)   # E-09 RBAC: FSO full on export; ISSO is not given the action
SUBJECTS = ("partner", "vendor")

def migrate():
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(vendors)").fetchall()}
        for col, typ in (("csl_hit", "INTEGER DEFAULT 0"), ("csl_checked_ts", "TEXT")):
            if col not in have: c.execute(f"ALTER TABLE vendors ADD COLUMN {col} {typ}")
def tick(): pass
def start(): pass

def is_fso(u): return bool(u.get("is_platform_admin")) or "FSO" in (u.get("group_list") or [])
def _need_fso(u):
    if not is_fso(u): raise HTTPException(403, "FSO only")
def _staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")

# ---- pure helpers
SUFFIX = r"\b(inc|incorporated|llc|ltd|limited|corp|corporation|co|company|gmbh|sa|plc|jsc|pjsc|oao|ooo)\b"
def norm(n): return " ".join(re.sub(SUFFIX + r"|[^a-z0-9]+", " ", (n or "").lower()).split())
def match(name, entries):
    """Deterministic local matching. entries: rows with name_norm and alt_norms (JSON list). -> [{name, source, how}] sorted by name. exact = same normalized name or alias;
    close = same words in any order, or at least 85 percent word overlap on names of 2+ words."""
    n = norm(name); ts = set(n.split()); out = []
    if not n: return out
    for e in entries:
        for cand in [e["name_norm"]] + json.loads(e["alt_norms"] or "[]"):
            cs = set(cand.split())
            if cand == n: how = "exact"
            elif len(ts) >= 2 and len(cs) >= 2 and len(ts & cs) / len(ts | cs) >= 0.85: how = "close"
            else: continue
            out.append({"name": e["name"], "source": e["source"], "how": how, "countries": e.get("countries") or ""}); break
    return sorted(out, key=lambda h: (h["name"].lower(), h["source"]))

def decide(person, item):
    """person: {'us_person': 'yes'|'no'|None, 'authorization': str} or None. -> ('allowed'|'review', reason for the FSO)."""
    r = item["regime"]
    if r == "None": return "allowed", "not controlled"
    if r == "Unknown": return "review", "export classification not decided yet"
    if not person or person["us_person"] is None: return "review", "no FSO record for this person"
    if person["us_person"] == "yes": return "allowed", "US person on file"
    if person["authorization"]: return "allowed", "authorization on file"
    return "review", "not a US person and no authorization on file"

def _person(username):
    r = q("SELECT * FROM ec_person WHERE username=?", (username,), one=True)
    return {"us_person": hr.dec(r["us_person_enc"]) or None, "authorization": hr.dec(r["authorization_enc"])} if r else None

def _item(u, iid, write=False):
    i = q("SELECT * FROM ec_items WHERE id=?", (iid,), one=True)
    if not i: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, i["org_id"])
        else: ten.require_org_access(u, i["org_id"], write=False)
    return i

def check_access(username, item):
    """Gate for role assignment. Opens an FSO review (once) when access is not allowed. -> 'allowed' | 'needs FSO review'."""
    verdict, why = decide(_person(username), item)
    if verdict == "allowed": return "allowed"
    if not q("SELECT 1 FROM ec_reviews WHERE item_id=? AND username=? AND status='Open'", (item["id"], username), one=True):
        ex("INSERT INTO ec_reviews(org_id,item_id,username,reason,opened_ts) VALUES(?,?,?,?,?)", (item["org_id"], item["id"], username, why, now()))
    return "needs FSO review"

# ---- pages
@router.get("/export-control")
def page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *READ); view = ten.view_orgs(u)
    items = [i for i in q("SELECT * FROM ec_items ORDER BY kind, ref_label") if view is None or i["org_id"] in view]
    reviews = [r for r in q("SELECT r.*, i.ref_label FROM ec_reviews r JOIN ec_items i ON i.id=r.item_id ORDER BY r.id DESC") if view is None or r["org_id"] in view]
    if not is_fso(u):
        for r in reviews: r["reason"] = "needs FSO review"   # the reason can name a person's status; only the FSO sees it
    scr = [s for s in q("SELECT * FROM csl_screenings ORDER BY id DESC LIMIT 200") if view is None or s["org_id"] in view]
    for s in scr: s["hits"] = json.loads(s["hits"] or "[]")
    orgs = ten.writable_orgs(u)
    return render(request, "export_control.html", u, items=items, reviews=reviews, screenings=scr, kinds=KINDS, regimes=REGIMES, orgs=orgs, msg=msg, fso=is_fso(u),
                  can_write=bool(set(WRITE) & set(u.get("group_list") or [])) or bool(u.get("is_platform_admin")), csl=q("SELECT COUNT(*) n FROM csl_entries", one=True)["n"],
                  vendors=[v for v in q("SELECT id,name,org_id,csl_hit FROM vendors ORDER BY name") if view is None or v["org_id"] in view])

@router.post("/export-control/items")
def item_save(u=Depends(user), item_id: str = Form(""), org_id: str = Form(""), kind: str = Form(...), ref_label: str = Form(...), ref_id: str = Form(""), regime: str = Form("Unknown"),
              category: str = Form(""), license_ref: str = Form(""), tcp_ref: str = Form(""), note: str = Form("")):
    require(u, *WRITE)
    if kind not in KINDS or regime not in REGIMES: raise HTTPException(400, "Unknown kind or regime")
    pii_guard.reject("export-control", ref_label, category, license_ref, tcp_ref, note, who=u["username"])
    if item_id.strip().isdigit(): cur = _item(u, int(item_id), True); oid = cur["org_id"]
    else: cur = None; oid = ten.target_org(u, org_id)
    f = (kind, ref_label.strip()[:160], ref_id.strip()[:40], regime, category.strip()[:80], license_ref.strip()[:80], tcp_ref.strip()[:80], note.strip()[:400], u["username"], now())
    if cur: ex("UPDATE ec_items SET kind=?,ref_label=?,ref_id=?,regime=?,category=?,license_ref=?,tcp_ref=?,note=?,reviewed_by=?,reviewed_ts=? WHERE id=?", f + (cur["id"],))
    else: item_id = ex("INSERT INTO ec_items(kind,ref_label,ref_id,regime,category,license_ref,tcp_ref,note,reviewed_by,reviewed_ts,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)", f + (oid,))
    audit(u, f"Export control: item {ref_label.strip()[:60]} -> {regime}"); return go("/export-control", "Saved")

@router.post("/export-control/check")
def access_check(u=Depends(user), item_id: int = Form(...), username: str = Form(...)):
    """Is this person allowed on this controlled item? Answer is only 'allowed' or 'needs FSO review' (a review is opened and the FSO is told)."""
    _staff(u); require(u, *READ); i = _item(u, item_id)
    if not u.get("is_platform_admin") and not q("SELECT 1 FROM org_members WHERE username=? AND org_id=?", (username, i["org_id"]), one=True): raise HTTPException(404, "Unknown person")
    res = check_access(username, i); audit(u, f"Export control: access check on item #{item_id} -> {res}")
    return {"item_id": item_id, "username": username, "result": res}

@router.post("/export-control/reviews/{rid}")
def review_resolve(rid: int, u=Depends(user), resolution: str = Form(...)):
    _need_fso(u); r = q("SELECT * FROM ec_reviews WHERE id=?", (rid,), one=True)
    if not r: raise HTTPException(404)
    if not u.get("is_platform_admin"): ten.owned_write(u, r["org_id"])
    pii_guard.reject("export-control", resolution, who=u["username"])
    if r["status"] != "Open" or not resolution.strip(): raise HTTPException(400, "Open reviews need a resolution note")
    ex("UPDATE ec_reviews SET status='Resolved', resolved_by=?, resolved_ts=?, resolution=? WHERE id=?", (u["username"], now(), resolution.strip()[:300], rid))
    audit(u, f"Export control: review #{rid} resolved"); return go("/export-control", "Review resolved")

@router.get("/export-control/people")
def people(request: Request, msg: str = "", u=Depends(user)):
    _need_fso(u); view = ten.view_orgs(u)
    names = sorted({m["username"] for m in q("SELECT username, org_id FROM org_members") if view is None or m["org_id"] in view}, key=str.lower)
    rows = [{"username": n, "p": _person(n)} for n in names]
    audit(u, "Export control: FSO people list viewed")
    return render(request, "export_people.html", u, rows=rows, msg=msg)

@router.post("/export-control/people")
def person_save(u=Depends(user), username: str = Form(...), us_person: str = Form(""), authorization: str = Form("")):
    _need_fso(u)
    if us_person not in ("yes", "no", ""): raise HTTPException(400)
    if not u.get("is_platform_admin"):
        sc = ten.scope_for_user(u["username"]); allowed = set((sc or {}).get("allowed") or ()) if isinstance(sc, dict) else set()
        if not any(m["org_id"] in allowed for m in q("SELECT org_id FROM org_members WHERE username=?", (username,))): raise HTTPException(404, "Unknown person")
    pii_guard.reject("export-control", authorization, who=u["username"])
    ex("INSERT INTO ec_person(username,us_person_enc,authorization_enc,updated_by,ts) VALUES(?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET us_person_enc=excluded.us_person_enc, authorization_enc=excluded.authorization_enc, updated_by=excluded.updated_by, ts=excluded.ts",
       (username, hr.enc(us_person), hr.enc(authorization.strip()[:120]), u["username"], now()))
    audit(u, f"Export control: FSO record updated for {username}"); return go("/export-control/people", "Saved")

# ---- Consolidated Screening List
@router.post("/export-control/csl/import")
async def csl_import(u=Depends(user), file: UploadFile = File(...)):
    if not u.get("is_platform_admin"): raise HTTPException(403, "The screening list is shared; a global administrator imports it")
    from .. import security as sec
    body = (await sec.read_upload_limited(file, max_bytes=30_000_000, allow_ext={".json", ".csv", ".txt"})).decode("utf-8", "replace")
    try: data = json.loads(body) if body.lstrip()[:1] in "[{" else list(csv.DictReader(io.StringIO(body)))
    except Exception as e: raise HTTPException(400, f"Unreadable: {e}")
    if isinstance(data, dict): data = data.get("results") or data.get("entries") or []
    rows = []
    for r in data:
        g = lambda *k: next((r[x] for x in k if r.get(x)), "")
        name = str(g("name", "Name")).strip(); alts = g("alt_names", "alt_name", "alias", "Alt_Names")
        alts = alts if isinstance(alts, list) else [a for a in re.split(r"[;|]", str(alts)) if a.strip()]
        if name: rows.append((name[:200], norm(name), json.dumps(sorted({norm(a) for a in alts if norm(a)})), str(g("source", "Source", "list"))[:80], str(g("type", "Type", "entity_type"))[:40], str(g("countries", "Country", "country"))[:80]))
    if not rows: raise HTTPException(400, "No entries with a name")
    with conn() as c:
        c.execute("DELETE FROM csl_entries"); c.executemany("INSERT INTO csl_entries(name,name_norm,alt_norms,source,etype,countries) VALUES(?,?,?,?,?,?)", rows)
        c.execute("INSERT INTO settings(k,v) VALUES('csl_imported',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (now(),))
    audit(u, f"Export control: screening list imported ({len(rows)} entries)"); return go("/export-control", f"Imported {len(rows)} entries")

@router.post("/export-control/screen")
def screen(u=Depends(user), kind: str = Form("partner"), name: str = Form(""), vendor_id: str = Form(""), org_id: str = Form("")):
    require(u, "FSO", "PM")
    if kind not in SUBJECTS: raise HTTPException(400)
    vid = None
    if kind == "vendor":
        v = q("SELECT * FROM vendors WHERE id=?", (int(vendor_id or 0),), one=True)
        if not v: raise HTTPException(404)
        if not u.get("is_platform_admin"): ten.owned_write(u, v["org_id"])
        name, vid, oid = v["name"], v["id"], v["org_id"]
    else:
        if not name.strip(): raise HTTPException(400, "Name needed")
        oid = ten.target_org(u, org_id)
    pii_guard.reject("export-control", name, who=u["username"])
    if not q("SELECT 1 FROM csl_entries LIMIT 1", one=True): raise HTTPException(409, "Import the Consolidated Screening List first (global administrator)")
    hits = match(name, q("SELECT * FROM csl_entries WHERE 1=1")); stamp = (q("SELECT v FROM settings WHERE k='csl_imported'", one=True) or {}).get("v", "")
    ex("INSERT INTO csl_screenings(org_id,subject_kind,subject_id,name,ts,by,hit_count,hits,csl_ts) VALUES(?,?,?,?,?,?,?,?,?)", (oid, kind, vid, name.strip()[:200], now(), u["username"], len(hits), json.dumps(hits[:20]), stamp))
    if vid: ex("UPDATE vendors SET csl_hit=?, csl_checked_ts=? WHERE id=?", (1 if hits else 0, now(), vid))
    audit(u, f"Export control: screened {name.strip()[:60]}: {len(hits)} possible match(es)")
    return go("/export-control", f"{name.strip()[:60]}: " + (f"{len(hits)} possible match(es), review them" if hits else "no match on the imported list"))


def audit_export_control_itar_ear() -> dict:
    """ITAR (22 CFR), EAR (15 CFR), NIST SP 800-53 AC-3 & DFARS Export Control & Consolidated Screening List Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    try:
        items = q("SELECT id, kind, ref_label, regime, license_ref, tcp_ref FROM ec_items")
    except Exception:
        items = []
    try:
        open_reviews = q("SELECT id, item_id, username, reason FROM ec_reviews WHERE LOWER(COALESCE(status, '')) = 'open'")
    except Exception:
        open_reviews = []
    try:
        csl_hits = q("SELECT id, subject_kind, name, hit_count FROM csl_screenings WHERE COALESCE(hit_count, 0) > 0")
    except Exception:
        csl_hits = []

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

    controlled_count = 0
    for it in items:
        iid = it.get("id")
        label = str(it.get("ref_label") or f"item-{iid}")
        regime = str(it.get("regime") or "Unknown").strip()
        lic = str(it.get("license_ref") or "").strip()
        tcp = str(it.get("tcp_ref") or "").strip()
        if regime in CONTROLLED:
            controlled_count += 1
            if not lic and not tcp:
                _add(
                    "high",
                    "ITAR 22 CFR / EAR 15 CFR / AC-3",
                    "EC_CONTROLLED_MISSING_TCP_OR_LICENSE",
                    f"ec_item:{iid}:{label}",
                    f"{regime}-controlled item '{label}' has neither a Technology Control Plan (tcp_ref) nor a license reference.",
                    "Record an approved TCP or export license reference with the Facility Security Officer (FSO).",
                )
        elif regime.lower() == "unknown":
            _add(
                "medium",
                "NIST AC-3 / CM-8",
                "EC_ITEM_UNCLASSIFIED_REGIME",
                f"ec_item:{iid}:{label}",
                f"Export-control item '{label}' remains in 'Unknown' jurisdiction/regime.",
                "Complete FSO jurisdiction classification (ITAR, EAR, or None).",
            )

    if open_reviews:
        _add(
            "high",
            "ITAR 22 CFR / AC-2",
            "EC_OPEN_FSO_REVIEWS",
            "ec_reviews",
            f"{len(open_reviews)} unresolved Open FSO export-control access reviews pending disposition.",
            "Resolve all pending FSO export-control access reviews before granting controlled-item access.",
        )

    for hit in csl_hits:
        _add(
            "critical",
            "EAR 15 CFR / Consolidated Screening List",
            "EC_CSL_SCREENING_HIT",
            f"csl_screening:{hit.get('id')}:{hit.get('name')}",
            f"CSL screening for {hit.get('subject_kind')} '{hit.get('name')}' returned {hit.get('hit_count')} restricted-party hit(s).",
            "Halt transactions/transfers immediately and escalate to FSO and Legal for denied-party clearance.",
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
            "ITAR 22 CFR & EAR 15 CFR Export Control",
            "Consolidated Screening List (CSL) Restricted-Party Screening",
            "NIST SP 800-53 AC-3 / DFARS 252.204-7012",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "items_total": len(items),
            "controlled_items": controlled_count,
            "open_fso_reviews": len(open_reviews),
            "csl_screening_hits": len(csl_hits),
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _export_control_itar_ear_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# ITAR / EAR Export Control & Consolidated Screening List Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Inventory:** items={s['items_total']}, controlled={s['controlled_items']}, open_reviews={s['open_fso_reviews']}, csl_hits={s['csl_screening_hits']}",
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
        lines.append("| clean | ITAR / EAR | CLEAN | exportctl | Zero uncontrolled ITAR/EAR items, open FSO reviews, or CSL hits |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/export-control-itar-ear-audit")
def api_export_control_itar_ear_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "FSO", "ISSO", "Auditor", "PM")

    report = audit_export_control_itar_ear()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_export_control_itar_ear_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
