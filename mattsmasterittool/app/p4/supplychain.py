"""E-11 supply-chain risk (BETA): prohibited-source list (FAR 52.204-23/-24/-25/-26/-27/-29/-30), TAA designated countries (import), vendor security reviews with a deterministic rating,
SBOM and attestation records (SHA-256, components screened against the prohibited list), Contracts-signed waivers and a screening gate that Finance calls for each purchase request.
This module does NOT own purchase requests, quotes or POs (Finance does). It exposes screen_request() for the approval chain and a simulator page. All lists run locally."""
import csv, datetime as dt, hashlib, io, json, re
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from ..compliance import supplychain as S
from . import tenancy as ten, pii_guard

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS sc_prohibited(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, name_norm TEXT, alias_norms TEXT DEFAULT '[]', clause TEXT, scope TEXT DEFAULT '', origin TEXT DEFAULT 'custom', note TEXT DEFAULT '', by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS sc_taa(country_norm TEXT PRIMARY KEY, country TEXT);
CREATE TABLE IF NOT EXISTS sc_reviews(id INTEGER PRIMARY KEY, org_id INTEGER, vendor_id INTEGER, answers TEXT, score INTEGER, rating TEXT, reasons TEXT DEFAULT '[]', note TEXT DEFAULT '', reviewer TEXT, ts TEXT, next_due TEXT, ruleset TEXT);
CREATE TABLE IF NOT EXISTS sc_artifacts(id INTEGER PRIMARY KEY, org_id INTEGER, vendor_id INTEGER, kind TEXT, product TEXT, version TEXT, filename TEXT, sha256 TEXT, size INTEGER, fmt TEXT DEFAULT '', components INTEGER DEFAULT 0,
  hits TEXT DEFAULT '[]', received TEXT, expires TEXT DEFAULT '', note TEXT DEFAULT '', by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS sc_waivers(id INTEGER PRIMARY KEY, org_id INTEGER, subject TEXT, name_norm TEXT, rule TEXT, reason TEXT, authority_ref TEXT DEFAULT '', expires TEXT DEFAULT '', status TEXT DEFAULT 'Pending',
  requested_by TEXT, decided_by TEXT DEFAULT '', esign_id INTEGER, ts TEXT, decided_ts TEXT DEFAULT '');
"""
READ = ("Auditor", "Contracts", "Executive", "FSO", "ISSO", "PM"); WRITE = ("FSO", "ISSO"); ASK = ("FSO", "ISSO", "PM")   # supply-chain review steps: E-11 RBAC names Contracts, FSO, ISSO
DECIDE = ("Contracts", "FSO", "ISSO")   # E-11: a waiver needs Contracts e-sign; RBAC: Contracts, FSO, ISSO do supply-chain waivers. The requester never decides their own
RULE_NAMES = ("PROHIBITED", "TAA")
KINDS = ("Attestation", "Other", "SBOM", "SSDF attestation")

def migrate():
    with conn() as c:
        have = {r["name_norm"] for r in c.execute("SELECT name_norm FROM sc_prohibited WHERE origin='seed'").fetchall()}
        for e in S.RULES["prohibited_seed"]:
            if S.norm(e["name"]) in have: continue
            c.execute("INSERT INTO sc_prohibited(org_id,name,name_norm,alias_norms,clause,scope,origin,by,ts) VALUES(NULL,?,?,?,?,?,'seed','system',?)",
                      (e["name"], S.norm(e["name"]), json.dumps(sorted({S.norm(a) for a in e["aliases"]})), e["clause"], e["scope"], now()))
def tick(): pass
def start(): pass

def _grp(u): return set(u.get("group_list") or [])
def _can(u, groups): return bool(set(groups) & _grp(u)) or bool(u.get("is_platform_admin"))
def _staff(u):
    if "Customer" in _grp(u) and not u.get("is_platform_admin"): raise HTTPException(403)

def _vendor(u, vid, write=False):
    v = q("SELECT * FROM vendors WHERE id=?", (vid,), one=True)
    if not v: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, v["org_id"])
        else: ten.require_org_access(u, v["org_id"], write=False)
    return v

def _prohibited(org_id):
    return [r for r in q("SELECT * FROM sc_prohibited ORDER BY name, id") if r["org_id"] is None or r["org_id"] == org_id]

def _latest(vid):
    return q("SELECT * FROM sc_reviews WHERE vendor_id=? ORDER BY id DESC LIMIT 1", (vid,), one=True)

def _flags(v, org_id=None):
    return {"prohibited": bool(S.match_prohibited(v["name"], _prohibited(v["org_id"] if org_id is None else org_id))), "csl_hit": bool(v.get("csl_hit")),
            "fedramp_flag": bool(v.get("holds_cui")) and (v.get("fedramp_status") in ("Flagged", "Not listed") or (v.get("fedramp_level") and v["fedramp_level"] not in ("High", "Moderate") and not v.get("fedramp_equiv_ref")))}

def screen_request(org_id, lines, charge_type="Direct", taa_required=False, export_flag=False):
    """Entry point for Finance. Loads this organization's lists, vendors and approved waivers and returns S.screen_lines(...). Writes nothing."""
    taa = {r["country_norm"] for r in q("SELECT country_norm FROM sc_taa")} or None
    vend = {}
    for v in q("SELECT * FROM vendors"):
        if v["org_id"] not in (None, org_id): continue
        r = _latest(v["id"]); f = _flags(v, org_id)
        vend[S.norm(v["name"])] = {"csl_hit": f["csl_hit"], "fedramp_flag": f["fedramp_flag"], "holds_cui": bool(v.get("holds_cui")), "rating": r["rating"] if r else "", "review_ts": r["ts"] if r else ""}
    wv = [{"name_norm": w["name_norm"], "rule": w["rule"], "expires": w["expires"]} for w in q("SELECT * FROM sc_waivers WHERE status='Approved'") if w["org_id"] == org_id]
    return S.screen_lines(lines, {"charge_type": charge_type, "taa_required": taa_required, "taa": taa, "export_flag": export_flag, "prohibited": _prohibited(org_id),
                                  "waivers": wv, "vendors": vend, "today": dt.date.today()})

def snapshot(ref):
    w = q("SELECT id,org_id,subject,rule,reason,authority_ref,expires,status,requested_by FROM sc_waivers WHERE id=?", (ref,), one=True)
    return dict(w or {})

def _lines(text):
    out = []
    for ln in (text or "").splitlines()[:200]:
        p = [x.strip() for x in ln.split("|")]
        if not any(p): continue
        p += [""] * (5 - len(p))
        out.append({"manufacturer": p[0], "vendor": p[1], "country": p[2], "category": p[3] if p[3] in S.CATEGORIES else "Other", "networked": p[4].lower() in ("yes", "y", "1", "true")})
    return out

def _page(request, u, msg="", sim=None, simform=None):
    require(u, *READ); _staff(u); view = ten.view_orgs(u)
    vend = []
    for v in q("SELECT * FROM vendors ORDER BY name, id"):
        if view is not None and v["org_id"] not in view: continue
        r = _latest(v["id"]); v["rating"] = r["rating"] if r else ""; v["review_ts"] = (r["ts"] or "")[:10] if r else ""; v["flags"] = _flags(v)
        v["artifacts"] = q("SELECT COUNT(*) n FROM sc_artifacts WHERE vendor_id=?", (v["id"],), one=True)["n"]; vend.append(v)
    pro = [p for p in q("SELECT * FROM sc_prohibited ORDER BY name, id") if p["org_id"] is None or view is None or p["org_id"] in view]
    wvs = [w for w in q("SELECT * FROM sc_waivers ORDER BY subject, id") if view is None or w["org_id"] in view]
    return render(request, "supply_chain.html", u, vendors=vend, prohibited=pro, waivers=wvs, taa=q("SELECT COUNT(*) n FROM sc_taa", one=True)["n"], msg=msg, sim=sim, simform=simform or {},
                  orgs=ten.writable_orgs(u), can_write=_can(u, WRITE), can_ask=_can(u, ASK), can_decide=_can(u, DECIDE), rules=S.RULES, rule_names=RULE_NAMES, cats=S.CATEGORIES)

@router.get("/supply-chain")
def page(request: Request, msg: str = "", u=Depends(user)): return _page(request, u, msg)

@router.get("/supply-chain/summary.json")
def summary(u=Depends(user)):
    require(u, *READ); _staff(u); view = ten.view_orgs(u)
    vs = [v for v in q("SELECT * FROM vendors ORDER BY name, id") if view is None or v["org_id"] in view]
    rated = {v["name"]: (_latest(v["id"]) or {}).get("rating", "Not reviewed") for v in vs}
    return {"ruleset": S.RULES["version"], "vendors": len(vs), "ratings": {k: sum(1 for x in rated.values() if x == k) for k in ("High", "Low", "Medium", "Not reviewed")},
            "prohibited_entries": q("SELECT COUNT(*) n FROM sc_prohibited", one=True)["n"], "taa_countries": q("SELECT COUNT(*) n FROM sc_taa", one=True)["n"],
            "waivers_pending": sum(1 for w in q("SELECT org_id FROM sc_waivers WHERE status='Pending'") if view is None or w["org_id"] in view),
            "vendors_flagged": sorted(v["name"] for v in vs if any(_flags(v).values()))}

# ---- lists
@router.post("/supply-chain/prohibited")
def prohibited_add(u=Depends(user), name: str = Form(...), aliases: str = Form(""), clause: str = Form("Customer entry"), scope: str = Form(""), org_id: str = Form(""), note: str = Form("")):
    require(u, *WRITE); _staff(u)
    if not name.strip(): raise HTTPException(400, "Name needed")
    pii_guard.reject("supply-chain", name, aliases, clause, scope, note, who=u["username"])
    if org_id == "" and not u.get("is_platform_admin"): raise HTTPException(403, "Only a global administrator edits the shared list; choose your organization")
    oid = None if org_id == "" else ten.target_org(u, org_id)
    al = sorted({S.norm(a) for a in re.split(r"[;,|]", aliases) if S.norm(a)})
    ex("INSERT INTO sc_prohibited(org_id,name,name_norm,alias_norms,clause,scope,origin,note,by,ts) VALUES(?,?,?,?,?,?,'custom',?,?,?)", (oid, name.strip()[:160], S.norm(name), json.dumps(al), clause.strip()[:60], scope.strip()[:120], note.strip()[:300], u["username"], now()))
    audit(u, f"Supply chain: prohibited-source entry {name.strip()[:60]} added"); return go("/supply-chain", "Entry added")

@router.post("/supply-chain/prohibited/import")
async def prohibited_import(u=Depends(user), file: UploadFile = File(...), clause: str = Form("52.204-29")):
    if not u.get("is_platform_admin"): raise HTTPException(403, "The shared list is imported by a global administrator (for example FASCSA orders from SAM.gov)")
    from .. import security as sec
    body = (await sec.read_upload_limited(file, max_bytes=5_000_000, allow_ext={".json", ".csv", ".txt"})).decode("utf-8", "replace")
    try: data = json.loads(body) if body.lstrip()[:1] in "[{" else list(csv.DictReader(io.StringIO(body)))
    except Exception as e: raise HTTPException(400, f"Unreadable: {e}")
    if isinstance(data, dict): data = data.get("entries") or []
    n = 0
    for r in data:
        name = str(r.get("name") or r.get("Name") or "").strip(); al = r.get("aliases") or r.get("Aliases") or ""
        al = al if isinstance(al, list) else [a for a in re.split(r"[;|]", str(al)) if a.strip()]
        if not name or q("SELECT 1 FROM sc_prohibited WHERE org_id IS NULL AND origin='import' AND name_norm=?", (S.norm(name),), one=True): continue
        ex("INSERT INTO sc_prohibited(org_id,name,name_norm,alias_norms,clause,scope,origin,by,ts) VALUES(NULL,?,?,?,?,?,'import',?,?)",
           (name[:160], S.norm(name), json.dumps(sorted({S.norm(a) for a in al if S.norm(a)})), str(r.get("clause") or clause)[:60], str(r.get("scope") or "")[:120], u["username"], now())); n += 1
    if not n: raise HTTPException(400, "No new entries with a name")
    audit(u, f"Supply chain: {n} prohibited-source entries imported"); return go("/supply-chain", f"Imported {n} entries")

@router.post("/supply-chain/prohibited/{pid}/delete")
def prohibited_delete(pid: int, u=Depends(user)):
    require(u, *WRITE); _staff(u); p = q("SELECT * FROM sc_prohibited WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404)
    if p["origin"] == "seed": raise HTTPException(403, "The seeded entries come from the FAR clauses and cannot be removed")
    if p["org_id"] is None:
        if not u.get("is_platform_admin"): raise HTTPException(403)
    elif not u.get("is_platform_admin"): ten.owned_write(u, p["org_id"])
    ex("DELETE FROM sc_prohibited WHERE id=?", (pid,)); audit(u, f"Supply chain: prohibited-source entry {p['name'][:60]} removed"); return go("/supply-chain", "Removed")

@router.post("/supply-chain/taa/import")
async def taa_import(u=Depends(user), file: UploadFile = File(...)):
    if not u.get("is_platform_admin"): raise HTTPException(403, "The designated-country list is shared; a global administrator imports it")
    from .. import security as sec
    body = (await sec.read_upload_limited(file, max_bytes=1_000_000, allow_ext={".json", ".csv", ".txt"})).decode("utf-8", "replace")
    names = json.loads(body) if body.lstrip()[:1] == "[" else [ln.split(",")[0] for ln in body.splitlines()[1:]] if body.lower().startswith("country") else body.splitlines()
    rows = {S._norm_country(str(n)): str(n).strip()[:80] for n in names if S._norm_country(str(n))}
    if not rows: raise HTTPException(400, "No countries found")
    with conn() as c:
        c.execute("DELETE FROM sc_taa"); c.executemany("INSERT INTO sc_taa(country_norm,country) VALUES(?,?)", sorted(rows.items()))
    audit(u, f"Supply chain: {len(rows)} designated countries imported"); return go("/supply-chain", f"Imported {len(rows)} countries")

# ---- vendors
@router.get("/supply-chain/vendors/{vid}")
def vendor_page(vid: int, request: Request, msg: str = "", u=Depends(user)):
    require(u, *READ); _staff(u); v = _vendor(u, vid)
    revs = q("SELECT * FROM sc_reviews WHERE vendor_id=? ORDER BY id DESC", (vid,))
    cur = json.loads(revs[0]["answers"]) if revs else {}
    reasons = json.loads(revs[0]["reasons"] or "[]") if revs else []
    arts = q("SELECT * FROM sc_artifacts WHERE vendor_id=? ORDER BY product, version, id", (vid,))
    for a in arts: a["hits"] = json.loads(a["hits"] or "[]")
    return render(request, "supply_vendor.html", u, v=v, reasons=reasons, revs=revs, cur=cur, questions=S.QUESTIONS, answers=S.ANSWERS, arts=arts, kinds=KINDS, flags=_flags(v), msg=msg,
                  can_write=_can(u, WRITE) and (bool(u.get("is_platform_admin")) or v["org_id"] in [o["id"] for o in ten.writable_orgs(u)]))

@router.post("/supply-chain/vendors/{vid}/review")
async def review_save(vid: int, request: Request, u=Depends(user)):
    require(u, *WRITE); _staff(u); v = _vendor(u, vid, True); f = await request.form()
    ans = {qq["id"]: (f.get("a_" + qq["id"]) if f.get("a_" + qq["id"]) in S.ANSWERS else "unknown") for qq in S.QUESTIONS}
    note = str(f.get("note") or "")[:400]; pii_guard.reject("supply-chain", note, who=u["username"])
    res = S.rating(ans, _flags(v)); due = (dt.date.today() + dt.timedelta(days=S.RULES["review_valid_days"])).isoformat()
    ex("INSERT INTO sc_reviews(org_id,vendor_id,answers,score,rating,reasons,note,reviewer,ts,next_due,ruleset) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
       (v["org_id"], vid, json.dumps(ans, sort_keys=True), res["score"], res["rating"], json.dumps(res["reasons"]), note, u["username"], now(), due, S.RULES["version"]))
    audit(u, f"Supply chain: security review of {v['name'][:60]} -> {res['rating']}"); return go(f"/supply-chain/vendors/{vid}", f"Review saved: {res['rating']} ({res['score']})")

@router.post("/supply-chain/vendors/{vid}/artifact")
async def artifact_add(vid: int, u=Depends(user), kind: str = Form("SBOM"), product: str = Form(...), version: str = Form(""), received: str = Form(""), expires: str = Form(""), note: str = Form(""), file: UploadFile = File(...)):
    require(u, *WRITE); _staff(u); v = _vendor(u, vid, True)
    if kind not in KINDS: raise HTTPException(400, "Unknown kind")
    pii_guard.reject("supply-chain", product, version, note, who=u["username"])
    for d in (received, expires):
        if d and not re.fullmatch(r"\d{4}-\d\d-\d\d", d): raise HTTPException(400, "Dates look like 2026-12-15")
    from .. import security as sec
    raw = await sec.read_upload_limited(file, max_bytes=20_000_000, allow_ext=sec.EVIDENCE_UPLOAD_EXT | {".spdx", ".cdx"})
    if not raw: raise HTTPException(400, "Empty file")
    fmt, comps, hits = "", 0, []
    if kind == "SBOM":
        sb = S.parse_sbom(raw.decode("utf-8", "replace"))
        if not sb: raise HTTPException(400, "Not a CycloneDX or SPDX JSON file")
        fmt, comps = sb["format"], len(sb["components"]); pro = _prohibited(v["org_id"]); seen = set()
        for name, sup in sb["components"]:
            for who in (sup, name):
                for h in S.match_prohibited(who, pro):
                    k = (name, sup, h["name"])
                    if k not in seen and len(hits) < 50: seen.add(k); hits.append({"component": name[:80], "supplier": sup[:80], "match": h["name"], "clause": h["clause"], "how": h["how"]})
    ex("INSERT INTO sc_artifacts(org_id,vendor_id,kind,product,version,filename,sha256,size,fmt,components,hits,received,expires,note,by,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
       (v["org_id"], vid, kind, product.strip()[:120], version.strip()[:40], sec.safe_filename(file.filename, "artifact")[:120], hashlib.sha256(raw).hexdigest(), len(raw), fmt, comps, json.dumps(hits), received or now()[:10], expires, note.strip()[:300], u["username"], now()))
    audit(u, f"Supply chain: {kind} recorded for {v['name'][:60]} ({len(hits)} possible prohibited component(s))")
    return go(f"/supply-chain/vendors/{vid}", f"Recorded; {len(hits)} possible prohibited component(s)")

# ---- waivers
@router.post("/supply-chain/waivers")
def waiver_ask(u=Depends(user), subject: str = Form(...), rule: str = Form(...), reason: str = Form(""), authority_ref: str = Form(""), expires: str = Form(""), org_id: str = Form("")):
    require(u, *ASK); _staff(u)
    if rule not in RULE_NAMES: raise HTTPException(400, "Unknown rule")
    if len(reason.strip()) < 10: raise HTTPException(400, "A waiver needs a reason (at least 10 characters)")
    if rule == "PROHIBITED" and not authority_ref.strip(): raise HTTPException(400, "A waiver of a statutory prohibition needs the reference of the agency waiver or exception that allows it; this record does not replace it")
    if expires and not re.fullmatch(r"\d{4}-\d\d-\d\d", expires): raise HTTPException(400, "Dates look like 2026-12-15")
    pii_guard.reject("supply-chain", subject, reason, authority_ref, who=u["username"]); oid = ten.target_org(u, org_id)
    wid = ex("INSERT INTO sc_waivers(org_id,subject,name_norm,rule,reason,authority_ref,expires,requested_by,ts) VALUES(?,?,?,?,?,?,?,?,?)",
             (oid, subject.strip()[:160], S.norm(subject), rule, reason.strip()[:600], authority_ref.strip()[:120], expires, u["username"], now()))
    audit(u, f"Supply chain: waiver #{wid} requested for {subject.strip()[:60]}"); return go("/supply-chain", "Waiver requested; Contracts signs it")

@router.post("/supply-chain/waivers/{wid}/decide")
def waiver_decide(wid: int, u=Depends(user), decision: str = Form(...), password: str = Form(""), comment: str = Form("")):
    require(u, *DECIDE); _staff(u); w = q("SELECT * FROM sc_waivers WHERE id=?", (wid,), one=True)
    if not w: raise HTTPException(404)
    if not u.get("is_platform_admin"): ten.owned_write(u, w["org_id"])
    if w["status"] != "Pending": raise HTTPException(409, "Already decided")
    if decision not in ("approve", "reject"): raise HTTPException(400)
    if w["requested_by"] == u["username"]: raise HTTPException(403, "You cannot decide your own waiver request")
    pii_guard.reject("supply-chain", comment, who=u["username"])
    from . import approvals
    rec, err = approvals.sign(u, password, "scwaiver", wid, decision, comment.strip()[:300] or w["reason"][:200], force=True)
    if err: return go("/supply-chain", err)
    ex("UPDATE sc_waivers SET status=?,decided_by=?,esign_id=?,decided_ts=? WHERE id=?", ("Approved" if decision == "approve" else "Rejected", u["username"], rec["id"], now(), wid))
    audit(u, f"Supply chain: waiver #{wid} {decision}d"); return go("/supply-chain", "Decision signed")

# ---- simulator
@router.post("/supply-chain/simulate")
def simulate(request: Request, u=Depends(user), lines: str = Form(""), org_id: str = Form(""), charge_type: str = Form("Direct"), taa: str = Form(""), export_flag: str = Form("")):
    require(u, *READ); _staff(u)
    if str(org_id).strip().isdigit(): oid = int(org_id); ten.require_org_access(u, oid, write=False)
    else:
        view = ten.view_orgs(u); oid = None if view is None else (sorted(view) or [None])[0]
    if charge_type not in ("Direct", "Indirect"): raise HTTPException(400)
    res = screen_request(oid, _lines(lines), charge_type, bool(taa), bool(export_flag))
    return _page(request, u, "", res, {"lines": lines, "org_id": oid, "charge_type": charge_type, "taa": bool(taa), "export_flag": bool(export_flag)})


# ---------------------------------------------------------------------------
# Pillar 73: Supply Chain NDAA Section 889, TAA & SCRM Waiver Governance Auditor
# ---------------------------------------------------------------------------
def audit_supply_chain_ndaa_taa(org_id=None) -> dict:
    """Audit NDAA 889 / TAA vendor reviews, artifact prohibited hits, and SCRM waiver expiry/SoD."""
    import json
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)
    today_iso = now.date().isoformat()
    params = (org_id,) if org_id is not None else ()
    where = " WHERE org_id=?" if org_id is not None else ""

    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    if org_id is not None:
        reviews = _safe("SELECT id, vendor_id, score, rating, next_due FROM sc_reviews WHERE org_id=?", (org_id,))
        artifacts = _safe("SELECT id, vendor_id, kind, product, filename, sha256, hits, expires FROM sc_artifacts WHERE org_id=?", (org_id,))
        waivers = _safe("SELECT id, subject, rule, expires, status, requested_by, decided_by, esign_id FROM sc_waivers WHERE org_id=?", (org_id,))
    else:
        reviews = _safe("SELECT id, vendor_id, score, rating, next_due FROM sc_reviews", ())
        artifacts = _safe("SELECT id, vendor_id, kind, product, filename, sha256, hits, expires FROM sc_artifacts", ())
        waivers = _safe("SELECT id, subject, rule, expires, status, requested_by, decided_by, esign_id FROM sc_waivers", ())

    findings = []
    score = 100

    overdue_reviews = 0
    high_risk_reviews = 0
    for r in reviews:
        rating = (r.get("rating") or "").lower()
        if rating in ("prohibited", "critical", "high", "fail", "blocked"):
            high_risk_reviews += 1
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "SCRM_HIGH_RISK_VENDOR_REVIEW",
                "review_id": r.get("id"),
                "detail": f"Supply chain review #{r.get('id')} (vendor {r.get('vendor_id')}) rated '{r.get('rating')}'.",
                "remediation": "Quarantine prohibited or high-risk vendor components under NDAA 889 / NIST 800-161.",
            })
        nd = (r.get("next_due") or "").strip()[:10]
        if nd and nd < today_iso:
            overdue_reviews += 1
            score -= 10
            findings.append({
                "severity": "medium",
                "code": "SCRM_REVIEW_OVERDUE",
                "review_id": r.get("id"),
                "detail": f"Supply chain review #{r.get('id')} (vendor {r.get('vendor_id')}) overdue since {nd}.",
                "remediation": "Complete scheduled periodic supply chain risk re-assessment.",
            })

    hit_artifacts = 0
    for a in artifacts:
        raw_hits = a.get("hits") or "[]"
        try:
            hits_list = json.loads(raw_hits) if isinstance(raw_hits, str) else list(raw_hits)
        except Exception:
            hits_list = []
        if hits_list:
            hit_artifacts += 1
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "SCRM_ARTIFACT_PROHIBITED_HIT",
                "artifact_id": a.get("id"),
                "detail": f"Artifact '{a.get('filename') or a.get('product')}' matched {len(hits_list)} prohibited NDAA/TAA rule(s).",
                "remediation": "Block deployment of flagged artifact or obtain executive authority waiver.",
            })
        if not (a.get("sha256") or "").strip():
            score -= 8
            findings.append({
                "severity": "medium",
                "code": "SCRM_ARTIFACT_UNHASHED",
                "artifact_id": a.get("id"),
                "detail": f"Artifact '{a.get('filename') or a.get('id')}' lacks SHA-256 integrity digest.",
                "remediation": "Compute and store SHA-256 digest for all supply chain attestations and SBOMs.",
            })
        exp = (a.get("expires") or "").strip()[:10]
        if exp and exp < today_iso:
            score -= 10
            findings.append({
                "severity": "high",
                "code": "SCRM_ARTIFACT_EXPIRED",
                "artifact_id": a.get("id"),
                "detail": f"Supply chain artifact '{a.get('filename') or a.get('id')}' expired on {exp}.",
                "remediation": "Collect renewed vendor attestation or SBOM.",
            })

    expired_waivers = 0
    sod_violations = 0
    for w in waivers:
        st = (w.get("status") or "").lower()
        exp = (w.get("expires") or "").strip()[:10]
        req_by = (w.get("requested_by") or "").strip().lower()
        dec_by = (w.get("decided_by") or "").strip().lower()
        if st == "approved" and exp and exp < today_iso:
            expired_waivers += 1
            score -= 18
            findings.append({
                "severity": "high",
                "code": "SCRM_WAIVER_EXPIRED",
                "waiver_id": w.get("id"),
                "detail": f"Approved SCRM waiver #{w.get('id')} for '{w.get('subject')}' expired on {exp}.",
                "remediation": "Revoke expired waiver or execute formal re-approval with e-signature.",
            })
        if st == "approved" and req_by and dec_by and req_by == dec_by:
            sod_violations += 1
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "SCRM_WAIVER_SOD_VIOLATION",
                "waiver_id": w.get("id"),
                "detail": f"SCRM waiver #{w.get('id')} for '{w.get('subject')}' was self-approved by '{w.get('decided_by')}'.",
                "remediation": "Enforce separation of duties so waiver approver differs from requester.",
            })

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["NDAA Section 889", "TAA (19 U.S.C. 2501)", "NIST SP 800-161 SR-3", "EO 14028"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "reviews": len(reviews),
            "high_risk_reviews": high_risk_reviews,
            "overdue_reviews": overdue_reviews,
            "artifacts": len(artifacts),
            "prohibited_artifact_hits": hit_artifacts,
            "waivers": len(waivers),
            "expired_waivers": expired_waivers,
            "sod_violations": sod_violations,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/supply-chain-ndaa-taa-audit")
def api_v1_supply_chain_ndaa_taa_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_supply_chain_ndaa_taa(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# Supply Chain NDAA Section 889, TAA & SCRM Waiver Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **Reviews:** {s['reviews']} (High-Risk: {s['high_risk_reviews']}, Overdue: {s['overdue_reviews']})",
            f"- **Artifacts:** {s['artifacts']} (Prohibited Hits: {s['prohibited_artifact_hits']}) | **Waivers:** {s['waivers']} (Expired: {s['expired_waivers']}, SoD Violations: {s['sod_violations']})",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)
