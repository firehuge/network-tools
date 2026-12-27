"""Compliance workspace (B-17): one page of framework tiles with coverage numbers that link to the pages that already exist.

No new tables of its own and no new metrics: every number comes from the module that owns it (cmppack hub KPIs and ISO index, the CIS roll-up of B-21, the CSF crosswalk of B-22,
ctrlclass coverage of B-08 when that module is present). A missing module or an empty input lowers a tile to "No data" or "Not imported"; it never shows a zero as if it were a
result and never counts as "Needs attention". Links are shown only when the user's menu would open them. Rules: docs/compliance/specs/SPEC-B17-compliance-hub.md."""
import re, json, importlib
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from ..db import q, ex, now
from ..main import user, render, audit
from .. import nav as _nav

router = APIRouter()
READ = ("ISSO", "Auditor", "Network", "Server")
SEV = {"high": 1, "cat i": 1, "medium": 2, "cat ii": 2, "low": 3, "cat iii": 3}
ST_NOTREV, ST_NODATA, ST_ATTN, ST_READY = "Not imported", "No data", "Needs attention", "Ready"
CATS = (1, 2, 3)

def status_of(imported, assigned, cat1=0, overdue=0, stale=0):
    """One rule for every tile. Missing inputs lower the tile, they never raise attention."""
    if not imported: return ST_NOTREV
    if not assigned: return ST_NODATA
    return ST_ATTN if (cat1 or overdue or stale) else ST_READY

# ---------------- access ----------------
def _tenant_admin(u):
    try: return bool(_nav._tenant_admin(u))
    except Exception: return False

def _may_read(u):
    if _nav.is_customer_only(u): return False
    return bool(u.get("is_platform_admin") or u.get("is_admin") or set(READ) & set(u.get("group_list") or []) or _tenant_admin(u))

def _need_read(u):
    if not _may_read(u): raise HTTPException(403, "Compliance reviewers only")

def _can_snapshot(u): return bool(u.get("is_platform_admin") or u.get("is_admin") or "ISSO" in (u.get("group_list") or []) or _tenant_admin(u))

TENANT_OK = ("/compliance/cis-controls", "/compliance/csf")   # pages whose own gate also admits tenant administrators
_ROUTE_EXISTS_CACHE: dict[tuple[str, int], bool] = {}

def _route_exists(href):
    """Pages of branches that are not merged yet (coverage dashboard, profiles, hardening) are simply not linked."""
    from ..main import app
    from starlette.routing import Match
    key = (href, len(app.routes))
    hit = _ROUTE_EXISTS_CACHE.get(key)
    if hit is not None:
        return hit
    s = {"type": "http", "path": href, "method": "GET", "root_path": "", "query_string": b"", "headers": []}
    res = any(r.matches(s)[0] == Match.FULL for r in app.routes)
    _ROUTE_EXISTS_CACHE[key] = res
    return res

ADMIN_ONLY = ("/compliance/csf/import",)
def _open(u, href):
    if not _route_exists(href): return False
    if href in ADMIN_ONLY and not (u.get("is_platform_admin") or u.get("is_admin")): return False
    try:
        if _nav.can_open(u, "/conmon" if href.startswith("/sprs") else href): return True   # SPRS pages share the ConMon & SPRS menu entry
    except Exception: return False
    return href in TENANT_OK and _tenant_admin(u) and not _nav.is_customer_only(u)

def _links(u, items):
    return sorted([(h, l) for h, l in items if _open(u, h)], key=lambda x: x[1].lower())

# ---------------- helpers ----------------
def _cnt(sql, args=()):
    try: return int((q(sql, args, one=True) or {}).get("n") or 0)
    except Exception: return 0

def _optional(name):
    try: return importlib.import_module("app.p4." + name)
    except Exception: return None

def _vis_assets(u, org=""):
    rows = q("SELECT id, org_id FROM assets")
    if org and u.get("is_platform_admin") and str(org).isdigit() and int(org): rows = [r for r in rows if str(r["org_id"]) == str(org)]
    return {r["id"] for r in rows}

# Static SQL per allowed framework filter (callers pass one of these fixed keys).
_FW_SQL = {
    "kind='cis'": "SELECT id, key, name, kind FROM frameworks WHERE kind='cis' ORDER BY name COLLATE NOCASE",
    "kind='stig'": "SELECT id, key, name, kind FROM frameworks WHERE kind='stig' ORDER BY name COLLATE NOCASE",
    "key='fips:140-3'": "SELECT id, key, name, kind FROM frameworks WHERE key='fips:140-3' ORDER BY name COLLATE NOCASE",
    "key LIKE 'nist:800-53%'": "SELECT id, key, name, kind FROM frameworks WHERE key LIKE 'nist:800-53%' ORDER BY name COLLATE NOCASE",
}

def _fw(where, args=()):
    return [dict(r) for r in q(_FW_SQL[where], args)]

def _coverage(u, scope, framework="", kind=""):
    """A/B/C coverage from B-08 when that module is present; None otherwise."""
    cc = _optional("ctrlclass")
    if not cc or not hasattr(cc, "coverage"): return None
    try:
        t = cc.coverage(u, scope=scope, framework=framework, kind=kind)["totals"]
    except Exception: return None
    if not t.get("controls"): return None
    return {k: int(t.get(k, 0)) for k in ("controls", "A", "B", "C", "unclassified", "decides", "partial", "none")}

def _fw_numbers(u, fws, vis, scope):
    """Imported count, assigned assets and checklist results for a set of frameworks, restricted to the assets the user can see."""
    ids = [f["id"] for f in fws]; out = dict(imported=len(fws), assets=0, passed=0, failed=0, na=0, total=0, cat={1: 0, 2: 0, 3: 0}, stale=0, assets_with_results=0)
    if not ids or scope != "assets": return out
    ids_json = json.dumps(list(ids)); per = {}
    for r in q("SELECT asset_id, framework_id FROM asset_frameworks WHERE framework_id IN (SELECT value FROM json_each(?))", (ids_json,)):
        if r["asset_id"] in vis: per.setdefault(r["framework_id"], set()).add(r["asset_id"])
    out["assets"] = len({a for s in per.values() for a in s})
    nctl = {r["framework_id"]: r["n"] for r in q("SELECT framework_id, COUNT(*) n FROM fw_controls WHERE framework_id IN (SELECT value FROM json_each(?)) GROUP BY framework_id", (ids_json,))}
    out["total"] = sum(nctl.get(f, 0) * len(a) for f, a in per.items())
    seen = set()
    for r in q("SELECT c.asset_id, fc.framework_id, fc.severity sev, c.status st, COUNT(*) n FROM checklist c JOIN fw_controls fc ON fc.id=c.control_pk WHERE fc.framework_id IN (SELECT value FROM json_each(?)) GROUP BY c.asset_id, fc.framework_id, fc.severity, c.status", (ids_json,)):
        if r["asset_id"] not in per.get(r["framework_id"], ()): continue
        seen.add(r["asset_id"])
        if r["st"] == "NotAFinding": out["passed"] += r["n"]
        elif r["st"] == "Not_Applicable": out["na"] += r["n"]
        elif r["st"] == "Open":
            out["failed"] += r["n"]; c = SEV.get((r["sev"] or "").lower())
            if c: out["cat"][c] += r["n"]
    out["assets_with_results"] = len(seen)
    keys = [f["key"] for f in fws]
    try:
        for r in q("SELECT asset_id, framework_key FROM cis_attest WHERE state='signed' AND expires IS NOT NULL AND expires<?", (now(),)):
            if r["asset_id"] in vis and r["framework_key"] in keys: out["stale"] += 1
    except Exception: pass
    return out

def _tile(id_, title, status, numbers=(), links=(), coverage=None, note=""):
    return dict(id=id_, title=title, status=status, numbers=[list(n) for n in numbers][:4], links=[list(l) for l in links][:5], coverage=coverage, note=note)

def _pct(n, d): return f"{round(100 * n / d)}%" if d else "n/a"

# ---------------- tiles ----------------
def _benchmark_tile(u, id_, title, fws, vis, scope, links, kind="", overdue=0, extra=()):
    n = _fw_numbers(u, fws, vis, scope); bars = _coverage(u, scope, kind=kind) if fws and kind else None
    cat1 = n["cat"][1]; unrev = max(n["total"] - n["passed"] - n["failed"] - n["na"], 0)
    st = status_of(bool(fws), n["assets"] if scope == "assets" else 1, cat1 if id_ != "cis" else 0, overdue, n["stale"])
    if id_ == "cis":
        nums = [("Benchmarks imported", n["imported"], "/library")]
        if scope == "assets": nums += [("Assets assigned", n["assets"], ""), ("Pass / fail", f"{n['passed']} / {n['failed']}", ""), ("Not reviewed", unrev, "")]
    elif id_ == "stig":
        nums = [("STIGs imported", n["imported"], "/library")]
        if scope == "assets": nums += [("Assets assigned", n["assets"], ""), ("Open CAT I / II / III", f"{n['cat'][1]} / {n['cat'][2]} / {n['cat'][3]}", ""), ("Checklist complete", _pct(n["passed"] + n["failed"] + n["na"], n["total"]), "")]
    else:
        nums = [("Frameworks imported", n["imported"], "/library")]
        if scope == "assets": nums += [("Assets with results", n["assets_with_results"], ""), ("Open checks", n["failed"], ""), ("Open CAT I", n["cat"][1], "")]
    return _tile(id_, title, st, (nums + list(extra)) if fws else [], links if fws else _links(u, [("/library", "Control libraries")]), bars)

def tiles(u, scope="assets", org=""):
    scope = scope if scope in ("assets", "library") else "assets"; vis = _vis_assets(u, org); out = []
    cp = _optional("cmppack"); kp = cp.hub_kpis(u) if cp and hasattr(cp, "hub_kpis") else {}
    poam_open, poam_over = kp.get("poam_open"), kp.get("poam_over") or 0
    L = lambda *x: _links(u, x)
    # CIS
    cis = _benchmark_tile(u, "cis", "CIS (Benchmarks and Controls v8.1)", _fw("kind='cis'"), vis, scope, L(("/checklists/attestations", "Check sign-offs"), ("/checklists/manual", "Manual checks"), ("/compliance/cis-controls", "CIS Controls roll-up"), ("/library", "Control libraries")), kind="cis")
    ro = _optional("cisrollup")
    if ro and cis["numbers"] is not None and cis["status"] != ST_NOTREV and scope == "assets":
        try:
            d = ro.rollup(u); c = d["overall"] if "overall" in d else None
            if c and c.get("pct") is not None: cis["note"] = f"CIS Controls roll-up: {c['pct']}% pass."
        except Exception: pass
        runs = _runs(u, org)
        if runs: cis["note"] = (cis["note"] + " " if cis["note"] else "") + "Last snapshot " + runs[0]["ts"][:10] + (f", {runs[0]['pct']}% pass" if runs[0].get("pct") is not None else "") + (f" ({runs[0]['delta']:+.1f} points)" if runs[0].get("delta") is not None else "")
    out.append(cis)
    # CSF
    cs = _optional("csf"); csf_links = L(("/compliance/csf", "NIST CSF 2.0"), ("/compliance/csf/profile", "CSF profile"), ("/compliance/csf/import", "Import CSF crosswalk"))
    if cs and cs.imported():
        try:
            d = cs.compute(u); mapped = sum(1 for s in d["subs"] if s["status"] != "no mapping")
            nums = [("Functions", sum(1 for f in d["funcs"] if f["n"]), "/compliance/csf"), ("Subcategories mapped", f"{mapped} of {len(d['subs'])}", ""), ("Satisfied", _pct(d["overall"]["counts"]["satisfied"], sum(d["overall"]["counts"][k] for k in ("satisfied", "partial", "not satisfied", "unknown"))), "")]
            out.append(_tile("csf", "NIST CSF 2.0", status_of(True, d["assets"] if scope == "assets" else 1), nums if scope == "assets" else nums[:2], csf_links))
        except Exception: out.append(_tile("csf", "NIST CSF 2.0", ST_NODATA, (), csf_links))
    else: out.append(_tile("csf", "NIST CSF 2.0", ST_NOTREV, (), _links(u, [("/compliance/csf/import", "Import CSF crosswalk"), ("/library", "Control libraries")]), note="Import NIST's informative references to light this tile."))
    # FedRAMP
    fr = q("SELECT id FROM grc_systems WHERE remed_policy='fedramp2026'") if _has("grc_systems") else []
    last = (q("SELECT month, ts FROM conmon_runs ORDER BY ts DESC LIMIT 1", one=True) if _has("conmon_runs") else None)
    out.append(_tile("fedramp", "FedRAMP", status_of(True, len(fr), 0, poam_over if fr else 0), [("Systems on the FedRAMP due-date rule", len(fr), "/grc"), ("Latest ConMon package", (last or {}).get("month") or "none", "/conmon")] if fr or last else [],
                     L(("/conmon", "Monthly monitoring"), ("/grc", "Security plans"), ("/vuln-due", "Vulnerability due dates"))))
    # FIPS
    fips = _benchmark_tile(u, "fips", "FIPS 140-3", _fw("key='fips:140-3'"), vis, scope, L(("/findings", "Findings"), ("/frameworks", "Framework rollups"), ("/library", "Control libraries")))
    if fips["numbers"] and scope == "assets":
        fips["numbers"][-2:] = [["Open FIPS findings", _fips_findings(vis), "/findings"], fips["numbers"][-1]]
    out.append(fips)
    # ISO
    iso = None
    try:
        if cp and not _nav.is_customer_only(u): iso = cp.iso_index()[2]
    except Exception: iso = None
    if iso and sum(iso.values()):
        tot = sum(iso.values()); out.append(_tile("iso", "ISO/IEC 20000-1 and ITIL", ST_READY, [("Clauses evidenced", f"{iso['Evidenced']} of {tot}", "/reports/iso"), ("Partial", iso["Partial"], ""), ("Gap", iso["Gap"], "")], L(("/reports/iso", "ISO/ITIL evidence"), ("/compliance/hub", "Compliance Hub"))))
    else: out.append(_tile("iso", "ISO/IEC 20000-1 and ITIL", ST_NODATA, (), L(("/reports/iso", "ISO/ITIL evidence"))))
    # NIST 800-53
    nist = _fw("key LIKE 'nist:800-53%'"); n = _fw_numbers(u, nist, vis, scope)
    sysn = {r["baseline"]: r["n"] for r in q("SELECT baseline, COUNT(*) n FROM grc_systems GROUP BY baseline")} if _has("grc_systems") else {}
    nums = ([("RMF systems", sum(sysn.values()), "/grc")] + [(f"{k.title()} baseline", v, "") for k, v in sorted((str(k or ""), v) for k, v in sysn.items())]) if sysn else []
    if poam_open is not None and (nist or sysn): nums += [("POA&M open / past due", f"{poam_open} / {poam_over}", "/compliance/poam")]
    out.append(_tile("nist53", "NIST SP 800-53 Rev 5 and RMF", status_of(bool(nist or sysn), sum(sysn.values()) or n["assets"] or (scope == "library"), 0, poam_over, n["stale"]), nums, L(("/compliance/poam", "POA&M & risks"), ("/frameworks", "Framework rollups"), ("/grc", "Security plans"), ("/library", "Control libraries"))))
    # MMIT itself
    out.append(_tile("own", "MMIT itself", ST_NODATA, (), (), None, note="DRAFT: no self-assessment run yet. The security documents pack (docs/compliance/mmit-security/) is linked here once it ships."))
    # 800-171 and SPRS
    sp = q("SELECT id, ts, score, name FROM sprs_assess ORDER BY ts DESC LIMIT 1", one=True) if _has("sprs_assess") else None
    sc = _cnt("SELECT COUNT(*) n FROM sprs_assess") if sp else 0
    out.append(_tile("r171", "NIST SP 800-171 and SPRS", status_of(True, bool(sp), 0, poam_over if sp else 0), [("Latest SPRS score", sp["score"], f"/sprs/{sp['id']}"), ("Assessed", str(sp["ts"])[:10], ""), ("Assessments", sc, "/sprs")] if sp else [], L(("/conmon", "Monthly monitoring"), ("/sprs", "SPRS assessments"))))
    # Framework Crosswalks & Overlays
    cw = _optional("crosswalks")
    if cw:
        try:
            oid_eff = _org_for(u, org) or None
            if oid_eff is None and u.get("is_platform_admin"):
                _r = q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
                oid_eff = int(_r["id"]) if _r else None
            pos = cw.nist_posture(oid_eff)
            en_cw = cw.list_crosswalks_summary(oid_eff, only_enabled=True, posture=pos)
            for p_ in en_cw:
                st = ST_READY if p_["coverage_pct"] >= 80 else (ST_ATTN if p_["counts"].get("not_satisfied") else ST_NODATA)
                out.append(_tile(
                    f"cw_{p_['key']}",
                    p_["short_title"],
                    st,
                    [("Satisfied", f"{p_['coverage_pct']}%", f"/compliance/crosswalks/{p_['key']}"),
                     ("Manual needed", p_["counts"].get("manual_needed", 0), ""),
                     ("Not satisfied", p_["counts"].get("not_satisfied", 0), "")],
                    L((f"/compliance/crosswalks/{p_['key']}", "Open crosswalk"), ("/compliance/crosswalks", "Manage crosswalks")),
                ))
            en_ov = cw.list_overlays_summary(oid_eff, only_enabled=True, posture=pos)
            for o_ in en_ov:
                st = ST_READY if o_["coverage_pct"] >= 80 else (ST_ATTN if o_["counts"].get("not_satisfied") else ST_NODATA)
                out.append(_tile(
                    f"ov_{o_['key']}",
                    o_["title"],
                    st,
                    [("Satisfied", f"{o_['coverage_pct']}%", f"/compliance/overlays/{o_['key']}"),
                     ("800-53 controls", o_["total_controls"], ""),
                     ("OSCAL", o_["oscal_version"], "")],
                    L((f"/compliance/overlays/{o_['key']}", "Inspect overlay"), ("/compliance/overlays", "All overlays")),
                ))
        except Exception:
            pass
    # STIG
    out.append(_benchmark_tile(u, "stig", "DISA STIG and SRG", _fw("kind='stig'"), vis, scope, L(("/checklists/manual", "Manual checks"), ("/findings", "Findings"), ("/frameworks", "Framework rollups"), ("/library", "Control libraries"), ("/vuln-due", "Vulnerability due dates")), kind="stig"))
    for t_ in out:
        for n_ in t_["numbers"]:
            if n_[2] and not _ok_href(u, n_[2]): n_[2] = ""
    out.sort(key=lambda t: t["title"].lower())
    return out

def _ok_href(u, href):
    """A number links only to a page the user's menu opens (a trailing id, as in /sprs/5, is checked against its list page)."""
    parts = href.strip("/").split("/")
    while parts:
        if _open(u, "/" + "/".join(parts)): return True
        parts.pop()
    return False

def _fips_findings(vis):
    return sum(1 for r in q("SELECT asset_id FROM findings WHERE kind='fips' AND status IN ('Open','Pending Verification')") if r["asset_id"] in vis)

def _has(t): return bool(q("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,), one=True))

# ---------------- snapshots (cis_rollup_runs) ----------------
def _org_for(u, org=""):
    from . import tenancy as ten
    if u.get("is_platform_admin"): return int(org) if str(org).isdigit() else 0
    allowed = ten.view_orgs(u) or set()
    if str(org).isdigit() and int(org) in allowed: return int(org)
    if str(org).isdigit() and int(org): raise HTTPException(404)
    return min(allowed) if allowed else 0

def _runs(u, org=""):
    """Recent workspace snapshots of the CIS roll-up, newest first, each with the change in pass percentage since the one before."""
    if not _has("cis_rollup_runs"): return []
    o = _org_for(u, org); rows = q("SELECT ts, who, summary FROM cis_rollup_runs WHERE scope='workspace' AND org_id=? ORDER BY id DESC LIMIT 12", (o,)); out = []
    for r in rows:
        try: s = json.loads(r["summary"] or "{}")
        except Exception: s = {}
        out.append(dict(ts=r["ts"], who=r["who"], pct=s.get("pct"), counts=s.get("counts") or {}))
    for i, r in enumerate(out):
        nxt = out[i + 1] if i + 1 < len(out) else None
        r["delta"] = round(r["pct"] - nxt["pct"], 1) if nxt and r["pct"] is not None and nxt["pct"] is not None else None
    return out

def take_snapshot(u, org=""):
    ro = _optional("cisrollup")
    if not ro: raise HTTPException(404, "CIS roll-up is not installed")
    o = _org_for(u, org); d = ro.rollup(u, org=str(o) if o else "") if u.get("is_platform_admin") else ro.rollup(u)
    ov = d.get("overall") or {}
    ex("INSERT INTO cis_rollup_runs(org_id,ig,scope,ts,who,summary) VALUES(?,?,?,?,?,?)", (o, "", "workspace", now(), u["username"], json.dumps(dict(pct=ov.get("pct"), counts={k: ov.get(k, 0) for k in ("pass", "partial", "fail", "unknown", "n/a", "not mapped")}))))
    audit(u, f"workspace: cis snapshot org={o} pct={ov.get('pct')}")
    return ov.get("pct")

# ---------------- page ----------------
STRIP = [("/compliance/hub", "Overview"), ("/compliance/poam", "Plans and action items"), ("/compliance/calendar", "Compliance calendar"), ("/compliance/coverage", "Coverage dashboard"), ("/compliance/audit-windows", "Auditor assessments"), ("/compliance/crosswalks", "Framework crosswalks"), ("/compliance/overlays", "FedRAMP & DoD overlays"), ("/evidence-package", "Evidence package"), ("/harden", "Hardening"), ("/settings/profiles", "Profiles"), ("/sbom", "SBOM"), ("/vuln-due", "Vulnerability due dates")]

def _scope(request, u):
    p = request.query_params; scope = p.get("scope", "assets"); scope = scope if scope in ("assets", "library") else "assets"
    org = p.get("org", "") if u.get("is_platform_admin") and str(p.get("org", "")).isdigit() else ""
    return scope, org

@router.get("/compliance/workspace", response_class=HTMLResponse)
def page(request: Request, u=Depends(user)):
    _need_read(u); scope, org = _scope(request, u); T = tiles(u, scope, org); cp = _optional("cmppack")
    try: nxt = cp.calendar_events(horizon=30, past=30)[:12] if cp else []
    except Exception: nxt = []
    orgs = q("SELECT id, name FROM orgs ORDER BY name COLLATE NOCASE") if u.get("is_platform_admin") else []
    cw_mod = _optional("crosswalks")
    fti_warnings = cw_mod.fti_workspace_warnings(u, int(org) if str(org).isdigit() and int(org) else None) if cw_mod else []
    return render(request, "comp_workspace.html", u, tiles=T, fti_warnings=fti_warnings, scope=scope, org=org, orgs=orgs, strip=_links(u, STRIP), nxt=nxt, runs=_runs(u, org) if _optional("cisrollup") else [], can_snap=_can_snapshot(u) and bool(_optional("cisrollup")), msg=request.query_params.get("msg", ""))

@router.get("/compliance/workspace.json")
def page_json(request: Request, u=Depends(user)):
    _need_read(u); scope, org = _scope(request, u)
    return JSONResponse(dict(scope=scope, tiles=tiles(u, scope, org)))

@router.post("/compliance/workspace/snapshot")
def snapshot(u=Depends(user), org: str = Form("")):
    if not _may_read(u) or not _can_snapshot(u): raise HTTPException(403, "ISSO or administrator only")
    pct = take_snapshot(u, org)
    return RedirectResponse("/compliance/workspace?msg=Snapshot+saved" + ("" if pct is None else f"+({pct}%25+pass)"), 303)
