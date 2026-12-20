"""Compliance phase 2: the 6-tab Compliance area (Overview stays in issorollup) and the merged Vulnerabilities page.

Tabs (nav_registry hub "compliance"): Overview (/compliance/hub), Findings, Devices, Controls, Exceptions & POA&M, Scans & imports.
Vulnerabilities (hub "vulnerabilities"): By vulnerability (/vulnerabilities) and By device (/vulnerabilities/by-device).
- Status: only cstatus (through app.compliance.devicecomp); no page computes its own.
- Access: staff only (customer/portal users get 403, as on the Overview); business-only users are stopped by the business gate.
  The Export auditor package button and /compliance/export are ISSO and Auditor only (evidencepkg.ROLES).
- Tenancy: every list reads through the tenancy-scoped assets table (db.SCOPE_HOOK), so another customer's rows never show.
- There is no POST here: bulk assign posts to /findings/bulk and the vulnerability actions post to /vulns/*, which keep their own
  role, tenancy and CSRF checks."""
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse
from ..db import q
from ..main import user, render, require
from .. import nav as _nav
from ..compliance import cstatus, devicecomp as DC

router = APIRouter()
EXPORT_ROLES = ("ISSO", "Auditor")

def staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "The Compliance area is for staff.")

def _biz(u):
    return _nav.is_business_only(u)

def vuln_staff(u):
    """Vulnerabilities: IT staff, plus business-only users whose roles the old Patch status page allowed (Finance)."""
    if _biz(u):
        try: require(u, *POSTURE_ROLES)
        except HTTPException: raise HTTPException(403, "The Vulnerabilities page is for staff.")
        return
    staff(u)

def comp_staff(u):
    """Compliance tabs: IT staff; a business-only user only when a merged page in that tab already let their role in."""
    if _biz(u):
        if not any(_biz_can(u, h) for h in BIZ_OLD): raise HTTPException(403, "The Compliance area is for staff.")
        return
    staff(u)

def _biz_can(u, href):
    """A business-only user may open an old merged page: the business gate lets it through and its registry roles include them."""
    return _nav.business_may_open(u, href) and _nav.can_see(u, R_.PAGE_BY_HREF[href].roles)

POSTURE_ROLES = ("Network", "ISSO", "Server", "Admin", "Finance", "Auditor")
BIZ_OLD = ("/compliance", "/frameworks", "/library", "/findings", "/scans", "/scans/imports", "/checklists/attestations", "/compliance/poam",
           "/compliance/capa", "/compliance/dr")   # merged pages whose registry row had no role list (every staff user, business roles included)
from .. import nav_registry as R_

def can_export(u) -> bool:
    """Export auditor package: ISSO and Auditor only (global administrators pass every role check in this app)."""
    try: require(u, *EXPORT_ROLES); return True
    except HTTPException: return False

def _purpose(href):
    from .. import nav_registry as _R
    return getattr(_R.PAGE_BY_HREF.get(href), "help", "") or ""

def _int(v):
    try: return int(v or 0)
    except (TypeError, ValueError): return 0

def _orgs(assets):
    ids = sorted({a["org_id"] for a in assets if a.get("org_id") is not None})
    if not ids: return []
    want = set(ids)
    return [r for r in q("SELECT id, name FROM orgs ORDER BY name COLLATE NOCASE") if r["id"] in want]

def _links(u, hrefs):
    """(href, label) pairs the user may open, alphabetical by label."""
    return sorted([(h, l) for h, l in hrefs if _nav.can_open(u, h)], key=lambda x: x[1].lower())

# ---------------- Findings ----------------
@router.get("/compliance/findings", response_class=HTMLResponse)
def findings_tab(request: Request, u=Depends(user)):
    staff(u)
    p = request.query_params; sev = p.get("sev", ""); owner = p.get("owner", ""); kind = p.get("kind", ""); qt = (p.get("q") or "").strip()
    sql, args = "SELECT f.*, a.name aname, a.owner_group FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.status='Open'", []
    if sev: sql += " AND f.severity=?"; args.append(sev)
    if kind: sql += " AND COALESCE(f.kind,'vuln')=?"; args.append(kind)
    if qt: sql += " AND (f.title LIKE ? OR f.ref LIKE ? OR f.cve LIKE ? OR a.name LIKE ?)"; args += [f"%{qt}%"] * 4
    rows = q(sql + " ORDER BY f.id LIMIT 5000", tuple(args))
    if owner:
        rows = [r for r in rows if (cstatus.owner_of(r) or "none") == owner]
    groups = cstatus.grouped(rows)
    from ..main_p3 import _can_assign
    sevs = sorted({r["severity"] for r in q("SELECT DISTINCT f.severity FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.status='Open'") if r["severity"]},
                  key=lambda s: (cstatus.SEV_RANK.get(s.lower(), 3), s))
    more = _links(u, [("/findings", "All findings (one row per device)"), ("/isso", "Fix queue"), ("/vuln-due", "Due dates"), ("/checklists/manual", "Manual checks"),
                      ("/linux-remediation", "Linux fixes"), ("/settings/profiles/drift", "Profile drift")])
    return render(request, "comp_findings.html", u, purpose=_purpose("/compliance/findings"), fgroups=groups, total=len(rows), sev=sev, owner=owner, kind=kind, qt=qt,
                  sevs=sevs, owner_teams=cstatus.OWNER_TEAMS, can_assign=_can_assign(u), more=more)

# ---------------- Devices ----------------
@router.get("/compliance/devices", response_class=HTMLResponse)
def devices_tab(request: Request, u=Depends(user)):
    staff(u)
    p = request.query_params; org = _int(p.get("org")); grp = p.get("type", ""); qt = (p.get("q") or "").strip()
    allv = DC.visible_assets(); assets = DC.visible_assets(org, grp, qt)
    rowmap = DC.rows_for_assets([a["id"] for a in assets])
    devs = DC.device_rollup(assets, rowmap)
    more = _links(u, [("/compliance", "Device checks"), ("/network-evidence", "Network device evidence"), ("/linux-evidence", "Linux server evidence"),
                      ("/windows-evidence", "Windows computer evidence"), ("/evidence/stale", "Out-of-date evidence")])
    return render(request, "comp_devices.html", u, purpose=_purpose("/compliance/devices"), devs=devs, labels=DC.LABELS, org=org, grp=grp, qt=qt,
                  orgs=_orgs(allv), dgroups=sorted({a["group"] for a in allv}, key=str.lower), more=more)

# ---------------- Controls ----------------
@router.get("/compliance/controls", response_class=HTMLResponse)
def controls_tab(request: Request, u=Depends(user)):
    staff(u)
    p = request.query_params; org = _int(p.get("org")); dev = _int(p.get("device")); std = p.get("standard", ""); st = p.get("status", "")
    by = "device" if p.get("by") == "device" else "control"
    allv = DC.visible_assets(); assets = [a for a in DC.visible_assets(org) if not dev or a["id"] == dev]
    rowmap = DC.rows_for_assets([a["id"] for a in assets])
    standards = sorted({r["standard"] for rows in rowmap.values() for r in rows if r["standard"]}, key=str.lower)
    ctrls = DC.controls(assets, rowmap, std, st)
    bydev = []
    if by == "device":
        for d in DC.device_rollup(assets, {a: [r for r in rows if (not std or r["standard"] == std)] for a, rows in rowmap.items()}):
            rows = [r for r in rowmap.get(d["id"], []) if (not std or r["standard"] == std) and (not st or r["status"] == st)]
            if rows or not st: bydev.append(dict(d, rows=rows))
    summ = {lab: sum(1 for c in ctrls if c["status"] == lab) for lab in DC.LABELS}
    more = _links(u, [("/compliance/coverage", "Coverage"), ("/frameworks", "Frameworks"), ("/compliance/csf", "NIST CSF"), ("/compliance/cis-controls", "CIS Controls"), ("/compliance/crypto-inventory", "Crypto inventory"), ("/compliance/agency-checklists", "Agency checklists"), ("/compliance/audit-bundle", "Assessor audit bundle")])
    return render(request, "comp_controls.html", u, purpose=_purpose("/compliance/controls"), ctrls=ctrls, bydev=bydev, by=by, org=org, dev=dev, std=std, st=st,
                  orgs=_orgs(allv), devices=allv, standards=standards, labels=DC.LABELS, summ=summ, can_export=can_export(u), undated_note=cstatus.UNDATED_NOTE, more=more)

# ---------------- Exceptions & POA&M ----------------
@router.get("/compliance/exceptions", response_class=HTMLResponse)
def exceptions_tab(request: Request, u=Depends(user)):
    staff(u)
    kind = request.query_params.get("kind", "")
    rows = DC.exceptions(u)
    kinds = sorted({r["kind"] for r in rows}, key=str.lower)
    if kind: rows = [r for r in rows if r["kind"] == kind]
    counts = {k: sum(1 for r in rows if r["state"] == k) for k in ("Active", "Needs review", "Expired", "Overdue", "Pending")}
    more = _links(u, [("/compliance/poam", "Action items"), ("/poam", "Old action tracker"), ("/compliance/capa", "Corrective actions"),
                      ("/settings/profiles/deviations", "Profile deviations"), ("/checklists/attestations", "Check sign-offs"), ("/grc", "Security plans")])
    return render(request, "comp_exceptions.html", u, purpose=_purpose("/compliance/exceptions"), rows=rows, kinds=kinds, kind=kind, counts=counts,
                  undated_note=cstatus.UNDATED_NOTE, more=more)

# ---------------- Scans & imports ----------------
@router.get("/compliance/scans", response_class=HTMLResponse)
def scans_tab(request: Request, u=Depends(user)):
    staff(u)
    try: jobs = q("SELECT id, name, status, created, finished, who FROM scan_jobs ORDER BY id DESC LIMIT 10")
    except Exception: jobs = []
    tools = _links(u, [("/scans", "Scans"), ("/scans/imports", "Import scan results"), ("/vulnscan", "Server scans"), ("/linux-scans", "Linux scan profiles"),
                       ("/library", "Control libraries"), ("/settings/profiles", "Check profiles"), ("/compliance/csf/import", "Import CSF crosswalk"), ("/compliance/agency-checklists", "Agency checklists")])
    return render(request, "comp_scans.html", u, purpose=_purpose("/compliance/scans"), jobs=jobs, tools=tools)

# ---------------- Vulnerabilities (merged: By vulnerability / By device) ----------------
_VSQL = """SELECT c.cve_id, c.summary, c.cvss, c.severity, c.kev, c.source, a.name aname, a.id aid, ac.status ast, ac.patch_date, ac.confidence, ac.bod_due, ac.bod_rule
           FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id JOIN assets a ON a.id=ac.asset_id"""

def _vrows(status):
    sql = _VSQL + (" WHERE ac.status=?" if status else "") + " ORDER BY ac.status='Open' DESC, c.kev DESC, COALESCE(c.cvss,0) DESC, a.name LIMIT 5000"
    return q(sql, (status,) if status else ())

@router.get("/vulnerabilities", response_class=HTMLResponse)
def vulns_by_vuln(request: Request, msg: str = "", status: str = "Open", u=Depends(user)):
    vuln_staff(u)
    rows = _vrows(status); g = {}
    for r in rows:
        x = g.setdefault(r["cve_id"], dict(cve_id=r["cve_id"], summary=r["summary"] or "", cvss=r["cvss"], severity=r["severity"], kev=r["kev"], due=r["bod_due"] or "",
                                           devices=[], open=0))
        x["devices"].append(dict(id=r["aid"], name=r["aname"], status=r["ast"]))
        if r["ast"] == "Open": x["open"] += 1
        if r["bod_due"] and (not x["due"] or r["bod_due"] < x["due"]): x["due"] = r["bod_due"]
    vul = sorted(g.values(), key=lambda v: (-(v["kev"] or 0), -(v["cvss"] or 0), -len(v["devices"]), v["cve_id"]))
    kev_total = q("SELECT COUNT(*) n FROM cves WHERE kev=1", one=True)["n"]
    return render(request, "vulnerabilities.html", u, view="vuln", purpose=_purpose("/vulnerabilities"), vul=vul, rows=[], msg=msg, status=status, kev_total=kev_total, devs=[],
                  can_posture=_nav.can_open(u, "/posture/cve"), orgs=[])

@router.get("/vulnerabilities/by-device", response_class=HTMLResponse)
def vulns_by_device(request: Request, msg: str = "", status: str = "Open", u=Depends(user)):
    vuln_staff(u)
    rows = _vrows(status); d = {}
    for r in rows:
        x = d.setdefault(r["aid"], dict(id=r["aid"], name=r["aname"], n=0, kev=0, top=0.0))
        x["n"] += 1; x["kev"] += 1 if r["kev"] else 0; x["top"] = max(x["top"], float(r["cvss"] or 0))
    devs = sorted(d.values(), key=lambda x: (-x["kev"], -x["top"], -x["n"], (x["name"] or "").lower()))
    can_posture = _nav.can_open(u, "/posture/cve")
    orgs = []
    if can_posture:
        try:
            from .cveposture import _orgs_for
            orgs = sorted(_orgs_for(u), key=lambda o: (o.get("name") or "").lower())
        except Exception: orgs = []
    return render(request, "vulnerabilities.html", u, view="device", purpose=_purpose("/vulnerabilities/by-device"), vul=[], rows=rows, devs=devs, msg=msg, status=status,
                  kev_total=0, can_posture=can_posture, orgs=orgs)

# ---------------- Auditor Compliance Export (ZIP & PDF) ----------------
def _export_scope(u, org_id, asset_id):
    from . import evidencepkg, tenancy as ten
    from ..main import require
    require(u, *evidencepkg.ROLES)
    allowed = None
    if not u.get("is_platform_admin"):
        sc = ten.scope_for_user(u["username"])
        allowed = set((sc.get("allowed") or set()) if isinstance(sc, dict) else set())
        if org_id is not None:
            ten.require_org_access(u, int(org_id), write=False)
    from ..compliance import auditor_export as AE
    return AE.collect(org_id=org_id, asset_id=asset_id, allowed_orgs=allowed, include_pii=True, requester=u.get("username") or "")

@router.get("/compliance/export/zip")
def compliance_export_zip(org_id: str = "", asset_id: str = "", u=Depends(user)):
    """Download deterministic compliance auditor ZIP (executive PDF, CSV/JSON tables, redacted proofs, SHA-256 manifest)."""
    import hashlib
    from fastapi.responses import Response
    from ..main import audit
    from ..compliance import auditor_export as AE
    oid = int(org_id) if str(org_id or "").strip().isdigit() else None
    aid = int(asset_id) if str(asset_id or "").strip().isdigit() else None
    bundle = _export_scope(u, oid, aid)
    data, man = AE.build_zip(bundle)
    sha = hashlib.sha256(data).hexdigest()
    fname = AE.filename("zip", bundle)
    audit(u, f"compliance auditor zip exported (org={oid or 'all'} device={aid or 'all'} files={len(man['files'])} sha256={sha[:16]})")
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"', "X-Export-SHA256": sha})

@router.get("/compliance/export/pdf")
def compliance_export_pdf(org_id: str = "", asset_id: str = "", u=Depends(user)):
    """Download offline compliance auditor Executive Summary PDF."""
    import hashlib
    from fastapi.responses import Response
    from ..main import audit
    from ..compliance import auditor_export as AE
    oid = int(org_id) if str(org_id or "").strip().isdigit() else None
    aid = int(asset_id) if str(asset_id or "").strip().isdigit() else None
    bundle = _export_scope(u, oid, aid)
    data = AE.build_pdf(bundle)
    sha = hashlib.sha256(data).hexdigest()
    fname = AE.filename("pdf", bundle)
    audit(u, f"compliance auditor pdf exported (org={oid or 'all'} device={aid or 'all'} sha256={sha[:16]})")
    return Response(data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"', "X-Export-SHA256": sha})
