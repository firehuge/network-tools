"""SBOM + vendor risk. Upload CycloneDX or SPDX JSON per product (optionally tied to a vendor); components are parsed from purls and
matched against the vulnerability feed (offline OSV feed imported on /vulnscan, or OSV online when vulnscan source=online).
Vendor risk: criticality, data access, SOC 2 / ISO cert expiry and assessment due date -> 0-100 score; SBOM vulns add to it.
A daily check alerts once per overdue assessment / expired cert / new critical SBOM vuln."""
import json, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File, HTTPException
from fastapi.responses import JSONResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
from .. import alerts
from .. import security as sec
router = APIRouter()
EDIT = ("Server", "ISSO", "Finance"); VIEW = EDIT + ("Auditor", "PM")
SCHEMA = """
CREATE TABLE IF NOT EXISTS sbom_docs(id INTEGER PRIMARY KEY, product TEXT, version TEXT, vendor_id INTEGER, fmt TEXT, uploaded TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS sbom_comps(doc_id INTEGER, name TEXT, version TEXT, purl TEXT, ecosystem TEXT, license TEXT, vulns TEXT DEFAULT '[]');
CREATE TABLE IF NOT EXISTS vrisk(vendor_id INTEGER PRIMARY KEY, criticality INTEGER DEFAULT 2, data_access TEXT DEFAULT 'none', cert TEXT, cert_expiry TEXT,
  last_assessed TEXT, next_due TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS vrisk_alerted(k TEXT PRIMARY KEY, ts TEXT);
"""
# Ownership (docs/TENANCY.md): sbom_docs.org_id owns the doc and its sbom_comps. vrisk_org = a tenant's own
# assessment of a vendor record the tenant owns (vendors.org_id, PR #6). vs_vuln (public advisories) is the shared catalog;
# unowned legacy vendor rows are global-admin-only.
# NULL-owned sbom_docs and legacy vrisk rows are global-admin only.
ORG_SCHEMA = """
CREATE TABLE IF NOT EXISTS vrisk_org(org_id INTEGER, vendor_id INTEGER, criticality INTEGER DEFAULT 2, data_access TEXT DEFAULT 'none', cert TEXT,
  cert_expiry TEXT, last_assessed TEXT, next_due TEXT, notes TEXT, PRIMARY KEY(org_id, vendor_id));
"""
ECO = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "nuget": "NuGet", "gem": "RubyGems", "deb": "Debian", "apk": "Alpine", "composer": "Packagist"}
DATA = {"none": 0, "internal": 10, "pii": 20, "cui": 25, "admin": 30}
def _ten():
    from . import tenancy as ten
    return ten
def _R(sql, args=()): return _ten().q_raw(sql, args)
def _W(sql, args=()):
    from .. import db as _db
    with _db.conn() as c: return c.execute(sql, args).lastrowid
def _ph(o): return ",".join("?" * len(o))
def migrate():
    """Additive + idempotent: nullable sbom_docs.org_id, vrisk_org table. No backfill."""
    from .. import db as _db
    with _db.conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(sbom_docs)")}
        if cols and "org_id" not in cols: c.execute("ALTER TABLE sbom_docs ADD COLUMN org_id INTEGER")
        c.executescript(ORG_SCHEMA)
def today(): return dt.date.today().isoformat()
LEGACY = "legacy"
def _docs_where(view):
    if view is None: return "", ()
    if view == LEGACY: return " WHERE d.org_id IS NULL", ()
    o = sorted(view)
    return (f" WHERE d.org_id IN ({_ph(o)})", tuple(o)) if o else (" WHERE 0", ())

def purl_parse(p):
    if not p or not p.startswith("pkg:"): return "", ""
    t, rest = p[4:].split("/", 1) if "/" in p[4:] else (p[4:], "")
    name = rest.split("@")[0].split("?")[0]
    if t == "maven": name = name.replace("/", ":")
    elif t not in ("npm", "golang"): name = name.split("/")[-1]
    from urllib.parse import unquote
    return ECO.get(t, t), unquote(name)
def parse(d):
    """-> (fmt, product, version, [(name, version, purl, license)])"""
    if d.get("bomFormat") == "CycloneDX":
        md = d.get("metadata", {}).get("component", {}) or {}; out = []
        def walk(cs):
            for c in cs or []:
                lic = ",".join((l.get("license", {}) or {}).get("id") or (l.get("license", {}) or {}).get("name") or l.get("expression", "") for l in c.get("licenses", []))
                out.append((c.get("name", ""), c.get("version", ""), c.get("purl", ""), lic)); walk(c.get("components"))
        walk(d.get("components")); return "CycloneDX", md.get("name", ""), md.get("version", ""), out
    if d.get("spdxVersion"):
        out = []
        for p in d.get("packages", []):
            purl = next((r.get("referenceLocator") for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), "")
            out.append((p.get("name", ""), p.get("versionInfo", ""), purl, p.get("licenseConcluded") or p.get("licenseDeclared") or ""))
        return "SPDX", d.get("name", ""), "", out
    raise ValueError("not CycloneDX or SPDX JSON")
def rematch(doc_id=None, view=None):
    """Vuln-match components. view limits to docs in that view (tenant-triggered = own docs only)."""
    from . import vulnscan
    w, a = _docs_where(view)
    sql = "SELECT c.rowid, c.* FROM sbom_comps c JOIN sbom_docs d ON d.id=c.doc_id" + (w or " WHERE 1")
    if doc_id: sql += " AND c.doc_id=?"; a = a + (doc_id,)
    rows = _R(sql, a)
    tup = {(r["ecosystem"], purl_parse(r["purl"])[1] or r["name"], r["version"]) for r in rows if r["ecosystem"] and r["version"]}
    try: res, _ = (vulnscan.match_online if vulnscan.cfg("source", "offline") == "online" else vulnscan.match_offline)(tup)
    except Exception: res, _ = vulnscan.match_offline(tup)
    for r in rows:
        ids = res.get((r["ecosystem"], purl_parse(r["purl"])[1] or r["name"], r["version"]), [])
        _W("UPDATE sbom_comps SET vulns=? WHERE rowid=?", (json.dumps(ids), r["rowid"]))
def vinfo(vid):
    v = _R("SELECT * FROM vs_vuln WHERE id=?", (vid,)); v = v[0] if v else None
    return {"id": vid, "cvss": (v["cvss"] if v else None) or 0, "cves": json.loads(v["cves"]) if v else [], "summary": v["summary"] if v else ""}
def docs(view=None):
    w, a = _docs_where(view); out = []
    for d in _R("SELECT d.*, v.name vendor FROM sbom_docs d LEFT JOIN vendors v ON v.id=d.vendor_id" + w + " ORDER BY d.id DESC", a):
        cs = _R("SELECT * FROM sbom_comps WHERE doc_id=?", (d["id"],)); vl = []
        for c in cs:
            for vid in json.loads(c["vulns"] or "[]"): vl.append({**vinfo(vid), "comp": c["name"], "ver": c["version"]})
        out.append({**dict(d), "n": len(cs), "vulns": sorted(vl, key=lambda x: -x["cvss"]), "crit": sum(1 for x in vl if x["cvss"] >= 9), "comps": cs})
    return out
def _score(v, sb):
    crit = v["criticality"] or 2; flags = []; score = crit * 10 + DATA.get(v["data_access"] or "none", 0)
    if v["cert_expiry"] and v["cert_expiry"] < today(): score += 15; flags.append(f"{v['cert'] or 'cert'} expired {v['cert_expiry']}")
    if not v["cert"]: score += 5; flags.append("no attestation on file")
    if v["next_due"] and v["next_due"] < today(): score += 15; flags.append(f"assessment overdue since {v['next_due']}")
    if not v["last_assessed"]: flags.append("never assessed")
    n, c = sb.get((v.get("org_id"), v["id"]), [0, 0])
    if n: score += min(20, n * 2 + c * 5); flags.append(f"{n} SBOM vulns ({c} critical)")
    score = min(100, score)
    return {**dict(v), "score": score, "tier": "High" if score >= 60 else "Medium" if score >= 35 else "Low", "flags": flags}
def vendor_risk(view=None):
    """Global admin (None): every catalog vendor with its legacy assessment + every tenant assessment.
    Tenant: only its own assessments and vendors referenced by its own SBOMs (no catalog enumeration)."""
    sb = {}
    for d in docs(view):
        if d["vendor_id"]: s = sb.setdefault((d["org_id"], d["vendor_id"]), [0, 0]); s[0] += len(d["vulns"]); s[1] += d["crit"]
    out = []
    if view is None or view == LEGACY:
        for v in _R("SELECT v.id, v.name, r.criticality, r.data_access, r.cert, r.cert_expiry, r.last_assessed, r.next_due, r.notes FROM vendors v LEFT JOIN vrisk r ON r.vendor_id=v.id ORDER BY v.name"):
            out.append(_score({**v, "org_id": None}, sb))
    if view != LEGACY:
        o = None if view is None else sorted(view)
        if o == []: return []
        w = "" if o is None else f" WHERE r.org_id IN ({_ph(o)})"
        seen = set()
        for v in _R("SELECT v.id, v.name, r.* FROM vrisk_org r JOIN vendors v ON v.id=r.vendor_id" + w, tuple(o or ())):
            v = dict(v); v["id"] = v["vendor_id"]; seen.add((v["org_id"], v["id"])); out.append(_score(v, sb))
        if o is not None:
            for (org, vid) in sb:
                if (org, vid) not in seen:
                    nm = _R("SELECT name FROM vendors WHERE id=?", (vid,))
                    out.append(_score({"id": vid, "name": nm[0]["name"] if nm else f"#{vid}", "org_id": org, "criticality": None, "data_access": None, "cert": None,
                                       "cert_expiry": None, "last_assessed": None, "next_due": None, "notes": None}, sb))
    return sorted(out, key=lambda x: -x["score"])
def _check_view(view, prefix, label, oid, fire_fn):
    n = 0
    def fire(k, sev, m):
        nonlocal n
        k = prefix + k
        if not _R("SELECT 1 FROM vrisk_alerted WHERE k=?", (k,)): _W("INSERT INTO vrisk_alerted VALUES(?,?)", (k, now())); fire_fn("VENDOR_RISK", sev, label + m, org_id=oid); n += 1
    for v in vendor_risk(view):
        if v["next_due"] and v["next_due"] < today(): fire(f"due|{v['id']}|{v['next_due']}", "warning", f"Vendor assessment overdue: {v['name']} (due {v['next_due']})")
        if v["cert_expiry"] and v["cert_expiry"] < today(): fire(f"cert|{v['id']}|{v['cert_expiry']}", "warning", f"Vendor {v['cert'] or 'attestation'} expired: {v['name']} ({v['cert_expiry']})")
    for d in docs(view):
        for x in d["vulns"]:
            if x["cvss"] >= 9: fire(f"sbom|{d['id']}|{x['id']}|{x['comp']}", "critical", f"Critical vuln {x['id']} in {d['product']} SBOM component {x['comp']} {x['ver']}")
    return n
def check(orgs=None, legacy=True, fire=None):
    """Per-org evaluation in explicit tenant context (exact org); legacy pass keeps original keys."""
    ten = _ten(); fire = fire or alerts.fire; n = 0
    names = {o["id"]: o["name"] for o in _R("SELECT id, name FROM orgs")}
    for oid in (sorted(names) if orgs is None else sorted(set(orgs))):
        if oid in names:
            with ten.as_org_scope(oid): n += _check_view({oid}, f"o{oid}|", f"[{names[oid]}] ", oid, fire)
    if legacy: n += _check_view(LEGACY, "", "", None, fire)
    if orgs is None and legacy: setset("vrisk_last_check", today())
    return n
def tick():
    if setting("vrisk_last_check", "") != today(): rematch(); check()
def start(): pass

def _can_edit(u):
    return u.get("is_platform_admin") or (any(g in (u["group_list"] or []) for g in EDIT) and bool(_ten().writable_orgs(u)))

@router.get("/sbom")
def page(request: Request, u=Depends(user), msg: str = "", org: int = 0):
    require(u, *VIEW); ten = _ten(); v = ten.view_orgs(u, org)
    return render(request, "sbom.html", u, msg=msg, docs=docs(v), risk=vendor_risk(v), vendors=_vend(u), data=list(DATA),
                  orgs=_orgs(u), worgs=ten.writable_orgs(u), filter_org=org, can_edit=_can_edit(u))
def _vend(u):
    if u.get("is_platform_admin"): return _R("SELECT id,name,org_id FROM vendors ORDER BY name")
    al = sorted(_ten().view_orgs(u)) or [-1]
    return _R(f"SELECT id,name,org_id FROM vendors WHERE org_id IN ({','.join('?' * len(al))}) ORDER BY name", tuple(al))
def _orgs(u):
    ten = _ten(); allo = _R("SELECT id, name FROM orgs ORDER BY name")
    if u.get("is_platform_admin"): return allo
    sc = ten.scope_for_user(u["username"]); al = set(sc.get("allowed") or ()) if isinstance(sc, dict) else set()
    return [o for o in allo if o["id"] in al]
def _vendor_ok(vid, u=None, oid=None):
    """Vendor reference check. Global admin: any existing vendor. Tenant: the vendor record must be owned by the
    same org as the SBOM doc / assessment (no references to unowned legacy or other tenants' vendors)."""
    if vid in (None, ""): return None
    r = _R("SELECT id, org_id FROM vendors WHERE id=?", (int(vid),))
    if not r or (u is not None and not u.get("is_platform_admin") and (r[0]["org_id"] is None or r[0]["org_id"] != oid)):
        raise HTTPException(404, "Vendor not found")
    return int(vid)
@router.post("/sbom/upload")
async def upload(u=Depends(user), file: UploadFile = File(...), product: str = Form(""), vendor_id: str = Form(""), org_id: str = Form("")):
    require(u, *EDIT); oid = _ten().target_org(u, org_id); vid = _vendor_ok(vendor_id, u, oid)
    try: fmt, pn, pv, comps = parse(json.loads(await sec.read_upload_limited(file, allow_ext={".json", ".xml", ".spdx", ".cdx"})))
    except Exception as e: return go("/sbom", f"Bad SBOM: {e}")
    did = _W("INSERT INTO sbom_docs(product,version,vendor_id,fmt,uploaded,who,org_id) VALUES(?,?,?,?,?,?,?)", (product or pn or file.filename, pv, vid, fmt, now(), u["username"], oid))
    for n, v, p, l in comps: _W("INSERT INTO sbom_comps(doc_id,name,version,purl,ecosystem,license) VALUES(?,?,?,?,?,?)", (did, n, v, p, purl_parse(p)[0], l))
    rematch(did); audit(u, f"SBOM upload {product or pn} ({fmt}, {len(comps)} components) org={oid}")
    d = docs({oid} if oid is not None else None); d = next(x for x in d if x["id"] == did)
    return go("/sbom", f"Imported {fmt} SBOM: {len(comps)} components, {len(d['vulns'])} vulnerabilities")
@router.post("/sbom/{did:int}/delete")
def delete(did: int, u=Depends(user)):
    require(u, *EDIT); r = _R("SELECT org_id FROM sbom_docs WHERE id=?", (did,))
    if not r: raise HTTPException(404, "Not found")
    _ten().owned_write(u, r[0]["org_id"])
    _W("DELETE FROM sbom_comps WHERE doc_id=?", (did,)); _W("DELETE FROM sbom_docs WHERE id=?", (did,)); audit(u, f"SBOM delete {did}"); return go("/sbom", "Deleted")
@router.post("/sbom/rematch")
def rm(u=Depends(user)):
    require(u, *EDIT)
    if u.get("is_platform_admin"): rematch()
    else:
        w = {o["id"] for o in _ten().writable_orgs(u)}
        if not w: raise HTTPException(403, "Read-only tenant role")
        rematch(view=w)
    return go("/sbom", "Re-matched SBOMs")
@router.post("/sbom/vendor/{vid:int}")
def vsave(vid: int, u=Depends(user), criticality: int = Form(2), data_access: str = Form("none"), cert: str = Form(""), cert_expiry: str = Form(""),
          last_assessed: str = Form(""), next_due: str = Form(""), notes: str = Form(""), org_id: str = Form("")):
    require(u, *EDIT); oid = _ten().target_org(u, org_id); _vendor_ok(vid, u, oid)
    if not next_due and last_assessed:
        try: next_due = (dt.date.fromisoformat(last_assessed) + dt.timedelta(days=365 if criticality <= 2 else 180)).isoformat()
        except ValueError: return go("/sbom", "Bad date")
    vals = (max(1, min(4, criticality)), data_access if data_access in DATA else "none", cert, cert_expiry, last_assessed, next_due, notes)
    if oid is None: _W("INSERT OR REPLACE INTO vrisk VALUES(?,?,?,?,?,?,?,?)", (vid,) + vals)
    else: _W("INSERT OR REPLACE INTO vrisk_org VALUES(?,?,?,?,?,?,?,?,?)", (oid, vid) + vals)
    audit(u, f"vendor risk update {vid} org={oid}"); return go("/sbom", "Saved vendor risk")
@router.post("/sbom/check")
def ck(u=Depends(user)):
    require(u, *EDIT)
    if u.get("is_platform_admin"): n = check()
    else:
        w = [o["id"] for o in _ten().writable_orgs(u)]
        if not w: raise HTTPException(403, "Read-only tenant role")
        n = check(orgs=w, legacy=False)
    return go("/sbom", f"Check done, {n} new alerts")
@router.get("/api/sbom/summary")
def api(u=Depends(user), org: int = 0):
    require(u, *VIEW); v = _ten().view_orgs(u, org)
    return JSONResponse({"sboms": [{k: d[k] for k in ("id", "product", "version", "vendor", "fmt", "n", "crit", "org_id")} | {"vulns": d["vulns"]} for d in docs(v)], "vendors": vendor_risk(v)})
JINJA = {}
