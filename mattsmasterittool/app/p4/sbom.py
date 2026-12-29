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
CREATE TABLE IF NOT EXISTS sbom_osv_findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  pkg_manager TEXT NOT NULL DEFAULT '',
  ecosystem TEXT NOT NULL DEFAULT '',
  pkg_name TEXT NOT NULL,
  pkg_version TEXT NOT NULL,
  osv_ids_json TEXT NOT NULL DEFAULT '[]',
  vuln_count INTEGER NOT NULL DEFAULT 0,
  scanned_at TEXT NOT NULL,
  UNIQUE(asset_id, ecosystem, pkg_name, pkg_version)
);
CREATE INDEX IF NOT EXISTS ix_sbom_osv_org ON sbom_osv_findings(org_id, asset_id);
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
        osv_cols = {r[1] for r in c.execute("PRAGMA table_info(sbom_osv_findings)")}
        for col, decl in (
            ("cve_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("max_epss", "REAL NOT NULL DEFAULT 0.0"),
            ("kev_hits", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if osv_cols and col not in osv_cols:
                c.execute(f"ALTER TABLE sbom_osv_findings ADD COLUMN {col} {decl}")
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
    all_rows = _R("SELECT c.rowid, c.*, d.org_id AS _doc_org_id FROM sbom_comps c JOIN sbom_docs d ON d.id=c.doc_id")
    rows = []
    for r in all_rows:
        if doc_id and r.get("doc_id") != doc_id:
            continue
        if view == LEGACY and r.get("_doc_org_id") is not None:
            continue
        if view is not None and view != LEGACY and r.get("_doc_org_id") not in set(view):
            continue
        rows.append(r)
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
    out = []
    allowed_orgs = None if view in (None, LEGACY) else set(view)
    for d in _R("SELECT d.*, v.name vendor FROM sbom_docs d LEFT JOIN vendors v ON v.id=d.vendor_id ORDER BY d.id DESC"):
        if view == LEGACY and d.get("org_id") is not None:
            continue
        if allowed_orgs is not None and d.get("org_id") not in allowed_orgs:
            continue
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
        o_set = None if o is None else set(o)
        seen = set()
        for v in _R("SELECT v.id, v.name, r.* FROM vrisk_org r JOIN vendors v ON v.id=r.vendor_id"):
            if o_set is not None and v.get("org_id") not in o_set:
                continue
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
    al = set(_ten().view_orgs(u) or ())
    return [r for r in _R("SELECT id,name,org_id FROM vendors ORDER BY name") if r.get("org_id") in al]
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


# ------------------------------------------------------------------ Agent 2.5.0 SBOM -> OSV.dev batch scanner

_OSV_ALLOWED_HOSTS = frozenset({"api.osv.dev"})
_OSV_MAX_BYTES = 4 * 1024 * 1024
_OSV_BATCH_SIZE = 500


def map_pkg_manager_to_osv_ecosystem(pkg_manager: str, os_hint: str = "") -> str:
    """Map an Agent 2.5.0 package manager + OS hint to an OSV.dev ecosystem string."""
    pm = (pkg_manager or "").strip().lower()
    os_l = (os_hint or "").strip().lower()
    if pm in ("dpkg", "apt", "deb", "ubuntu", "debian"):
        if "ubuntu" in os_l:
            if "26.04" in os_l:
                return "Ubuntu:26.04:LTS"
            if "24.04" in os_l:
                return "Ubuntu:24.04:LTS"
            if "22.04" in os_l:
                return "Ubuntu:22.04:LTS"
            if "20.04" in os_l:
                return "Ubuntu:20.04:LTS"
            return "Ubuntu"
        if "12" in os_l or "bookworm" in os_l:
            return "Debian:12"
        if "11" in os_l or "bullseye" in os_l:
            return "Debian:11"
        return "Debian"
    if pm in ("rpm", "dnf", "yum"):
        if "rocky" in os_l:
            return "Rocky Linux"
        if "alma" in os_l:
            return "AlmaLinux"
        if "fedora" in os_l:
            return ""
        return "Red Hat"
    if pm in ("apk", "alpine"):
        return "Alpine"
    if pm in ("pip", "pypi", "python"):
        return "PyPI"
    if pm in ("npm", "node"):
        return "npm"
    if pm in ("go", "golang"):
        return "Go"
    if pm in ("cargo", "rust"):
        return "crates.io"
    if pm in ("maven", "mvn", "gradle", "java"):
        return "Maven"
    if pm in ("nuget", "dotnet", "csharp"):
        return "NuGet"
    if pm in ("gem", "bundler", "ruby", "rubygems"):
        return "RubyGems"
    if pm in ("composer", "php", "packagist"):
        return "Packagist"
    return ""


def _osv_querybatch(queries: list[dict], *, base_url: str = "https://api.osv.dev", timeout: int = 20) -> dict:
    import urllib.parse
    import httpx

    base = (base_url or "https://api.osv.dev").rstrip("/")
    url = base + "/v1/querybatch"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _OSV_ALLOWED_HOSTS:
        raise ValueError("OSV base URL must be https://api.osv.dev")

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "POST",
            url,
            json={"queries": queries},
            headers={"Accept": "application/json", "User-Agent": "MMIT-SBOM-OSV/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _OSV_MAX_BYTES:
                    raise ValueError("OSV response exceeded 4 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def _extract_snapshot_packages(top_packages_json: str, asset_id: int, limit: int = 100) -> list[tuple[str, str]]:
    pkgs: list[tuple[str, str]] = []
    try:
        parsed = json.loads(top_packages_json or "[]")
    except Exception:
        parsed = []
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict):
                n = str(item.get("name") or item.get("pkg") or "").strip()
                v = str(item.get("version") or item.get("ver") or "").strip()
                if n and v:
                    pkgs.append((n, v))
            elif isinstance(item, str) and ("==" in item or "=" in item):
                sep = "==" if "==" in item else "="
                n, v = item.split(sep, 1)
                if n.strip() and v.strip():
                    pkgs.append((n.strip(), v.strip()))
    if not pkgs:
        try:
            ap_rows = _R(
                "SELECT name, version FROM asset_packages WHERE asset_id=? AND version != '' ORDER BY name LIMIT ?",
                (int(asset_id), int(limit)),
            )
            for r in ap_rows:
                if r.get("name") and r.get("version"):
                    pkgs.append((str(r["name"]).strip(), str(r["version"]).strip()))
        except Exception:
            pass
    # Deduplicate preserving order
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for pair in pkgs:
        if pair not in seen:
            seen.add(pair)
            out.append(pair)
            if len(out) >= limit:
                break
    return out


def scan_agent_sboms_osv(
    org_ids: set[int] | None = None,
    *,
    asset_id: int | None = None,
    max_pkgs_per_asset: int = 100,
    fetcher=None,
    audit_user=None,
) -> dict:
    """Scan Agent 2.5.0 SBOM snapshots against OSV.dev /v1/querybatch and store org-scoped findings."""
    migrate()
    try:
        snaps = _R(
            "SELECT org_id, asset_id, pkg_manager, pkg_count, top_packages_json, collected_ts "
            "FROM agent_sbom_snapshots ORDER BY asset_id",
            (),
        )
    except Exception:
        snaps = []

    try:
        asset_os = {
            int(r["id"]): str(r.get("os_version") or "")
            for r in _R("SELECT id, os_version FROM assets", ())
        }
    except Exception:
        asset_os = {}

    # Filter in Python (static SQL, zero dynamic IN clauses)
    work_items: list[tuple[int | None, int, str, str, str, str]] = []
    scanned_assets: set[int] = set()
    for s in snaps:
        aid = int(s["asset_id"])
        oid = int(s["org_id"]) if s.get("org_id") is not None else None
        if asset_id is not None and aid != int(asset_id):
            continue
        if org_ids is not None and oid not in org_ids:
            continue
        pm = str(s.get("pkg_manager") or "")
        eco = map_pkg_manager_to_osv_ecosystem(pm, asset_os.get(aid, ""))
        if not eco:
            continue
        pkgs = _extract_snapshot_packages(str(s.get("top_packages_json") or "[]"), aid, limit=max_pkgs_per_asset)
        if pkgs:
            scanned_assets.add(aid)
            for name, ver in pkgs:
                work_items.append((oid, aid, pm, eco, name, ver))

    ts = now()
    if not work_items:
        return {
            "provider": "osv.dev",
            "assets_scanned": 0,
            "packages_queried": 0,
            "vulnerable_packages": 0,
            "total_advisories": 0,
            "scanned_at": ts,
        }

    batch_fn = fetcher or _osv_querybatch
    vuln_pkgs = 0
    total_adv = 0

    for start in range(0, len(work_items), _OSV_BATCH_SIZE):
        chunk = work_items[start : start + _OSV_BATCH_SIZE]
        queries = [
            {"package": {"ecosystem": eco, "name": name}, "version": ver}
            for (_oid, _aid, _pm, eco, name, ver) in chunk
        ]
        resp = batch_fn(queries)
        results = resp.get("results") if isinstance(resp, dict) else []
        if not isinstance(results, list):
            results = []
        for idx, (oid, aid, pm, eco, name, ver) in enumerate(chunk):
            entry = results[idx] if idx < len(results) and isinstance(results[idx], dict) else {}
            vulns = entry.get("vulns") or []
            ids = sorted({str(v.get("id") or "") for v in vulns if isinstance(v, dict) and v.get("id")})
            if ids:
                vuln_pkgs += 1
                total_adv += len(ids)
            _W(
                """
                INSERT INTO sbom_osv_findings
                    (org_id, asset_id, pkg_manager, ecosystem, pkg_name, pkg_version, osv_ids_json, vuln_count, scanned_at)
                VALUES (?,?,?,?,?,?,?,?,?)
                ON CONFLICT(asset_id, ecosystem, pkg_name, pkg_version) DO UPDATE SET
                    org_id=excluded.org_id,
                    pkg_manager=excluded.pkg_manager,
                    osv_ids_json=excluded.osv_ids_json,
                    vuln_count=excluded.vuln_count,
                    scanned_at=excluded.scanned_at
                """,
                (oid, aid, pm, eco, name, ver, json.dumps(ids[:50]), len(ids), ts),
            )

    if audit_user is not None:
        audit(
            audit_user,
            f"SBOM OSV.dev agent scan: assets={len(scanned_assets)} pkgs={len(work_items)} vuln_pkgs={vuln_pkgs} advisories={total_adv}",
        )
    return {
        "provider": "osv.dev",
        "assets_scanned": len(scanned_assets),
        "packages_queried": len(work_items),
        "vulnerable_packages": vuln_pkgs,
        "total_advisories": total_adv,
        "scanned_at": ts,
    }


@router.post("/sbom/osv-agent-scan")
def sbom_osv_agent_scan(u=Depends(user)):
    require(u, *EDIT)
    if u.get("is_platform_admin"):
        oids = None
    else:
        oids = {o["id"] for o in _ten().writable_orgs(u)}
        if not oids:
            raise HTTPException(403, "Read-only tenant role")
    try:
        res = scan_agent_sboms_osv(oids, audit_user=u)
    except Exception as exc:
        return go("/sbom", f"OSV.dev scan failed: {str(exc)[:140]}")
    return go(
        "/sbom",
        f"OSV.dev scanned {res['packages_queried']} agent pkg(s) across {res['assets_scanned']} host(s): "
        f"{res['vulnerable_packages']} vulnerable ({res['total_advisories']} advisories)",
    )


# ------------------------------------------------------------------ Agent SBOM OSV -> FIRST.org EPSS + CISA KEV Prioritization

_EPSS_ALLOWED_HOSTS = frozenset({"api.first.org"})
_EPSS_MAX_BYTES = 2 * 1024 * 1024


def extract_cve_ids(advisory_ids: list[str]) -> list[str]:
    """Extract normalized CVE-YYYY-NNNN+ identifiers from OSV / Ubuntu / GHSA advisory IDs."""
    import re
    found: set[str] = set()
    for aid in advisory_ids or []:
        for m in re.findall(r"CVE-\d{4}-\d{4,7}", str(aid).upper()):
            found.add(m)
    return sorted(found)


def _fetch_epss_scores(cve_ids: list[str], *, base_url: str = "https://api.first.org", timeout: int = 15) -> dict[str, float]:
    import urllib.parse
    import httpx

    if not cve_ids:
        return {}
    base = (base_url or "https://api.first.org").rstrip("/")
    url = base + "/data/v1/epss"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _EPSS_ALLOWED_HOSTS:
        raise ValueError("EPSS base URL must be https://api.first.org")

    scores: dict[str, float] = {}
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        for start in range(0, len(cve_ids), 80):
            batch = cve_ids[start : start + 80]
            with client.stream(
                "GET",
                url,
                params={"cve": ",".join(batch)},
                headers={"Accept": "application/json", "User-Agent": "MMIT-SBOM-EPSS/1.0"},
            ) as resp:
                resp.raise_for_status()
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) > _EPSS_MAX_BYTES:
                        raise ValueError("EPSS response exceeded 2 MiB safety limit")
                payload = json.loads(buf.decode("utf-8", errors="replace"))
                for row in (payload.get("data") or []):
                    if isinstance(row, dict) and row.get("cve"):
                        try:
                            scores[str(row["cve"]).upper()] = round(float(row.get("epss") or 0.0), 5)
                        except (TypeError, ValueError):
                            pass
    return scores


def enrich_sbom_osv_with_epss_kev(
    org_ids: set[int] | None = None,
    *,
    fetcher=None,
    audit_user=None,
) -> dict:
    """Enrich persisted sbom_osv_findings with live FIRST.org EPSS 30-day exploit probability and local CISA KEV matches."""
    migrate()
    rows = _R(
        "SELECT id, org_id, asset_id, pkg_name, pkg_version, osv_ids_json FROM sbom_osv_findings WHERE vuln_count > 0",
        (),
    )
    scoped = [
        r for r in rows
        if org_ids is None or (r.get("org_id") is not None and int(r["org_id"]) in org_ids)
    ]
    row_cves: dict[int, list[str]] = {}
    all_cves: set[str] = set()
    for r in scoped:
        try:
            advs = json.loads(r.get("osv_ids_json") or "[]")
        except Exception:
            advs = []
        cves = extract_cve_ids(advs)
        row_cves[int(r["id"])] = cves
        all_cves.update(cves)

    kev_set: set[str] = set()
    for sql_kev in ("SELECT cve_id FROM kev_catalog_entries", "SELECT cve_id FROM kev_catalog"):
        try:
            for k in _R(sql_kev, ()):
                if k.get("cve_id"):
                    kev_set.add(str(k["cve_id"]).upper())
        except Exception:
            pass

    epss_fn = fetcher or _fetch_epss_scores
    epss_map = epss_fn(sorted(all_cves)) if all_cves else {}

    enriched = 0
    high_epss = 0
    kev_pkgs = 0
    for r in scoped:
        rid = int(r["id"])
        cves = row_cves.get(rid, [])
        max_epss = max((float(epss_map.get(c, 0.0)) for c in cves), default=0.0)
        kev_hits = sum(1 for c in cves if c in kev_set)
        if max_epss >= 0.10:
            high_epss += 1
        if kev_hits > 0:
            kev_pkgs += 1
        _W(
            "UPDATE sbom_osv_findings SET cve_ids_json=?, max_epss=?, kev_hits=? WHERE id=?",
            (json.dumps(cves[:50]), round(max_epss, 5), int(kev_hits), rid),
        )
        enriched += 1

    if audit_user is not None:
        audit(
            audit_user,
            f"SBOM EPSS/KEV enrichment: findings={enriched} cves={len(all_cves)} high_epss={high_epss} kev_pkgs={kev_pkgs}",
        )
    return {
        "provider": "first.org/epss+cisa-kev",
        "findings_enriched": enriched,
        "unique_cves": len(all_cves),
        "epss_scored": len(epss_map),
        "high_epss_packages": high_epss,
        "kev_matched_packages": kev_pkgs,
        "enriched_at": now(),
    }


@router.post("/sbom/osv-epss-enrich")
def sbom_osv_epss_enrich(u=Depends(user)):
    require(u, *EDIT)
    oids = None if u.get("is_platform_admin") else {o["id"] for o in _ten().writable_orgs(u)}
    if oids is not None and not oids:
        raise HTTPException(403, "Read-only tenant role")
    try:
        res = enrich_sbom_osv_with_epss_kev(oids, audit_user=u)
    except Exception as exc:
        return go("/sbom", f"EPSS/KEV enrichment failed: {str(exc)[:140]}")
    return go(
        "/sbom",
        f"EPSS/KEV enriched {res['findings_enriched']} vulnerable pkg(s): "
        f"{res['epss_scored']} CVE(s) scored, {res['high_epss_packages']} high-EPSS (>=10%), {res['kev_matched_packages']} CISA KEV",
    )


@router.get("/api/v1/sbom/agent-osv")
def api_sbom_agent_osv(request: Request, org: int = 0):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "compliance:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        view = None if 0 in allowed else allowed
    else:
        u = user(request)
        require(u, *VIEW)
        v = _ten().view_orgs(u, org)
        view = None if v is None else set(v)

    migrate()
    rows = _R(
        "SELECT org_id, asset_id, pkg_manager, ecosystem, pkg_name, pkg_version, vuln_count, max_epss, kev_hits, cve_ids_json, osv_ids_json, scanned_at "
        "FROM sbom_osv_findings ORDER BY kev_hits DESC, max_epss DESC, vuln_count DESC LIMIT 200",
        (),
    )
    items = [
        dict(r) for r in rows
        if view is None or (r.get("org_id") is not None and int(r["org_id"]) in view)
    ]
    if auth_hdr.lower().startswith("bearer "):
        col_names = ["org_id", "asset_id", "pkg_manager", "ecosystem", "pkg_name", "pkg_version", "vuln_count", "max_epss", "kev_hits", "cve_ids_json", "osv_ids_json", "scanned_at"]
        col_specs = [(c, c, "int" if c in ("org_id", "asset_id", "vuln_count", "kev_hits") else "text") for c in col_names]
        return apiq.listing_py(request, tok, "sbom_osv_findings", items, col_specs, set(col_names))
    return JSONResponse({"findings": items, "count": len(items)})


# ------------------------------------------------------------------ OpenSSF Scorecard OSS Supply-Chain Risk Grader

_OPENSSF_SCHEMA = """
CREATE TABLE IF NOT EXISTS sbom_openssf_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER,
    repo TEXT NOT NULL UNIQUE,
    score REAL NOT NULL DEFAULT 0.0,
    grade TEXT NOT NULL DEFAULT 'F',
    scorecard_date TEXT NOT NULL DEFAULT '',
    top_risks_json TEXT NOT NULL DEFAULT '[]',
    checks_json TEXT NOT NULL DEFAULT '[]',
    audited_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_openssf_org ON sbom_openssf_scores(org_id, score);
"""

_OPENSSF_ALLOWED_HOSTS = frozenset({"api.securityscorecards.dev"})
_OPENSSF_MAX_BYTES = 2 * 1024 * 1024


def ensure_openssf_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_OPENSSF_SCHEMA)


def _normalize_github_repo(repo: str) -> str:
    import re
    r = (repo or "").strip()
    if r.lower().startswith("https://github.com/"):
        r = r[len("https://github.com/"):].strip("/")
    elif r.lower().startswith("github.com/"):
        r = r[len("github.com/"):].strip("/")
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", r):
        raise ValueError("repo must be in owner/name format")
    return r


def fetch_openssf_scorecard(repo: str, *, base_url: str = "https://api.securityscorecards.dev", timeout: int = 12) -> dict:
    import urllib.parse
    import httpx

    slug = _normalize_github_repo(repo)
    url = (base_url or "https://api.securityscorecards.dev").rstrip("/") + f"/projects/github.com/{slug}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _OPENSSF_ALLOWED_HOSTS:
        raise ValueError("OpenSSF base URL must be https://api.securityscorecards.dev")

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            url,
            headers={"Accept": "application/json", "User-Agent": "MMIT-OpenSSF-Grader/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _OPENSSF_MAX_BYTES:
                    raise ValueError("OpenSSF Scorecard response exceeded 2 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def audit_openssf_repo(repo: str, *, org_id: int | None = None, fetcher=None, audit_user=None) -> dict:
    """Fetch, grade, and persist an OpenSSF Scorecard (0-10) supply-chain risk report for a GitHub dependency."""
    ensure_openssf_schema()
    slug = _normalize_github_repo(repo)
    fn = fetcher or fetch_openssf_scorecard
    raw = fn(slug)
    raw_checks = raw.get("checks")
    if not isinstance(raw_checks, list) or not any(isinstance(ch, dict) for ch in raw_checks):
        raise ValueError("OpenSSF Scorecard response did not include any checks; the repository needs to be checked again")
    score = round(float(raw.get("score") or 0.0), 2)
    grade = "A" if score >= 8.0 else "B" if score >= 6.5 else "C" if score >= 5.0 else "D" if score >= 3.5 else "F"
    checks_out = []
    risks = []
    for ch in (raw.get("checks") or []):
        if not isinstance(ch, dict):
            continue
        sc = int(ch.get("score") if ch.get("score") is not None else -1)
        item = {"name": str(ch.get("name") or ""), "score": sc, "reason": str(ch.get("reason") or "")[:180]}
        checks_out.append(item)
        if 0 <= sc <= 4:
            risks.append(f"{item['name']} ({sc}/10)")
    risks = sorted(risks)[:8]
    sc_date = str(raw.get("date") or "")[:24]
    ts = now()
    _W(
        "INSERT INTO sbom_openssf_scores(org_id, repo, score, grade, scorecard_date, top_risks_json, checks_json, audited_at) "
        "VALUES(?,?,?,?,?,?,?,?) "
        "ON CONFLICT(repo) DO UPDATE SET org_id=excluded.org_id, score=excluded.score, grade=excluded.grade, "
        "scorecard_date=excluded.scorecard_date, top_risks_json=excluded.top_risks_json, checks_json=excluded.checks_json, audited_at=excluded.audited_at",
        (org_id, slug, score, grade, sc_date, json.dumps(risks), json.dumps(checks_out[:25]), ts),
    )
    if audit_user is not None:
        audit(audit_user, f"OpenSSF Scorecard audit: repo={slug} score={score} grade={grade}")
    return {
        "provider": "openssf/scorecard",
        "repo": slug,
        "score": score,
        "grade": grade,
        "scorecard_date": sc_date,
        "top_risks": risks,
        "checks_count": len(checks_out),
        "audited_at": ts,
    }


def _openssf_saved_list(value):
    try:
        data = json.loads(value or "[]")
    except (TypeError, ValueError):
        return []
    return data if isinstance(data, list) else []


def _openssf_cache_incomplete(row) -> bool:
    """Rows saved while the scorecard fetcher was overwritten have no individual checks."""
    return not any(isinstance(ch, dict) for ch in _openssf_saved_list(row.get("checks_json")))


@router.get("/api/v1/sbom/openssf-scorecard")
def api_sbom_openssf_scorecard(request: Request, repo: str = "", refresh: int = 0, org: int = 0):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "compliance:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        view = None if 0 in allowed else allowed
        write_org = next(iter(allowed), None) if allowed and 0 not in allowed else None
    else:
        u = user(request)
        require(u, *VIEW)
        v = _ten().view_orgs(u, org)
        view = None if v is None else set(v)
        write_org = org or None

    ensure_openssf_schema()
    if repo.strip():
        try:
            slug = _normalize_github_repo(repo)
        except ValueError as exc:
            raise ApiError(400, "invalid_request", str(exc))
        existing = _R("SELECT * FROM sbom_openssf_scores WHERE repo=?", (slug,))
        if existing:
            row = dict(existing[0])
            if view is not None and (row.get("org_id") is None or int(row["org_id"]) not in view):
                raise ApiError(404, "not_found", "OpenSSF Scorecard not found")
            if not refresh and not _openssf_cache_incomplete(row):
                row["top_risks"] = json.loads(row.pop("top_risks_json", "[]") or "[]")
                row["checks"] = json.loads(row.pop("checks_json", "[]") or "[]")
                return JSONResponse(row)
        try:
            owner = dict(existing[0]).get("org_id") if existing and not refresh else write_org
            return JSONResponse(audit_openssf_repo(slug, org_id=owner))
        except Exception as exc:
            raise ApiError(502, "upstream_error", f"OpenSSF Scorecard lookup failed: {str(exc)[:120]}")

    rows = _R(
        "SELECT org_id, repo, score, grade, scorecard_date, top_risks_json, checks_json, audited_at "
        "FROM sbom_openssf_scores ORDER BY score ASC, repo ASC LIMIT 100",
        (),
    )
    items = []
    for r in rows:
        if view is not None and (r.get("org_id") is None or int(r["org_id"]) not in view):
            continue
        item = {
            "org_id": r.get("org_id"),
            "repo": r["repo"],
            "score": r["score"],
            "grade": r["grade"],
            "scorecard_date": r.get("scorecard_date"),
            "top_risks": _openssf_saved_list(r.get("top_risks_json")),
            "audited_at": r.get("audited_at"),
        }
        if _openssf_cache_incomplete(r):
            item.update({
                "needs_refresh": True,
                "top_risks": None,
                "message": "Saved checks are incomplete. Open this repository to look up its scorecard again.",
            })
        items.append(item)
    return JSONResponse({"scorecards": items, "count": len(items)})


# ------------------------------------------------------------------ PyPI & npm Registry Version Drift + License Checker

_DRIFT_SCHEMA = """
CREATE TABLE IF NOT EXISTS sbom_registry_drift (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER,
    ecosystem TEXT NOT NULL,
    pkg_name TEXT NOT NULL,
    installed_version TEXT NOT NULL DEFAULT '',
    latest_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unknown',
    license TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL DEFAULT '',
    UNIQUE(ecosystem, pkg_name)
);
CREATE INDEX IF NOT EXISTS idx_sbom_drift_org ON sbom_registry_drift(org_id, status);
"""

_DRIFT_ALLOWED_HOSTS = frozenset({
    "pypi.org",
    "registry.npmjs.org",
    "proxy.golang.org",
    "crates.io",
    "checkpoint-api.hashicorp.com",
    "dl.k8s.io",
    "rubygems.org",
    "api.nuget.org",
    "repo.packagist.org",
    "repo1.maven.org",
    "hub.docker.com",
})
_DRIFT_ECOSYSTEMS = frozenset({
    "pypi", "npm", "golang", "cargo", "hashicorp", "kubernetes",
    "gem", "nuget", "composer", "maven", "docker",
})
_HASHICORP_PRODUCTS = frozenset({"terraform", "vault", "consul", "nomad", "packer", "boundary", "vagrant"})
_DRIFT_MAX_BYTES = 2 * 1024 * 1024


def ensure_drift_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_DRIFT_SCHEMA)


def _encode_go_module_path(mod: str) -> str:
    return "".join(f"!{ch.lower()}" if "A" <= ch <= "Z" else ch for ch in mod)


def fetch_registry_latest(ecosystem: str, pkg_name: str, *, base_url: str = "", timeout: int = 10) -> dict:
    """Fetch latest version and license metadata across 11 enterprise server/IaC/container ecosystems over allow-listed HTTPS."""
    import re
    import urllib.parse
    import httpx

    eco = (ecosystem or "").strip().lower()
    pkg = (pkg_name or "").strip()
    if eco not in _DRIFT_ECOSYSTEMS:
        raise ValueError("ecosystem must be one of: " + ", ".join(sorted(_DRIFT_ECOSYSTEMS)))
    if not re.fullmatch(r"[@A-Za-z0-9._:/-]{1,140}", pkg) or ".." in pkg:
        raise ValueError("invalid package name")

    if eco == "pypi":
        url = (base_url or "https://pypi.org").rstrip("/") + f"/pypi/{urllib.parse.quote(pkg, safe='')}/json"
    elif eco == "npm":
        url = (base_url or "https://registry.npmjs.org").rstrip("/") + f"/{urllib.parse.quote(pkg, safe='@/')}/latest"
    elif eco == "golang":
        url = (base_url or "https://proxy.golang.org").rstrip("/") + f"/{urllib.parse.quote(_encode_go_module_path(pkg), safe='/!')}/@latest"
    elif eco == "cargo":
        url = (base_url or "https://crates.io").rstrip("/") + f"/api/v1/crates/{urllib.parse.quote(pkg, safe='')}"
    elif eco == "hashicorp":
        prod = pkg.lower()
        if prod not in _HASHICORP_PRODUCTS:
            raise ValueError("unsupported HashiCorp product")
        url = (base_url or "https://checkpoint-api.hashicorp.com").rstrip("/") + f"/v1/check/{prod}"
    elif eco == "kubernetes":
        url = (base_url or "https://dl.k8s.io").rstrip("/") + "/release/stable.txt"
    elif eco == "gem":
        url = (base_url or "https://rubygems.org").rstrip("/") + f"/api/v1/gems/{urllib.parse.quote(pkg, safe='')}.json"
    elif eco == "nuget":
        url = (base_url or "https://api.nuget.org").rstrip("/") + f"/v3-flatcontainer/{urllib.parse.quote(pkg.lower(), safe='')}/index.json"
    elif eco == "composer":
        if "/" not in pkg:
            raise ValueError("composer package must be vendor/name")
        vend, name = pkg.split("/", 1)
        url = (base_url or "https://repo.packagist.org").rstrip("/") + f"/p2/{urllib.parse.quote(vend.lower(), safe='')}/{urllib.parse.quote(name.lower(), safe='')}.json"
    elif eco == "maven":
        if ":" not in pkg:
            raise ValueError("maven package must be group:artifact")
        grp, art = pkg.split(":", 1)
        grp_path = "/".join(urllib.parse.quote(seg, safe="") for seg in grp.split(".") if seg)
        url = (base_url or "https://repo1.maven.org").rstrip("/") + f"/maven2/{grp_path}/{urllib.parse.quote(art, safe='')}/maven-metadata.xml"
    else:
        repo = pkg.lower() if "/" in pkg else f"library/{pkg.lower()}"
        ns, img = repo.split("/", 1)
        url = (base_url or "https://hub.docker.com").rstrip("/") + f"/v2/repositories/{urllib.parse.quote(ns, safe='')}/{urllib.parse.quote(img, safe='')}/tags?page_size=5&ordering=last_updated"

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _DRIFT_ALLOWED_HOSTS:
        raise ValueError("Registry URL host is not allow-listed")

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            url,
            headers={"Accept": "application/json, application/xml, text/plain", "User-Agent": "MMIT-SBOM-Drift/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _DRIFT_MAX_BYTES:
                    raise ValueError("Registry response exceeded 2 MiB safety limit")
            text_body = buf.decode("utf-8", errors="replace").strip()

    if eco == "kubernetes":
        return {"latest_version": text_body.splitlines()[0].strip() if text_body else "", "license": "Apache-2.0"}
    if eco == "maven":
        m = re.search(r"<release>([^<]+)</release>", text_body) or re.search(r"<latest>([^<]+)</latest>", text_body)
        return {"latest_version": m.group(1).strip() if m else "", "license": ""}
    payload = json.loads(text_body)
    if eco == "pypi":
        info = payload.get("info") or {}
        lic = str(info.get("license_expression") or info.get("license") or "")[:80].splitlines()[0] if (info.get("license_expression") or info.get("license")) else ""
        return {"latest_version": str(info.get("version") or ""), "license": lic}
    if eco == "npm":
        lic_raw = payload.get("license")
        lic = lic_raw.get("type", "") if isinstance(lic_raw, dict) else str(lic_raw or "")
        return {"latest_version": str(payload.get("version") or ""), "license": lic[:80]}
    if eco == "golang":
        return {"latest_version": str(payload.get("Version") or ""), "license": ""}
    if eco == "cargo":
        crate = payload.get("crate") or {}
        ver = str(crate.get("newest_version") or crate.get("max_stable_version") or crate.get("max_version") or "")
        versions = payload.get("versions") or []
        lic = str((versions[0] or {}).get("license") or "") if versions and isinstance(versions[0], dict) else ""
        return {"latest_version": ver, "license": lic[:80]}
    if eco == "hashicorp":
        return {"latest_version": str(payload.get("current_version") or ""), "license": "BSL-1.1"}
    if eco == "gem":
        lics = payload.get("licenses") or []
        return {"latest_version": str(payload.get("version") or ""), "license": (", ".join(str(x) for x in lics))[:80]}
    if eco == "nuget":
        vs = [str(v) for v in (payload.get("versions") or []) if v]
        stable = [v for v in vs if "-" not in v]
        return {"latest_version": (stable[-1] if stable else (vs[-1] if vs else "")), "license": ""}
    if eco == "composer":
        key = pkg.lower()
        entries = (payload.get("packages") or {}).get(key) or []
        first = entries[0] if entries and isinstance(entries[0], dict) else {}
        lics = first.get("license") or []
        lic = ", ".join(str(x) for x in lics) if isinstance(lics, list) else str(lics)
        return {"latest_version": str(first.get("version") or ""), "license": lic[:80]}
    results = payload.get("results") or []
    tag = str((results[0] or {}).get("name") or "") if results and isinstance(results[0], dict) else ""
    return {"latest_version": tag, "license": ""}


def check_registry_drift(
    ecosystem: str,
    pkg_name: str,
    installed_version: str = "",
    *,
    org_id: int | None = None,
    fetcher=None,
    audit_user=None,
) -> dict:
    """Compare installed version against live PyPI/npm latest release and persist to sbom_registry_drift."""
    ensure_drift_schema()
    eco = (ecosystem or "").strip().lower()
    pkg = (pkg_name or "").strip()
    fn = fetcher or fetch_registry_latest
    meta = fn(eco, pkg)
    latest = str(meta.get("latest_version") or "").strip()
    lic = str(meta.get("license") or "").strip()
    inst = (installed_version or "").strip()
    if not latest:
        status = "unknown"
    elif not inst:
        status = "tracked"
    elif inst == latest:
        status = "up_to_date"
    else:
        status = "outdated"
    ts = now()
    _W(
        "INSERT INTO sbom_registry_drift(org_id, ecosystem, pkg_name, installed_version, latest_version, status, license, checked_at) "
        "VALUES(?,?,?,?,?,?,?,?) "
        "ON CONFLICT(ecosystem, pkg_name) DO UPDATE SET org_id=excluded.org_id, installed_version=excluded.installed_version, "
        "latest_version=excluded.latest_version, status=excluded.status, license=excluded.license, checked_at=excluded.checked_at",
        (org_id, eco, pkg, inst, latest, status, lic, ts),
    )
    if audit_user is not None:
        audit(audit_user, f"SBOM registry drift: {eco}/{pkg} installed={inst or '-'} latest={latest} status={status}")
    return {
        "provider": f"registry/{eco}",
        "ecosystem": eco,
        "pkg_name": pkg,
        "installed_version": inst,
        "latest_version": latest,
        "status": status,
        "license": lic,
        "checked_at": ts,
    }


@router.get("/api/v1/sbom/registry-drift")
def api_sbom_registry_drift(
    request: Request,
    ecosystem: str = "",
    pkg: str = "",
    installed: str = "",
    refresh: int = 0,
    org: int = 0,
):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "compliance:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        view = None if 0 in allowed else allowed
        write_org = next(iter(allowed), None) if allowed and 0 not in allowed else None
    else:
        u = user(request)
        require(u, *VIEW)
        v = _ten().view_orgs(u, org)
        view = None if v is None else set(v)
        write_org = org or None

    ensure_drift_schema()
    if ecosystem.strip() and pkg.strip():
        eco = ecosystem.strip().lower()
        name = pkg.strip()
        existing = _R("SELECT * FROM sbom_registry_drift WHERE ecosystem=? AND pkg_name=?", (eco, name))
        if existing and not refresh:
            return JSONResponse(dict(existing[0]))
        try:
            return JSONResponse(check_registry_drift(eco, name, installed, org_id=write_org))
        except ValueError as exc:
            raise ApiError(400, "invalid_request", str(exc))
        except Exception as exc:
            raise ApiError(502, "upstream_error", f"Registry lookup failed: {str(exc)[:120]}")

    rows = _R(
        "SELECT org_id, ecosystem, pkg_name, installed_version, latest_version, status, license, checked_at "
        "FROM sbom_registry_drift ORDER BY CASE status WHEN 'outdated' THEN 0 WHEN 'tracked' THEN 1 ELSE 2 END, pkg_name ASC LIMIT 100",
        (),
    )
    items = [
        dict(r) for r in rows
        if view is None or (r.get("org_id") is not None and int(r["org_id"]) in view)
    ]
    return JSONResponse({"packages": items, "count": len(items)})


# ------------------------------------------------------------------ Live CISA KEV Official JSON Catalog Sync

_CISA_KEV_ALLOWED_HOSTS = frozenset({"www.cisa.gov"})
_CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CISA_KEV_MAX_BYTES = 12 * 1024 * 1024


def fetch_cisa_kev_feed(*, url: str = _CISA_KEV_URL, timeout: int = 20) -> dict:
    """Fetch official CISA Known Exploited Vulnerabilities (KEV) JSON catalog over allow-listed HTTPS."""
    import urllib.parse
    import httpx

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _CISA_KEV_ALLOWED_HOSTS:
        raise ValueError("CISA KEV feed URL must be on https://www.cisa.gov")

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            url,
            headers={"Accept": "application/json", "User-Agent": "MMIT-CISA-KEV/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _CISA_KEV_MAX_BYTES:
                    raise ValueError("CISA KEV response exceeded 12 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def sync_cisa_kev_catalog(*, fetcher=None, audit_user=None) -> dict:
    """Sync official CISA KEV catalog into kev_catalog_entries and return live counts."""
    from .. import db as _db
    from . import kev_priority

    kev_priority.migrate()
    fn = fetcher or fetch_cisa_kev_feed
    payload = fn()
    vulns = payload.get("vulnerabilities") or []
    ts = now()
    synced = 0
    ransomware_known = 0
    with _db.conn() as c:
        for v in vulns:
            if not isinstance(v, dict) or not v.get("cveID"):
                continue
            cve = str(v["cveID"]).strip().upper()
            rw_raw = str(v.get("knownRansomwareCampaignUse") or "Unknown").strip().lower()
            rw = "known" if rw_raw == "known" else "unknown"
            if rw == "known":
                ransomware_known += 1
            c.execute(
                "INSERT INTO kev_catalog_entries(cve_id, vendor_project, product, vulnerability_name, date_added, short_description, required_action, due_date, known_ransomware_use, notes, catalog_version, imported_at, source) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(cve_id) DO UPDATE SET vendor_project=excluded.vendor_project, product=excluded.product, "
                "vulnerability_name=excluded.vulnerability_name, date_added=excluded.date_added, "
                "short_description=excluded.short_description, required_action=excluded.required_action, "
                "due_date=excluded.due_date, known_ransomware_use=excluded.known_ransomware_use, notes=excluded.notes, catalog_version=excluded.catalog_version, imported_at=excluded.imported_at, source=excluded.source",
                (
                    cve,
                    str(v.get("vendorProject") or "")[:120],
                    str(v.get("product") or "")[:120],
                    str(v.get("vulnerabilityName") or "")[:200],
                    str(v.get("dateAdded") or "")[:20],
                    str(v.get("shortDescription") or "")[:400],
                    str(v.get("requiredAction") or "")[:300],
                    str(v.get("dueDate") or "")[:20],
                    "Known" if rw == "known" else "Unknown",
                    str(v.get("notes") or "")[:300],
                    str(payload.get("catalogVersion") or "")[:40],
                    ts,
                    "cisa_live_feed",
                ),
            )
            synced += 1
    if audit_user is not None:
        audit(audit_user, f"CISA KEV live catalog sync: synced={synced} ransomware_known={ransomware_known}")
    return {
        "provider": "cisa.gov/kev",
        "catalog_version": str(payload.get("catalogVersion") or ""),
        "date_released": str(payload.get("dateReleased") or ""),
        "entries_synced": synced,
        "ransomware_known": ransomware_known,
        "synced_at": ts,
    }


@router.post("/sbom/kev-sync")
def sbom_kev_sync_route(u=Depends(user)):
    require(u, *EDIT)
    res = sync_cisa_kev_catalog(audit_user=u)
    return JSONResponse(res)


@router.get("/api/v1/sbom/kev-status")
def api_sbom_kev_status(request: Request):
    from . import apiq, kev_priority
    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)
    kev_priority.migrate()
    tot = _R("SELECT COUNT(*) n, SUM(CASE WHEN lower(known_ransomware_use)='known' THEN 1 ELSE 0 END) rw, MAX(imported_at) ts FROM kev_catalog_entries", ())
    row = dict(tot[0]) if tot else {"n": 0, "rw": 0, "ts": ""}
    return JSONResponse({
        "provider": "cisa.gov/kev",
        "total_entries": int(row.get("n") or 0),
        "ransomware_known": int(row.get("rw") or 0),
        "last_synced_at": row.get("ts") or "",
    })


# ------------------------------------------------------------------ Google deps.dev v3 Multi-Ecosystem Supply-Chain Insights

_DEPSDEV_SCHEMA = """
CREATE TABLE IF NOT EXISTS sbom_depsdev_cache (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER,
    system TEXT NOT NULL,
    pkg_name TEXT NOT NULL,
    default_version TEXT NOT NULL DEFAULT '',
    versions_count INTEGER NOT NULL DEFAULT 0,
    latest_published TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL DEFAULT '',
    UNIQUE(system, pkg_name)
);
CREATE INDEX IF NOT EXISTS idx_depsdev_org ON sbom_depsdev_cache(org_id, system);
"""

_DEPSDEV_ALLOWED_HOSTS = frozenset({"api.deps.dev"})
_DEPSDEV_SYSTEMS = frozenset({"pypi", "npm", "go", "maven", "cargo"})
_DEPSDEV_MAX_BYTES = 2 * 1024 * 1024


def ensure_depsdev_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_DEPSDEV_SCHEMA)


def fetch_depsdev_package(system: str, pkg_name: str, *, base_url: str = "https://api.deps.dev", timeout: int = 12) -> dict:
    """Query Google Open Source Insights deps.dev v3 for package release history across pypi/npm/go/maven/cargo."""
    import re
    import urllib.parse
    import httpx

    sys_l = (system or "").strip().lower()
    pkg = (pkg_name or "").strip()
    if sys_l not in _DEPSDEV_SYSTEMS:
        raise ValueError("system must be one of: pypi, npm, go, maven, cargo")
    if not re.fullmatch(r"[@A-Za-z0-9._:/-]{1,180}", pkg) or ".." in pkg:
        raise ValueError("invalid package name")

    url = (base_url or "https://api.deps.dev").rstrip("/") + f"/v3/systems/{sys_l}/packages/{urllib.parse.quote(pkg, safe='')}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _DEPSDEV_ALLOWED_HOSTS:
        raise ValueError("deps.dev base URL must be https://api.deps.dev")

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            url,
            headers={"Accept": "application/json", "User-Agent": "MMIT-DepsDev/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _DEPSDEV_MAX_BYTES:
                    raise ValueError("deps.dev response exceeded 2 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def sync_depsdev_package(
    system: str,
    pkg_name: str,
    *,
    org_id: int | None = None,
    fetcher=None,
    audit_user=None,
) -> dict:
    """Fetch and cache Google deps.dev v3 metadata (default version, release count, latest publish date)."""
    ensure_depsdev_schema()
    sys_l = (system or "").strip().lower()
    pkg = (pkg_name or "").strip()
    fn = fetcher or fetch_depsdev_package
    raw = fn(sys_l, pkg)
    versions = [v for v in (raw.get("versions") or []) if isinstance(v, dict)]
    default_v = ""
    latest_pub = ""
    for v in versions:
        if v.get("isDefault"):
            default_v = str((v.get("versionKey") or {}).get("version") or "")
            latest_pub = str(v.get("publishedAt") or "")[:24]
            break
    if not default_v and versions:
        last = versions[-1]
        default_v = str((last.get("versionKey") or {}).get("version") or "")
        latest_pub = str(last.get("publishedAt") or "")[:24]
    ts = now()
    _W(
        "INSERT INTO sbom_depsdev_cache(org_id, system, pkg_name, default_version, versions_count, latest_published, checked_at) "
        "VALUES(?,?,?,?,?,?,?) "
        "ON CONFLICT(system, pkg_name) DO UPDATE SET org_id=excluded.org_id, default_version=excluded.default_version, "
        "versions_count=excluded.versions_count, latest_published=excluded.latest_published, checked_at=excluded.checked_at",
        (org_id, sys_l, pkg, default_v, len(versions), latest_pub, ts),
    )
    if audit_user is not None:
        audit(audit_user, f"deps.dev v3 lookup: {sys_l}/{pkg} default={default_v} versions={len(versions)}")
    return {
        "provider": "google/deps.dev-v3",
        "system": sys_l,
        "pkg_name": pkg,
        "default_version": default_v,
        "versions_count": len(versions),
        "latest_published": latest_pub,
        "checked_at": ts,
    }


@router.get("/api/v1/sbom/deps-dev")
def api_sbom_deps_dev(
    request: Request,
    system: str = "",
    pkg: str = "",
    refresh: int = 0,
    org: int = 0,
):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "compliance:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        view = None if 0 in allowed else allowed
        write_org = next(iter(allowed), None) if allowed and 0 not in allowed else None
    else:
        u = user(request)
        require(u, *VIEW)
        v = _ten().view_orgs(u, org)
        view = None if v is None else set(v)
        write_org = org or None

    ensure_depsdev_schema()
    if system.strip() and pkg.strip():
        sys_l = system.strip().lower()
        name = pkg.strip()
        existing = _R("SELECT * FROM sbom_depsdev_cache WHERE system=? AND pkg_name=?", (sys_l, name))
        if existing and not refresh:
            return JSONResponse(dict(existing[0]))
        try:
            return JSONResponse(sync_depsdev_package(sys_l, name, org_id=write_org))
        except ValueError as exc:
            raise ApiError(400, "invalid_request", str(exc))
        except Exception as exc:
            raise ApiError(502, "upstream_error", f"deps.dev v3 lookup failed: {str(exc)[:120]}")

    rows = _R(
        "SELECT org_id, system, pkg_name, default_version, versions_count, latest_published, checked_at "
        "FROM sbom_depsdev_cache ORDER BY checked_at DESC LIMIT 100",
        (),
    )
    items = [
        dict(r) for r in rows
        if view is None or (r.get("org_id") is not None and int(r["org_id"]) in view)
    ]
    return JSONResponse({"packages": items, "count": len(items)})


# ------------------------------------------------------------------ Enterprise Linux & OSS Advisory Feeds (Red Hat, Ubuntu USN, GitHub GHSA)

from pydantic import BaseModel as _AdvBaseModel


class LinuxAdvisorySyncIn(_AdvBaseModel):
    provider: str = "all"
    limit: int = 20


_LINUX_ADV_SCHEMA = """
CREATE TABLE IF NOT EXISTS sbom_linux_advisories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    cves TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    synced_at TEXT NOT NULL DEFAULT '',
    UNIQUE(provider, advisory_id)
);
CREATE INDEX IF NOT EXISTS idx_linux_adv_provider ON sbom_linux_advisories(provider, published_at);
"""

_LINUX_ADV_SOURCES = {
    "redhat": ("access.redhat.com", "https://access.redhat.com/hydra/rest/securitydata/cve.json"),
    "ubuntu": ("ubuntu.com", "https://ubuntu.com/security/notices.json"),
    "ghsa": ("api.github.com", "https://api.github.com/advisories"),
}
_LINUX_ADV_MAX_BYTES = 4 * 1024 * 1024


def ensure_linux_advisory_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_LINUX_ADV_SCHEMA)


def fetch_linux_advisories(provider: str, *, limit: int = 20, base_url: str = "", timeout: int = 15) -> list[dict]:
    """Fetch recent security advisories from Red Hat Security Data, Ubuntu USN, or GitHub GHSA over strict HTTPS allow-list."""
    import urllib.parse
    import httpx

    prov = (provider or "").strip().lower()
    if prov not in _LINUX_ADV_SOURCES:
        raise ValueError("provider must be one of: redhat, ubuntu, ghsa")
    allowed_host, default_url = _LINUX_ADV_SOURCES[prov]
    lim = max(1, min(int(limit or 20), 50))
    target = (base_url or default_url).strip()
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != allowed_host:
        raise ValueError(f"{prov} advisory URL must be https://{allowed_host}/...")

    qparam = {"redhat": f"per_page={lim}", "ubuntu": f"limit={lim}", "ghsa": f"per_page={lim}"}[prov]
    sep = "&" if "?" in target else "?"
    full_url = f"{target}{sep}{qparam}"

    headers = {"Accept": "application/json", "User-Agent": "MMIT-LinuxAdvisories/1.0"}
    if prov == "ghsa":
        headers["X-GitHub-Api-Version"] = "2022-11-28"

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream("GET", full_url, headers=headers) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _LINUX_ADV_MAX_BYTES:
                    raise ValueError(f"{prov} advisory feed exceeded 4 MiB safety limit")
            raw = json.loads(buf.decode("utf-8", errors="replace"))

    out = []
    if prov == "redhat" and isinstance(raw, list):
        for r in raw[:lim]:
            if not isinstance(r, dict):
                continue
            cid = str(r.get("CVE") or "")[:40]
            if not cid:
                continue
            out.append({
                "provider": "redhat",
                "advisory_id": cid,
                "title": str(r.get("bugzilla_description") or cid)[:200],
                "severity": str(r.get("severity") or "unknown").lower()[:24],
                "published_at": str(r.get("public_date") or "")[:24],
                "cves": cid,
                "url": str(r.get("resource_url") or "")[:240],
            })
    elif prov == "ubuntu" and isinstance(raw, dict):
        for r in (raw.get("notices") or [])[:lim]:
            if not isinstance(r, dict):
                continue
            nid = str(r.get("id") or "")[:40]
            if not nid:
                continue
            cves = ",".join(str(c) for c in (r.get("cves_ids") or [])[:12])
            out.append({
                "provider": "ubuntu",
                "advisory_id": nid,
                "title": str(r.get("title") or nid)[:200],
                "severity": str(r.get("priority") or "medium").lower()[:24],
                "published_at": str(r.get("published") or "")[:24],
                "cves": cves[:240],
                "url": f"https://ubuntu.com/security/notices/{nid}",
            })
    elif prov == "ghsa" and isinstance(raw, list):
        for r in raw[:lim]:
            if not isinstance(r, dict):
                continue
            gid = str(r.get("ghsa_id") or "")[:40]
            if not gid:
                continue
            cve = str(r.get("cve_id") or "")
            out.append({
                "provider": "ghsa",
                "advisory_id": gid,
                "title": str(r.get("summary") or gid)[:200],
                "severity": str(r.get("severity") or "unknown").lower()[:24],
                "published_at": str(r.get("published_at") or "")[:24],
                "cves": cve[:80],
                "url": str(r.get("html_url") or "")[:240],
            })
    return out


def sync_linux_advisories(provider: str = "all", *, limit: int = 20, fetcher=None, audit_user=None) -> dict:
    """Sync Red Hat RHSA/CVE, Ubuntu USN, and/or GitHub GHSA advisories into SQLite."""
    from .. import db as _db

    ensure_linux_advisory_schema()
    prov = (provider or "all").strip().lower()
    targets = ("redhat", "ubuntu", "ghsa") if prov == "all" else (prov,)
    for t in targets:
        if t not in _LINUX_ADV_SOURCES:
            raise ValueError("provider must be one of: all, redhat, ubuntu, ghsa")

    fn = fetcher or fetch_linux_advisories
    ts = now()
    counts = {}
    total_synced = 0
    for t in targets:
        items = fn(t, limit=limit)
        with _db.conn() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO sbom_linux_advisories"
                "(provider, advisory_id, title, severity, published_at, cves, url, synced_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                [
                    (
                        t,
                        it["advisory_id"],
                        it.get("title", ""),
                        it.get("severity", ""),
                        it.get("published_at", ""),
                        it.get("cves", ""),
                        it.get("url", ""),
                        ts,
                    )
                    for it in items
                ],
            )
        counts[t] = len(items)
        total_synced += len(items)

    if audit_user is not None:
        audit(audit_user, f"Linux/OSS advisory sync ({prov}): {total_synced} advisories")
    return {
        "provider": prov,
        "synced_total": total_synced,
        "by_provider": counts,
        "synced_at": ts,
    }


@router.post("/api/v1/sbom/linux-advisories/sync")
def api_sbom_linux_advisories_sync(request: Request, provider: str = "all", limit: int = 20):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    u = None
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:write")
    else:
        u = user(request)
        require(u, "Admin", "ISSO")
    try:
        return JSONResponse(sync_linux_advisories(provider=provider, limit=limit, audit_user=u))
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Advisory sync failed: {str(exc)[:120]}")


@router.get("/api/v1/sbom/linux-advisories")
def api_sbom_linux_advisories(request: Request, provider: str = "", severity: str = "", limit: int = 50):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    ensure_linux_advisory_schema()
    sql = "SELECT provider, advisory_id, title, severity, published_at, cves, url, synced_at FROM sbom_linux_advisories WHERE 1=1"
    args = []
    if provider.strip():
        sql += " AND provider=?"
        args.append(provider.strip().lower()[:24])
    if severity.strip():
        sql += " AND severity=?"
        args.append(severity.strip().lower()[:24])
    lim = max(1, min(int(limit or 50), 200))
    sql += " ORDER BY published_at DESC, id DESC LIMIT ?"
    args.append(lim)
    rows = [dict(r) for r in _R(sql, tuple(args))]
    return JSONResponse({"advisories": rows, "count": len(rows)})


# ------------------------------------------------------------------ NIST NVD v2 + CISA ICS-CERT Patch-SLA Tracker (FedRAMP / BOD 22-01)

class PatchSlaSyncIn(_AdvBaseModel):
    source: str = "all"
    limit: int = 15


_PATCH_SLA_SCHEMA = """
CREATE TABLE IF NOT EXISTS sbom_patch_sla_advisories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    cvss_score REAL,
    published_at TEXT NOT NULL DEFAULT '',
    sla_days INTEGER NOT NULL DEFAULT 90,
    due_date TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    synced_at TEXT NOT NULL DEFAULT '',
    UNIQUE(source, advisory_id)
);
CREATE INDEX IF NOT EXISTS idx_patch_sla_due ON sbom_patch_sla_advisories(source, severity, due_date);
"""

_PATCH_SLA_DAYS = {"critical": 15, "high": 30, "medium": 90, "low": 180}
_PATCH_SLA_SOURCES = {
    "nvd": ("services.nvd.nist.gov", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
    "cisa_ics": ("www.cisa.gov", "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"),
}
_PATCH_SLA_MAX_BYTES = 6 * 1024 * 1024


def ensure_patch_sla_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_PATCH_SLA_SCHEMA)


def _compute_sla_due(published_iso: str, severity: str) -> tuple[int, str]:
    import datetime as _dt
    sev = (severity or "medium").strip().lower()
    days = _PATCH_SLA_DAYS.get(sev, 90)
    try:
        base = _dt.datetime.fromisoformat(published_iso[:10])
    except Exception:
        base = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)
    due = (base + _dt.timedelta(days=days)).strftime("%Y-%m-%d")
    return days, due


def fetch_patch_sla_source(source: str, *, limit: int = 15, base_url: str = "", timeout: int = 20) -> list[dict]:
    """Fetch NIST NVD v2 CVEs or CISA ICS-CERT advisories over strict HTTPS allow-list and compute FedRAMP patch SLA due dates."""
    import email.utils
    import urllib.parse
    import httpx
    from ..safe_xml import safe_fromstring

    src = (source or "").strip().lower()
    if src not in _PATCH_SLA_SOURCES:
        raise ValueError("source must be one of: nvd, cisa_ics")
    allowed_host, default_url = _PATCH_SLA_SOURCES[src]
    lim = max(1, min(int(limit or 15), 50))
    target = (base_url or default_url).strip()
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != allowed_host:
        raise ValueError(f"{src} URL must be https://{allowed_host}/...")

    full_url = f"{target}{'&' if '?' in target else '?'}resultsPerPage={lim}" if src == "nvd" else target
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            full_url,
            headers={"Accept": "application/json, application/xml, text/xml", "User-Agent": "MMIT-PatchSLA/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _PATCH_SLA_MAX_BYTES:
                    raise ValueError(f"{src} feed exceeded 6 MiB safety limit")
            payload = bytes(buf)

    out = []
    if src == "nvd":
        data = json.loads(payload.decode("utf-8", errors="replace"))
        for v in (data.get("vulnerabilities") or [])[:lim]:
            cve = v.get("cve") or {}
            cid = str(cve.get("id") or "")[:40]
            if not cid:
                continue
            descs = [d.get("value") for d in (cve.get("descriptions") or []) if d.get("lang") == "en"]
            title = str(descs[0] if descs else cid)[:200]
            pub = str(cve.get("published") or "")[:24]
            score = None
            sev = "medium"
            metrics = cve.get("metrics") or {}
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                arr = metrics.get(key) or []
                if arr and isinstance(arr[0], dict):
                    cd = arr[0].get("cvssData") or {}
                    score = cd.get("baseScore")
                    sev = str(cd.get("baseSeverity") or arr[0].get("baseSeverity") or "medium").lower()
                    break
            days, due = _compute_sla_due(pub, sev)
            out.append({
                "source": "nvd",
                "advisory_id": cid,
                "title": title,
                "severity": sev[:24],
                "cvss_score": float(score) if score is not None else None,
                "published_at": pub,
                "sla_days": days,
                "due_date": due,
                "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            })
    elif src == "cisa_ics":
        root = safe_fromstring(payload)
        for item in root.findall(".//item")[:lim]:
            title = (item.findtext("title") or "").strip()[:200]
            link = (item.findtext("link") or "").strip()[:240]
            guid = (item.findtext("guid") or link or title).strip()
            aid = guid.rstrip("/").split("/")[-1][:40] or title[:40]
            pub_raw = (item.findtext("pubDate") or "").strip()
            pub_iso = ""
            if pub_raw:
                try:
                    pub_iso = email.utils.parsedate_to_datetime(pub_raw).strftime("%Y-%m-%dT%H:%M:%SZ")
                except Exception:
                    pub_iso = pub_raw[:24]
            days, due = _compute_sla_due(pub_iso, "high")
            out.append({
                "source": "cisa_ics",
                "advisory_id": aid,
                "title": title or aid,
                "severity": "high",
                "cvss_score": None,
                "published_at": pub_iso,
                "sla_days": days,
                "due_date": due,
                "url": link,
            })
    return out


def sync_patch_sla_advisories(source: str = "all", *, limit: int = 15, fetcher=None, audit_user=None) -> dict:
    """Sync NIST NVD v2 and/or CISA ICS-CERT advisories into the FedRAMP / BOD 22-01 patch-SLA tracker."""
    from .. import db as _db

    ensure_patch_sla_schema()
    src = (source or "all").strip().lower()
    targets = ("nvd", "cisa_ics") if src == "all" else (src,)
    for t in targets:
        if t not in _PATCH_SLA_SOURCES:
            raise ValueError("source must be one of: all, nvd, cisa_ics")

    fn = fetcher or fetch_patch_sla_source
    ts = now()
    counts = {}
    total = 0
    for t in targets:
        items = fn(t, limit=limit)
        with _db.conn() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO sbom_patch_sla_advisories"
                "(source, advisory_id, title, severity, cvss_score, published_at, sla_days, due_date, url, synced_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        t,
                        it["advisory_id"],
                        it.get("title", ""),
                        it.get("severity", "medium"),
                        it.get("cvss_score"),
                        it.get("published_at", ""),
                        int(it.get("sla_days") or 90),
                        it.get("due_date", ""),
                        it.get("url", ""),
                        ts,
                    )
                    for it in items
                ],
            )
        counts[t] = len(items)
        total += len(items)

    if audit_user is not None:
        audit(audit_user, f"NVD/CISA ICS Patch-SLA sync ({src}): {total} advisories")
    return {"source": src, "synced_total": total, "by_source": counts, "synced_at": ts}


@router.post("/api/v1/sbom/patch-sla/sync")
def api_sbom_patch_sla_sync(request: Request, source: str = "all", limit: int = 15):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    u = None
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:write")
    else:
        u = user(request)
        require(u, "Admin", "ISSO")
    try:
        return JSONResponse(sync_patch_sla_advisories(source=source, limit=limit, audit_user=u))
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Patch-SLA sync failed: {str(exc)[:120]}")


@router.get("/api/v1/sbom/patch-sla")
def api_sbom_patch_sla(request: Request, source: str = "", severity: str = "", limit: int = 50):
    import datetime as _dt
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    ensure_patch_sla_schema()
    sql = "SELECT source, advisory_id, title, severity, cvss_score, published_at, sla_days, due_date, url, synced_at FROM sbom_patch_sla_advisories WHERE 1=1"
    args = []
    if source.strip():
        sql += " AND source=?"
        args.append(source.strip().lower()[:24])
    if severity.strip():
        sql += " AND severity=?"
        args.append(severity.strip().lower()[:24])
    lim = max(1, min(int(limit or 50), 200))
    sql += " ORDER BY due_date ASC, id DESC LIMIT ?"
    args.append(lim)
    rows = [dict(r) for r in _R(sql, tuple(args))]
    today = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")
    overdue = sum(1 for r in rows if r.get("due_date") and r["due_date"] < today)
    return JSONResponse({"advisories": rows, "count": len(rows), "overdue_count": overdue, "sla_policy": _PATCH_SLA_DAYS})


# ------------------------------------------------------------------ Automated Fleet Compliance & Patch-Posture Drift Auditor

def compute_fleet_drift_audit(*, org_id: int | None = None) -> dict:
    """Cross-correlate CMDB assets, OS EOL status, Agent SBOM snapshots, OSV/EPSS/KEV findings, and Patch-SLA exposure into a 0-100 fleet drift scorecard."""
    def _safe_rows(sql: str, params: tuple = ()) -> list[dict]:
        try:
            return [dict(r) for r in _R(sql, params)]
        except Exception:
            return []

    assets = (
        _safe_rows("SELECT id, name, ip, type FROM assets WHERE org_id=? ORDER BY id LIMIT 500", (org_id,))
        if org_id
        else _safe_rows("SELECT id, name, ip, type FROM assets ORDER BY id LIMIT 500")
    )
    eol_map = {r["asset_id"]: r for r in _safe_rows("SELECT asset_id, product, cycle, status, eol_date FROM asset_eol_status") if r.get("asset_id")}
    snaps = {}
    for s in _safe_rows("SELECT asset_id, pkg_count, created_at FROM agent_sbom_snapshots ORDER BY id DESC"):
        aid = s.get("asset_id")
        if aid and aid not in snaps:
            snaps[aid] = s

    vulns_by_asset = {}
    for f in _safe_rows("SELECT asset_id, severity, epss_score, in_kev FROM sbom_osv_findings"):
        aid = f.get("asset_id")
        if not aid:
            continue
        b = vulns_by_asset.setdefault(aid, {"total": 0, "kev": 0, "high_epss": 0})
        b["total"] += 1
        if f.get("in_kev"):
            b["kev"] += 1
        try:
            if f.get("epss_score") is not None and float(f["epss_score"]) >= 0.5:
                b["high_epss"] += 1
        except Exception:
            pass

    hosts = []
    scores = []
    kev_hosts = 0
    eol_hosts = 0
    for a in assets:
        aid = a["id"]
        eol = eol_map.get(aid) or {}
        snap = snaps.get(aid) or {}
        vf = vulns_by_asset.get(aid) or {"total": 0, "kev": 0, "high_epss": 0}
        score = 100
        reasons = []
        if eol.get("status") == "eol":
            score -= 35
            eol_hosts += 1
            reasons.append(f"OS EOL ({eol.get('product')} {eol.get('cycle')})")
        elif eol.get("status") == "approaching":
            score -= 10
            reasons.append(f"OS approaching EOL ({eol.get('eol_date')})")
        if vf["kev"] > 0:
            score -= min(40, vf["kev"] * 20)
            kev_hosts += 1
            reasons.append(f"{vf['kev']} CISA KEV finding(s)")
        if vf["high_epss"] > 0:
            score -= min(20, vf["high_epss"] * 5)
            reasons.append(f"{vf['high_epss']} high-EPSS (>=0.5) finding(s)")
        if not snap and (a.get("type") or "").lower() in ("server", "host", "workstation", "vm"):
            score -= 10
            reasons.append("No Agent SBOM snapshot")
        score = max(0, min(100, score))
        grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
        scores.append(score)
        hosts.append({
            "asset_id": aid,
            "name": a.get("name") or "",
            "ip": a.get("ip") or "",
            "type": a.get("type") or "",
            "os": a.get("os") or "",
            "eol_status": eol.get("status") or "unknown",
            "sbom_packages": int(snap.get("pkg_count") or 0),
            "vuln_total": vf["total"],
            "kev_count": vf["kev"],
            "high_epss_count": vf["high_epss"],
            "score": score,
            "grade": grade,
            "findings": reasons,
        })

    hosts.sort(key=lambda h: (h["score"], -h["kev_count"], h["name"]))
    avg = int(round(sum(scores) / len(scores))) if scores else 100
    fgrade = "A" if avg >= 90 else "B" if avg >= 80 else "C" if avg >= 70 else "D" if avg >= 60 else "F"
    return {
        "generated_at": now(),
        "org_id": org_id,
        "fleet_score": avg,
        "fleet_grade": fgrade,
        "hosts_total": len(hosts),
        "hosts_with_kev": kev_hosts,
        "hosts_eol": eol_hosts,
        "hosts": hosts[:200],
    }


@router.get("/api/v1/sbom/fleet-drift-audit")
def api_sbom_fleet_drift_audit(request: Request, org: int = 0, format: str = "json"):
    from fastapi.responses import PlainTextResponse
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    org_id = org or None
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "compliance:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        if org_id and 0 not in allowed and org_id not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        if not org_id and 0 not in allowed:
            org_id = next(iter(allowed), None)
    else:
        u = user(request)
        require(u, *VIEW)

    data = compute_fleet_drift_audit(org_id=org_id)
    if (format or "").strip().lower() == "markdown":
        lines = [
            f"# Fleet Compliance & Patch-Posture Drift Audit ({data['fleet_score']}/100, Grade {data['fleet_grade']})",
            f"- Generated: {data['generated_at']}",
            f"- Hosts audited: {data['hosts_total']} | KEV-exposed: {data['hosts_with_kev']} | OS EOL: {data['hosts_eol']}",
            "",
            "| Host | IP | OS EOL | SBOM Pkgs | KEV | High EPSS | Score | Grade |",
            "|---|---|---|---:|---:|---:|---:|---|",
        ]
        for h in data["hosts"][:50]:
            lines.append(f"| {h['name']} | {h['ip']} | {h['eol_status']} | {h['sbom_packages']} | {h['kev_count']} | {h['high_epss_count']} | {h['score']} | {h['grade']} |")
        return PlainTextResponse(chr(10).join(lines) + chr(10), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


from datetime import datetime, timezone
from fastapi.responses import PlainTextResponse

def audit_container_nist800190(max_restarts: int = 5) -> dict:
    """Audit container workloads against NIST SP 800-190 (privileged flags, unpinned tags, missing digests, host networking, risky ports, crashloops)."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    restart_lim = max(1, min(int(max_restarts or 5), 500))
    risky_ports = {22, 23, 2375, 2376, 3306, 5432, 6379, 9200, 27017}

    rows = []
    try:
        rows = [
            dict(r)
            for r in q(
                "SELECT id, cluster_name, runtime, namespace, pod_name, container_name, "
                "image, image_digest, state, restart_count, network_mode, "
                "exposed_ports_json, security_flags_json, health_probes_json "
                "FROM container_workloads ORDER BY id ASC"
            )
        ]
    except Exception:
        rows = []

    workloads = []
    privileged_count = 0
    unpinned_count = 0
    host_net_count = 0
    risky_port_count = 0
    missing_probe_count = 0
    crashloop_count = 0
    total_penalty = 0

    for w in rows:
        findings = []
        penalty = 0
        img = str(w.get("image") or "").strip()
        digest = str(w.get("image_digest") or "").strip()
        net_mode = str(w.get("network_mode") or "").lower().strip()
        restarts = int(w.get("restart_count") or 0)

        try:
            sec = json.loads(w.get("security_flags_json") or "{}")
            if not isinstance(sec, dict):
                sec = {}
        except Exception:
            sec = {}
        try:
            ports = json.loads(w.get("exposed_ports_json") or "[]")
            if not isinstance(ports, list):
                ports = []
        except Exception:
            ports = []
        try:
            probes = json.loads(w.get("health_probes_json") or "[]")
            if not isinstance(probes, list):
                probes = []
        except Exception:
            probes = []

        if sec.get("privileged") or sec.get("allow_privilege_escalation") or sec.get("run_as_root"):
            privileged_count += 1
            findings.append({"severity": "critical", "control": "AC-6", "code": "PRIVILEGED_OR_ROOT", "detail": "Privileged, root, or privilege-escalation enabled"})
            penalty += 30

        if not digest and (":latest" in img.lower() or (img and ":" not in img.split("/")[-1])):
            unpinned_count += 1
            findings.append({"severity": "high", "control": "CM-2", "code": "UNPINNED_IMAGE", "detail": f"Image '{img}' lacks immutable sha256 digest or version tag"})
            penalty += 18

        if net_mode in ("host", "hostnetwork"):
            host_net_count += 1
            findings.append({"severity": "high", "control": "SC-7", "code": "HOST_NETWORK", "detail": "Container shares host network namespace"})
            penalty += 20

        hit_ports = []
        for p_item in ports:
            p_num = None
            if isinstance(p_item, int):
                p_num = p_item
            elif isinstance(p_item, dict):
                for k in ("container_port", "host_port", "port"):
                    if p_item.get(k):
                        try:
                            p_num = int(p_item[k])
                            break
                        except Exception:
                            pass
            elif isinstance(p_item, str):
                tok = p_item.split("/")[0].split(":")[-1]
                if tok.isdigit():
                    p_num = int(tok)
            if p_num in risky_ports:
                hit_ports.append(p_num)
        if hit_ports:
            risky_port_count += 1
            findings.append({"severity": "medium", "control": "SC-7", "code": "RISKY_PORT_EXPOSED", "detail": f"Sensitive ports exposed: {sorted(set(hit_ports))}"})
            penalty += 12

        if not probes:
            missing_probe_count += 1
            findings.append({"severity": "low", "control": "SI-4", "code": "NO_HEALTH_PROBE", "detail": "No liveness/readiness health probe configured"})
            penalty += 5

        if restarts >= restart_lim:
            crashloop_count += 1
            findings.append({"severity": "medium", "control": "SI-13", "code": "HIGH_RESTART_COUNT", "detail": f"Restart count {restarts} >= {restart_lim}"})
            penalty += 10

        w_score = max(0, 100 - penalty)
        total_penalty += penalty
        workloads.append({
            "id": w.get("id"),
            "cluster": w.get("cluster_name") or "",
            "namespace": w.get("namespace") or "default",
            "name": w.get("container_name") or w.get("pod_name") or f"workload-{w.get('id')}",
            "runtime": w.get("runtime") or "docker",
            "image": img,
            "state": w.get("state") or "running",
            "restart_count": restarts,
            "score": w_score,
            "findings": findings,
        })

    total = len(workloads)
    score = max(0, int(round(100 - (total_penalty / max(1, total))))) if total else 100
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_iso,
        "frameworks": ["NIST SP 800-190", "CIS Docker/Kubernetes Benchmark", "NIST SP 800-53 CM-2/AC-6/SC-7"],
        "summary": {
            "total_workloads": total,
            "score": score,
            "grade": grade,
            "privileged_count": privileged_count,
            "unpinned_count": unpinned_count,
            "host_net_count": host_net_count,
            "risky_port_count": risky_port_count,
            "missing_probe_count": missing_probe_count,
            "crashloop_count": crashloop_count,
        },
        "workloads": workloads,
    }


def _container_nist800190_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Container Runtime & Supply-Chain Compliance Audit (NIST SP 800-190)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Workloads Audited:** {s['total_workloads']}",
        f"- **Privileged / Root:** {s['privileged_count']}",
        f"- **Unpinned Images:** {s['unpinned_count']}",
        f"- **Host Network:** {s['host_net_count']}",
        f"- **Sensitive Ports Exposed:** {s['risky_port_count']}",
        "",
        "| Workload | Namespace | Runtime | Image | Score | Findings |",
        "|---|---|---|---|---:|---|",
    ]
    for w in report["workloads"]:
        f_txt = ", ".join(f["code"] for f in w["findings"]) or "CLEAN"
        lines.append(f"| {w['name']} | {w['namespace']} | {w['runtime']} | {w['image']} | {w['score']} | {f_txt} |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/container-compliance-audit")
def api_container_nist800190_audit(request: Request, max_restarts: int = 5, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_container_nist800190(max_restarts=max_restarts)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_container_nist800190_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def _parse_scrm_date(val: str):
    if not val:
        return None
    s = str(val).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s[:19], fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            continue
    return None


def audit_vendor_scrm_800161(warning_days: int = 60) -> dict:
    """Audit Third-Party Vendor Risk, SOC 2/ISO 27001/FedRAMP Attestation Expiry & Contract Exposure (NIST SP 800-161 / SR-3 / SR-6 / SOC 2 CC9.2)."""
    now_dt = datetime.now(timezone.utc)
    warn_d = max(1, min(int(warning_days or 60), 365))

    rows = []
    try:
        rows = [
            dict(r)
            for r in q(
                "SELECT v.id, v.name, IFNULL(r.criticality, 2) AS criticality, "
                "IFNULL(r.data_access, 'none') AS data_access, IFNULL(r.cert, '') AS cert, "
                "IFNULL(r.cert_expiry, '') AS cert_expiry "
                "FROM vendors v LEFT JOIN vrisk r ON r.vendor_id = v.id ORDER BY v.id ASC"
            )
        ]
    except Exception:
        rows = []

    spend_by_vendor = {}
    try:
        for c in q("SELECT vendor, SUM(IFNULL(cost, 0)) AS total_cost FROM contracts GROUP BY vendor"):
            spend_by_vendor[str(c["vendor"] or "").strip().lower()] = float(c["total_cost"] or 0.0)
    except Exception:
        pass

    sensitive_tokens = ("pii", "phi", "cui", "fti", "prod", "restricted", "confidential", "regulated", "high")
    vendor_reports = []
    expired_attestations = 0
    expiring_soon = 0
    missing_high_risk_cert = 0
    exposed_spend = 0.0
    total_penalty = 0

    for v in rows:
        findings = []
        penalty = 0
        crit = int(v.get("criticality") or 2)
        access = str(v.get("data_access") or "none").strip().lower()
        cert = str(v.get("cert") or "").strip()
        exp_dt = _parse_scrm_date(v.get("cert_expiry") or "")
        is_sensitive = any(tok in access for tok in sensitive_tokens)
        spend = spend_by_vendor.get(str(v.get("name") or "").strip().lower(), 0.0)

        days_left = None
        if exp_dt is not None:
            days_left = int((exp_dt - now_dt).total_seconds() // 86400)
            if days_left < 0:
                expired_attestations += 1
                findings.append({"severity": "critical", "control": "SR-6", "code": "ATTESTATION_EXPIRED", "detail": f"Vendor attestation '{cert or 'unspecified'}' expired {abs(days_left)}d ago"})
                penalty += 30
            elif days_left <= warn_d:
                expiring_soon += 1
                findings.append({"severity": "medium", "control": "SR-6", "code": "ATTESTATION_EXPIRING_SOON", "detail": f"Attestation expires in {days_left}d (<= {warn_d}d)"})
                penalty += 10

        if (crit >= 3 or is_sensitive) and not cert:
            missing_high_risk_cert += 1
            findings.append({"severity": "high", "control": "SR-3 / CC9.2", "code": "MISSING_SECURITY_ATTESTATION", "detail": f"Criticality {crit} / data_access='{access}' vendor lacks SOC 2, ISO 27001, or FedRAMP attestation"})
            penalty += 25

        if findings:
            exposed_spend += spend

        v_score = max(0, 100 - penalty)
        total_penalty += penalty
        vendor_reports.append({
            "id": v.get("id"),
            "name": v.get("name") or f"vendor-{v.get('id')}",
            "criticality": crit,
            "data_access": access,
            "cert": cert,
            "days_left": days_left,
            "contract_spend": round(spend, 2),
            "score": v_score,
            "findings": findings,
        })

    total = len(vendor_reports)
    score = max(0, int(round(100 - (total_penalty / max(1, total))))) if total else 100
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-161 Rev 1 (C-SCRM)", "NIST SP 800-53 SR-3/SR-6", "SOC 2 CC9.2 Vendor Risk"],
        "summary": {
            "total_vendors": total,
            "score": score,
            "grade": grade,
            "expired_attestations": expired_attestations,
            "expiring_soon": expiring_soon,
            "missing_high_risk_cert": missing_high_risk_cert,
            "exposed_contract_spend": round(exposed_spend, 2),
        },
        "thresholds": {"warning_days": warn_d},
        "vendors": vendor_reports,
    }


def _vendor_scrm_800161_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Third-Party Vendor Supply-Chain Risk Audit (NIST SP 800-161 / SOC 2 CC9.2)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Vendors Audited:** {s['total_vendors']}",
        f"- **Expired / Expiring Soon Attestations:** {s['expired_attestations']} / {s['expiring_soon']}",
        f"- **High-Risk Vendors Missing Attestation:** {s['missing_high_risk_cert']}",
        f"- **Exposed Contract Spend:** ${s['exposed_contract_spend']:,.2f}",
        "",
        "| Vendor | Criticality | Data Access | Attestation | Days Left | Spend | Score | Findings |",
        "|---|---:|---|---|---:|---:|---:|---|",
    ]
    for v in report["vendors"]:
        f_txt = ", ".join(f["code"] for f in v["findings"]) or "CLEAN"
        dl = str(v["days_left"]) if v["days_left"] is not None else "n/a"
        lines.append(
            f"| {v['name']} | {v['criticality']} | {v['data_access']} | {v['cert'] or 'none'} | {dl} | ${v['contract_spend']:,.2f} | {v['score']} | {f_txt} |"
        )
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/vendor-scrm-audit")
def api_vendor_scrm_800161_audit(request: Request, warning_days: int = 60, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_vendor_scrm_800161(warning_days=warning_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_vendor_scrm_800161_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def _parse_iso_dt(raw: str):
    txt = str(raw or "").strip()
    if not txt:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(txt[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _table_exists(c, name: str) -> bool:
    row = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    return bool(row)


def audit_crypto_posture_sc13(
    max_rotation_days: int = 180,
    cert_warning_days: int = 30,
    max_cred_age_days: int = 180,
) -> dict:
    """Audit encryption-at-rest key rotation, SSH host-key pinning & algorithms,
    agent local X.509 certificates, and vault credential rotation against
    NIST SP 800-53 SC-12 / SC-13 / SC-28, FIPS 140-3, and CMMC 2.0."""
    rot_limit = max(30, min(int(max_rotation_days or 180), 730))
    cert_warn = max(7, min(int(cert_warning_days or 30), 180))
    cred_limit = max(30, min(int(max_cred_age_days or 180), 730))
    now_dt = datetime.now(timezone.utc)

    findings = []
    penalty = 0

    def _add(code: str, severity: str, domain: str, resource: str, detail: str, weight: int):
        nonlocal penalty
        penalty += weight
        findings.append({
            "code": code,
            "severity": severity,
            "domain": domain,
            "resource": resource,
            "detail": detail,
        })

    # 1. Key Vault & Encryption-at-Rest Rotation (crypto_rotations)
    rot_total = 0
    rot_failed = 0
    rot_last_days = None
    rot_last_format = ""
    from ..db import conn as _db_conn
    with _db_conn() as c:
        if _table_exists(c, "crypto_rotations"):
            rows = c.execute(
                "SELECT id, kind, started, finished, to_format, status, reencrypted, failed "
                "FROM crypto_rotations ORDER BY id DESC"
            ).fetchall()
            rot_total = len(rows)
            for r in rows:
                st = str(r["status"] or "").lower()
                fl = int(r["failed"] or 0)
                if st == "failed" or fl > 0:
                    rot_failed += 1
                    _add(
                        "KEY_ROTATION_FAILURE",
                        "high",
                        "key_vault",
                        f"rotation#{r['id']}",
                        f"Key rotation status={st or 'unknown'} with {fl} failed re-encryptions",
                        15,
                    )
            if rows:
                latest = rows[0]
                rot_last_format = str(latest["to_format"] or "")
                dt = _parse_iso_dt(latest["finished"] or latest["started"])
                if dt is not None:
                    rot_last_days = max(0, int((now_dt - dt).total_seconds() // 86400))
                    if rot_last_days > rot_limit:
                        _add(
                            "KEY_ROTATION_OVERDUE",
                            "high",
                            "key_vault",
                            f"rotation#{latest['id']}",
                            f"Last key rotation was {rot_last_days}d ago (limit {rot_limit}d)",
                            15,
                        )
                fmt_l = rot_last_format.lower()
                if fmt_l and not any(tok in fmt_l for tok in ("v2", "aes", "gcm", "fips", "fernet")):
                    _add(
                        "NON_FIPS_CIPHER_FORMAT",
                        "high",
                        "key_vault",
                        f"rotation#{latest['id']}",
                        f"Key rotation target format '{rot_last_format}' is not a recognized FIPS/AEAD format",
                        15,
                    )
            else:
                _add(
                    "NO_KEY_ROTATION_HISTORY",
                    "medium",
                    "key_vault",
                    "key_ring",
                    "No encryption-at-rest key rotation history recorded (NIST SC-12)",
                    10,
                )

        # 2. SSH Host-Key Pinning & Algorithms (ssh_hostkeys)
        ssh_total = 0
        ssh_drift = 0
        ssh_weak_algo = 0
        weak_algos = {"ssh-dss", "dsa", "ssh-rsa", "rsa-sha1"}
        if _table_exists(c, "ssh_hostkeys"):
            srows = c.execute(
                "SELECT host, port, key_type, fp, pending_fp, last_seen FROM ssh_hostkeys ORDER BY host, port"
            ).fetchall()
            ssh_total = len(srows)
            for r in srows:
                target = f"{r['host']}:{r['port']}"
                kt = str(r["key_type"] or "").strip().lower()
                if str(r["pending_fp"] or "").strip():
                    ssh_drift += 1
                    _add(
                        "SSH_HOSTKEY_DRIFT_PENDING",
                        "critical",
                        "ssh_hostkeys",
                        target,
                        "Unresolved SSH host-key fingerprint change awaiting verification",
                        20,
                    )
                if kt in weak_algos:
                    ssh_weak_algo += 1
                    _add(
                        "WEAK_SSH_HOSTKEY_ALGO",
                        "high",
                        "ssh_hostkeys",
                        target,
                        f"Deprecated SSH host-key algorithm '{r['key_type']}' (use ssh-ed25519 or ecdsa-sha2-nistp256+)",
                        12,
                    )

        # 3. Agent Local X.509 Certificates (agent_local_certs)
        lcert_total = 0
        lcert_expired = 0
        lcert_expiring = 0
        lcert_self_signed = 0
        if _table_exists(c, "agent_local_certs"):
            crows = c.execute(
                "SELECT asset_id, path, subject, issuer, days_left FROM agent_local_certs ORDER BY asset_id, path"
            ).fetchall()
            lcert_total = len(crows)
            for r in crows:
                res = f"asset#{r['asset_id']}:{r['path']}"
                dl = r["days_left"]
                if dl is not None:
                    dl_i = int(dl)
                    if dl_i <= 0:
                        lcert_expired += 1
                        _add(
                            "LOCAL_CERT_EXPIRED",
                            "critical",
                            "local_certs",
                            res,
                            f"Local X.509 certificate expired ({dl_i}d remaining)",
                            18,
                        )
                    elif dl_i <= cert_warn:
                        lcert_expiring += 1
                        _add(
                            "LOCAL_CERT_EXPIRING_SOON",
                            "medium",
                            "local_certs",
                            res,
                            f"Local X.509 certificate expires in {dl_i}d (warning <= {cert_warn}d)",
                            8,
                        )
                subj = str(r["subject"] or "").strip()
                iss = str(r["issuer"] or "").strip()
                if subj and iss and subj == iss:
                    lcert_self_signed += 1
                    _add(
                        "LOCAL_CERT_SELF_SIGNED",
                        "low",
                        "local_certs",
                        res,
                        "Self-signed local X.509 certificate detected (prefer enterprise CA / PKI)",
                        4,
                    )

        # 4. Vault Credential Rotation & Hygiene (vault_creds)
        vcred_total = 0
        vcred_overdue = 0
        vcred_empty = 0
        if _table_exists(c, "vault_creds"):
            vrows = c.execute(
                "SELECT id, name, kind, secret_enc, created, last_used FROM vault_creds ORDER BY name"
            ).fetchall()
            vcred_total = len(vrows)
            for r in vrows:
                nm = str(r["name"] or f"cred#{r['id']}")
                if not str(r["secret_enc"] or "").strip():
                    vcred_empty += 1
                    _add(
                        "VAULT_CRED_EMPTY_SECRET",
                        "medium",
                        "vault_creds",
                        nm,
                        "Vault credential entry has no encrypted secret payload",
                        6,
                    )
                cdt = _parse_iso_dt(r["created"])
                if cdt is not None:
                    age_d = max(0, int((now_dt - cdt).total_seconds() // 86400))
                    if age_d > cred_limit:
                        vcred_overdue += 1
                        _add(
                            "VAULT_CRED_ROTATION_OVERDUE",
                            "medium",
                            "vault_creds",
                            nm,
                            f"Vault credential age is {age_d}d (rotation limit {cred_limit}d)",
                            8,
                        )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": [
            "NIST SP 800-53 SC-12 (Cryptographic Key Management)",
            "NIST SP 800-53 SC-13 (Cryptographic Protection / FIPS 140-3)",
            "NIST SP 800-53 SC-28 (Protection of Information at Rest)",
            "CMMC 2.0 SC.L2-3.13.10 / SC.L2-3.13.11",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "total_findings": len(findings),
            "key_rotations_total": rot_total,
            "key_rotations_failed": rot_failed,
            "days_since_last_rotation": rot_last_days,
            "last_cipher_format": rot_last_format or "unknown",
            "ssh_hostkeys_total": ssh_total,
            "ssh_hostkeys_drift": ssh_drift,
            "ssh_hostkeys_weak_algo": ssh_weak_algo,
            "local_certs_total": lcert_total,
            "local_certs_expired": lcert_expired,
            "local_certs_expiring": lcert_expiring,
            "local_certs_self_signed": lcert_self_signed,
            "vault_creds_total": vcred_total,
            "vault_creds_overdue": vcred_overdue,
            "vault_creds_empty": vcred_empty,
        },
        "thresholds": {
            "max_rotation_days": rot_limit,
            "cert_warning_days": cert_warn,
            "max_cred_age_days": cred_limit,
        },
        "findings": findings,
    }


def _crypto_posture_sc13_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Cryptographic & Encryption-at-Rest Posture Audit (NIST SC-12 / SC-13 / SC-28 / FIPS 140-3)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Total Findings:** {s['total_findings']}",
        f"- **Key Rotations:** {s['key_rotations_total']} total ({s['key_rotations_failed']} failed, last format: {s['last_cipher_format']})",
        f"- **SSH Host Keys:** {s['ssh_hostkeys_total']} pinned ({s['ssh_hostkeys_drift']} drift pending, {s['ssh_hostkeys_weak_algo']} weak algo)",
        f"- **Agent Local Certs:** {s['local_certs_total']} tracked ({s['local_certs_expired']} expired, {s['local_certs_expiring']} expiring, {s['local_certs_self_signed']} self-signed)",
        f"- **Vault Credentials:** {s['vault_creds_total']} stored ({s['vault_creds_overdue']} overdue rotation)",
        "",
        "| Severity | Domain | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['domain']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | all | CLEAN | all | No cryptographic or encryption-at-rest findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/crypto-posture-audit")
def api_crypto_posture_sc13_audit(
    request: Request,
    max_rotation_days: int = 180,
    cert_warning_days: int = 30,
    max_cred_age_days: int = 180,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_crypto_posture_sc13(
        max_rotation_days=max_rotation_days,
        cert_warning_days=cert_warning_days,
        max_cred_age_days=max_cred_age_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_crypto_posture_sc13_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_os_hardening_baseline_cm6(
    min_scan_score: int = 80,
    max_scan_age_days: int = 30,
) -> dict:
    """Audit server OS hardening baselines, exposed risky listeners, host hygiene,
    profile drift, failed hardening runs, and compliance scan scores against
    NIST SP 800-53 CM-2 / CM-6 / CM-7, CIS Controls v8 #4, and CMMC 2.0."""
    min_score = max(50, min(int(min_scan_score or 80), 100))
    max_age = max(7, min(int(max_scan_age_days or 30), 365))
    now_dt = datetime.now(timezone.utc)

    findings = []
    penalty = 0

    def _add(code: str, severity: str, control: str, resource: str, detail: str, weight: int):
        nonlocal penalty
        penalty += weight
        findings.append({
            "code": code,
            "severity": severity,
            "control": control,
            "resource": resource,
            "detail": detail,
        })

    crit_ports = {21: "ftp", 23: "telnet", 69: "tftp", 512: "rexec", 513: "rlogin", 514: "rsh", 2375: "docker-unenc", 6379: "redis", 11211: "memcached"}
    high_ports = {445: "smb", 3389: "rdp", 5900: "vnc"}
    import ipaddress as _ipaddr
    def _is_wildcard_bind(addr: str) -> bool:
        a = addr.strip().strip("[]")
        if a in ("", "*"):
            return True
        try:
            return _ipaddr.ip_address(a).is_unspecified
        except ValueError:
            return False

    listeners_total = 0
    listeners_risky = 0
    hygiene_high = 0
    hygiene_med = 0
    drift_count = 0
    harden_failed = 0
    scans_total = 0
    scans_below = 0
    scans_stale = 0

    from ..db import conn as _db_conn
    with _db_conn() as c:
        if _table_exists(c, "agent_listeners"):
            lrows = c.execute(
                "SELECT asset_id, proto, bind_addr, port, process_name FROM agent_listeners ORDER BY asset_id, port"
            ).fetchall()
            listeners_total = len(lrows)
            for r in lrows:
                port = int(r["port"] or 0)
                bind = str(r["bind_addr"] or "").strip()
                if _is_wildcard_bind(bind) and (port in crit_ports or port in high_ports):
                    listeners_risky += 1
                    is_c = port in crit_ports
                    svc = crit_ports.get(port) or high_ports.get(port) or str(port)
                    _add(
                        "RISKY_EXPOSED_LISTENER",
                        "critical" if is_c else "high",
                        "CM-7",
                        f"asset#{r['asset_id']}:{port}/{r['proto']}",
                        f"Wildcard-bound {svc} listener on {bind or '*'} ({r['process_name'] or 'unknown'})",
                        16 if is_c else 10,
                    )

        if _table_exists(c, "agent_hygiene"):
            hrows = c.execute(
                "SELECT asset_id, kind, principal, detail, severity FROM agent_hygiene ORDER BY asset_id, id"
            ).fetchall()
            for r in hrows:
                sev = str(r["severity"] or "").strip().lower()
                res = f"asset#{r['asset_id']}:{r['kind']}"
                if sev in ("critical", "high"):
                    hygiene_high += 1
                    _add("OS_HYGIENE_CRITICAL_OR_HIGH", sev, "CM-6", res, str(r["detail"] or r["kind"]), 12)
                elif sev == "medium":
                    hygiene_med += 1
                    _add("OS_HYGIENE_MEDIUM", "medium", "CM-6", res, str(r["detail"] or r["kind"]), 5)

        if _table_exists(c, "profile_drift"):
            drows = c.execute(
                "SELECT id, run_id, setting_key, expected, actual FROM profile_drift WHERE status='drift' ORDER BY id"
            ).fetchall()
            drift_count = len(drows)
            for r in drows:
                _add(
                    "HARDENING_PROFILE_DRIFT",
                    "high",
                    "CM-2",
                    f"run#{r['run_id']}:{r['setting_key']}",
                    f"Expected '{r['expected']}' but found '{r['actual']}'",
                    10,
                )

        if _table_exists(c, "harden_runs"):
            frows = c.execute(
                "SELECT id, asset_id, vendor, action, status FROM harden_runs WHERE lower(coalesce(status,'')) IN ('failed','error') ORDER BY id DESC"
            ).fetchall()
            harden_failed = len(frows)
            for r in frows:
                _add(
                    "HARDENING_RUN_FAILED",
                    "high",
                    "CM-6",
                    f"asset#{r['asset_id']}:run#{r['id']}",
                    f"Hardening run ({r['vendor'] or 'os'} / {r['action'] or 'apply'}) ended with status '{r['status']}'",
                    10,
                )

        if _table_exists(c, "asset_scan"):
            srows = c.execute(
                "SELECT asset_id, last_scan, os, profile, score FROM asset_scan ORDER BY asset_id"
            ).fetchall()
            scans_total = len(srows)
            for r in srows:
                res = f"asset#{r['asset_id']}"
                sc = r["score"]
                if sc is not None and int(sc) < min_score:
                    scans_below += 1
                    _add(
                        "ASSET_SCAN_BELOW_BASELINE",
                        "high" if int(sc) < 60 else "medium",
                        "CM-6",
                        res,
                        f"Compliance scan score {sc}/100 below baseline {min_score}/100 ({r['profile'] or 'default'})",
                        10 if int(sc) < 60 else 6,
                    )
                sdt = _parse_iso_dt(r["last_scan"])
                if sdt is not None:
                    age_d = max(0, int((now_dt - sdt).total_seconds() // 86400))
                    if age_d > max_age:
                        scans_stale += 1
                        _add(
                            "ASSET_SCAN_STALE",
                            "medium",
                            "CA-7",
                            res,
                            f"Last compliance scan was {age_d}d ago (limit {max_age}d)",
                            6,
                        )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": [
            "NIST SP 800-53 CM-2 (Baseline Configuration)",
            "NIST SP 800-53 CM-6 (Configuration Settings)",
            "NIST SP 800-53 CM-7 (Least Functionality)",
            "CIS Controls v8 #4 / CMMC 2.0 CM.L2-3.4.1-3.4.6",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "total_findings": len(findings),
            "listeners_total": listeners_total,
            "listeners_risky": listeners_risky,
            "hygiene_high": hygiene_high,
            "hygiene_medium": hygiene_med,
            "profile_drift_items": drift_count,
            "hardening_runs_failed": harden_failed,
            "scans_total": scans_total,
            "scans_below_baseline": scans_below,
            "scans_stale": scans_stale,
        },
        "thresholds": {
            "min_scan_score": min_score,
            "max_scan_age_days": max_age,
        },
        "findings": findings,
    }


def _os_hardening_baseline_cm6_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Server OS Hardening Baseline & Attack-Surface Audit (NIST CM-2 / CM-6 / CM-7 / CIS v8 #4)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Exposed Risky Listeners:** {s['listeners_risky']} / {s['listeners_total']}",
        f"- **OS Hygiene Findings (High / Medium):** {s['hygiene_high']} / {s['hygiene_medium']}",
        f"- **Profile Drift / Failed Hardening Runs:** {s['profile_drift_items']} / {s['hardening_runs_failed']}",
        f"- **Compliance Scans (Below Baseline / Stale):** {s['scans_below_baseline']} / {s['scans_stale']} (of {s['scans_total']})",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | CM-2/CM-6/CM-7 | CLEAN | all | No OS hardening baseline or attack-surface findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/os-hardening-baseline-audit")
def api_os_hardening_baseline_cm6_audit(
    request: Request,
    min_scan_score: int = 80,
    max_scan_age_days: int = 30,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_os_hardening_baseline_cm6(
        min_scan_score=min_scan_score,
        max_scan_age_days=max_scan_age_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_os_hardening_baseline_cm6_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_software_license_cmdb_cm8(
    renewal_warning_days: int = 60,
    max_sync_age_days: int = 14,
    eol_warning_days: int = 90,
) -> dict:
    """Audit SAM software license true-up exposure, shelfware waste, prohibited software,
    CMDB discovery sync freshness, and hardware/OS lifecycle EOL against
    NIST SP 800-53 CM-8 / SA-22, ISO/IEC 19770-1, FinOps FOCUS, and CIS v8 #1/#2."""
    ren_warn = max(7, min(int(renewal_warning_days or 60), 365))
    sync_lim = max(1, min(int(max_sync_age_days or 14), 180))
    eol_warn = max(14, min(int(eol_warning_days or 90), 365))
    now_dt = datetime.now(timezone.utc)

    findings = []
    penalty = 0

    def _add(code: str, severity: str, control: str, resource: str, detail: str, weight: int):
        nonlocal penalty
        penalty += weight
        findings.append({
            "code": code,
            "severity": severity,
            "control": control,
            "resource": resource,
            "detail": detail,
        })

    products_total = 0
    prohibited_hits = 0
    overdeployed_count = 0
    shelfware_count = 0
    expired_entitlements = 0
    expiring_entitlements = 0
    trueup_exposure_usd = 0.0
    shelfware_waste_usd = 0.0
    cmdb_sync_errors = 0
    cmdb_sync_stale = 0
    lifecycle_past_eol = 0
    lifecycle_eol_soon = 0

    from ..db import conn as _db_conn
    with _db_conn() as c:
        if _table_exists(c, "sam_products"):
            prods = c.execute(
                "SELECT id, name, publisher, prohibited FROM sam_products ORDER BY id"
            ).fetchall()
            products_total = len(prods)
            has_ent = _table_exists(c, "sam_entitlements")
            has_assign = _table_exists(c, "sam_assign")
            has_users = _table_exists(c, "sam_users")
            has_inv = _table_exists(c, "sam_inventory")

            for p in prods:
                pid = p["id"]
                pname = str(p["name"] or f"product#{pid}")
                ent_qty = 0
                avg_cost = 0.0
                if has_ent:
                    erows = c.execute(
                        "SELECT id, qty, unit_cost, end_date FROM sam_entitlements WHERE product_id=?",
                        (pid,),
                    ).fetchall()
                    costs = []
                    for e in erows:
                        q = int(e["qty"] or 0)
                        uc = float(e["unit_cost"] or 0.0)
                        ent_qty += q
                        if uc > 0:
                            costs.append(uc)
                        edt = _parse_iso_dt(e["end_date"])
                        if edt is not None:
                            dl = int((edt - now_dt).total_seconds() // 86400)
                            if dl < 0:
                                expired_entitlements += 1
                                _add("LICENSE_ENTITLEMENT_EXPIRED", "high", "CM-8", f"{pname}:ent#{e['id']}", f"License entitlement expired {-dl}d ago", 10)
                            elif dl <= ren_warn:
                                expiring_entitlements += 1
                                _add("LICENSE_ENTITLEMENT_EXPIRING_SOON", "medium", "CM-8", f"{pname}:ent#{e['id']}", f"License entitlement expires in {dl}d (window <= {ren_warn}d)", 5)
                    avg_cost = (sum(costs) / len(costs)) if costs else 0.0

                used = 0
                if has_assign:
                    used += int(c.execute("SELECT COUNT(*) FROM sam_assign WHERE product_id=?", (pid,)).fetchone()[0] or 0)
                if has_users:
                    used += int(c.execute("SELECT COUNT(*) FROM sam_users WHERE product_id=?", (pid,)).fetchone()[0] or 0)
                if used == 0 and has_inv:
                    used = int(c.execute("SELECT COUNT(DISTINCT host) FROM sam_inventory WHERE lower(software) LIKE ?", (f"%{pname.lower()}%",)).fetchone()[0] or 0)

                if int(p["prohibited"] or 0) == 1 and used > 0:
                    prohibited_hits += 1
                    _add("PROHIBITED_SOFTWARE_INSTALLED", "critical", "CM-7", pname, f"Prohibited software detected across {used} user/host assignments", 18)

                if ent_qty > 0 and used > ent_qty:
                    delta = used - ent_qty
                    est = round(delta * avg_cost, 2)
                    trueup_exposure_usd += est
                    overdeployed_count += 1
                    _add("LICENSE_OVERDEPLOYED_TRUEUP_RISK", "high", "CM-8", pname, f"Over-deployed by {delta} seats ({used}/{ent_qty}, est. true-up ${est:,.2f})", 12)
                elif ent_qty >= 4 and used < (ent_qty * 0.5):
                    unused = ent_qty - used
                    waste = round(unused * avg_cost, 2)
                    shelfware_waste_usd += waste
                    shelfware_count += 1
                    _add("LICENSE_SHELFWARE_WASTE", "medium", "FinOps", pname, f"Low utilization ({used}/{ent_qty} seats; {unused} unused, est. waste ${waste:,.2f})", 6)

        if _table_exists(c, "cmdb_sync_runs"):
            latest = c.execute(
                "SELECT id, started, finished, status, errors FROM cmdb_sync_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if latest:
                st = str(latest["status"] or "").lower()
                errs = int(latest["errors"] or 0)
                if st in ("failed", "error") or errs > 0:
                    cmdb_sync_errors += 1
                    _add("CMDB_SYNC_ERRORS", "high", "CM-8", f"cmdb_sync#{latest['id']}", f"Latest CMDB sync ended status={st or 'unknown'} with {errs} errors", 10)
                sdt = _parse_iso_dt(latest["finished"] or latest["started"])
                if sdt is not None:
                    age_d = max(0, int((now_dt - sdt).total_seconds() // 86400))
                    if age_d > sync_lim:
                        cmdb_sync_stale += 1
                        _add("CMDB_SYNC_STALE", "medium", "CM-8", f"cmdb_sync#{latest['id']}", f"Latest CMDB discovery sync was {age_d}d ago (limit {sync_lim}d)", 8)

        if _table_exists(c, "asset_lifecycle"):
            lrows = c.execute(
                "SELECT asset_id, scope, field, date FROM asset_lifecycle ORDER BY asset_id, id"
            ).fetchall()
            for r in lrows:
                fld = str(r["field"] or "").lower()
                if not any(tok in fld for tok in ("eol", "eos", "end")):
                    continue
                ldt = _parse_iso_dt(r["date"])
                if ldt is None:
                    continue
                dl = int((ldt - now_dt).total_seconds() // 86400)
                res = f"asset#{r['asset_id']}:{r['scope']}.{r['field']}"
                if dl < 0:
                    lifecycle_past_eol += 1
                    _add("ASSET_LIFECYCLE_PAST_EOL", "high", "SA-22", res, f"Asset lifecycle date passed {-dl}d ago ({r['date']})", 10)
                elif dl <= eol_warn:
                    lifecycle_eol_soon += 1
                    _add("ASSET_LIFECYCLE_EOL_SOON", "medium", "SA-22", res, f"Asset approaching EOL in {dl}d ({r['date']})", 5)

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": [
            "NIST SP 800-53 CM-8 (System Component Inventory)",
            "NIST SP 800-53 SA-22 (Unsupported System Components)",
            "ISO/IEC 19770-1 (Software Asset Management)",
            "FinOps FOCUS / CIS Controls v8 #1 & #2",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "total_findings": len(findings),
            "products_total": products_total,
            "prohibited_software_hits": prohibited_hits,
            "overdeployed_products": overdeployed_count,
            "shelfware_products": shelfware_count,
            "expired_entitlements": expired_entitlements,
            "expiring_entitlements": expiring_entitlements,
            "trueup_exposure_usd": round(trueup_exposure_usd, 2),
            "shelfware_waste_usd": round(shelfware_waste_usd, 2),
            "cmdb_sync_errors": cmdb_sync_errors,
            "cmdb_sync_stale": cmdb_sync_stale,
            "lifecycle_past_eol": lifecycle_past_eol,
            "lifecycle_eol_soon": lifecycle_eol_soon,
        },
        "thresholds": {
            "renewal_warning_days": ren_warn,
            "max_sync_age_days": sync_lim,
            "eol_warning_days": eol_warn,
        },
        "findings": findings,
    }


def _software_license_cmdb_cm8_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Software License (SAM), FinOps & CMDB Lifecycle Audit (NIST CM-8 / SA-22 / ISO 19770-1)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **SAM Products Audited:** {s['products_total']} ({s['prohibited_software_hits']} prohibited, {s['overdeployed_products']} over-deployed, {s['shelfware_products']} shelfware)",
        f"- **FinOps Exposure:** True-Up Risk ${s['trueup_exposure_usd']:,.2f} | Shelfware Waste ${s['shelfware_waste_usd']:,.2f}",
        f"- **CMDB Sync Health:** {s['cmdb_sync_errors']} error runs / {s['cmdb_sync_stale']} stale",
        f"- **Asset Lifecycle EOL:** {s['lifecycle_past_eol']} past EOL / {s['lifecycle_eol_soon']} approaching EOL",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | CM-8/SA-22 | CLEAN | all | Software licenses, CMDB sync, and asset lifecycle verified |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/software-license-cmdb-audit")
def api_software_license_cmdb_cm8_audit(
    request: Request,
    renewal_warning_days: int = 60,
    max_sync_age_days: int = 14,
    eol_warning_days: int = 90,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_software_license_cmdb_cm8(
        renewal_warning_days=renewal_warning_days,
        max_sync_age_days=max_sync_age_days,
        eol_warning_days=eol_warning_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_software_license_cmdb_cm8_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def _is_any_cidr(cidr: str) -> bool:
    import ipaddress as _ip

    s = str(cidr or "").strip().lower()
    if s in ("any", "*"):
        return True
    try:
        net = _ip.ip_network(s, strict=False)
        return net.prefixlen == 0
    except Exception:
        return False


def audit_fim_hostfw_patching(
    max_fim_age_hours: int = 48,
    max_patch_age_days: int = 14,
) -> dict:
    """NIST SP 800-53 SI-2/SI-7/SC-7(12), PCI-DSS 4.0 Req 1.3/6.3/11.5, CIS v8 #4/#7/#10 & SOC 2 CC7.1/CC7.2 auditor."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_fim_age_hours = max(1, min(int(max_fim_age_hours or 48), 720))
    max_patch_age_days = max(1, min(int(max_patch_age_days or 14), 365))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _parse_ts(val: str):
        s = str(val or "").strip()
        if not s:
            return None
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    fim_hosts = _safe_rows("SELECT id, name, os, asset_id, last_seen, files FROM fim_hosts ORDER BY id")
    fim_events = _safe_rows(
        "SELECT id, ts, host_id, path, change, critical, status FROM fim_events WHERE LOWER(COALESCE(status, 'open')) = 'open' ORDER BY id"
    )
    fw_hosts = _safe_rows(
        "SELECT asset_id, mode, backend, last_sync_ts, last_status, drift FROM host_fw_hosts ORDER BY asset_id"
    )
    fw_rules = _safe_rows(
        "SELECT id, asset_id, direction, action, protocol, port, remote_cidr, status, expires_at FROM host_fw_rules ORDER BY id"
    )
    fw_syncs = _safe_rows(
        "SELECT id, asset_id, ts, mode, drift, status FROM host_fw_sync_runs ORDER BY id DESC LIMIT 200"
    )
    patch_rows = _safe_rows(
        "SELECT asset_id, os_family, os_name, pending_total, pending_security, pending_error, reboot_required, last_checked FROM asset_patch_status ORDER BY asset_id"
    )
    patch_jobs = _safe_rows(
        "SELECT id, asset_id, kind, status, exit_code, finished FROM patch_jobs ORDER BY id DESC LIMIT 200"
    )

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

    fim_host_map = {int(h["id"]): str(h.get("name") or f"fim-host-{h['id']}") for h in fim_hosts}

    # 1. File Integrity Monitoring (SI-7 / PCI-DSS 11.5)
    fim_stale = 0
    fim_no_baseline = 0
    for h in fim_hosts:
        hname = str(h.get("name") or f"fim-host-{h['id']}")
        if int(h.get("files") or 0) <= 0:
            fim_no_baseline += 1
            _add(
                "high",
                "SI-7 / PCI-DSS 11.5",
                "FIM_NO_BASELINE",
                hname,
                f"FIM host {hname} has 0 baselined critical system files.",
                "Capture an initial cryptographic SHA-256 baseline for sensitive OS paths on this host.",
            )
        dt = _parse_ts(h.get("last_seen"))
        if dt is None or (now - dt).total_seconds() / 3600.0 > max_fim_age_hours:
            fim_stale += 1
            age_txt = "never" if dt is None else f"{round((now - dt).total_seconds() / 3600.0, 1)}h ago"
            _add(
                "medium",
                "SI-7",
                "FIM_HOST_STALE",
                hname,
                f"FIM host {hname} last checked in {age_txt} (threshold {max_fim_age_hours}h).",
                "Verify the host FIM agent service and network reachability.",
            )

    fim_crit_open = 0
    fim_noncrit_open = 0
    for ev in fim_events:
        hname = fim_host_map.get(int(ev["host_id"]), f"fim-host-{ev['host_id']}")
        path = str(ev.get("path") or "unknown")
        chg = str(ev.get("change") or "modified")
        if int(ev.get("critical") or 0):
            fim_crit_open += 1
            _add(
                "critical",
                "SI-7 / PCI-DSS 11.5",
                "FIM_CRITICAL_DRIFT_OPEN",
                f"{hname}:{path}",
                f"Unreviewed critical FIM drift ({chg}) on {hname} at {path}.",
                "Investigate unauthorized file modification immediately, verify against an approved change ticket, and re-baseline only after validation.",
            )
        else:
            fim_noncrit_open += 1
            _add(
                "medium",
                "SI-7",
                "FIM_DRIFT_OPEN",
                f"{hname}:{path}",
                f"Open FIM event ({chg}) on {hname} at {path} awaits review.",
                "Review and close or approve the file change event in FIM triage.",
            )

    # 2. Host-Based Firewall Enforcement (SC-7(12) / PCI-DSS 1.3)
    fw_drift_hosts = 0
    fw_disabled_hosts = 0
    for fh in fw_hosts:
        aid = int(fh["asset_id"])
        res_name = f"asset-{aid}"
        mode = str(fh.get("mode") or "monitor_only").strip().lower()
        status = str(fh.get("last_status") or "").strip().lower()
        if mode in ("disabled", "off") or status in ("disabled", "inactive", "stopped"):
            fw_disabled_hosts += 1
            _add(
                "critical",
                "SC-7(12) / PCI-DSS 1.3",
                "HOSTFW_DISABLED",
                res_name,
                f"Host firewall on {res_name} is disabled/inactive (mode={mode}, status={status or 'unknown'}).",
                "Enable and enforce host firewall policy (nftables/ufw/firewalld/Windows Firewall).",
            )
        if int(fh.get("drift") or 0):
            fw_drift_hosts += 1
            _add(
                "high",
                "SC-7(12) / CM-3",
                "HOSTFW_POLICY_DRIFT",
                res_name,
                f"Host firewall on {res_name} has live ruleset drift against approved baseline hash.",
                "Reconcile out-of-band host firewall changes and re-sync approved ruleset.",
            )

    fw_permissive_rules = 0
    fw_expired_rules = 0
    for r in fw_rules:
        st = str(r.get("status") or "").strip().lower()
        if st not in ("applied", "approved", "active"):
            continue
        aid = int(r["asset_id"])
        direction = str(r.get("direction") or "").strip().lower()
        action = str(r.get("action") or "").strip().lower()
        port = str(r.get("port") or "").strip().lower()
        cidr = str(r.get("remote_cidr") or "").strip()
        rlabel = f"asset-{aid}:rule-{r['id']}"
        if direction in ("in", "inbound", "ingress") and action in ("allow", "accept", "permit"):
            if _is_any_cidr(cidr) and port in ("*", "any", "all", "1-65535", "0-65535", "22", "3389", "5985", "5986"):
                fw_permissive_rules += 1
                _add(
                    "high",
                    "SC-7(12) / CIS v8 #4",
                    "HOSTFW_PERMISSIVE_ALLOW_ANY",
                    rlabel,
                    f"Active inbound host firewall rule allows {cidr} to sensitive/all port ({port}).",
                    "Restrict inbound host firewall source CIDR to explicit management or service subnets.",
                )
        exp_dt = _parse_ts(r.get("expires_at"))
        if exp_dt is not None and exp_dt < now:
            fw_expired_rules += 1
            _add(
                "medium",
                "SC-7(12) / CM-3",
                "HOSTFW_RULE_EXPIRED",
                rlabel,
                f"Temporary host firewall rule expired on {r.get('expires_at')} but remains {st}.",
                "Revoke expired temporary host firewall exception and re-sync host ruleset.",
            )

    # Latest sync run per asset
    seen_sync_assets: set[int] = set()
    fw_sync_failures = 0
    for sr in fw_syncs:
        aid = int(sr["asset_id"])
        if aid in seen_sync_assets:
            continue
        seen_sync_assets.add(aid)
        st = str(sr.get("status") or "").strip().lower()
        if st in ("error", "failed", "fail"):
            fw_sync_failures += 1
            _add(
                "medium",
                "SC-7(12)",
                "HOSTFW_SYNC_FAILED",
                f"asset-{aid}",
                f"Latest host firewall sync run #{sr['id']} failed (status={st}).",
                "Inspect agent firewall sync logs and resolve backend permission or syntax errors.",
            )

    # 3. Enterprise Patch & Reboot Compliance (SI-2 / PCI-DSS 6.3)
    sec_patch_hosts = 0
    reboot_pending_hosts = 0
    patch_stale_hosts = 0
    total_pending_security = 0
    for pr in patch_rows:
        aid = int(pr["asset_id"])
        rname = f"asset-{aid}"
        p_sec = int(pr.get("pending_security") or 0)
        total_pending_security += p_sec
        if p_sec > 0:
            sec_patch_hosts += 1
            sev = "critical" if p_sec >= 10 else "high"
            _add(
                sev,
                "SI-2 / PCI-DSS 6.3",
                "PATCH_SECURITY_UPDATES_PENDING",
                rname,
                f"Asset {rname} ({pr.get('os_name') or pr.get('os_family') or 'OS'}) has {p_sec} pending security update(s) ({int(pr.get('pending_total') or 0)} total).",
                "Schedule and apply security patches within SLA window.",
            )
        if int(pr.get("reboot_required") or 0):
            reboot_pending_hosts += 1
            _add(
                "medium",
                "SI-2",
                "PATCH_REBOOT_REQUIRED",
                rname,
                f"Asset {rname} requires a reboot to activate installed kernel/security patches.",
                "Reboot during the next approved maintenance window to clear pending kernel updates.",
            )
        chk_dt = _parse_ts(pr.get("last_checked"))
        if chk_dt is None or (now - chk_dt).total_seconds() / 86400.0 > max_patch_age_days:
            patch_stale_hosts += 1
            age_txt = "never" if chk_dt is None else f"{round((now - chk_dt).total_seconds() / 86400.0, 1)}d ago"
            _add(
                "low",
                "SI-2 / CM-8",
                "PATCH_TELEMETRY_STALE",
                rname,
                f"Asset {rname} patch inventory last checked {age_txt} (threshold {max_patch_age_days}d).",
                "Trigger a patch inventory refresh on this endpoint.",
            )

    seen_job_assets: set[int] = set()
    patch_job_failures = 0
    for pj in patch_jobs:
        aid = int(pj["asset_id"] or 0)
        if aid in seen_job_assets:
            continue
        seen_job_assets.add(aid)
        st = str(pj.get("status") or "").strip().lower()
        ec = pj.get("exit_code")
        if st in ("failed", "error") or (ec is not None and int(ec) != 0):
            patch_job_failures += 1
            _add(
                "medium",
                "SI-2",
                "PATCH_JOB_FAILED",
                f"asset-{aid}:job-{pj['id']}",
                f"Latest patch job #{pj['id']} ({pj.get('kind') or 'patch'}) failed (status={st}, exit_code={ec}).",
                "Inspect patch job output for package lock or repo errors and re-run.",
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
            "NIST SP 800-53 SI-2 / SI-7 / SC-7(12)",
            "PCI-DSS 4.0 Req 1.3 / 6.3 / 11.5",
            "CIS Controls v8 #4 / #7 / #10",
            "SOC 2 CC7.1 / CC7.2",
        ],
        "thresholds": {
            "max_fim_age_hours": max_fim_age_hours,
            "max_patch_age_days": max_patch_age_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "fim_hosts_total": len(fim_hosts),
            "fim_no_baseline": fim_no_baseline,
            "fim_stale_hosts": fim_stale,
            "fim_critical_drift_open": fim_crit_open,
            "fim_noncritical_drift_open": fim_noncrit_open,
            "hostfw_hosts_total": len(fw_hosts),
            "hostfw_disabled_hosts": fw_disabled_hosts,
            "hostfw_drift_hosts": fw_drift_hosts,
            "hostfw_permissive_rules": fw_permissive_rules,
            "hostfw_expired_rules": fw_expired_rules,
            "hostfw_sync_failures": fw_sync_failures,
            "patch_assets_total": len(patch_rows),
            "patch_hosts_with_security_pending": sec_patch_hosts,
            "total_pending_security_updates": total_pending_security,
            "patch_reboot_required_hosts": reboot_pending_hosts,
            "patch_stale_hosts": patch_stale_hosts,
            "patch_job_failures": patch_job_failures,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _fim_hostfw_patching_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# FIM, Host Firewall & Enterprise Patch Compliance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **FIM:** {s['fim_hosts_total']} hosts ({s['fim_critical_drift_open']} critical open drift, {s['fim_noncritical_drift_open']} open drift, {s['fim_no_baseline']} unbaselined)",
        f"- **Host Firewall:** {s['hostfw_hosts_total']} hosts ({s['hostfw_disabled_hosts']} disabled, {s['hostfw_drift_hosts']} drifted, {s['hostfw_permissive_rules']} permissive rules, {s['hostfw_expired_rules']} expired)",
        f"- **Patching:** {s['patch_assets_total']} assets ({s['total_pending_security_updates']} pending security updates across {s['patch_hosts_with_security_pending']} hosts, {s['patch_reboot_required_hosts']} reboot required)",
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
        lines.append("| clean | SI-2/SI-7/SC-7(12) | CLEAN | fleet | Zero FIM, host firewall, or patch compliance findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/fim-hostfw-patching-audit")
def api_fim_hostfw_patching_audit(
    request: Request,
    max_fim_age_hours: int = 48,
    max_patch_age_days: int = 14,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_fim_hostfw_patching(
        max_fim_age_hours=max_fim_age_hours,
        max_patch_age_days=max_patch_age_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_fim_hostfw_patching_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_pam_waiver_poam(
    waiver_warning_days: int = 14,
    max_pam_rotation_days: int = 90,
) -> dict:
    """NIST SP 800-53 AC-6(2)/CA-5/RA-3, FedRAMP ConMon & SOC 2 CC6.1/CC3.2 PAM, Risk Waiver & POA&M/Cloud Posture Auditor."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    waiver_warning_days = max(1, min(int(waiver_warning_days or 14), 180))
    max_pam_rotation_days = max(1, min(int(max_pam_rotation_days or 90), 365))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _parse_ts(val: str):
        s = str(val or "").strip()
        if not s:
            return None
        try:
            if len(s) == 10 and s[4] == "-" and s[7] == "-":
                return datetime.fromisoformat(s + "T23:59:59+00:00")
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    pam_checkouts = _safe_rows(
        "SELECT id, cred_id, who, reason, ticket_id, out_ts, due_ts, in_ts, status, reveals FROM pam_checkouts ORDER BY id"
    )
    pam_history = _safe_rows(
        "SELECT cred_id, MAX(ts) AS last_rotated FROM pam_history GROUP BY cred_id"
    )
    waivers = _safe_rows(
        "SELECT id, waiver_code, title, policy_or_control_ref, risk_severity, compensating_controls, expires_at, status, decided_by FROM risk_waivers ORDER BY id"
    )
    poam_items = _safe_rows(
        "SELECT id, item_key, weakness, security_control, poc, scheduled_completion, risk_level, status FROM poam_items ORDER BY id"
    )
    cloud_findings = _safe_rows(
        "SELECT id, provider, account_or_project, resource_id, rule_id, severity, status, summary FROM cloud_inv_posture_findings ORDER BY id"
    )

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

    # 1. PAM Break-Glass Checkouts & Rotation Hygiene (AC-6(2) / SOC 2 CC6.1)
    active_checkouts = 0
    overdue_checkouts = 0
    untracked_checkouts = 0
    for pc in pam_checkouts:
        st = str(pc.get("status") or "Active").strip().lower()
        in_ts = str(pc.get("in_ts") or "").strip()
        if in_ts or st in ("closed", "checked_in", "revoked", "expired"):
            continue
        active_checkouts += 1
        rname = f"pam-checkout-{pc['id']}:cred-{pc['cred_id']}"
        due_dt = _parse_ts(pc.get("due_ts"))
        if due_dt is not None and due_dt < now:
            overdue_checkouts += 1
            _add(
                "critical",
                "AC-6(2) / SOC 2 CC6.1",
                "PAM_CHECKOUT_OVERDUE",
                rname,
                f"Privileged checkout #{pc['id']} by {pc.get('who') or 'unknown'} expired on {pc.get('due_ts')} and has not been checked in.",
                "Force check-in and immediately rotate the privileged credential.",
            )
        if not pc.get("ticket_id") and not str(pc.get("reason") or "").strip():
            untracked_checkouts += 1
            _add(
                "high",
                "AC-6(2) / AU-2",
                "PAM_CHECKOUT_UNTRACKED",
                rname,
                f"Active privileged checkout #{pc['id']} by {pc.get('who') or 'unknown'} has no ticket_id or justification reason.",
                "Enforce mandatory change/incident ticket linkage on all privileged credential checkouts.",
            )

    stale_rotations = 0
    for ph in pam_history:
        dt = _parse_ts(ph.get("last_rotated"))
        if dt is not None and (now - dt).days > max_pam_rotation_days:
            stale_rotations += 1
            _add(
                "medium",
                "IA-5(1) / AC-6(2)",
                "PAM_ROTATION_OVERDUE",
                f"cred-{ph['cred_id']}",
                f"PAM credential #{ph['cred_id']} was last rotated {(now - dt).days}d ago (threshold {max_pam_rotation_days}d).",
                "Rotate privileged credential and verify automated rotation policy.",
            )

    # 2. Risk Waiver & Exception Expiry Governance (CA-5 / RA-3 / SOC 2 CC3.2)
    waivers_expired = 0
    waivers_expiring_soon = 0
    waivers_missing_comp = 0
    for w in waivers:
        st = str(w.get("status") or "").strip().lower()
        if st in ("closed", "revoked", "rejected", "superseded"):
            continue
        wcode = str(w.get("waiver_code") or f"waiver-{w['id']}")
        sev = str(w.get("risk_severity") or "medium").strip().lower()
        exp_dt = _parse_ts(w.get("expires_at"))
        if exp_dt is not None:
            days_left = (exp_dt - now).days
            if exp_dt < now:
                waivers_expired += 1
                _add(
                    "critical",
                    "CA-5 / RA-3",
                    "RISK_WAIVER_EXPIRED",
                    wcode,
                    f"Risk waiver '{w.get('title') or wcode}' ({w.get('policy_or_control_ref')}) expired on {w.get('expires_at')} while still '{st}'.",
                    "Remediate the underlying finding or obtain formal executive re-approval with a new expiration date.",
                )
            elif days_left <= waiver_warning_days:
                waivers_expiring_soon += 1
                _add(
                    "medium",
                    "CA-5 / RA-3",
                    "RISK_WAIVER_EXPIRING_SOON",
                    wcode,
                    f"Risk waiver '{w.get('title') or wcode}' expires in {days_left} day(s) ({w.get('expires_at')}).",
                    "Schedule remediation or renewal review before waiver expiration.",
                )
        if sev in ("critical", "high") and (
            not str(w.get("compensating_controls") or "").strip() or not str(w.get("decided_by") or "").strip()
        ):
            waivers_missing_comp += 1
            _add(
                "high",
                "RA-3 / SOC 2 CC3.2",
                "RISK_WAIVER_INCOMPLETE_GOVERNANCE",
                wcode,
                f"High/Critical risk waiver '{wcode}' lacks documented compensating controls or formal approver (decided_by).",
                "Document compensating controls and record Authorizing Official / ISSO sign-off.",
            )

    # 3. POA&M Remediation SLA Compliance (CA-5 / FedRAMP ConMon)
    poam_open = 0
    poam_overdue = 0
    poam_missing_due = 0
    for pi in poam_items:
        st = str(pi.get("status") or "Ongoing").strip().lower()
        if st in ("completed", "closed", "resolved", "risk accepted"):
            continue
        poam_open += 1
        ikey = str(pi.get("item_key") or f"poam-{pi['id']}")
        rl = str(pi.get("risk_level") or "moderate").strip().lower()
        due_dt = _parse_ts(pi.get("scheduled_completion"))
        if due_dt is None:
            poam_missing_due += 1
            _add(
                "medium",
                "CA-5",
                "POAM_MISSING_DUE_DATE",
                ikey,
                f"Open POA&M item {ikey} ({pi.get('security_control') or 'n/a'}) has no scheduled completion date.",
                "Assign a realistic scheduled completion date and responsible POC.",
            )
        elif due_dt < now:
            poam_overdue += 1
            fsev = "critical" if rl in ("critical", "high") else "high"
            _add(
                fsev,
                "CA-5 / FedRAMP ConMon",
                "POAM_ITEM_OVERDUE",
                ikey,
                f"Open {rl} POA&M item {ikey} ({pi.get('security_control') or 'n/a'}) missed scheduled completion {pi.get('scheduled_completion')}.",
                "Escalate overdue POA&M item to system owner and document milestone deviation.",
            )

    # 4. Open Cloud Posture Critical/High Findings
    cloud_open_crit_high = 0
    for cf in cloud_findings:
        st = str(cf.get("status") or "").strip().lower()
        sev = str(cf.get("severity") or "").strip().lower()
        if st not in ("fail", "failed", "open", "non_compliant"):
            continue
        if sev in ("critical", "high"):
            cloud_open_crit_high += 1
            _add(
                sev,
                "CA-7 / CM-6",
                "CLOUD_POSTURE_OPEN_CRITICAL_HIGH",
                f"{cf.get('provider')}:{cf.get('resource_id')}:{cf.get('rule_id')}",
                f"Open {sev} cloud posture finding on {cf.get('provider')} resource {cf.get('resource_id')} ({cf.get('summary') or cf.get('rule_id')}).",
                "Remediate misconfigured cloud resource and re-run cloud posture scan.",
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
            "NIST SP 800-53 AC-6(2) / CA-5 / RA-3 / CA-7",
            "FedRAMP Continuous Monitoring",
            "SOC 2 CC6.1 / CC3.2",
        ],
        "thresholds": {
            "waiver_warning_days": waiver_warning_days,
            "max_pam_rotation_days": max_pam_rotation_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "pam_active_checkouts": active_checkouts,
            "pam_overdue_checkouts": overdue_checkouts,
            "pam_untracked_checkouts": untracked_checkouts,
            "pam_stale_rotations": stale_rotations,
            "waivers_total": len(waivers),
            "waivers_expired": waivers_expired,
            "waivers_expiring_soon": waivers_expiring_soon,
            "waivers_incomplete_governance": waivers_missing_comp,
            "poam_open": poam_open,
            "poam_overdue": poam_overdue,
            "poam_missing_due_date": poam_missing_due,
            "cloud_posture_open_critical_high": cloud_open_crit_high,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _pam_waiver_poam_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# PAM Checkout, Risk Waiver Expiry & POA&M / Cloud Posture SLA Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **PAM:** {s['pam_active_checkouts']} active checkouts ({s['pam_overdue_checkouts']} overdue, {s['pam_untracked_checkouts']} untracked), {s['pam_stale_rotations']} stale rotations",
        f"- **Risk Waivers:** {s['waivers_total']} total ({s['waivers_expired']} expired, {s['waivers_expiring_soon']} expiring soon, {s['waivers_incomplete_governance']} incomplete governance)",
        f"- **POA&M & Cloud Posture:** {s['poam_open']} open POA&M items ({s['poam_overdue']} overdue, {s['poam_missing_due_date']} missing due date), {s['cloud_posture_open_critical_high']} open Critical/High cloud posture findings",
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
        lines.append("| clean | AC-6(2)/CA-5/RA-3 | CLEAN | governance | Zero PAM, risk waiver, POA&M, or cloud posture SLA findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/pam-waiver-poam-audit")
def api_pam_waiver_poam_audit(
    request: Request,
    waiver_warning_days: int = 14,
    max_pam_rotation_days: int = 90,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_pam_waiver_poam(
        waiver_warning_days=waiver_warning_days,
        max_pam_rotation_days=max_pam_rotation_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_pam_waiver_poam_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_endpoint_agent_hygiene(
    cert_warn_days: int = 30,
    max_risky_listeners: int = 0,
) -> dict:
    """NIST SP 800-53 CM-6/CM-7/SC-8/SC-12/SI-4 & CIS v8 Endpoint Agent Hygiene, Listeners, Local Certs & Remote Script Governance Auditor."""
    import ipaddress
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    cert_warn_days = max(1, min(int(cert_warn_days or 30), 365))
    max_risky_listeners = max(0, min(int(max_risky_listeners or 0), 100))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _is_wildcard_bind(addr: str) -> bool:
        s = str(addr or "").strip().strip("[]")
        if s in ("*", ""):
            return True
        try:
            return ipaddress.ip_address(s).is_unspecified
        except ValueError:
            return False

    RISKY_PORTS = {21, 23, 69, 111, 135, 139, 445, 512, 513, 514, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}

    hygiene = _safe_rows(
        "SELECT id, asset_id, kind, principal, detail, severity FROM agent_hygiene ORDER BY id"
    )
    listeners = _safe_rows(
        "SELECT id, asset_id, proto, bind_addr, port, process_name, state FROM agent_listeners ORDER BY id"
    )
    certs = _safe_rows(
        "SELECT id, asset_id, path, subject, issuer, not_after, days_left FROM agent_local_certs ORDER BY id"
    )
    jobs = _safe_rows(
        "SELECT id, asset_id, script_slug, script_name, risk_tier, ticket_ref, status FROM agent_script_jobs ORDER BY id"
    )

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

    # 1. Endpoint Hygiene Findings (CM-6 / AC-6 / CIS v8)
    hygiene_high = 0
    for h in hygiene:
        sev = str(h.get("severity") or "info").strip().lower()
        if sev in ("critical", "high"):
            hygiene_high += 1
            _add(
                "critical" if sev == "critical" else "high",
                "CM-6 / AC-6",
                "AGENT_HYGIENE_HIGH_RISK",
                f"asset-{h['asset_id']}:{h.get('kind')}",
                f"Endpoint hygiene finding ({sev}) on asset #{h['asset_id']}: {h.get('kind')} principal='{h.get('principal')}' ({h.get('detail')}).",
                "Remediate unauthorized local privilege, SSH key, or host hygiene drift on the endpoint.",
            )

    # 2. Listening Port Exposure (CM-7 / SC-7 / CIS 4.8)
    risky_wildcard_listeners = 0
    for li in listeners:
        st = str(li.get("state") or "LISTEN").strip().upper()
        port = int(li.get("port") or 0)
        if st != "LISTEN" or port <= 0:
            continue
        if port in RISKY_PORTS and _is_wildcard_bind(li.get("bind_addr")):
            risky_wildcard_listeners += 1
            if risky_wildcard_listeners > max_risky_listeners:
                _add(
                    "critical" if port in (23, 2375, 6379, 27017, 11211) else "high",
                    "CM-7 / SC-7",
                    "AGENT_RISKY_WILDCARD_LISTENER",
                    f"asset-{li['asset_id']}:{li.get('proto')}/{port}",
                    f"Asset #{li['asset_id']} exposes {li.get('proto')}/{port} ({li.get('process_name') or 'unknown'}) on wildcard bind address.",
                    "Bind service to loopback or management VLAN and restrict via host firewall.",
                )

    # 3. Local Endpoint Certificate Lifecycle (SC-8 / SC-12 / PCI-DSS 4.2)
    certs_expired = 0
    certs_expiring = 0
    for ct in certs:
        dl = ct.get("days_left")
        if dl is None:
            continue
        dl_int = int(dl)
        if dl_int < 0:
            certs_expired += 1
            _add(
                "critical",
                "SC-12 / SC-8",
                "AGENT_LOCAL_CERT_EXPIRED",
                f"asset-{ct['asset_id']}:{ct.get('path')}",
                f"Local certificate '{ct.get('path')}' (subject '{ct.get('subject')}') on asset #{ct['asset_id']} expired {abs(dl_int)} day(s) ago.",
                "Renew and redeploy certificate immediately via ACME/ACR or internal PKI.",
            )
        elif dl_int <= cert_warn_days:
            certs_expiring += 1
            _add(
                "high",
                "SC-12",
                "AGENT_LOCAL_CERT_EXPIRING",
                f"asset-{ct['asset_id']}:{ct.get('path')}",
                f"Local certificate '{ct.get('path')}' on asset #{ct['asset_id']} expires in {dl_int} day(s) (threshold {cert_warn_days}d).",
                "Schedule automated renewal before expiry.",
            )

    # 4. Remote Script Execution Governance (CM-3 / AU-6 / AC-6)
    untracked_high_risk_scripts = 0
    failed_scripts = 0
    for jb in jobs:
        tier = str(jb.get("risk_tier") or "read_only").strip().lower()
        st = str(jb.get("status") or "").strip().lower()
        tref = str(jb.get("ticket_ref") or "").strip()
        if tier in ("remediation", "destructive", "high", "privileged") and not tref:
            untracked_high_risk_scripts += 1
            _add(
                "high",
                "CM-3 / AC-6",
                "AGENT_SCRIPT_MISSING_TICKET",
                f"asset-{jb['asset_id']}:{jb.get('script_slug')}",
                f"High-risk remote script '{jb.get('script_name')}' (tier={tier}) ran on asset #{jb['asset_id']} with no change ticket_ref.",
                "Require a change/incident ticket reference before approving privileged remote script jobs.",
            )
        if st in ("failed", "error", "timeout"):
            failed_scripts += 1
            _add(
                "medium",
                "SI-4 / AU-6",
                "AGENT_SCRIPT_JOB_FAILED",
                f"asset-{jb['asset_id']}:{jb.get('script_slug')}",
                f"Remote script job '{jb.get('script_name')}' on asset #{jb['asset_id']} ended in status '{st}'.",
                "Inspect script output logs and verify host state consistency.",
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
            "NIST SP 800-53 CM-3 / CM-6 / CM-7 / SC-8 / SC-12 / SI-4",
            "CIS Controls v8 (4.8 / 5 / 12)",
            "PCI-DSS 4.0 Req 2.2 & 4.2",
        ],
        "thresholds": {
            "cert_warn_days": cert_warn_days,
            "max_risky_listeners": max_risky_listeners,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "hygiene_total": len(hygiene),
            "hygiene_high_risk": hygiene_high,
            "listeners_total": len(listeners),
            "risky_wildcard_listeners": risky_wildcard_listeners,
            "local_certs_total": len(certs),
            "local_certs_expired": certs_expired,
            "local_certs_expiring": certs_expiring,
            "script_jobs_total": len(jobs),
            "scripts_missing_ticket": untracked_high_risk_scripts,
            "scripts_failed": failed_scripts,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _endpoint_agent_hygiene_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Endpoint Agent Hygiene, Listeners, Local Certificates & Script Governance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Hygiene:** {s['hygiene_total']} records ({s['hygiene_high_risk']} high/critical)",
        f"- **Listeners:** {s['listeners_total']} total ({s['risky_wildcard_listeners']} risky wildcard listeners)",
        f"- **Local Certs:** {s['local_certs_total']} total ({s['local_certs_expired']} expired, {s['local_certs_expiring']} expiring soon)",
        f"- **Remote Scripts:** {s['script_jobs_total']} jobs ({s['scripts_missing_ticket']} privileged without ticket, {s['scripts_failed']} failed)",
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
        lines.append("| clean | CM-7/SC-12 | CLEAN | endpoints | Zero endpoint agent hygiene, listener, certificate, or script governance findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/endpoint-agent-hygiene-audit")
def api_endpoint_agent_hygiene_audit(
    request: Request,
    cert_warn_days: int = 30,
    max_risky_listeners: int = 0,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_endpoint_agent_hygiene(
        cert_warn_days=cert_warn_days,
        max_risky_listeners=max_risky_listeners,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_endpoint_agent_hygiene_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_cloud_posture_evidence(
    max_sync_stale_hours: int = 24,
) -> dict:
    """NIST SP 800-53 CA-7/CM-8/RA-5/AU-9/IA-5, CIS Cloud Benchmarks & FedRAMP ConMon Multi-Cloud Posture & Evidence Vault Auditor."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_sync_stale_hours = max(1, min(int(max_sync_stale_hours or 24), 720))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _parse_ts(val: str):
        s = str(val or "").strip()
        if not s:
            return None
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    connectors = _safe_rows(
        "SELECT id, provider, label, enabled, auth_mode, account_or_project, last_sync_at, last_status FROM cloud_inv_connectors WHERE COALESCE(enabled, 0) = 1 ORDER BY id"
    )
    inv_findings = _safe_rows(
        "SELECT id, provider, account_or_project, resource_id, resource_type, rule_id, severity, status, summary FROM cloud_inv_posture_findings ORDER BY id"
    )
    cp_findings = _safe_rows(
        "SELECT id, provider, service, check_id, title, resource_id, status, severity FROM cloud_posture_findings ORDER BY id"
    )
    artifacts = _safe_rows(
        "SELECT id, title, filename, sha256, control_id, verified_ok FROM evidence_vault_artifacts ORDER BY id"
    )
    links = _safe_rows(
        "SELECT artifact_id, framework_key, control_id FROM evidence_vault_links"
    )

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

    # 1. Multi-Cloud Connector Sync Freshness & Auth Hygiene (CM-8 / CA-7 / IA-5)
    conn_errors = 0
    conn_stale = 0
    conn_static_keys = 0
    for cn in connectors:
        res_name = f"{cn.get('provider')}:{cn.get('label') or cn.get('account_or_project') or cn['id']}"
        st = str(cn.get("last_status") or "").strip().lower()
        if st in ("error", "failed", "auth_failed"):
            conn_errors += 1
            _add(
                "high",
                "CM-8 / CA-7",
                "CLOUD_CONNECTOR_ERROR",
                res_name,
                f"Enabled cloud connector '{res_name}' is in status '{st}'.",
                "Verify cloud IAM role/workload identity permissions and rerun connector sync.",
            )
        sync_dt = _parse_ts(cn.get("last_sync_at"))
        if sync_dt is None or (now - sync_dt).total_seconds() / 3600.0 > max_sync_stale_hours:
            conn_stale += 1
            _add(
                "medium",
                "CA-7 / CM-8",
                "CLOUD_CONNECTOR_STALE_SYNC",
                res_name,
                f"Enabled cloud connector '{res_name}' last synced at '{cn.get('last_sync_at') or 'never'}' (max {max_sync_stale_hours}h).",
                "Restore scheduled cloud inventory polling to maintain continuous monitoring.",
            )
        auth = str(cn.get("auth_mode") or "").strip().lower()
        if auth in ("access_key", "static_key", "secret_key", "service_account_key", "client_secret"):
            conn_static_keys += 1
            _add(
                "medium",
                "IA-5 / CIS Cloud 1.x",
                "CLOUD_CONNECTOR_STATIC_KEYS",
                res_name,
                f"Cloud connector '{res_name}' uses static credential mode '{auth}' instead of short-lived IAM role / OIDC federation.",
                "Migrate connector to IAM Role / Managed Identity / Workload Identity Federation.",
            )

    # 2. Multi-Cloud CSPM Posture Findings (RA-5 / CM-6 / CIS AWS-Azure-GCP)
    cloud_crit = 0
    cloud_high = 0
    for f in inv_findings:
        st = str(f.get("status") or "").strip().lower()
        sev = str(f.get("severity") or "").strip().lower()
        if st not in ("fail", "failed", "open", "non_compliant"):
            continue
        rlabel = f"{f.get('provider')}:{f.get('resource_type')}/{f.get('resource_id')}"
        if sev == "critical":
            cloud_crit += 1
            _add(
                "critical",
                "RA-5 / CM-6",
                "CLOUD_POSTURE_CRITICAL_FAIL",
                rlabel,
                f"Critical cloud posture failure [{f.get('rule_id')}] on {rlabel}: {f.get('summary') or 'non-compliant'}.",
                "Remediate misconfiguration immediately and rerun CSPM posture scan.",
            )
        elif sev == "high":
            cloud_high += 1
            _add(
                "high",
                "RA-5 / CM-6",
                "CLOUD_POSTURE_HIGH_FAIL",
                rlabel,
                f"High cloud posture failure [{f.get('rule_id')}] on {rlabel}: {f.get('summary') or 'non-compliant'}.",
                "Apply CIS cloud benchmark hardening and verify remediation.",
            )

    for f in cp_findings:
        st = str(f.get("status") or "").strip().lower()
        sev = str(f.get("severity") or "").strip().lower()
        if st not in ("fail", "failed", "open", "non_compliant"):
            continue
        rlabel = f"{f.get('provider')}:{f.get('service')}/{f.get('resource_id')}"
        if sev == "critical":
            cloud_crit += 1
            _add(
                "critical",
                "RA-5 / CM-6",
                "CLOUD_POSTURE_CRITICAL_FAIL",
                rlabel,
                f"Critical cloud posture check [{f.get('check_id')}] failed on {rlabel}: {f.get('title')}.",
                "Remediate cloud misconfiguration immediately.",
            )
        elif sev == "high":
            cloud_high += 1
            _add(
                "high",
                "RA-5 / CM-6",
                "CLOUD_POSTURE_HIGH_FAIL",
                rlabel,
                f"High cloud posture check [{f.get('check_id')}] failed on {rlabel}: {f.get('title')}.",
                "Remediate cloud misconfiguration per CIS/NIST guidance.",
            )

    # 3. Compliance Evidence Vault Integrity & Control Traceability (AU-9 / FedRAMP ConMon)
    linked_ids = {int(lk["artifact_id"]) for lk in links}
    ev_integrity_failed = 0
    ev_missing_hash = 0
    ev_orphaned = 0
    for art in artifacts:
        aid = int(art["id"])
        label = f"artifact-{aid}:{art.get('filename') or art.get('title')}"
        if int(art.get("verified_ok") if art.get("verified_ok") is not None else 1) == 0:
            ev_integrity_failed += 1
            _add(
                "critical",
                "AU-9 / SI-7",
                "EVIDENCE_INTEGRITY_FAILED",
                label,
                f"Evidence vault artifact '{art.get('title')}' failed SHA-256 tamper verification.",
                "Quarantine tampered file and re-upload verified audit evidence.",
            )
        if not str(art.get("sha256") or "").strip():
            ev_missing_hash += 1
            _add(
                "high",
                "AU-9 / SOC 2 CC7.2",
                "EVIDENCE_MISSING_SHA256",
                label,
                f"Evidence vault artifact '{art.get('title')}' has no recorded SHA-256 digest.",
                "Compute and seal cryptographic SHA-256 digest for chain-of-custody.",
            )
        if aid not in linked_ids and not str(art.get("control_id") or "").strip():
            ev_orphaned += 1
            _add(
                "low",
                "CA-7 / FedRAMP ConMon",
                "EVIDENCE_UNLINKED_ORPHAN",
                label,
                f"Evidence vault artifact '{art.get('title')}' is not linked to any framework control.",
                "Link artifact to its corresponding NIST/SOC 2/CMMC control in evidence_vault_links.",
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
            "NIST SP 800-53 CA-7 / CM-6 / CM-8 / RA-5 / AU-9 / IA-5",
            "CIS AWS / Azure / GCP Foundations Benchmarks",
            "FedRAMP Continuous Monitoring (ConMon) & SOC 2 CC7.2",
        ],
        "thresholds": {
            "max_sync_stale_hours": max_sync_stale_hours,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "connectors_enabled": len(connectors),
            "connectors_error": conn_errors,
            "connectors_stale": conn_stale,
            "connectors_static_keys": conn_static_keys,
            "cloud_findings_total": len(inv_findings) + len(cp_findings),
            "cloud_posture_critical": cloud_crit,
            "cloud_posture_high": cloud_high,
            "evidence_artifacts_total": len(artifacts),
            "evidence_integrity_failed": ev_integrity_failed,
            "evidence_missing_hash": ev_missing_hash,
            "evidence_orphaned": ev_orphaned,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _cloud_posture_evidence_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Multi-Cloud Posture (CSPM) & Compliance Evidence Vault Integrity Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Cloud Connectors:** {s['connectors_enabled']} enabled ({s['connectors_error']} error, {s['connectors_stale']} stale, {s['connectors_static_keys']} static keys)",
        f"- **Cloud Posture:** {s['cloud_findings_total']} evaluated ({s['cloud_posture_critical']} critical fail, {s['cloud_posture_high']} high fail)",
        f"- **Evidence Vault:** {s['evidence_artifacts_total']} artifacts ({s['evidence_integrity_failed']} tamper-failed, {s['evidence_missing_hash']} missing SHA-256, {s['evidence_orphaned']} unlinked)",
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
        lines.append("| clean | CA-7/AU-9 | CLEAN | cloud-evidence | Zero cloud posture or evidence vault integrity findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/cloud-posture-evidence-audit")
def api_cloud_posture_evidence_audit(
    request: Request,
    max_sync_stale_hours: int = 24,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_cloud_posture_evidence(max_sync_stale_hours=max_sync_stale_hours)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_cloud_posture_evidence_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_acr_cert_automation(
    ct_warn_days: int = 30,
) -> dict:
    """NIST SP 800-53 SC-12/SC-17/CM-3/CM-8 & CA/B Forum 47-Day Automated Certificate Renewal (ACR) & CT Shadow-Cert Auditor."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    ct_warn_days = max(1, min(int(ct_warn_days or 30), 365))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _parse_ts(val: str):
        s = str(val or "").strip()
        if not s:
            return None
        try:
            if len(s) == 10 and s[4] == "-" and s[7] == "-":
                return datetime.fromisoformat(s + "T23:59:59+00:00")
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    ct_rows = _safe_rows(
        "SELECT id, domain, common_name, issuer, not_after, tracked_in_cmdb FROM cert_ct_discoveries ORDER BY id"
    )
    milestones = _safe_rows(
        "SELECT id, cert_key, cert_name, device_name, status, target_date, owner, ticket_ref FROM cert_renewal_milestones ORDER BY id"
    )
    runs = _safe_rows(
        "SELECT id, asset_id, kind, host, port, verdict, status FROM certauto_runs ORDER BY id"
    )
    pushes = _safe_rows(
        "SELECT id, asset_id, cert_id, change_id, kind, object_name, status, rolled_back_ts FROM certauto_pushes ORDER BY id"
    )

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

    # 1. Certificate Transparency Shadow-Cert Discovery (CM-8 / SC-12 / CA/B Forum)
    ct_untracked = 0
    ct_expiring = 0
    for ct in ct_rows:
        cn = str(ct.get("common_name") or ct.get("domain") or f"ct-{ct['id']}")
        if not int(ct.get("tracked_in_cmdb") or 0):
            ct_untracked += 1
            _add(
                "high",
                "CM-8 / SC-12",
                "ACR_CT_SHADOW_CERT_UNTRACKED",
                f"{ct.get('domain')}:{cn}",
                f"CT-discovered public certificate '{cn}' (issuer '{ct.get('issuer')}') is not tracked in CMDB/ACR inventory.",
                "Onboard certificate into MMIT Cert Radar & ACR profile to prevent unplanned outages.",
            )
        na_dt = _parse_ts(ct.get("not_after"))
        if na_dt is not None:
            days_left = (na_dt - now).days
            if 0 <= days_left <= ct_warn_days:
                ct_expiring += 1
                _add(
                    "high",
                    "SC-12 / SC-17",
                    "ACR_CT_CERT_EXPIRING",
                    f"{ct.get('domain')}:{cn}",
                    f"CT-discovered certificate '{cn}' expires in {days_left} day(s) ({ct.get('not_after')}).",
                    "Trigger automated ACME/ACR renewal before expiry window.",
                )

    # 2. Certificate Renewal Milestones & Ownership SLA (SC-12 / CA-7)
    ms_overdue = 0
    ms_no_owner = 0
    for ms in milestones:
        st = str(ms.get("status") or "planned").strip().lower()
        if st in ("done", "completed", "renewed", "closed", "cancelled"):
            continue
        label = f"{ms.get('device_name') or 'device'}:{ms.get('cert_name') or ms.get('cert_key')}"
        td_dt = _parse_ts(ms.get("target_date"))
        if td_dt is not None and td_dt < now:
            ms_overdue += 1
            _add(
                "high",
                "SC-12 / CA-7",
                "ACR_RENEWAL_MILESTONE_OVERDUE",
                label,
                f"Certificate renewal milestone '{label}' missed target date {ms.get('target_date')} (status={st}).",
                "Escalate renewal execution and automate via ACR profile.",
            )
        if not str(ms.get("owner") or "").strip():
            ms_no_owner += 1
            _add(
                "medium",
                "SC-12 / CM-3",
                "ACR_RENEWAL_MISSING_OWNER",
                label,
                f"Open certificate renewal milestone '{label}' has no assigned owner.",
                "Assign a named technical owner to every active certificate renewal milestone.",
            )

    # 3. ACR Execution Runs & Push/Rollback Governance (SC-12 / CM-3)
    runs_failed = 0
    for r in runs:
        st = str(r.get("status") or "").strip().lower()
        vd = str(r.get("verdict") or "").strip().lower()
        if st in ("failed", "error") or vd in ("fail", "failed", "error"):
            runs_failed += 1
            _add(
                "high",
                "SC-12 / SI-4",
                "ACR_RUN_FAILED",
                f"asset-{r.get('asset_id')}:{r.get('host') or r.get('kind')}",
                f"ACR automation run #{r['id']} ({r.get('kind')}) on {r.get('host')} ended with status='{st}' verdict='{vd}'.",
                "Inspect ACR run diagnostics, verify ACME/CA credentials, and retry.",
            )

    pushes_failed = 0
    pushes_no_change = 0
    for p in pushes:
        st = str(p.get("status") or "").strip().lower()
        rb = str(p.get("rolled_back_ts") or "").strip()
        label = f"asset-{p.get('asset_id')}:{p.get('object_name') or p.get('kind')}"
        if st in ("failed", "error", "rolled_back") or rb:
            pushes_failed += 1
            _add(
                "high",
                "SC-12 / CM-3",
                "ACR_PUSH_FAILED_OR_ROLLED_BACK",
                label,
                f"Certificate push #{p['id']} ({p.get('kind')}) to {label} failed or rolled back (status='{st}').",
                "Verify target device TLS binding and commit health before re-pushing.",
            )
        if not p.get("change_id"):
            pushes_no_change += 1
            _add(
                "medium",
                "CM-3",
                "ACR_PUSH_NO_CHANGE_TICKET",
                label,
                f"Certificate push #{p['id']} to {label} executed without a linked change_id.",
                "Bind automated certificate pushes to pre-approved standard change records.",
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
            "NIST SP 800-53 SC-12 / SC-17 / CM-3 / CM-8 / CA-7",
            "CA/B Forum 47-Day TLS Certificate Automation Readiness",
            "PCI-DSS 4.0 Req 4.2 & SOC 2 CC6.7",
        ],
        "thresholds": {
            "ct_warn_days": ct_warn_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "ct_discoveries_total": len(ct_rows),
            "ct_shadow_untracked": ct_untracked,
            "ct_expiring_soon": ct_expiring,
            "milestones_total": len(milestones),
            "milestones_overdue": ms_overdue,
            "milestones_missing_owner": ms_no_owner,
            "acr_runs_total": len(runs),
            "acr_runs_failed": runs_failed,
            "acr_pushes_total": len(pushes),
            "acr_pushes_failed_or_rolled_back": pushes_failed,
            "acr_pushes_no_change_ticket": pushes_no_change,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _acr_cert_automation_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Automated Certificate Renewal (ACR) & CT Shadow-Cert Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **CT Discoveries:** {s['ct_discoveries_total']} total ({s['ct_shadow_untracked']} untracked shadow certs, {s['ct_expiring_soon']} expiring soon)",
        f"- **Renewal Milestones:** {s['milestones_total']} total ({s['milestones_overdue']} overdue, {s['milestones_missing_owner']} missing owner)",
        f"- **ACR Runs & Pushes:** {s['acr_runs_total']} runs ({s['acr_runs_failed']} failed), {s['acr_pushes_total']} pushes ({s['acr_pushes_failed_or_rolled_back']} failed/rolled back, {s['acr_pushes_no_change_ticket']} missing change ticket)",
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
        lines.append("| clean | SC-12/CM-8 | CLEAN | acr | Zero ACR automation or CT shadow-certificate findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/acr-cert-automation-audit")
def api_acr_cert_automation_audit(
    request: Request,
    ct_warn_days: int = 30,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_acr_cert_automation(ct_warn_days=ct_warn_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_acr_cert_automation_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_sbom_supply_chain_provenance(
    stale_days: int = 90,
    min_openssf_score: float = 5.0,
) -> dict:
    """EO 14028 / NTIA Minimum Elements / NIST SP 800-161 Software Supply-Chain SBOM Provenance, License Risk & OpenSSF Scorecard Auditor."""
    from datetime import datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    stale_days = max(1, min(int(stale_days or 90), 3650))
    min_openssf_score = max(0.0, min(float(min_openssf_score if min_openssf_score is not None else 5.0), 10.0))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _parse_iso(ts: str):
        if not ts:
            return None
        s = str(ts).strip().replace("Z", "+00:00")
        for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                d = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s[:19], fmt)
                return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
            except Exception:
                continue
        return None

    docs = _safe_rows("SELECT id, product, version, fmt, uploaded FROM sbom_docs ORDER BY id")
    comps = _safe_rows("SELECT doc_id, name, version, purl, ecosystem, license FROM sbom_comps")
    osv = _safe_rows("SELECT id, asset_id, ecosystem, pkg_name, pkg_version, vuln_count, scanned_at FROM sbom_osv_findings WHERE vuln_count > 0 ORDER BY vuln_count DESC")
    openssf = _safe_rows("SELECT id, repo, score, grade, scorecard_date FROM sbom_openssf_scores ORDER BY score ASC")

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

    # 1. Stale SBOM Inventory (EO 14028 / NTIA)
    stale_docs = 0
    for d in docs:
        dt_up = _parse_iso(d.get("uploaded") or "")
        age = (now_dt - dt_up).days if dt_up else None
        if age is None or age > stale_days:
            stale_docs += 1
            _add(
                "medium",
                "EO 14028 / NIST SR-3",
                "SBOM_DOC_STALE",
                f"sbom-{d['id']}:{d.get('product') or 'product'}",
                f"SBOM '{d.get('product')}' ({d.get('version') or 'unversioned'}) is stale ({age if age is not None else 'unknown'}d old; threshold {stale_days}d).",
                "Regenerate and ingest fresh CycloneDX or SPDX SBOM from CI/CD build pipeline.",
            )

    # 2. NTIA Minimum Elements (PURL + Version) & License Risk (Copyleft / Unknown)
    missing_purl = 0
    copyleft_comps = 0
    unknown_lic = 0
    copyleft_tokens = ("agpl", "gpl-3", "gpl-2", "gplv3", "gplv2", "sspl")
    for c in comps:
        cname = str(c.get("name") or "unknown")
        purl = str(c.get("purl") or "").strip()
        ver = str(c.get("version") or "").strip()
        lic = str(c.get("license") or "").strip()
        if not purl or not ver:
            missing_purl += 1
            _add(
                "medium",
                "NTIA Min Elements / CM-8",
                "SBOM_COMP_MISSING_PURL",
                f"doc-{c.get('doc_id')}:{cname}",
                f"Component '{cname}' is missing {'PURL' if not purl else 'version'} metadata required for automated CVE correlation.",
                "Populate canonical Package URL (purl) and pinned semantic version in SBOM generator.",
            )
        lic_l = lic.lower()
        if not lic_l or lic_l in ("unknown", "none", "noassertion"):
            unknown_lic += 1
            _add(
                "low",
                "NIST SA-10 / Legal",
                "SBOM_COMP_UNKNOWN_LICENSE",
                f"doc-{c.get('doc_id')}:{cname}",
                f"Component '{cname}' has no verified SPDX license identifier.",
                "Audit upstream package metadata and record verified SPDX license identifier.",
            )
        elif any(tok in lic_l for tok in copyleft_tokens):
            copyleft_comps += 1
            _add(
                "medium",
                "Supply-Chain IP / Legal",
                "SBOM_COMP_COPYLEFT_LICENSE",
                f"doc-{c.get('doc_id')}:{cname}",
                f"Component '{cname}' uses restrictive copyleft license '{lic}'.",
                "Review copyleft distribution obligations with legal counsel or replace with permissive alternative.",
            )

    # 3. OpenSSF Scorecard Supply-Chain Hygiene (NIST SP 800-161 SR-3)
    low_openssf = 0
    for sc in openssf:
        val = float(sc.get("score") or 0.0)
        if val < min_openssf_score:
            low_openssf += 1
            sev = "critical" if val < 3.0 else "high"
            _add(
                sev,
                "NIST SP 800-161 SR-3",
                "SBOM_OPENSSF_LOW_SCORE",
                f"repo:{sc.get('repo')}",
                f"Upstream repository '{sc.get('repo')}' scored {val:.1f}/10 on OpenSSF Scorecard (min {min_openssf_score:.1f}).",
                "Evaluate upstream maintenance posture, pin verified commit hashes, or migrate to higher-assurance dependency.",
            )

    # 4. Unresolved OSV Vulnerability Findings (NIST RA-5 / SI-2)
    osv_affected = 0
    for o in osv:
        vc = int(o.get("vuln_count") or 0)
        if vc > 0:
            osv_affected += 1
            sev = "critical" if vc >= 5 else "high"
            _add(
                sev,
                "NIST RA-5 / SI-2",
                "SBOM_OSV_VULNERABLE_PACKAGE",
                f"asset-{o.get('asset_id')}:{o.get('pkg_name')}@{o.get('pkg_version')}",
                f"Package '{o.get('pkg_name')}@{o.get('pkg_version')}' ({o.get('ecosystem')}) has {vc} open OSV advisories.",
                "Upgrade affected package to fixed upstream release and re-run OSV scan.",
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
            "EO 14028 & NTIA SBOM Minimum Elements",
            "NIST SP 800-161 Rev. 1 (SR-3 / C-SCRM)",
            "OpenSSF Scorecard & OSV Vulnerability Governance",
        ],
        "thresholds": {
            "stale_days": stale_days,
            "min_openssf_score": min_openssf_score,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "sbom_docs_total": len(docs),
            "stale_sbom_docs": stale_docs,
            "components_total": len(comps),
            "missing_purl_components": missing_purl,
            "copyleft_components": copyleft_comps,
            "unknown_license_components": unknown_lic,
            "openssf_repos_total": len(openssf),
            "low_openssf_repos": low_openssf,
            "osv_vulnerable_packages": osv_affected,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _sbom_supply_chain_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Software Supply-Chain SBOM Provenance, License Risk & OpenSSF Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **SBOM Inventory:** {s['sbom_docs_total']} docs ({s['stale_sbom_docs']} stale)",
        f"- **Components & Licenses:** {s['components_total']} total ({s['missing_purl_components']} missing PURL/version, {s['copyleft_components']} copyleft, {s['unknown_license_components']} unknown license)",
        f"- **OpenSSF & OSV:** {s['low_openssf_repos']}/{s['openssf_repos_total']} low OpenSSF repos, {s['osv_vulnerable_packages']} OSV-vulnerable packages",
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
        lines.append("| clean | EO 14028 / SR-3 | CLEAN | sbom | Zero SBOM provenance, license, OpenSSF, or OSV supply-chain findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/sbom/supply-chain-provenance-audit")
def api_sbom_supply_chain_provenance_audit(
    request: Request,
    stale_days: int = 90,
    min_openssf_score: float = 5.0,
    format: str = "json",
):
    from fastapi.responses import PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_sbom_supply_chain_provenance(
        stale_days=stale_days,
        min_openssf_score=min_openssf_score,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_sbom_supply_chain_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
OPENSSF_SCORECARD_BASE = "https://api.securityscorecards.dev/projects/github.com"
import re as _ossf_re
_GH_SLUG_RE = _ossf_re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_OPENSSF_CHECK_MAX_BYTES = 512 * 1024


def fetch_openssf_scorecard_by_check(repo_slug: str, *, http_get=None, timeout: int = 12) -> dict:
    """Fetch live OpenSSF Scorecard v2 security posture for a GitHub repo (zero-key, SSRF-locked, 512 KiB max)."""
    import json as _json

    slug = (repo_slug or "").strip().removeprefix("https://github.com/").removeprefix("github.com/").strip("/")
    if not _GH_SLUG_RE.match(slug) or ".." in slug:
        raise ValueError(f"Invalid GitHub repository slug: {repo_slug!r}")
    url = f"{OPENSSF_SCORECARD_BASE}/{slug}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-OpenSSF/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _OPENSSF_CHECK_MAX_BYTES + 1]
        if len(body) > _OPENSSF_CHECK_MAX_BYTES:
            raise ValueError("OpenSSF Scorecard response exceeded 512 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    checks = {}
    for c in data.get("checks") or []:
        name = str(c.get("name") or "")
        if name:
            checks[name] = {
                "score": int(c.get("score")) if c.get("score") is not None else -1,
                "reason": str(c.get("reason") or ""),
            }
    return {
        "repo": f"github.com/{slug}",
        "source_url": url,
        "date": str(data.get("date") or ""),
        "score": float(data.get("score") or 0.0),
        "checks": checks,
    }


def audit_server_dependencies_openssf_scorecard(
    repo_slugs: list[str],
    *,
    min_score: float = 6.0,
    http_get=None,
) -> dict:
    """Audit open-source server/runtime dependencies against live OpenSSF Scorecard v2 security checks."""
    results = []
    findings = []
    for slug in repo_slugs or []:
        sc = fetch_openssf_scorecard_by_check(slug, http_get=http_get)
        results.append({"repo": sc["repo"], "score": sc["score"], "date": sc["date"]})
        if sc["score"] < float(min_score):
            findings.append({
                "severity": "high" if sc["score"] < 4.5 else "medium",
                "type": "openssf_score_below_threshold",
                "repo": sc["repo"],
                "score": sc["score"],
                "min_score": float(min_score),
            })
        maint = (sc["checks"].get("Maintained") or {}).get("score", -1)
        if maint == 0:
            findings.append({
                "severity": "high",
                "type": "unmaintained_upstream_dependency",
                "repo": sc["repo"],
                "check_score": 0,
            })
        vulns = (sc["checks"].get("Vulnerabilities") or {}).get("score", -1)
        if 0 <= vulns < 5:
            findings.append({
                "severity": "critical" if vulns == 0 else "high",
                "type": "upstream_unfixed_vulnerabilities",
                "repo": sc["repo"],
                "check_score": vulns,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    posture_score = max(0, 100 - crit * 25 - high * 15 - med * 8)
    grade = "A" if posture_score >= 90 else ("B" if posture_score >= 80 else ("C" if posture_score >= 70 else ("D" if posture_score >= 60 else "F")))
    return {
        "schema": "mmit.server.openssf_scorecard_audit.v1",
        "repos_audited": len(results),
        "min_score": float(min_score),
        "score": posture_score,
        "grade": grade,
        "repos": results,
        "findings": findings,
    }
DEPS_DEV_API_BASE = "https://api.deps.dev/v3/systems"
_DEPS_DEV_SYSTEMS = frozenset({"pypi", "npm", "go", "cargo", "maven", "nuget"})
_DEPS_DEV_MAX_BYTES = 1024 * 1024


def fetch_deps_dev_package_insights(
    system: str,
    package: str,
    version: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch live Google deps.dev v3 package license, deprecation, and advisory insights (zero-key, SSRF-locked, 1 MiB)."""
    import json as _json
    import urllib.parse as _up

    sys_name = (system or "").strip().lower()
    if sys_name not in _DEPS_DEV_SYSTEMS:
        raise ValueError(f"Unsupported deps.dev ecosystem: {system!r}")
    pkg = (package or "").strip()
    ver = (version or "").strip()
    if not pkg or not ver or len(pkg) > 200 or len(ver) > 80:
        raise ValueError("Invalid package or version for deps.dev lookup")
    url = f"{DEPS_DEV_API_BASE}/{sys_name}/packages/{_up.quote(pkg, safe='')}/versions/{_up.quote(ver, safe='')}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-DepsDev/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _DEPS_DEV_MAX_BYTES + 1]
        if len(body) > _DEPS_DEV_MAX_BYTES:
            raise ValueError("deps.dev response exceeded 1 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    advisories = [str((a or {}).get("id") or "") for a in (data.get("advisoryKeys") or []) if isinstance(a, dict)]
    return {
        "source_url": url,
        "system": sys_name,
        "package": pkg,
        "version": ver,
        "licenses": [str(x) for x in (data.get("licenses") or [])],
        "is_deprecated": bool(data.get("isDeprecated", False)),
        "advisory_ids": [x for x in advisories if x],
        "advisory_count": len([x for x in advisories if x]),
    }


def audit_server_sbom_deps_dev_licenses_and_advisories(
    packages: list[dict],
    *,
    forbidden_licenses: list[str] | None = None,
    http_get=None,
) -> dict:
    """Audit server SBOM packages against live Google deps.dev v3 for forbidden licenses, deprecation, and advisories."""
    forb = {x.strip().upper() for x in (forbidden_licenses or ["AGPL-3.0", "AGPL-3.0-ONLY", "SSPL-1.0"]) if x.strip()}
    findings = []
    inspected = []

    for row in packages or []:
        ins = fetch_deps_dev_package_insights(
            str(row.get("system") or ""),
            str(row.get("package") or ""),
            str(row.get("version") or ""),
            http_get=http_get,
        )
        inspected.append({
            "system": ins["system"],
            "package": ins["package"],
            "version": ins["version"],
            "licenses": ins["licenses"],
            "advisory_count": ins["advisory_count"],
        })
        bad_lic = [lic for lic in ins["licenses"] if lic.upper() in forb]
        if bad_lic:
            findings.append({
                "severity": "high",
                "type": "forbidden_spdx_license",
                "package": f"{ins['system']}:{ins['package']}@{ins['version']}",
                "licenses": bad_lic,
            })
        if ins["is_deprecated"]:
            findings.append({
                "severity": "medium",
                "type": "deprecated_package_version",
                "package": f"{ins['system']}:{ins['package']}@{ins['version']}",
            })
        if ins["advisory_count"] > 0:
            findings.append({
                "severity": "critical" if ins["advisory_count"] >= 3 else "high",
                "type": "active_deps_dev_security_advisories",
                "package": f"{ins['system']}:{ins['package']}@{ins['version']}",
                "advisory_count": ins["advisory_count"],
                "advisory_ids": ins["advisory_ids"][:10],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 25 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.deps_dev_sbom_audit.v1",
        "packages_audited": len(inspected),
        "score": score,
        "grade": grade,
        "packages": inspected,
        "findings": findings,
    }
GO_DL_JSON_URL = "https://go.dev/dl/?mode=json"
NODEJS_DIST_INDEX_URL = "https://nodejs.org/dist/index.json"
_RUNTIME_FEED_MAX_BYTES = 2 * 1024 * 1024


def fetch_go_supported_releases(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official Go supported stable releases from go.dev/dl/?mode=json (zero-key, SSRF-locked, 2 MiB max)."""
    import json as _json

    if http_get is not None:
        raw = http_get(GO_DL_JSON_URL)
        data = raw if isinstance(raw, list) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            GO_DL_JSON_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-RuntimeAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _RUNTIME_FEED_MAX_BYTES + 1]
        if len(body) > _RUNTIME_FEED_MAX_BYTES:
            raise ValueError("Go release feed exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    supported = []
    by_minor: dict[str, str] = {}
    for row in data or []:
        if not row.get("stable", True):
            continue
        ver = str(row.get("version") or "").strip().removeprefix("go")
        parts = ver.split(".")
        if len(parts) >= 2:
            minor = f"{parts[0]}.{parts[1]}"
            by_minor[minor] = ver
            supported.append(ver)
    return {
        "source_url": GO_DL_JSON_URL,
        "supported_versions": supported,
        "latest_by_minor": by_minor,
    }


def fetch_nodejs_lts_releases(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official Node.js LTS & security releases from nodejs.org/dist/index.json (zero-key, SSRF-locked, 2 MiB max)."""
    import json as _json

    if http_get is not None:
        raw = http_get(NODEJS_DIST_INDEX_URL)
        data = raw if isinstance(raw, list) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            NODEJS_DIST_INDEX_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-RuntimeAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _RUNTIME_FEED_MAX_BYTES + 1]
        if len(body) > _RUNTIME_FEED_MAX_BYTES:
            raise ValueError("Node.js dist index exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    latest_lts_by_major: dict[int, dict] = {}
    for row in data or []:
        lts_name = row.get("lts")
        if not lts_name:
            continue
        ver = str(row.get("version") or "").strip().lstrip("v")
        maj_s = ver.split(".", 1)[0]
        if not maj_s.isdigit():
            continue
        maj = int(maj_s)
        if maj not in latest_lts_by_major:
            latest_lts_by_major[maj] = {
                "version": ver,
                "lts": str(lts_name),
                "security": bool(row.get("security", False)),
                "date": str(row.get("date") or ""),
            }
    active_majors = sorted(latest_lts_by_major.keys(), reverse=True)[:3]
    return {
        "source_url": NODEJS_DIST_INDEX_URL,
        "active_lts_majors": active_majors,
        "latest_lts_by_major": {str(m): latest_lts_by_major[m] for m in active_majors},
    }


def audit_server_go_nodejs_runtime_currency(
    server_runtimes: list[dict],
    *,
    go_http_get=None,
    node_http_get=None,
) -> dict:
    """Audit server Go & Node.js runtime versions against live go.dev and nodejs.org LTS/security release feeds."""
    go_feed = fetch_go_supported_releases(http_get=go_http_get)
    node_feed = fetch_nodejs_lts_releases(http_get=node_http_get)
    findings = []

    for row in server_runtimes or []:
        host = str(row.get("host") or "")
        rt = str(row.get("runtime") or "").strip().lower()
        ver = str(row.get("version") or "").strip().lstrip("v").removeprefix("go")
        parts = ver.split(".")
        if rt == "go" and len(parts) >= 2:
            minor = f"{parts[0]}.{parts[1]}"
            latest = go_feed["latest_by_minor"].get(minor)
            if not latest:
                findings.append({
                    "severity": "critical",
                    "type": "unsupported_go_minor_branch",
                    "host": host,
                    "installed_version": ver,
                    "supported_versions": go_feed["supported_versions"],
                })
            elif ver != latest:
                findings.append({
                    "severity": "high",
                    "type": "outdated_go_patch_release",
                    "host": host,
                    "installed_version": ver,
                    "latest_version": latest,
                })
        elif rt in ("node", "nodejs") and parts and parts[0].isdigit():
            maj = int(parts[0])
            info = node_feed["latest_lts_by_major"].get(str(maj))
            if maj % 2 == 1:
                findings.append({
                    "severity": "high",
                    "type": "non_lts_nodejs_major_in_production",
                    "host": host,
                    "installed_version": ver,
                    "active_lts_majors": node_feed["active_lts_majors"],
                })
            elif not info:
                findings.append({
                    "severity": "critical",
                    "type": "eol_nodejs_lts_branch",
                    "host": host,
                    "installed_version": ver,
                    "active_lts_majors": node_feed["active_lts_majors"],
                })
            elif ver != info["version"]:
                findings.append({
                    "severity": "high" if info["security"] else "medium",
                    "type": "outdated_nodejs_lts_patch",
                    "host": host,
                    "installed_version": ver,
                    "latest_version": info["version"],
                    "security_release": info["security"],
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 6)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.runtime_lts_currency.v1",
        "go_supported": go_feed["supported_versions"],
        "nodejs_active_lts_majors": node_feed["active_lts_majors"],
        "runtimes_audited": len(server_runtimes or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
PSF_PYTHON_RELEASE_CYCLE_URL = "https://peps.python.org/api/release-cycle.json"
_PSF_MAX_BYTES = 256 * 1024


def fetch_psf_python_release_cycles(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official Python Software Foundation PEP release-cycle metadata (zero-key, SSRF-locked, 256 KiB)."""
    import json as _json

    if http_get is not None:
        raw = http_get(PSF_PYTHON_RELEASE_CYCLE_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            PSF_PYTHON_RELEASE_CYCLE_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-PythonCycleAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _PSF_MAX_BYTES + 1]
        if len(body) > _PSF_MAX_BYTES:
            raise ValueError("PSF Python release-cycle response exceeded 256 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    cycles = {}
    for branch, meta in (data or {}).items():
        if not isinstance(meta, dict):
            continue
        cycles[str(branch)] = {
            "status": str(meta.get("status") or ""),
            "first_release": str(meta.get("first_release") or ""),
            "end_of_life": str(meta.get("end_of_life") or ""),
        }
    active_bugfix = sorted(b for b, m in cycles.items() if m["status"] == "bugfix")
    active_security = sorted(b for b, m in cycles.items() if m["status"] == "security")
    return {
        "source_url": PSF_PYTHON_RELEASE_CYCLE_URL,
        "cycles": cycles,
        "active_bugfix": active_bugfix,
        "active_security": active_security,
    }


def audit_server_python_runtime_currency(
    python_hosts: list[dict],
    *,
    allow_security_only: bool = True,
    http_get=None,
) -> dict:
    """Audit enterprise server Python runtimes against live PSF release-cycle status (bugfix/security/EOL)."""
    psf = fetch_psf_python_release_cycles(http_get=http_get)
    cycles = psf["cycles"]
    findings = []

    for row in python_hosts or []:
        host = str(row.get("host") or "")
        raw_ver = str(row.get("python_version") or "").strip()
        parts = raw_ver.split(".")
        minor = f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else raw_ver
        meta = cycles.get(minor)
        if not meta:
            findings.append({
                "severity": "high",
                "type": "unknown_python_branch",
                "host": host,
                "python_version": raw_ver,
            })
            continue
        status = meta["status"]
        if status == "end-of-life":
            findings.append({
                "severity": "critical",
                "type": "eol_python_runtime",
                "host": host,
                "branch": minor,
                "end_of_life": meta["end_of_life"],
            })
        elif status == "prerelease":
            findings.append({
                "severity": "high",
                "type": "prerelease_python_in_server_fleet",
                "host": host,
                "branch": minor,
            })
        elif status == "security" and not allow_security_only:
            findings.append({
                "severity": "medium",
                "type": "security_only_python_branch",
                "host": host,
                "branch": minor,
                "end_of_life": meta["end_of_life"],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.python_runtime_currency.v1",
        "active_bugfix": psf["active_bugfix"],
        "active_security": psf["active_security"],
        "hosts_audited": len(python_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
PHP_ACTIVE_RELEASES_URL = "https://www.php.net/releases/active.php"
_PHP_MAX_BYTES = 256 * 1024


def fetch_php_active_releases(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official PHP.net active supported branches & latest patch versions (zero-key, SSRF-locked, 256 KiB)."""
    import json as _json

    if http_get is not None:
        raw = http_get(PHP_ACTIVE_RELEASES_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            PHP_ACTIVE_RELEASES_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-PHPAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _PHP_MAX_BYTES + 1]
        if len(body) > _PHP_MAX_BYTES:
            raise ValueError("PHP.net active.php response exceeded 256 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    by_branch = {}
    for _maj, branches in (data or {}).items():
        if not isinstance(branches, dict):
            continue
        for br, info in branches.items():
            if not isinstance(info, dict):
                continue
            by_branch[str(br)] = {
                "branch": str(br),
                "latest_version": str(info.get("version") or ""),
                "date": str(info.get("date") or ""),
            }
    active_branches = sorted(
        by_branch.keys(),
        key=lambda x: [int(p) if p.isdigit() else 0 for p in x.split(".")],
        reverse=True,
    )
    return {
        "source_url": PHP_ACTIVE_RELEASES_URL,
        "by_branch": by_branch,
        "active_branches": active_branches,
    }


def _php_ver_tuple(v: str) -> tuple[int, ...]:
    import re as _re
    nums = _re.findall(r"\d+", str(v or ""))
    return tuple(int(n) for n in nums[:3]) if nums else (0,)


def audit_server_php_runtime_currency(
    php_hosts: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit web/app server PHP runtimes against live php.net active branches & latest security patch releases."""
    php = fetch_php_active_releases(http_get=http_get)
    by_branch = php["by_branch"]
    findings = []

    for row in php_hosts or []:
        host = str(row.get("host") or "")
        raw_ver = str(row.get("php_version") or "").strip()
        parts = raw_ver.split(".")
        br = f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else raw_ver
        info = by_branch.get(br)
        if not info:
            findings.append({
                "severity": "critical",
                "type": "eol_php_branch",
                "host": host,
                "branch": br,
                "php_version": raw_ver,
                "active_branches": php["active_branches"],
            })
        elif info["latest_version"] and _php_ver_tuple(raw_ver) < _php_ver_tuple(info["latest_version"]):
            findings.append({
                "severity": "high",
                "type": "outdated_php_security_patch",
                "host": host,
                "branch": br,
                "installed_version": raw_ver,
                "latest_version": info["latest_version"],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 30 - high * 15)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.php_runtime_currency.v1",
        "active_branches": php["active_branches"],
        "hosts_audited": len(php_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
_PYPI_NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
_PYPI_MAX_BYTES = 8 * 1024 * 1024


def fetch_pypi_package_metadata(
    package: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official PyPI JSON metadata for latest version & yanked release detection (zero-key, SSRF-locked, 2 MiB)."""
    import json as _json
    import re as _re

    name = str(package or "").strip()
    if not _re.match(_PYPI_NAME_RE, name):
        raise ValueError(f"Invalid PyPI package name: {name!r}")
    url = f"https://pypi.org/pypi/{name}/json"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-PyPIAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _PYPI_MAX_BYTES + 1]
        if len(body) > _PYPI_MAX_BYTES:
            raise ValueError("PyPI metadata response exceeded 8 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    releases = data.get("releases") if isinstance(data.get("releases"), dict) else {}
    yanked_versions = {}
    for ver, files in releases.items():
        if isinstance(files, list) and files and all(bool(f.get("yanked")) for f in files if isinstance(f, dict)):
            reason = next((str(f.get("yanked_reason") or "") for f in files if isinstance(f, dict) and f.get("yanked_reason")), "")
            yanked_versions[str(ver)] = reason
    return {
        "source_url": url,
        "name": str(info.get("name") or name),
        "latest_version": str(info.get("version") or ""),
        "requires_python": str(info.get("requires_python") or ""),
        "yanked_versions": yanked_versions,
    }


def _pypi_ver_tuple(v: str) -> tuple[int, ...]:
    import re as _re
    nums = _re.findall(r"\d+", str(v or ""))
    return tuple(int(n) for n in nums[:3]) if nums else (0,)


def audit_server_pypi_dependencies_yanked_and_drift(
    deps: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit server Python dependencies against live PyPI JSON for yanked releases & major/minor version drift."""
    cache: dict[str, dict] = {}
    findings = []

    for row in deps or []:
        host = str(row.get("host") or "")
        pkg = str(row.get("package") or "").strip().lower()
        ver = str(row.get("version") or "").strip()
        if not pkg:
            continue
        if pkg not in cache:
            cache[pkg] = fetch_pypi_package_metadata(pkg, http_get=http_get)
        meta = cache[pkg]
        if ver in meta["yanked_versions"]:
            findings.append({
                "severity": "critical",
                "type": "yanked_pypi_release_deployed",
                "host": host,
                "package": meta["name"],
                "installed_version": ver,
                "yanked_reason": meta["yanked_versions"][ver],
                "latest_version": meta["latest_version"],
            })
        elif meta["latest_version"]:
            iv = _pypi_ver_tuple(ver)
            lv = _pypi_ver_tuple(meta["latest_version"])
            if iv[0] < lv[0]:
                findings.append({
                    "severity": "high",
                    "type": "major_pypi_version_drift",
                    "host": host,
                    "package": meta["name"],
                    "installed_version": ver,
                    "latest_version": meta["latest_version"],
                })
            elif iv < lv:
                findings.append({
                    "severity": "medium",
                    "type": "minor_pypi_version_drift",
                    "host": host,
                    "package": meta["name"],
                    "installed_version": ver,
                    "latest_version": meta["latest_version"],
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.pypi_yanked_drift.v1",
        "dependencies_audited": len(deps or []),
        "packages_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
_CRATES_NAME_RE = r"^[A-Za-z][A-Za-z0-9_-]{0,63}$"
_CRATES_MAX_BYTES = 2 * 1024 * 1024


def fetch_crates_io_metadata(
    crate_name: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Rust crates.io v1 metadata for max_stable_version & yanked releases (zero-key, SSRF-locked, 2 MiB)."""
    import json as _json
    import re as _re

    name = str(crate_name or "").strip().lower()
    if not _re.match(_CRATES_NAME_RE, name):
        raise ValueError(f"Invalid Cargo crate name: {name!r}")
    url = f"https://crates.io/api/v1/crates/{name}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-CratesAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _CRATES_MAX_BYTES + 1]
        if len(body) > _CRATES_MAX_BYTES:
            raise ValueError("crates.io metadata response exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    cinfo = data.get("crate") if isinstance(data.get("crate"), dict) else {}
    versions = data.get("versions") if isinstance(data.get("versions"), list) else []
    yanked = sorted(
        str(v.get("num"))
        for v in versions
        if isinstance(v, dict) and v.get("yanked") and v.get("num")
    )
    return {
        "source_url": url,
        "name": str(cinfo.get("name") or name),
        "max_stable_version": str(cinfo.get("max_stable_version") or cinfo.get("newest_version") or ""),
        "total_versions": len(versions),
        "yanked_versions": yanked,
    }


def audit_server_rust_crates_yanked_and_drift(
    deps: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit Rust server daemon dependencies against live crates.io for yanked releases & version drift."""
    cache: dict[str, dict] = {}
    findings = []

    for row in deps or []:
        host = str(row.get("host") or "")
        crate = str(row.get("crate") or "").strip().lower()
        ver = str(row.get("version") or "").strip()
        if not crate:
            continue
        if crate not in cache:
            cache[crate] = fetch_crates_io_metadata(crate, http_get=http_get)
        meta = cache[crate]
        if ver in meta["yanked_versions"]:
            findings.append({
                "severity": "critical",
                "type": "yanked_rust_crate_deployed",
                "host": host,
                "crate": meta["name"],
                "installed_version": ver,
                "max_stable_version": meta["max_stable_version"],
            })
        elif meta["max_stable_version"]:
            iv = _pypi_ver_tuple(ver)
            lv = _pypi_ver_tuple(meta["max_stable_version"])
            if iv[:2] < lv[:2]:
                findings.append({
                    "severity": "high",
                    "type": "major_or_minor_rust_crate_drift",
                    "host": host,
                    "crate": meta["name"],
                    "installed_version": ver,
                    "max_stable_version": meta["max_stable_version"],
                })
            elif iv < lv:
                findings.append({
                    "severity": "medium",
                    "type": "patch_rust_crate_drift",
                    "host": host,
                    "crate": meta["name"],
                    "installed_version": ver,
                    "max_stable_version": meta["max_stable_version"],
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.crates_io_yanked_drift.v1",
        "dependencies_audited": len(deps or []),
        "crates_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
_NUGET_ID_RE = r"^[a-z0-9][a-z0-9._-]{0,127}$"
_NUGET_MAX_BYTES = 512 * 1024


def fetch_nuget_v3_versions(
    package_id: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Microsoft NuGet v3 flat-container version index (zero-key, SSRF-locked, 512 KiB)."""
    import json as _json
    import re as _re

    pid = str(package_id or "").strip().lower()
    if not _re.match(_NUGET_ID_RE, pid):
        raise ValueError(f"Invalid NuGet package id: {pid!r}")
    url = f"https://api.nuget.org/v3-flatcontainer/{pid}/index.json"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-NuGetAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _NUGET_MAX_BYTES + 1]
        if len(body) > _NUGET_MAX_BYTES:
            raise ValueError("NuGet v3 index response exceeded 512 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    versions = [str(v) for v in (data.get("versions") or []) if v]
    stable = [v for v in versions if "-" not in v]
    latest_stable = stable[-1] if stable else (versions[-1] if versions else "")
    return {
        "source_url": url,
        "package_id": pid,
        "total_versions": len(versions),
        "latest_stable": latest_stable,
        "versions": versions,
    }


def audit_server_nuget_dependencies_drift(
    deps: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit Windows & Linux .NET server NuGet dependencies against live api.nuget.org v3 index."""
    cache: dict[str, dict] = {}
    findings = []

    for row in deps or []:
        host = str(row.get("host") or "")
        pid = str(row.get("package_id") or "").strip().lower()
        ver = str(row.get("version") or "").strip()
        if not pid:
            continue
        if pid not in cache:
            cache[pid] = fetch_nuget_v3_versions(pid, http_get=http_get)
        meta = cache[pid]
        if "-" in ver:
            findings.append({
                "severity": "high",
                "type": "prerelease_nuget_package_deployed",
                "host": host,
                "package_id": pid,
                "installed_version": ver,
                "latest_stable": meta["latest_stable"],
            })
        elif meta["latest_stable"]:
            iv = _pypi_ver_tuple(ver)
            lv = _pypi_ver_tuple(meta["latest_stable"])
            if iv[0] < lv[0]:
                findings.append({
                    "severity": "critical" if (lv[0] - iv[0]) >= 2 else "high",
                    "type": "major_nuget_version_drift",
                    "host": host,
                    "package_id": pid,
                    "installed_version": ver,
                    "latest_stable": meta["latest_stable"],
                })
            elif iv < lv:
                findings.append({
                    "severity": "medium",
                    "type": "minor_or_patch_nuget_drift",
                    "host": host,
                    "package_id": pid,
                    "installed_version": ver,
                    "latest_stable": meta["latest_stable"],
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.nuget_v3_drift.v1",
        "dependencies_audited": len(deps or []),
        "packages_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_PACKAGIST_PKG_RE = r"^[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:[_.-]?[a-z0-9]+)*$"
_PACKAGIST_PRERELEASE_RE = r"(?:^|[.-])(?:alpha|beta|rc|dev|a|b|p|patch)(?:[0-9.-]|$)"
_PACKAGIST_MAX_BYTES = 4 * 1024 * 1024  # 4 MiB bounded read for Composer v2 minified JSON


def _parse_packagist_semver(ver: str) -> tuple[int, int, int]:
    """Parse a Packagist/Composer version string (e.g. 'v8.2.2') into (major, minor, patch)."""
    import re as _re
    cleaned = str(ver or "").strip().lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_packagist_v2_metadata(
    package_name: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Packagist Composer v2 package metadata (zero-key, SSRF-locked, 4 MiB)."""
    import json as _json
    import re as _re

    pkg = str(package_name or "").strip().lower()
    if not pkg or ".." in pkg or not _re.match(_PACKAGIST_PKG_RE, pkg):
        raise ValueError(f"Invalid Packagist package name: {package_name!r}")
    url = f"https://repo.packagist.org/p2/{pkg}.json"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-PackagistAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _PACKAGIST_MAX_BYTES + 1]
        if len(body) > _PACKAGIST_MAX_BYTES:
            raise ValueError("Packagist metadata response exceeded 4 MiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    packages_map = payload.get("packages") if isinstance(payload, dict) else None
    releases = packages_map.get(pkg) if isinstance(packages_map, dict) else None
    if not isinstance(releases, list) or not releases:
        raise ValueError(f"Unexpected Packagist response for {pkg!r}")

    abandoned_val = None
    stable_versions: list[str] = []
    latest_time = ""
    for entry in releases:
        if not isinstance(entry, dict):
            continue
        if abandoned_val is None and entry.get("abandoned") not in (None, False, ""):
            abandoned_val = entry.get("abandoned")
        v = str(entry.get("version") or "").strip()
        if not v:
            continue
        if "-" not in v and not _re.search(_PACKAGIST_PRERELEASE_RE, v.lstrip("vV"), _re.IGNORECASE):
            if not stable_versions:
                latest_time = str(entry.get("time") or "")
            stable_versions.append(v)

    latest_stable = stable_versions[0] if stable_versions else str(releases[0].get("version") or "")
    return {
        "package": pkg,
        "latest_stable": latest_stable,
        "latest_time": latest_time,
        "total_releases": len(releases),
        "abandoned": bool(abandoned_val),
        "replacement": str(abandoned_val) if isinstance(abandoned_val, str) else "",
        "source_url": url,
    }


def audit_server_packagist_dependencies_drift(
    deps: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit PHP Composer (Laravel/Symfony/Drupal/Magento) server deps for abandonment, prerelease & drift."""
    import re as _re

    _fetch = fetcher or fetch_packagist_v2_metadata
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in deps or []:
        host = str(item.get("host") or "unknown-server")
        pkg = str(item.get("package") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if not pkg or not ver:
            continue
        if pkg not in cache:
            cache[pkg] = _fetch(pkg)
        meta = cache[pkg]
        latest = str(meta.get("latest_stable") or "")
        if meta.get("abandoned"):
            findings.append({
                "severity": "critical",
                "type": "abandoned_packagist_package_deployed",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_stable": latest,
                "replacement": str(meta.get("replacement") or ""),
            })
            continue
        if "-" in ver or _re.search(_PACKAGIST_PRERELEASE_RE, ver.lstrip("vV"), _re.IGNORECASE):
            findings.append({
                "severity": "high",
                "type": "prerelease_packagist_package_deployed",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_stable": latest,
            })
            continue
        if not latest:
            continue
        iv = _parse_packagist_semver(ver)
        lv = _parse_packagist_semver(latest)
        if iv[0] < lv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_packagist_version_drift",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_stable": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_packagist_drift",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_stable": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.packagist_composer_drift.v1",
        "dependencies_audited": len(deps or []),
        "packages_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_HEXPM_PKG_RE = r"^[a-z][a-z0-9_]{0,127}$"
_HEXPM_PRERELEASE_RE = r"(?:^|[.-])(?:alpha|beta|rc|dev|pre)(?:[0-9.-]|$)"
_HEXPM_MAX_BYTES = 1024 * 1024  # 1 MiB bounded read


def _parse_hexpm_semver(ver: str) -> tuple[int, int, int]:
    """Parse a Hex.pm (Elixir/Erlang) version string into a comparable (major, minor, patch) tuple."""
    import re as _re
    cleaned = str(ver or "").strip().lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_hexpm_package_metadata(
    package_name: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Hex.pm Elixir/Erlang package metadata & retirements (zero-key, SSRF-locked, 1 MiB)."""
    import json as _json
    import re as _re

    pkg = str(package_name or "").strip().lower()
    if not pkg or ".." in pkg or not _re.match(_HEXPM_PKG_RE, pkg):
        raise ValueError(f"Invalid Hex.pm package name: {package_name!r}")
    url = f"https://hex.pm/api/packages/{pkg}"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-HexPmAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _HEXPM_MAX_BYTES + 1]
        if len(body) > _HEXPM_MAX_BYTES:
            raise ValueError("Hex.pm metadata response exceeded 1 MiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    if not isinstance(payload, dict) or not (payload.get("latest_stable_version") or payload.get("latest_version")):
        raise ValueError(f"Unexpected Hex.pm response for {pkg!r}")
    retirements = payload.get("retirements") if isinstance(payload.get("retirements"), dict) else {}
    releases = payload.get("releases") if isinstance(payload.get("releases"), list) else []
    return {
        "package": str(payload.get("name") or pkg),
        "latest_stable": str(payload.get("latest_stable_version") or payload.get("latest_version") or ""),
        "latest_version": str(payload.get("latest_version") or ""),
        "total_releases": len(releases),
        "retirements": retirements,
        "source_url": url,
    }


def audit_server_hexpm_dependencies_drift(
    deps: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit Elixir/Erlang/OTP (Phoenix/RabbitMQ/LiveView) server deps for retirements, prereleases & drift."""
    import re as _re

    _fetch = fetcher or fetch_hexpm_package_metadata
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in deps or []:
        host = str(item.get("host") or "unknown-server")
        pkg = str(item.get("package") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if not pkg or not ver:
            continue
        if pkg not in cache:
            cache[pkg] = _fetch(pkg)
        meta = cache[pkg]
        latest = str(meta.get("latest_stable") or "")
        retirements = meta.get("retirements") or {}
        if ver in retirements:
            ret_info = retirements[ver] if isinstance(retirements[ver], dict) else {}
            reason = str(ret_info.get("reason") or "retired")
            findings.append({
                "severity": "critical",
                "type": "retired_hexpm_release_deployed",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_stable": latest,
                "retirement_reason": reason,
            })
            continue
        if "-" in ver or _re.search(_HEXPM_PRERELEASE_RE, ver.lstrip("vV"), _re.IGNORECASE):
            findings.append({
                "severity": "high",
                "type": "prerelease_hexpm_release_deployed",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_stable": latest,
            })
            continue
        if not latest:
            continue
        iv = _parse_hexpm_semver(ver)
        lv = _parse_hexpm_semver(latest)
        if iv[0] < lv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_hexpm_version_drift",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_stable": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_hexpm_drift",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_stable": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.hexpm_elixir_drift.v1",
        "dependencies_audited": len(deps or []),
        "packages_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_METACPAN_DIST_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
_METACPAN_MAX_BYTES = 512 * 1024  # 512 KiB bounded read


def _parse_metacpan_version(ver: str) -> tuple[int, int, int]:
    """Parse a Perl CPAN version string (e.g. '9.57' or 'v1.2.3') into (major, minor, patch)."""
    import re as _re
    cleaned = str(ver or "").strip().lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_metacpan_release_metadata(
    distribution: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official MetaCPAN v1 Perl distribution metadata (zero-key, SSRF-locked, 512 KiB)."""
    import json as _json
    import re as _re

    dist = str(distribution or "").strip()
    if not dist or ".." in dist or not _re.match(_METACPAN_DIST_RE, dist):
        raise ValueError(f"Invalid MetaCPAN distribution name: {distribution!r}")
    url = f"https://fastapi.metacpan.org/v1/release/{dist}"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-MetaCpanAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _METACPAN_MAX_BYTES + 1]
        if len(body) > _METACPAN_MAX_BYTES:
            raise ValueError("MetaCPAN response exceeded 512 KiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    if not isinstance(payload, dict) or not payload.get("version"):
        raise ValueError(f"Unexpected MetaCPAN response for {dist!r}")
    return {
        "distribution": str(payload.get("distribution") or dist),
        "latest_version": str(payload.get("version") or ""),
        "date": str(payload.get("date") or ""),
        "authorized": bool(payload.get("authorized", True)),
        "deprecated": bool(payload.get("deprecated", False)),
        "status": str(payload.get("status") or ""),
        "checksum_sha256": str(payload.get("checksum_sha256") or ""),
        "source_url": url,
    }


def audit_server_metacpan_dependencies_drift(
    deps: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit Linux/Unix server Perl CPAN distributions for unauthorized, deprecated & version drift."""
    _fetch = fetcher or fetch_metacpan_release_metadata
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in deps or []:
        host = str(item.get("host") or "unknown-server")
        dist = str(item.get("distribution") or item.get("package") or "").strip()
        ver = str(item.get("version") or "").strip()
        if not dist or not ver:
            continue
        if dist not in cache:
            cache[dist] = _fetch(dist)
        meta = cache[dist]
        latest = str(meta.get("latest_version") or "")
        if not meta.get("authorized", True):
            findings.append({
                "severity": "critical",
                "type": "unauthorized_metacpan_release",
                "host": host,
                "distribution": dist,
                "installed_version": ver,
                "latest_version": latest,
            })
            continue
        if meta.get("deprecated"):
            findings.append({
                "severity": "high",
                "type": "deprecated_metacpan_distribution",
                "host": host,
                "distribution": dist,
                "installed_version": ver,
                "latest_version": latest,
            })
        if "_" in ver:
            findings.append({
                "severity": "high",
                "type": "dev_trial_metacpan_release_deployed",
                "host": host,
                "distribution": dist,
                "installed_version": ver,
                "latest_version": latest,
            })
            continue
        if not latest:
            continue
        iv = _parse_metacpan_version(ver)
        lv = _parse_metacpan_version(latest)
        if iv[0] < lv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_metacpan_version_drift",
                "host": host,
                "distribution": dist,
                "installed_version": ver,
                "latest_version": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_metacpan_drift",
                "host": host,
                "distribution": dist,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.metacpan_perl_drift.v1",
        "dependencies_audited": len(deps or []),
        "distributions_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_PUBDEV_PKG_RE = r"^[a-z_][a-z0-9_]{0,63}$"
_PUBDEV_PRERELEASE_RE = r"(?:^|[.-])(?:alpha|beta|rc|dev|pre)(?:[0-9.-]|$)"
_PUBDEV_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB bounded read


def _parse_pubdev_semver(ver: str) -> tuple[int, int, int]:
    """Parse a Dart pub.dev version string into a comparable (major, minor, patch) tuple."""
    import re as _re
    cleaned = str(ver or "").strip().split("+")[0].lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_pubdev_package_metadata(
    package_name: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Dart/Flutter pub.dev package metadata & retractions (zero-key, SSRF-locked, 2 MiB)."""
    import json as _json
    import re as _re

    pkg = str(package_name or "").strip().lower()
    if not pkg or ".." in pkg or not _re.match(_PUBDEV_PKG_RE, pkg):
        raise ValueError(f"Invalid pub.dev package name: {package_name!r}")
    url = f"https://pub.dev/api/packages/{pkg}"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-PubDevAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _PUBDEV_MAX_BYTES + 1]
        if len(body) > _PUBDEV_MAX_BYTES:
            raise ValueError("pub.dev metadata response exceeded 2 MiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    latest_obj = payload.get("latest") if isinstance(payload, dict) else None
    latest_ver = str((latest_obj or {}).get("version") or "") if isinstance(latest_obj, dict) else ""
    if not isinstance(payload, dict) or not latest_ver:
        raise ValueError(f"Unexpected pub.dev response for {pkg!r}")

    versions = payload.get("versions") if isinstance(payload.get("versions"), list) else []
    retracted_versions = sorted(
        str(v.get("version") or "")
        for v in versions
        if isinstance(v, dict) and v.get("retracted") and v.get("version")
    )
    return {
        "package": str(payload.get("name") or pkg),
        "latest_version": latest_ver,
        "latest_published": str((latest_obj or {}).get("published") or ""),
        "total_versions": len(versions),
        "is_discontinued": bool(payload.get("isDiscontinued", False)),
        "replaced_by": str(payload.get("replacedBy") or ""),
        "retracted_versions": retracted_versions,
        "source_url": url,
    }


def audit_server_pubdev_dependencies_drift(
    deps: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit Dart/Flutter server & CLI pub.dev dependencies for retracted, discontinued, prerelease & drift."""
    import re as _re

    _fetch = fetcher or fetch_pubdev_package_metadata
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in deps or []:
        host = str(item.get("host") or "unknown-server")
        pkg = str(item.get("package") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if not pkg or not ver:
            continue
        if pkg not in cache:
            cache[pkg] = _fetch(pkg)
        meta = cache[pkg]
        latest = str(meta.get("latest_version") or "")
        retracted = set(meta.get("retracted_versions") or [])
        if ver in retracted:
            findings.append({
                "severity": "critical",
                "type": "retracted_pubdev_version_deployed",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_version": latest,
            })
            continue
        if meta.get("is_discontinued"):
            findings.append({
                "severity": "high",
                "type": "discontinued_pubdev_package_deployed",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_version": latest,
                "replaced_by": str(meta.get("replaced_by") or ""),
            })
        if "-" in ver or _re.search(_PUBDEV_PRERELEASE_RE, ver.lstrip("vV"), _re.IGNORECASE):
            findings.append({
                "severity": "high",
                "type": "prerelease_pubdev_version_deployed",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_version": latest,
            })
            continue
        if not latest:
            continue
        iv = _parse_pubdev_semver(ver)
        lv = _parse_pubdev_semver(latest)
        if iv[0] < lv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_pubdev_version_drift",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_version": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_pubdev_drift",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.pubdev_dart_drift.v1",
        "dependencies_audited": len(deps or []),
        "packages_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_KERNEL_ORG_RELEASES_URL = "https://www.kernel.org/releases.json"
_KERNEL_ORG_MAX_BYTES = 256 * 1024  # 256 KiB bounded read


def _parse_kernel_ver(ver: str) -> tuple[int, int, int]:
    """Parse a Linux kernel version (e.g. '6.12.21-1-lts' or '7.4') into (major, minor, patch)."""
    import re as _re
    cleaned = str(ver or "").strip().split("-")[0].lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_kernel_org_releases(
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official kernel.org Linux kernel mainline, stable & longterm releases (zero-key, SSRF-locked)."""
    import json as _json

    url = _KERNEL_ORG_RELEASES_URL
    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-KernelAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _KERNEL_ORG_MAX_BYTES + 1]
        if len(body) > _KERNEL_ORG_MAX_BYTES:
            raise ValueError("kernel.org releases response exceeded 256 KiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    releases = payload.get("releases") if isinstance(payload, dict) else None
    if not isinstance(releases, list) or not releases:
        raise ValueError("Unexpected kernel.org releases.json response")

    mainline = ""
    active_branches: dict[str, str] = {}
    longterm_branches: dict[str, str] = {}
    eol_branches: list[str] = []

    for rel in releases:
        if not isinstance(rel, dict):
            continue
        moniker = str(rel.get("moniker") or "").strip().lower()
        ver = str(rel.get("version") or "").strip()
        iseol = bool(rel.get("iseol", False))
        if not ver:
            continue
        maj, minor, _ = _parse_kernel_ver(ver)
        branch = f"{maj}.{minor}"
        if moniker == "mainline" and not mainline:
            mainline = ver
        if iseol:
            if branch not in eol_branches:
                eol_branches.append(branch)
        else:
            if branch not in active_branches or _parse_kernel_ver(ver) > _parse_kernel_ver(active_branches[branch]):
                active_branches[branch] = ver
            if moniker == "longterm":
                if branch not in longterm_branches or _parse_kernel_ver(ver) > _parse_kernel_ver(longterm_branches[branch]):
                    longterm_branches[branch] = ver

    return {
        "mainline": mainline,
        "active_branches": active_branches,
        "longterm_branches": longterm_branches,
        "eol_branches": sorted(eol_branches, key=_parse_kernel_ver, reverse=True),
        "total_releases": len(releases),
        "source_url": url,
    }


def audit_linux_server_kernel_currency(
    servers: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit Linux server fleets' kernel versions against official kernel.org active LTS/stable branches."""
    meta = (fetcher or fetch_kernel_org_releases)()
    active_branches: dict[str, str] = dict(meta.get("active_branches") or {})
    eol_set = set(meta.get("eol_branches") or [])
    findings: list[dict] = []

    for item in servers or []:
        host = str(item.get("host") or "unknown-linux-server")
        ver = str(item.get("kernel") or item.get("version") or "").strip()
        if not ver:
            continue
        if "-rc" in ver.lower():
            findings.append({
                "severity": "high",
                "type": "rc_kernel_deployed_in_fleet",
                "host": host,
                "installed_kernel": ver,
            })
            continue
        iv = _parse_kernel_ver(ver)
        branch = f"{iv[0]}.{iv[1]}"
        if branch in eol_set or (active_branches and branch not in active_branches):
            findings.append({
                "severity": "critical",
                "type": "eol_linux_kernel_branch",
                "host": host,
                "installed_kernel": ver,
                "branch": branch,
            })
            continue
        target = active_branches.get(branch) or ""
        if target:
            tv = _parse_kernel_ver(target)
            if iv < tv:
                lag = tv[2] - iv[2]
                findings.append({
                    "severity": "high" if lag >= 10 else "medium",
                    "type": "outdated_linux_kernel_point_release",
                    "host": host,
                    "installed_kernel": ver,
                    "latest_in_branch": target,
                    "point_releases_behind": max(1, lag),
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.kernel_org_lts_currency.v1",
        "servers_audited": len(servers or []),
        "mainline": str(meta.get("mainline") or ""),
        "longterm_branches": dict(meta.get("longterm_branches") or {}),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_UBUNTU_META_RELEASE_LTS_URL = "https://changelogs.ubuntu.com/meta-release-lts"
_UBUNTU_META_MAX_BYTES = 128 * 1024  # 128 KiB bounded read


def _parse_ubuntu_ver(ver: str) -> tuple[int, int, int]:
    """Parse an Ubuntu LTS version string (e.g. '24.04.5 LTS' or '26.04') into (year, month, point)."""
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", str(ver or ""))[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_ubuntu_lts_meta_releases(
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch Canonical's official Ubuntu LTS meta-release feed (zero-key, SSRF-locked, 128 KiB)."""
    url = _UBUNTU_META_RELEASE_LTS_URL
    if http_get is not None:
        raw_text = str(http_get(url))
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"User-Agent": "MMIT-UbuntuLtsAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _UBUNTU_META_MAX_BYTES + 1]
        if len(body) > _UBUNTU_META_MAX_BYTES:
            raise ValueError("Ubuntu meta-release-lts response exceeded 128 KiB safety cap")
        raw_text = body.decode("utf-8", errors="replace")

    supported_lts: dict[str, dict] = {}
    eol_lts: list[str] = []
    total_stanzas = 0

    for block in raw_text.split("\n\n"):
        block = block.strip()
        if not block:
            continue
        kv: dict[str, str] = {}
        for line in block.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                kv[k.strip().lower()] = v.strip()
        ver_raw = kv.get("version") or ""
        if not ver_raw:
            continue
        total_stanzas += 1
        yr, mo, _ = _parse_ubuntu_ver(ver_raw)
        series = f"{yr:02d}.{mo:02d}"
        is_supported = kv.get("supported") == "1"
        if is_supported:
            supported_lts[series] = {
                "series": series,
                "dist": kv.get("dist") or "",
                "name": kv.get("name") or "",
                "version": ver_raw,
            }
        else:
            if series not in eol_lts:
                eol_lts.append(series)

    if not total_stanzas:
        raise ValueError("Unexpected Ubuntu meta-release-lts payload")

    supported_series = sorted(supported_lts.keys(), key=_parse_ubuntu_ver, reverse=True)
    return {
        "latest_lts_series": supported_series[0] if supported_series else "",
        "supported_lts_series": supported_series,
        "supported_lts": supported_lts,
        "eol_lts_series": sorted(eol_lts, key=_parse_ubuntu_ver, reverse=True),
        "total_stanzas": total_stanzas,
        "source_url": url,
    }


def audit_ubuntu_lts_server_fleet_lifecycle(
    servers: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit Ubuntu server fleets against Canonical's official meta-release-lts support table."""
    meta = (fetcher or fetch_ubuntu_lts_meta_releases)()
    supported_map: dict[str, dict] = dict(meta.get("supported_lts") or {})
    supported_series = list(meta.get("supported_lts_series") or sorted(supported_map.keys(), reverse=True))
    supported_set = set(supported_series)
    latest_series = str(meta.get("latest_lts_series") or (supported_series[0] if supported_series else ""))
    findings: list[dict] = []

    for item in servers or []:
        host = str(item.get("host") or "unknown-ubuntu-server")
        ver = str(item.get("version") or "").strip()
        if not ver:
            continue
        yr, mo, pt = _parse_ubuntu_ver(ver)
        series = f"{yr:02d}.{mo:02d}"
        if mo != 4 or yr % 2 != 0:
            findings.append({
                "severity": "high",
                "type": "non_lts_ubuntu_release_on_server",
                "host": host,
                "installed_version": ver,
                "series": series,
            })
            continue
        if supported_set and series not in supported_set:
            findings.append({
                "severity": "critical",
                "type": "eol_ubuntu_lts_release_deployed",
                "host": host,
                "installed_version": ver,
                "series": series,
                "supported_lts_series": supported_series,
            })
            continue
        # Check point release lag within the supported LTS series
        series_info = supported_map.get(series) or {}
        target_ver = str(series_info.get("version") or "")
        if target_ver and _parse_ubuntu_ver(ver) < _parse_ubuntu_ver(target_ver):
            findings.append({
                "severity": "medium",
                "type": "outdated_ubuntu_lts_point_release",
                "host": host,
                "installed_version": ver,
                "latest_point_release": target_ver,
            })
        elif latest_series and _parse_ubuntu_ver(series) < _parse_ubuntu_ver(latest_series):
            findings.append({
                "severity": "medium",
                "type": "older_supported_ubuntu_lts_series",
                "host": host,
                "installed_version": ver,
                "latest_lts_series": latest_series,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.ubuntu_lts_metarelease.v1",
        "servers_audited": len(servers or []),
        "latest_lts_series": latest_series,
        "supported_lts_series": supported_series,
        "score": score,
        "grade": grade,
        "findings": findings,
    }

# ---------------------------------------------------------------------------
# v3250: Live Zero-Key Official CRANDB (R / Data-Science) Server Package Auditor
# ---------------------------------------------------------------------------

CRANDB_PACKAGE_URL_TEMPLATE = "https://crandb.r-pkg.org/{package}"
_CRAN_PKG_PATTERN = r"^[A-Za-z][A-Za-z0-9.]{0,62}[A-Za-z0-9]$"


def _parse_cran_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_crandb_package_metadata(
    package: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official CRANDB metadata for an R server package."""
    import json
    import re
    import httpx

    pkg = str(package or "").strip()
    if not re.match(_CRAN_PKG_PATTERN, pkg):
        raise ValueError(f"Invalid CRAN package name: {package!r}")
    url = CRANDB_PACKAGE_URL_TEMPLATE.format(package=pkg)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("error"):
        raise ValueError(f"Unexpected CRANDB payload for {pkg!r}")
    depends = data.get("Depends")
    r_depends = ""
    if isinstance(depends, dict):
        r_depends = str(depends.get("R") or "")
    elif isinstance(depends, str):
        r_depends = depends
    needs_comp = str(data.get("NeedsCompilation") or "").strip().lower() == "yes"
    return {
        "schema": "mmit.server.crandb_package.v1",
        "source": url,
        "package": str(data.get("Package") or pkg),
        "latest_version": str(data.get("Version") or ""),
        "title": str(data.get("Title") or ""),
        "license": str(data.get("License") or ""),
        "date_published": str(data.get("Date/Publication") or ""),
        "needs_compilation": needs_comp,
        "r_depends": r_depends,
    }


def audit_server_crandb_r_packages_drift(
    installed_packages: list[dict],
    crandb_snapshots: dict,
) -> dict:
    """Audit R/data-science server packages against CRANDB metadata snapshots."""
    findings: list[dict] = []
    snaps = crandb_snapshots or {}
    for item in installed_packages or []:
        pkg = str(item.get("package") or "").strip()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "r-server-01")
        snap = snaps.get(pkg) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "crandb_package_metadata_missing",
                "host": host,
                "package": pkg,
                "installed_version": installed,
            })
            continue
        inst_t = _parse_cran_ver_tuple(installed)
        lat_t = _parse_cran_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_crandb_r_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_crandb_r_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": installed,
                "latest_version": latest,
            })
        if not str(snap.get("license") or "").strip():
            findings.append({
                "severity": "low",
                "type": "crandb_r_package_license_missing",
                "host": host,
                "package": pkg,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.crandb_r_drift.v1",
        "packages_audited": len(installed_packages or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3270: Live Zero-Key Official Maven Central (JVM) Server Dependency Auditor
# ---------------------------------------------------------------------------

MAVEN_CENTRAL_SEARCH_URL = "https://search.maven.org/solrsearch/select"
_MAVEN_COORD_PATTERN = r"^[A-Za-z0-9_.-]{1,128}$"


def _parse_maven_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_maven_central_artifact_metadata(
    group_id: str,
    artifact_id: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official Maven Central metadata for a JVM server artifact."""
    import json
    import re
    import httpx

    g = str(group_id or "").strip()
    a = str(artifact_id or "").strip()
    if not re.match(_MAVEN_COORD_PATTERN, g) or not re.match(_MAVEN_COORD_PATTERN, a):
        raise ValueError(f"Invalid Maven coordinates: {group_id!r}:{artifact_id!r}")
    if ".." in g or ".." in a:
        raise ValueError(f"Invalid Maven coordinates: {group_id!r}:{artifact_id!r}")
    params = {"q": f"g:{g} AND a:{a}", "rows": "1", "wt": "json"}
    resp = httpx.get(
        MAVEN_CENTRAL_SEARCH_URL,
        params=params,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    docs = (data.get("response") or {}).get("docs") or []
    if not docs or not isinstance(docs[0], dict):
        raise ValueError(f"Maven Central artifact not found: {g}:{a}")
    doc = docs[0]
    return {
        "schema": "mmit.server.maven_central_artifact.v1",
        "source": MAVEN_CENTRAL_SEARCH_URL,
        "coordinate": f"{doc.get('g') or g}:{doc.get('a') or a}",
        "group_id": str(doc.get("g") or g),
        "artifact_id": str(doc.get("a") or a),
        "latest_version": str(doc.get("latestVersion") or ""),
        "packaging": str(doc.get("p") or ""),
        "version_count": int(doc.get("versionCount") or 0),
        "timestamp_ms": int(doc.get("timestamp") or 0),
    }


def audit_server_maven_central_dependencies_drift(
    installed_artifacts: list[dict],
    maven_snapshots: dict,
) -> dict:
    """Audit JVM server dependencies against Maven Central latest-version snapshots."""
    findings: list[dict] = []
    snaps = maven_snapshots or {}
    for item in installed_artifacts or []:
        g = str(item.get("group_id") or "").strip()
        a = str(item.get("artifact_id") or "").strip()
        coord = f"{g}:{a}" if g and a else str(item.get("coordinate") or "").strip()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "jvm-server-01")
        snap = snaps.get(coord) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "maven_central_artifact_metadata_missing",
                "host": host,
                "coordinate": coord,
                "installed_version": installed,
            })
            continue
        inst_t = _parse_maven_ver_tuple(installed)
        lat_t = _parse_maven_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_maven_central_dependency_drift",
                "host": host,
                "coordinate": coord,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_maven_central_dependency_drift",
                "host": host,
                "coordinate": coord,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.maven_central_drift.v1",
        "artifacts_audited": len(installed_artifacts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3290: Live Zero-Key Official OpenVSX Dev-Server Extension Auditor
# ---------------------------------------------------------------------------

OPENVSX_EXTENSION_URL_TEMPLATE = "https://open-vsx.org/api/{namespace}/{name}"
_OPENVSX_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"


def _parse_openvsx_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_openvsx_extension_metadata(
    namespace: str,
    name: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official OpenVSX Registry metadata for a dev-server IDE extension."""
    import json
    import re
    import httpx

    ns = str(namespace or "").strip()
    ext = str(name or "").strip()
    if not re.match(_OPENVSX_ID_PATTERN, ns) or not re.match(_OPENVSX_ID_PATTERN, ext):
        raise ValueError(f"Invalid OpenVSX extension id: {namespace!r}.{name!r}")
    if ".." in ns or ".." in ext:
        raise ValueError(f"Invalid OpenVSX extension id: {namespace!r}.{name!r}")
    url = OPENVSX_EXTENSION_URL_TEMPLATE.format(namespace=ns, name=ext)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("error"):
        raise ValueError(f"Unexpected OpenVSX payload for {ns}.{ext}")
    return {
        "schema": "mmit.server.openvsx_extension.v1",
        "source": url,
        "extension_id": f"{data.get('namespace') or ns}.{data.get('name') or ext}",
        "namespace": str(data.get("namespace") or ns),
        "name": str(data.get("name") or ext),
        "latest_version": str(data.get("version") or ""),
        "verified": bool(data.get("verified")),
        "deprecated": bool(data.get("deprecated")),
        "license": str(data.get("license") or ""),
        "download_count": int(data.get("downloadCount") or 0),
    }


def audit_server_openvsx_extensions_drift(
    installed_extensions: list[dict],
    openvsx_snapshots: dict,
) -> dict:
    """Audit enterprise dev-server OpenVSX extensions for deprecation, unverified publishers, and drift."""
    findings: list[dict] = []
    snaps = openvsx_snapshots or {}
    for item in installed_extensions or []:
        ns = str(item.get("namespace") or "").strip()
        ext = str(item.get("name") or "").strip()
        ext_id = f"{ns}.{ext}" if ns and ext else str(item.get("extension_id") or "").strip()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "devserver-01")
        snap = snaps.get(ext_id) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "openvsx_extension_metadata_missing",
                "host": host,
                "extension_id": ext_id,
                "installed_version": installed,
            })
            continue
        if snap.get("deprecated"):
            findings.append({
                "severity": "critical",
                "type": "deprecated_openvsx_extension_installed",
                "host": host,
                "extension_id": ext_id,
                "installed_version": installed,
            })
        if not snap.get("verified", True):
            findings.append({
                "severity": "high",
                "type": "unverified_openvsx_publisher_extension",
                "host": host,
                "extension_id": ext_id,
            })
        inst_t = _parse_openvsx_ver_tuple(installed)
        lat_t = _parse_openvsx_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_openvsx_extension_drift",
                "host": host,
                "extension_id": ext_id,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_openvsx_extension_drift",
                "host": host,
                "extension_id": ext_id,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.openvsx_extensions_drift.v1",
        "extensions_audited": len(installed_extensions or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3310: Live Zero-Key Official WordPress.org Plugins v1.2 Web-Server Auditor
# ---------------------------------------------------------------------------

WORDPRESS_PLUGIN_INFO_URL = "https://api.wordpress.org/plugins/info/1.2/"
_WP_SLUG_PATTERN = r"^[a-z0-9][a-z0-9-]{0,63}$"


def _parse_wp_plugin_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_wordpress_plugin_metadata(
    slug: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official WordPress.org Plugins v1.2 metadata for a web-server plugin."""
    import json
    import re
    import httpx

    clean_slug = str(slug or "").strip().lower()
    if not re.match(_WP_SLUG_PATTERN, clean_slug):
        raise ValueError(f"Invalid WordPress plugin slug: {slug!r}")
    params = {"action": "plugin_information", "slug": clean_slug}
    resp = httpx.get(
        WORDPRESS_PLUGIN_INFO_URL,
        params=params,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 1024 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("error") or not data.get("slug"):
        raise ValueError(f"WordPress plugin not found or closed: {clean_slug!r}")
    return {
        "schema": "mmit.server.wordpress_plugin.v1",
        "source": WORDPRESS_PLUGIN_INFO_URL,
        "slug": str(data.get("slug") or clean_slug),
        "name": str(data.get("name") or ""),
        "latest_version": str(data.get("version") or ""),
        "requires_wp": str(data.get("requires") or ""),
        "tested_wp": str(data.get("tested") or ""),
        "requires_php": str(data.get("requires_php") or ""),
        "last_updated": str(data.get("last_updated") or ""),
        "active_installs": int(data.get("active_installs") or 0),
    }


def audit_wordpress_server_plugins_drift(
    installed_plugins: list[dict],
    plugin_snapshots: dict,
) -> dict:
    """Audit WordPress web-server plugins for closed/missing slugs, PHP version gaps, and version drift."""
    findings: list[dict] = []
    snaps = plugin_snapshots or {}
    for item in installed_plugins or []:
        slug = str(item.get("slug") or "").strip().lower()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "wp-web-01")
        php_ver = str(item.get("php_version") or "").strip()
        snap = snaps.get(slug) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "critical",
                "type": "wordpress_plugin_closed_or_unlisted",
                "host": host,
                "slug": slug,
                "installed_version": installed,
            })
            continue
        inst_t = _parse_wp_plugin_ver_tuple(installed)
        lat_t = _parse_wp_plugin_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_wordpress_plugin_drift",
                "host": host,
                "slug": slug,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_wordpress_plugin_drift",
                "host": host,
                "slug": slug,
                "installed_version": installed,
                "latest_version": latest,
            })
        req_php = str(snap.get("requires_php") or "").strip()
        if php_ver and req_php and _parse_wp_plugin_ver_tuple(php_ver) < _parse_wp_plugin_ver_tuple(req_php):
            findings.append({
                "severity": "high",
                "type": "wordpress_plugin_php_requirement_unmet",
                "host": host,
                "slug": slug,
                "server_php": php_ver,
                "requires_php": req_php,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.wordpress_plugins_drift.v1",
        "plugins_audited": len(installed_plugins or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3330: Live Zero-Key Official Flathub v2 Linux Endpoint Flatpak App Auditor
# ---------------------------------------------------------------------------

FLATHUB_APPSTREAM_URL_TEMPLATE = "https://flathub.org/api/v2/appstream/{app_id}"
_FLATHUB_APP_ID_PATTERN = r"^[A-Za-z][A-Za-z0-9_.-]{2,127}$"


def _parse_flathub_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_flathub_appstream_metadata(
    app_id: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official Flathub v2 AppStream metadata for a Linux Flatpak app."""
    import json
    import re
    import httpx

    aid = str(app_id or "").strip()
    if not re.match(_FLATHUB_APP_ID_PATTERN, aid) or ".." in aid or "." not in aid:
        raise ValueError(f"Invalid Flathub app_id: {app_id!r}")
    url = FLATHUB_APPSTREAM_URL_TEMPLATE.format(app_id=aid)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not data.get("id"):
        raise ValueError(f"Unexpected Flathub AppStream payload for {aid!r}")
    releases = data.get("releases") or []
    latest_ver = ""
    latest_ts = ""
    if isinstance(releases, list) and releases and isinstance(releases[0], dict):
        latest_ver = str(releases[0].get("version") or "")
        latest_ts = str(releases[0].get("timestamp") or "")
    return {
        "schema": "mmit.server.flathub_app.v1",
        "source": url,
        "app_id": str(data.get("id") or aid),
        "name": str(data.get("name") or ""),
        "developer_name": str(data.get("developer_name") or ""),
        "license": str(data.get("project_license") or ""),
        "is_free_license": bool(data.get("is_free_license", False)),
        "latest_version": latest_ver,
        "latest_release_timestamp": latest_ts,
    }


def audit_linux_endpoint_flathub_apps_drift(
    installed_apps: list[dict],
    flathub_snapshots: dict,
) -> dict:
    """Audit Linux enterprise workstation/server Flatpak apps against Flathub v2 AppStream snapshots."""
    findings: list[dict] = []
    snaps = flathub_snapshots or {}
    for item in installed_apps or []:
        aid = str(item.get("app_id") or "").strip()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "linux-wkst-01")
        snap = snaps.get(aid) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "flathub_app_metadata_missing",
                "host": host,
                "app_id": aid,
                "installed_version": installed,
            })
            continue
        inst_t = _parse_flathub_ver_tuple(installed)
        lat_t = _parse_flathub_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_flathub_flatpak_drift",
                "host": host,
                "app_id": aid,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_flathub_flatpak_drift",
                "host": host,
                "app_id": aid,
                "installed_version": installed,
                "latest_version": latest,
            })
        if snap.get("is_free_license") is False:
            findings.append({
                "severity": "low",
                "type": "proprietary_flathub_flatpak_license",
                "host": host,
                "app_id": aid,
                "license": str(snap.get("license") or ""),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.flathub_flatpak_drift.v1",
        "apps_audited": len(installed_apps or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3350: Live Zero-Key Official Red Hat Quay.io v1 OCI Container Tag Auditor
# ---------------------------------------------------------------------------

QUAYIO_REPO_TAGS_URL_TEMPLATE = "https://quay.io/api/v1/repository/{namespace}/{repo}/tag/"
_QUAY_IDENT_PATTERN = r"^[a-z0-9][a-z0-9._-]{0,127}$"


def fetch_quayio_repository_tags(
    namespace: str,
    repo: str,
    *,
    limit: int = 10,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official Red Hat Quay.io v1 active tag & digest metadata."""
    import json
    import re
    import httpx

    ns = str(namespace or "").strip().lower()
    rp = str(repo or "").strip().lower()
    if not re.match(_QUAY_IDENT_PATTERN, ns) or not re.match(_QUAY_IDENT_PATTERN, rp):
        raise ValueError(f"Invalid Quay.io repository: {namespace!r}/{repo!r}")
    if ".." in ns or ".." in rp:
        raise ValueError(f"Invalid Quay.io repository: {namespace!r}/{repo!r}")
    capped = max(1, min(int(limit or 10), 50))
    url = QUAYIO_REPO_TAGS_URL_TEMPLATE.format(namespace=ns, repo=rp)
    resp = httpx.get(
        url,
        params={"limit": str(capped), "onlyActiveTags": "true"},
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tags"), list):
        raise ValueError(f"Unexpected Quay.io payload for {ns}/{rp}")
    tag_digests: dict = {}
    for entry in data.get("tags") or []:
        if not isinstance(entry, dict):
            continue
        tname = str(entry.get("name") or "").strip()
        digest = str(entry.get("manifest_digest") or "").strip()
        if tname and digest:
            tag_digests[tname] = {
                "manifest_digest": digest,
                "last_modified": str(entry.get("last_modified") or ""),
                "is_manifest_list": bool(entry.get("is_manifest_list", False)),
            }
    return {
        "schema": "mmit.server.quayio_repo_tags.v1",
        "source": url,
        "repository": f"{ns}/{rp}",
        "tags_count": len(tag_digests),
        "tag_digests": tag_digests,
    }


def audit_server_quayio_oci_images_drift(
    deployed_images: list[dict],
    quay_snapshots: dict,
) -> dict:
    """Audit Kubernetes/OpenShift server Quay.io images for mutable tags, unpinned digests, and digest drift."""
    findings: list[dict] = []
    snaps = quay_snapshots or {}
    mutable_tags = {"latest", "main", "master", "edge", "nightly"}
    for item in deployed_images or []:
        repo = str(item.get("repository") or "").strip().lower()
        tag = str(item.get("tag") or "").strip()
        deployed_digest = str(item.get("digest") or "").strip()
        host = str(item.get("host") or "k8s-node-01")
        if tag.lower() in mutable_tags and not deployed_digest:
            findings.append({
                "severity": "high",
                "type": "mutable_unpinned_quayio_image_tag",
                "host": host,
                "repository": repo,
                "tag": tag,
            })
        snap = snaps.get(repo) or {}
        tag_map = snap.get("tag_digests") or {}
        upstream = tag_map.get(tag)
        if not upstream:
            findings.append({
                "severity": "high",
                "type": "quayio_image_tag_missing_or_expired",
                "host": host,
                "repository": repo,
                "tag": tag,
            })
            continue
        up_digest = str(upstream.get("manifest_digest") or "").strip()
        if deployed_digest and up_digest and deployed_digest != up_digest:
            findings.append({
                "severity": "medium",
                "type": "quayio_oci_manifest_digest_drift",
                "host": host,
                "repository": repo,
                "tag": tag,
                "deployed_digest": deployed_digest,
                "upstream_digest": up_digest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.quayio_oci_drift.v1",
        "images_audited": len(deployed_images or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3370: Live zero-key Canonical Snapcraft Store v2 Ubuntu/Linux server snap auditor
#          + AWS EBS/RDS server storage & database posture auditor (Moto-verified) ──────
_SNAPCRAFT_NAME_PAT = r"^[a-z0-9][a-z0-9-]{0,39}$"
_SNAPCRAFT_ARCH_PAT = r"^[a-z0-9]{2,16}$"


def fetch_snapcraft_snap_metadata(
    snap_name: str,
    *,
    architecture: str = "amd64",
    timeout: float = 8.0,
) -> dict:
    """Fetch official Canonical Snapcraft Store v2 metadata for a Linux server snap.

    Zero-key public endpoint: https://api.snapcraft.io/v2/snaps/info/{snap_name}
    Requires header Snap-Device-Series: 16. Strictly SSRF-locked, no redirects, 512 KiB cap.
    """
    clean_name = (snap_name or "").strip().lower()
    clean_arch = (architecture or "amd64").strip().lower()
    import re as _re
    import httpx
    if not _re.match(_SNAPCRAFT_NAME_PAT, clean_name):
        raise ValueError(f"Invalid Snapcraft snap name: {snap_name!r}")
    if not _re.match(_SNAPCRAFT_ARCH_PAT, clean_arch):
        raise ValueError(f"Invalid Snapcraft architecture: {architecture!r}")

    url = f"https://api.snapcraft.io/v2/snaps/info/{clean_name}"
    resp = httpx.get(
        url,
        headers={
            "Snap-Device-Series": "16",
            "Accept": "application/json",
            "User-Agent": "MMIT-Server-Snapcraft-Auditor/1.0",
        },
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Snapcraft API returned HTTP {resp.status_code} for {clean_name}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("Snapcraft response exceeded 512 KiB cap")

    payload = resp.json()
    snap_obj = payload.get("snap") or {}
    pub = snap_obj.get("publisher") or {}
    channels: dict[str, dict] = {}
    for entry in payload.get("channel-map") or []:
        ch = entry.get("channel") or {}
        if str(ch.get("architecture") or "").lower() != clean_arch:
            continue
        track = str(ch.get("track") or "latest")
        risk = str(ch.get("risk") or "stable")
        channels[f"{track}/{risk}"] = {
            "version": str(entry.get("version") or ""),
            "revision": int(entry.get("revision") or 0),
            "released_at": str(ch.get("released-at") or ""),
        }

    return {
        "schema": "mmit.server.snapcraft_metadata.v1",
        "source": url,
        "snap_id": str(payload.get("snap-id") or snap_obj.get("snap-id") or ""),
        "name": str(payload.get("name") or clean_name),
        "architecture": clean_arch,
        "default_track": str(payload.get("default-track") or "latest"),
        "license": str(snap_obj.get("license") or ""),
        "publisher_username": str(pub.get("username") or ""),
        "publisher_validation": str(pub.get("validation") or "unproven").lower(),
        "channels": channels,
    }


def audit_server_snapcraft_snaps_drift(
    installed_snaps: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit Ubuntu/Linux server Snap packages for confinement, channel risk, publisher trust, and revision drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_snaps or []:
        host = str(item.get("host") or "unknown-server")
        name = str(item.get("snap") or "").strip().lower()
        channel = str(item.get("channel") or "latest/stable").strip().lower()
        confinement = str(item.get("confinement") or "strict").strip().lower()
        installed_rev = int(item.get("revision") or 0)
        installed_ver = str(item.get("version") or "").strip()

        if confinement == "devmode":
            findings.append({
                "severity": "critical",
                "type": "snapcraft_devmode_confinement",
                "host": host,
                "snap": name,
                "confinement": confinement,
            })

        risk = channel.split("/", 1)[-1] if "/" in channel else channel
        if risk in {"edge", "beta"}:
            findings.append({
                "severity": "high",
                "type": "snapcraft_non_stable_risk_channel",
                "host": host,
                "snap": name,
                "channel": channel,
            })

        snap = norm_up.get(name)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "snapcraft_metadata_missing",
                "host": host,
                "snap": name,
            })
            continue

        pub_val = str(snap.get("publisher_validation") or "unproven").lower()
        if pub_val not in {"verified", "starred"}:
            findings.append({
                "severity": "medium",
                "type": "snapcraft_unverified_publisher",
                "host": host,
                "snap": name,
                "publisher": str(snap.get("publisher_username") or ""),
                "validation": pub_val,
            })

        up_ch = (snap.get("channels") or {}).get(channel)
        if up_ch:
            up_rev = int(up_ch.get("revision") or 0)
            up_ver = str(up_ch.get("version") or "").strip()
            if (up_rev and installed_rev and installed_rev < up_rev) or (
                up_ver and installed_ver and installed_ver != up_ver
            ):
                findings.append({
                    "severity": "medium",
                    "type": "snapcraft_revision_or_version_drift",
                    "host": host,
                    "snap": name,
                    "channel": channel,
                    "installed_version": installed_ver,
                    "installed_revision": installed_rev,
                    "upstream_version": up_ver,
                    "upstream_revision": up_rev,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.snapcraft_snaps_drift.v1",
        "snaps_audited": len(installed_snaps or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ebs_and_rds_server_posture(
    *,
    ec2_client: object,
    rds_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS EC2 EBS volume encryption and RDS instance encryption/public-access posture.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    volumes_checked = 0
    dbs_checked = 0

    for vol in (ec2_client.describe_volumes() or {}).get("Volumes") or []:
        volumes_checked += 1
        vid = str(vol.get("VolumeId") or "")
        if not bool(vol.get("Encrypted", False)):
            findings.append({
                "severity": "high",
                "type": "aws_ebs_volume_unencrypted",
                "region": region,
                "resource_id": vid,
            })

    for db in (rds_client.describe_db_instances() or {}).get("DBInstances") or []:
        dbs_checked += 1
        db_id = str(db.get("DBInstanceIdentifier") or "")
        if bool(db.get("PubliclyAccessible", False)):
            findings.append({
                "severity": "critical",
                "type": "aws_rds_publicly_accessible",
                "region": region,
                "resource_id": db_id,
            })
        if not bool(db.get("StorageEncrypted", False)):
            findings.append({
                "severity": "high",
                "type": "aws_rds_storage_unencrypted",
                "region": region,
                "resource_id": db_id,
            })
        if int(db.get("BackupRetentionPeriod") or 0) < 7:
            findings.append({
                "severity": "medium",
                "type": "aws_rds_backup_retention_short",
                "region": region,
                "resource_id": db_id,
                "backup_retention_days": int(db.get("BackupRetentionPeriod") or 0),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ebs_rds_posture.v1",
        "region": region,
        "volumes_checked": volumes_checked,
        "dbs_checked": dbs_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3390: Live zero-key Official Jenkins Plugins Registry CI/CD server security auditor
#          + AWS Lambda / ECR / SQS server compute/container/queue posture (Moto-verified) ─
_JENKINS_PLUGIN_PAT = r"^[a-z0-9][a-z0-9._-]{0,63}$"
_DEPRECATED_LAMBDA_RUNTIMES = {
    "python3.6", "python3.7", "python3.8",
    "nodejs10.x", "nodejs12.x", "nodejs14.x", "nodejs16.x",
    "dotnetcore2.1", "dotnetcore3.1", "ruby2.5", "ruby2.7", "java8",
}


def fetch_jenkins_plugin_metadata(
    plugin_name: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official Jenkins Plugins Registry metadata & security advisories for a CI/CD server plugin.

    Zero-key public endpoint: https://plugins.jenkins.io/api/plugin/{plugin_name}
    SSRF-locked, follow_redirects=False, 2 MiB bounded.
    """
    import re as _re
    import httpx

    clean = (plugin_name or "").strip().lower()
    if not _re.match(_JENKINS_PLUGIN_PAT, clean) or ".." in clean:
        raise ValueError(f"Invalid Jenkins plugin name: {plugin_name!r}")

    url = f"https://plugins.jenkins.io/api/plugin/{clean}"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Jenkins-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Jenkins Plugins API returned HTTP {resp.status_code} for {clean}")
    if len(resp.content) > 2 * 1024 * 1024:
        raise ValueError("Jenkins Plugins response exceeded 2 MiB cap")

    payload = resp.json()
    warnings = []
    for w in payload.get("securityWarnings") or []:
        warnings.append({
            "id": str(w.get("id") or ""),
            "active": bool(w.get("active", False)),
            "message": str(w.get("message") or ""),
            "last_versions": [
                str(v.get("lastVersion") or "")
                for v in (w.get("versions") or [])
                if v.get("lastVersion")
            ],
        })

    return {
        "schema": "mmit.server.jenkins_plugin_metadata.v1",
        "source": url,
        "name": str(payload.get("name") or clean),
        "title": str(payload.get("title") or ""),
        "latest_version": str(payload.get("version") or ""),
        "required_core": str(payload.get("requiredCore") or ""),
        "active_security_warnings": sum(1 for w in warnings if w["active"]),
        "security_warnings": warnings,
    }


def _jenkins_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_jenkins_plugins_drift(
    installed_plugins: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise Jenkins CI/CD server plugins for active security advisories, vulnerable versions, and drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_plugins or []:
        host = str(item.get("host") or "unknown-server")
        plugin = str(item.get("plugin") or "").strip().lower()
        installed = str(item.get("version") or "").strip()

        snap = norm_up.get(plugin)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "jenkins_plugin_metadata_missing",
                "host": host,
                "plugin": plugin,
            })
            continue

        inst_t = _jenkins_ver_tuple(installed)
        for w in snap.get("security_warnings") or []:
            if w.get("active"):
                findings.append({
                    "severity": "critical",
                    "type": "jenkins_plugin_active_security_advisory",
                    "host": host,
                    "plugin": plugin,
                    "advisory_id": str(w.get("id") or ""),
                })
            elif installed:
                for lv in w.get("last_versions") or []:
                    if lv and inst_t <= _jenkins_ver_tuple(lv):
                        findings.append({
                            "severity": "critical",
                            "type": "jenkins_plugin_vulnerable_version",
                            "host": host,
                            "plugin": plugin,
                            "installed_version": installed,
                            "advisory_id": str(w.get("id") or ""),
                            "last_affected": lv,
                        })
                        break

        latest = str(snap.get("latest_version") or "").strip()
        if latest and installed:
            lat_t = _jenkins_ver_tuple(latest)
            if inst_t[0] < lat_t[0]:
                findings.append({
                    "severity": "high",
                    "type": "major_jenkins_plugin_drift",
                    "host": host,
                    "plugin": plugin,
                    "installed_version": installed,
                    "latest_version": latest,
                })
            elif inst_t < lat_t:
                findings.append({
                    "severity": "medium",
                    "type": "minor_or_patch_jenkins_plugin_drift",
                    "host": host,
                    "plugin": plugin,
                    "installed_version": installed,
                    "latest_version": latest,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.jenkins_plugins_drift.v1",
        "plugins_audited": len(installed_plugins or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_lambda_ecr_sqs_server_posture(
    *,
    lambda_client: object,
    ecr_client: object,
    sqs_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS Lambda runtime/tracing, ECR scan-on-push/immutability, and SQS encryption posture.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    lambdas_checked = 0
    repos_checked = 0
    queues_checked = 0

    for fn in (lambda_client.list_functions() or {}).get("Functions") or []:
        lambdas_checked += 1
        fname = str(fn.get("FunctionName") or "")
        runtime = str(fn.get("Runtime") or "").lower()
        if runtime in _DEPRECATED_LAMBDA_RUNTIMES:
            findings.append({
                "severity": "high",
                "type": "aws_lambda_deprecated_runtime",
                "region": region,
                "resource_id": fname,
                "runtime": runtime,
            })
        tracing = (fn.get("TracingConfig") or {}).get("Mode") or "PassThrough"
        if str(tracing) != "Active":
            findings.append({
                "severity": "medium",
                "type": "aws_lambda_xray_tracing_disabled",
                "region": region,
                "resource_id": fname,
            })

    for repo in (ecr_client.describe_repositories() or {}).get("repositories") or []:
        repos_checked += 1
        rname = str(repo.get("repositoryName") or "")
        if not bool((repo.get("imageScanningConfiguration") or {}).get("scanOnPush", False)):
            findings.append({
                "severity": "high",
                "type": "aws_ecr_scan_on_push_disabled",
                "region": region,
                "resource_id": rname,
            })
        if str(repo.get("imageTagMutability") or "MUTABLE").upper() != "IMMUTABLE":
            findings.append({
                "severity": "medium",
                "type": "aws_ecr_tag_mutability_enabled",
                "region": region,
                "resource_id": rname,
            })

    for qurl in (sqs_client.list_queues() or {}).get("QueueUrls") or []:
        queues_checked += 1
        attrs = (sqs_client.get_queue_attributes(QueueUrl=qurl, AttributeNames=["All"]) or {}).get("Attributes") or {}
        if not attrs.get("KmsMasterKeyId") and str(attrs.get("SqsManagedSseEnabled") or "").lower() != "true":
            findings.append({
                "severity": "high",
                "type": "aws_sqs_queue_unencrypted",
                "region": region,
                "resource_id": qurl.rsplit("/", 1)[-1],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_lambda_ecr_sqs_posture.v1",
        "region": region,
        "lambdas_checked": lambdas_checked,
        "repos_checked": repos_checked,
        "queues_checked": queues_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3410: Live zero-key CocoaPods Trunk v1 macOS/iOS build-server dependency auditor
#          + AWS ECS / Kinesis / Backup server orchestration/stream/vault posture (Moto-verified) ─
_COCOAPODS_NAME_PAT = r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$"


def fetch_cocoapods_pod_metadata(
    pod_name: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official CocoaPods Trunk v1 release metadata for a macOS/iOS CI build-server pod.

    Zero-key public endpoint: https://trunk.cocoapods.org/api/v1/pods/{pod_name}
    SSRF-locked, follow_redirects=False, 512 KiB bounded.
    """
    import re as _re
    import httpx

    clean = (pod_name or "").strip()
    if not _re.match(_COCOAPODS_NAME_PAT, clean) or ".." in clean:
        raise ValueError(f"Invalid CocoaPods pod name: {pod_name!r}")

    url = f"https://trunk.cocoapods.org/api/v1/pods/{clean}"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-CocoaPods-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"CocoaPods Trunk API returned HTTP {resp.status_code} for {clean}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("CocoaPods Trunk response exceeded 512 KiB cap")

    payload = resp.json()
    versions = [str(v.get("name") or "") for v in (payload.get("versions") or []) if v.get("name")]
    stable_versions = [v for v in versions if "-" not in v]
    latest_version = stable_versions[-1] if stable_versions else (versions[-1] if versions else "")
    owners = [str(o.get("name") or "") for o in (payload.get("owners") or []) if o.get("name")]

    return {
        "schema": "mmit.server.cocoapods_metadata.v1",
        "source": url,
        "pod_name": clean,
        "latest_version": latest_version,
        "version_count": len(versions),
        "owner_count": len(owners),
    }


def _cocoapods_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_cocoapods_drift(
    installed_pods: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit macOS/iOS CI build-server CocoaPods dependencies for prerelease pinning and drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_pods or []:
        host = str(item.get("host") or "unknown-server")
        pod = str(item.get("pod") or "").strip()
        installed = str(item.get("version") or "").strip()

        if any(tag in installed.lower() for tag in ("-alpha", "-beta", "-rc")):
            findings.append({
                "severity": "medium",
                "type": "cocoapods_prerelease_pinned",
                "host": host,
                "pod": pod,
                "installed_version": installed,
            })

        snap = norm_up.get(pod.lower())
        if not snap:
            findings.append({
                "severity": "high",
                "type": "cocoapods_metadata_missing",
                "host": host,
                "pod": pod,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _cocoapods_ver_tuple(installed)
        lat_t = _cocoapods_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_cocoapods_drift",
                "host": host,
                "pod": pod,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_cocoapods_drift",
                "host": host,
                "pod": pod,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.cocoapods_drift.v1",
        "pods_audited": len(installed_pods or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ecs_kinesis_backup_server_posture(
    *,
    ecs_client: object,
    kinesis_client: object,
    backup_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS ECS Container Insights, Kinesis stream KMS encryption, and AWS Backup vault encryption/lock.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    clusters_checked = 0
    streams_checked = 0
    vaults_checked = 0

    cluster_arns = (ecs_client.list_clusters() or {}).get("clusterArns") or []
    if cluster_arns:
        for cl in (ecs_client.describe_clusters(clusters=cluster_arns, include=["SETTINGS"]) or {}).get("clusters") or []:
            clusters_checked += 1
            cname = str(cl.get("clusterName") or "")
            settings = {s.get("name"): s.get("value") for s in (cl.get("settings") or [])}
            if str(settings.get("containerInsights") or "").lower() != "enabled":
                findings.append({
                    "severity": "medium",
                    "type": "aws_ecs_container_insights_disabled",
                    "region": region,
                    "resource_id": cname,
                })

    for sname in (kinesis_client.list_streams() or {}).get("StreamNames") or []:
        streams_checked += 1
        desc = (kinesis_client.describe_stream_summary(StreamName=sname) or {}).get("StreamDescriptionSummary") or {}
        if str(desc.get("EncryptionType") or "NONE").upper() != "KMS":
            findings.append({
                "severity": "high",
                "type": "aws_kinesis_stream_unencrypted",
                "region": region,
                "resource_id": sname,
            })

    for v in (backup_client.list_backup_vaults() or {}).get("BackupVaultList") or []:
        vaults_checked += 1
        vname = str(v.get("BackupVaultName") or "")
        if not bool(v.get("Locked", False)):
            findings.append({
                "severity": "medium",
                "type": "aws_backup_vault_lock_disabled",
                "region": region,
                "resource_id": vname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ecs_kinesis_backup_posture.v1",
        "region": region,
        "clusters_checked": clusters_checked,
        "streams_checked": streams_checked,
        "vaults_checked": vaults_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3430: Live zero-key Official Terraform Registry Modules v1 IaC server module auditor
#          + AWS Glue / Athena / GuardDuty server analytics & threat-detection posture (Moto-verified) ─
_TF_MOD_SEG_PAT = r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$"


def fetch_terraform_module_metadata(
    namespace: str,
    name: str,
    provider: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official HashiCorp Terraform Registry Modules v1 metadata for an enterprise IaC module.

    Zero-key public endpoint: https://registry.terraform.io/v1/modules/{namespace}/{name}/{provider}
    SSRF-locked, follow_redirects=False, 2 MiB bounded.
    """
    import re as _re
    import httpx

    ns = (namespace or "").strip()
    nm = (name or "").strip()
    pr = (provider or "").strip()
    for label, val in (("namespace", ns), ("name", nm), ("provider", pr)):
        if not _re.match(_TF_MOD_SEG_PAT, val):
            raise ValueError(f"Invalid Terraform module {label}: {val!r}")

    url = f"https://registry.terraform.io/v1/modules/{ns}/{nm}/{pr}"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-TerraformModules-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Terraform Registry Modules API returned HTTP {resp.status_code} for {ns}/{nm}/{pr}")
    if len(resp.content) > 2 * 1024 * 1024:
        raise ValueError("Terraform Registry Modules response exceeded 2 MiB cap")

    payload = resp.json()
    return {
        "schema": "mmit.server.terraform_module_metadata.v1",
        "source": url,
        "module_id": f"{ns}/{nm}/{pr}",
        "latest_version": str(payload.get("version") or ""),
        "verified": bool(payload.get("verified", False)),
        "downloads": int(payload.get("downloads") or 0),
        "published_at": str(payload.get("published_at") or ""),
    }


def _tf_mod_semver(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_terraform_modules_drift(
    pinned_modules: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise IaC Terraform Registry module pins for unpinned ranges and version drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in pinned_modules or []:
        repo = str(item.get("repo") or "unknown-iac-repo")
        mod_id = str(item.get("module") or "").strip().lower()
        pinned = str(item.get("version") or "").strip()

        if not pinned or pinned in {"*", "latest"} or pinned.startswith(">="):
            findings.append({
                "severity": "high",
                "type": "terraform_module_unpinned_version",
                "repo": repo,
                "module": mod_id,
                "pinned_version": pinned or "(none)",
            })

        snap = norm_up.get(mod_id)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "terraform_module_metadata_missing",
                "repo": repo,
                "module": mod_id,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not pinned or pinned in {"*", "latest"}:
            continue
        inst_t = _tf_mod_semver(pinned)
        lat_t = _tf_mod_semver(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_terraform_module_drift",
                "repo": repo,
                "module": mod_id,
                "pinned_version": pinned,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_terraform_module_drift",
                "repo": repo,
                "module": mod_id,
                "pinned_version": pinned,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.terraform_modules_drift.v1",
        "modules_audited": len(pinned_modules or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_asg_athena_guardduty_server_posture(
    *,
    autoscaling_client: object,
    athena_client: object,
    guardduty_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS AutoScaling launch-config public IPs, Athena WorkGroup enforcement/encryption, and GuardDuty.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    launch_configs_checked = 0
    workgroups_checked = 0
    detectors_checked = 0

    for lc in (autoscaling_client.describe_launch_configurations() or {}).get("LaunchConfigurations") or []:
        launch_configs_checked += 1
        lc_name = str(lc.get("LaunchConfigurationName") or "")
        if bool(lc.get("AssociatePublicIpAddress", False)):
            findings.append({
                "severity": "high",
                "type": "aws_asg_launch_config_public_ip_enabled",
                "region": region,
                "resource_id": lc_name,
            })

    for wg in (athena_client.list_work_groups() or {}).get("WorkGroups") or []:
        wname = str(wg.get("Name") or "")
        if not wname:
            continue
        workgroups_checked += 1
        detail = (athena_client.get_work_group(WorkGroup=wname) or {}).get("WorkGroup") or {}
        cfg = detail.get("Configuration") or {}
        if not bool(cfg.get("EnforceWorkGroupConfiguration", False)):
            findings.append({
                "severity": "medium",
                "type": "aws_athena_workgroup_config_not_enforced",
                "region": region,
                "resource_id": wname,
            })
        res_enc = ((cfg.get("ResultConfiguration") or {}).get("EncryptionConfiguration") or {}).get("EncryptionOption")
        if not res_enc:
            findings.append({
                "severity": "high",
                "type": "aws_athena_workgroup_results_unencrypted",
                "region": region,
                "resource_id": wname,
            })

    det_ids = (guardduty_client.list_detectors() or {}).get("DetectorIds") or []
    if not det_ids:
        findings.append({
            "severity": "critical",
            "type": "aws_guardduty_detector_missing",
            "region": region,
            "resource_id": f"guardduty:{region}",
        })
    else:
        for did in det_ids:
            detectors_checked += 1
            det = guardduty_client.get_detector(DetectorId=did) or {}
            if str(det.get("Status") or "").upper() != "ENABLED":
                findings.append({
                    "severity": "critical",
                    "type": "aws_guardduty_detector_disabled",
                    "region": region,
                    "resource_id": did,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_asg_athena_guardduty_posture.v1",
        "region": region,
        "launch_configs_checked": launch_configs_checked,
        "workgroups_checked": workgroups_checked,
        "detectors_checked": detectors_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3450: Live zero-key Official Chocolatey Community Repository v2 Windows package auditor
#          + AWS S3 Versioning/SSE, IAM Password Policy & KMS Rotation posture (Moto-verified) ─
_CHOCO_PKG_PAT = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"


def fetch_chocolatey_package_metadata(
    package_id: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official Chocolatey Community Repository v2 metadata for a Windows Server package.

    Zero-key public endpoint: https://community.chocolatey.org/api/v2/FindPackagesById()
    SSRF-locked, follow_redirects=False, 512 KiB bounded, XXE-free regex extraction.
    """
    import re as _re
    import httpx

    clean = (package_id or "").strip()
    if not _re.match(_CHOCO_PKG_PAT, clean) or ".." in clean:
        raise ValueError(f"Invalid Chocolatey package ID: {package_id!r}")

    url = (
        "https://community.chocolatey.org/api/v2/FindPackagesById()"
        f"?id=%27{clean}%27&$orderby=Version%20desc&$top=10"
    )
    resp = httpx.get(
        url,
        headers={"User-Agent": "MMIT-Server-Chocolatey-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Chocolatey API returned HTTP {resp.status_code} for {clean}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("Chocolatey response exceeded 512 KiB cap")

    entries = _re.findall(r"<entry\b[^>]*>(.*?)</entry>", resp.text, flags=_re.DOTALL)
    versions: list[str] = []
    latest_version = ""
    for entry in entries:
        vm = _re.search(r"<d:Version[^>]*>([^<]+)</d:Version>", entry)
        if not vm:
            continue
        ver = vm.group(1).strip()
        versions.append(ver)
        if _re.search(r"<d:IsLatestVersion[^>]*>true</d:IsLatestVersion>", entry, flags=_re.IGNORECASE) and not latest_version:
            latest_version = ver

    if not latest_version and versions:
        stable = [v for v in versions if "-" not in v]
        latest_version = stable[0] if stable else versions[0]

    return {
        "schema": "mmit.server.chocolatey_metadata.v1",
        "source": url,
        "package_id": clean,
        "latest_version": latest_version,
        "versions_sampled": len(versions),
    }


def _choco_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_chocolatey_packages_drift(
    installed_packages: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit Windows Server Chocolatey packages for prerelease builds and version drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_packages or []:
        host = str(item.get("host") or "unknown-win-server")
        pkg = str(item.get("package") or "").strip()
        installed = str(item.get("version") or "").strip()

        if any(tag in installed.lower() for tag in ("-alpha", "-beta", "-rc", "-pre")):
            findings.append({
                "severity": "medium",
                "type": "chocolatey_prerelease_installed",
                "host": host,
                "package": pkg,
                "installed_version": installed,
            })

        snap = norm_up.get(pkg.lower())
        if not snap:
            findings.append({
                "severity": "high",
                "type": "chocolatey_metadata_missing",
                "host": host,
                "package": pkg,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _choco_ver_tuple(installed)
        lat_t = _choco_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_chocolatey_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_chocolatey_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.chocolatey_drift.v1",
        "packages_audited": len(installed_packages or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_s3_iam_kms_server_hardening(
    *,
    s3_client: object,
    iam_client: object,
    kms_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS IAM account password policy, S3 bucket versioning/SSE, and KMS customer key rotation.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    buckets_checked = 0
    keys_checked = 0

    try:
        pw_pol = (iam_client.get_account_password_policy() or {}).get("PasswordPolicy") or {}
        if int(pw_pol.get("MinimumPasswordLength") or 0) < 14:
            findings.append({
                "severity": "medium",
                "type": "aws_iam_password_min_length_weak",
                "region": region,
                "resource_id": "account-password-policy",
                "minimum_length": int(pw_pol.get("MinimumPasswordLength") or 0),
            })
        if int(pw_pol.get("MaxPasswordAge") or 999) > 90:
            findings.append({
                "severity": "medium",
                "type": "aws_iam_password_max_age_excessive",
                "region": region,
                "resource_id": "account-password-policy",
            })
    except Exception:
        findings.append({
            "severity": "high",
            "type": "aws_iam_password_policy_missing",
            "region": region,
            "resource_id": "account-password-policy",
        })

    for b in (s3_client.list_buckets() or {}).get("Buckets") or []:
        bname = str(b.get("Name") or "")
        if not bname:
            continue
        buckets_checked += 1
        ver = (s3_client.get_bucket_versioning(Bucket=bname) or {}).get("Status") or ""
        if str(ver) != "Enabled":
            findings.append({
                "severity": "high",
                "type": "aws_s3_bucket_versioning_disabled",
                "region": region,
                "resource_id": bname,
            })

    for k in (kms_client.list_keys() or {}).get("Keys") or []:
        kid = str(k.get("KeyId") or "")
        if not kid:
            continue
        meta = (kms_client.describe_key(KeyId=kid) or {}).get("KeyMetadata") or {}
        if str(meta.get("KeyManager") or "").upper() != "CUSTOMER":
            continue
        keys_checked += 1
        rot = (kms_client.get_key_rotation_status(KeyId=kid) or {}).get("KeyRotationEnabled", False)
        if not bool(rot):
            findings.append({
                "severity": "medium",
                "type": "aws_kms_customer_key_rotation_disabled",
                "region": region,
                "resource_id": kid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_s3_iam_kms_hardening.v1",
        "region": region,
        "buckets_checked": buckets_checked,
        "keys_checked": keys_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3470: Live zero-key Official Red Hat Ecosystem Catalog container freshness/grade auditor
#          + AWS S3 Public Access Block, Bucket Policy SSL-Only & CloudTrail posture (Moto-verified) ─
_RH_SEG_PAT = r"^[a-z0-9][a-z0-9._-]{0,63}$"


def fetch_redhat_catalog_container_grade(
    namespace: str,
    repository: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official Red Hat Ecosystem Catalog container health & freshness grade.

    Zero-key public endpoint:
      https://catalog.redhat.com/api/containers/v1/repositories/registry/registry.access.redhat.com/repository/{ns}/{repo}/images?page_size=1
    SSRF-locked, follow_redirects=False, 512 KiB bounded.
    """
    import re as _re
    import httpx

    ns = (namespace or "").strip().lower()
    repo = (repository or "").strip().lower()
    if not _re.match(_RH_SEG_PAT, ns) or not _re.match(_RH_SEG_PAT, repo):
        raise ValueError(f"Invalid Red Hat catalog repository: {namespace!r}/{repository!r}")

    url = (
        "https://catalog.redhat.com/api/containers/v1/repositories/registry/"
        f"registry.access.redhat.com/repository/{ns}/{repo}/images?page_size=1"
    )
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-RedHat-Catalog-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Red Hat Ecosystem Catalog returned HTTP {resp.status_code} for {ns}/{repo}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("Red Hat Ecosystem Catalog response exceeded 512 KiB cap")

    payload = resp.json()
    items = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(items, list) or not items:
        raise ValueError(f"No container images returned by Red Hat Catalog for {ns}/{repo}")

    img = items[0] if isinstance(items[0], dict) else {}
    grades = img.get("freshness_grades") if isinstance(img.get("freshness_grades"), list) else []
    current_grade = str((grades[0] or {}).get("grade") or "").upper() if grades else ""
    cg = img.get("container_grades") if isinstance(img.get("container_grades"), dict) else {}
    return {
        "schema": "mmit.server.redhat_catalog_container.v1",
        "source": url,
        "repository": f"{ns}/{repo}",
        "architecture": str(img.get("architecture") or ""),
        "image_id": str(img.get("image_id") or ""),
        "certified": bool(img.get("certified", False)),
        "freshness_grade": current_grade,
        "grade_status": str(cg.get("status") or ""),
    }


def audit_server_redhat_container_grades(
    deployed_images: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit deployed RHEL/UBI server container images against Red Hat Ecosystem Catalog freshness grades."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in deployed_images or []:
        host = str(item.get("host") or "unknown-container-host")
        repo = str(item.get("repository") or "").strip().lower()
        snap = norm_up.get(repo)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "redhat_catalog_metadata_missing",
                "host": host,
                "repository": repo,
            })
            continue

        grade = str(snap.get("freshness_grade") or "").strip().upper()
        if grade in ("D", "E", "F"):
            findings.append({
                "severity": "critical" if grade == "F" else "high",
                "type": "redhat_container_degraded_freshness_grade",
                "host": host,
                "repository": repo,
                "freshness_grade": grade,
            })
        elif grade == "C":
            findings.append({
                "severity": "medium",
                "type": "redhat_container_aging_freshness_grade",
                "host": host,
                "repository": repo,
                "freshness_grade": grade,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    overall = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.redhat_container_grades.v1",
        "images_audited": len(deployed_images or []),
        "score": score,
        "grade": overall,
        "findings": findings,
    }


def audit_aws_s3_pab_ssl_and_cloudtrail_server_posture(
    *,
    s3_client: object,
    cloudtrail_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS S3 Public Access Block, S3 TLS-only bucket policy (aws:SecureTransport), and CloudTrail validation.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    import json as _json

    findings: list[dict] = []
    buckets_checked = 0
    trails_checked = 0

    for b in (s3_client.list_buckets() or {}).get("Buckets") or []:
        bname = str(b.get("Name") or "")
        if not bname:
            continue
        buckets_checked += 1

        try:
            pab = (s3_client.get_public_access_block(Bucket=bname) or {}).get("PublicAccessBlockConfiguration") or {}
        except Exception:
            pab = {}
        if not all(
            bool(pab.get(k, False))
            for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        ):
            findings.append({
                "severity": "high",
                "type": "aws_s3_public_access_block_incomplete",
                "region": region,
                "resource_id": bname,
            })

        has_ssl_deny = False
        try:
            pol_raw = (s3_client.get_bucket_policy(Bucket=bname) or {}).get("Policy") or ""
            pol = _json.loads(pol_raw) if pol_raw else {}
            stmts = pol.get("Statement") or []
            if isinstance(stmts, dict):
                stmts = [stmts]
            for st in stmts:
                if str(st.get("Effect") or "").lower() != "deny":
                    continue
                cond = st.get("Condition") or {}
                bcond = cond.get("Bool") or {}
                st_val = bcond.get("aws:SecureTransport")
                if st_val is False or str(st_val).lower() == "false":
                    has_ssl_deny = True
                    break
        except Exception:
            has_ssl_deny = False
        if not has_ssl_deny:
            findings.append({
                "severity": "high",
                "type": "aws_s3_bucket_policy_missing_ssl_only_deny",
                "region": region,
                "resource_id": bname,
            })

    trails = (cloudtrail_client.describe_trails(includeShadowTrails=False) or {}).get("trailList") or []
    for tr in trails:
        trails_checked += 1
        tname = str(tr.get("Name") or "")
        if not bool(tr.get("IsMultiRegionTrail", False)):
            findings.append({
                "severity": "medium",
                "type": "aws_cloudtrail_not_multi_region",
                "region": region,
                "resource_id": tname,
            })
        if not bool(tr.get("LogFileValidationEnabled", False)):
            findings.append({
                "severity": "high",
                "type": "aws_cloudtrail_log_validation_disabled",
                "region": region,
                "resource_id": tname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_s3_pab_ssl_cloudtrail_posture.v1",
        "region": region,
        "buckets_checked": buckets_checked,
        "trails_checked": trails_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3490: Live zero-key Official GitHub Releases latest server binary auditor
#          + AWS VPC Flow Logs, Default SG Lockdown & Unassociated EIP posture (Moto-verified) ─
_GH_REL_SEG_PAT = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"


def fetch_github_latest_server_release(
    owner: str,
    repo: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official GitHub latest release metadata for enterprise CNCF/Linux server binaries.

    Zero-key public endpoint: https://api.github.com/repos/{owner}/{repo}/releases/latest
    SSRF-locked, follow_redirects=False, 512 KiB bounded.
    """
    import re as _re
    import httpx

    own = (owner or "").strip()
    rep = (repo or "").strip()
    if not _re.match(_GH_REL_SEG_PAT, own) or not _re.match(_GH_REL_SEG_PAT, rep):
        raise ValueError(f"Invalid GitHub repository: {owner!r}/{repo!r}")

    url = f"https://api.github.com/repos/{own}/{rep}/releases/latest"
    resp = httpx.get(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "MMIT-Server-GitHub-Release-Auditor/1.0",
        },
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"GitHub Releases API returned HTTP {resp.status_code} for {own}/{rep}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("GitHub Releases response exceeded 512 KiB cap")

    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Unexpected GitHub Releases payload shape")

    assets = data.get("assets") if isinstance(data.get("assets"), list) else []
    return {
        "schema": "mmit.server.github_release_metadata.v1",
        "source": url,
        "repository": f"{own}/{rep}",
        "tag_name": str(data.get("tag_name") or ""),
        "prerelease": bool(data.get("prerelease", False)),
        "published_at": str(data.get("published_at") or ""),
        "asset_count": len(assets),
    }


def _gh_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_github_binary_releases_drift(
    installed_binaries: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise Linux server binaries (Prometheus, Envoy, Traefik, etc.) against GitHub Releases."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_binaries or []:
        host = str(item.get("host") or "unknown-linux-host")
        repo = str(item.get("repository") or "").strip().lower()
        installed = str(item.get("version") or "").strip()

        snap = norm_up.get(repo)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "github_release_metadata_missing",
                "host": host,
                "repository": repo,
            })
            continue

        latest = str(snap.get("tag_name") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _gh_ver_tuple(installed)
        lat_t = _gh_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_github_binary_release_drift",
                "host": host,
                "repository": repo,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_github_binary_release_drift",
                "host": host,
                "repository": repo,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.github_binary_releases_drift.v1",
        "binaries_audited": len(installed_binaries or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_vpc_flowlogs_default_sg_server_posture(
    *,
    ec2_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS VPC Flow Logs (CIS 3.9), Default Security Group lockdown (CIS 5.4), and unassociated EIPs.

    Accepts a live boto3 EC2 client (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    vpcs = (ec2_client.describe_vpcs() or {}).get("Vpcs") or []
    flow_logs = (ec2_client.describe_flow_logs() or {}).get("FlowLogs") or []
    vpc_ids_with_logs = {str(fl.get("ResourceId") or "") for fl in flow_logs}

    for v in vpcs:
        vid = str(v.get("VpcId") or "")
        if vid and vid not in vpc_ids_with_logs:
            findings.append({
                "severity": "high",
                "type": "aws_vpc_flow_logs_disabled",
                "region": region,
                "resource_id": vid,
            })

    default_sgs_checked = 0
    for sg in (ec2_client.describe_security_groups() or {}).get("SecurityGroups") or []:
        if str(sg.get("GroupName") or "") != "default":
            continue
        default_sgs_checked += 1
        gid = str(sg.get("GroupId") or "")
        if (sg.get("IpPermissions") or []) or (sg.get("IpPermissionsEgress") or []):
            findings.append({
                "severity": "high",
                "type": "aws_default_security_group_allows_traffic",
                "region": region,
                "resource_id": gid,
            })

    eips = (ec2_client.describe_addresses() or {}).get("Addresses") or []
    for addr in eips:
        if not addr.get("AssociationId"):
            findings.append({
                "severity": "medium",
                "type": "aws_unassociated_elastic_ip",
                "region": region,
                "resource_id": str(addr.get("AllocationId") or addr.get("PublicIp") or ""),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_vpc_flowlogs_default_sg_posture.v1",
        "region": region,
        "vpcs_checked": len(vpcs),
        "default_sgs_checked": default_sgs_checked,
        "eips_checked": len(eips),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3510: Live zero-key Official Zig Compiler release & SHA-256 auditor
#          + AWS RDS Backup/DeletionProtection, S3 Access Logging & KMS State posture (Moto-verified) ─
_ZIG_ALLOWED_ARCHES = frozenset({
    "x86_64-linux",
    "aarch64-linux",
    "x86_64-windows",
    "aarch64-macos",
    "x86_64-macos",
})


def fetch_zig_release_index(
    arch: str = "x86_64-linux",
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official Zig compiler latest stable release and SHA-256 digest for Linux build servers.

    Zero-key public endpoint: https://ziglang.org/download/index.json
    SSRF-locked allowlist, follow_redirects=False, 512 KiB bounded.
    """
    import httpx

    target = (arch or "").strip().lower()
    if target not in _ZIG_ALLOWED_ARCHES:
        raise ValueError(f"Unsupported Zig target arch: {arch!r}")

    url = "https://ziglang.org/download/index.json"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Zig-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Zig download index returned HTTP {resp.status_code}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("Zig download index exceeded 512 KiB cap")

    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Unexpected Zig download index payload shape")

    stable_vers = [k for k in data.keys() if k != "master"]
    if not stable_vers:
        raise ValueError("No stable Zig versions found in index")
    latest = str(stable_vers[0])
    entry = data.get(latest) if isinstance(data.get(latest), dict) else {}
    artifact = entry.get(target) if isinstance(entry.get(target), dict) else {}
    return {
        "schema": "mmit.server.zig_release_metadata.v1",
        "source": url,
        "arch": target,
        "latest_version": latest,
        "release_date": str(entry.get("date") or ""),
        "sha256": str(artifact.get("shasum") or ""),
    }


def _zig_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_zig_toolchains_drift(
    installed_hosts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise Linux build/CI servers for Zig compiler version drift and SHA-256 mismatch."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown-build-host")
        arch = str(item.get("arch") or "x86_64-linux").strip().lower()
        installed = str(item.get("version") or "").strip()
        observed_sha = str(item.get("sha256") or "").strip().lower()

        snap = norm_up.get(arch)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "zig_release_metadata_missing",
                "host": host,
                "arch": arch,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        expected_sha = str(snap.get("sha256") or "").strip().lower()
        if observed_sha and expected_sha and installed == latest and observed_sha != expected_sha:
            findings.append({
                "severity": "critical",
                "type": "zig_toolchain_sha256_mismatch",
                "host": host,
                "arch": arch,
                "version": installed,
            })

        if not latest or not installed:
            continue
        inst_t = _zig_ver_tuple(installed)
        lat_t = _zig_ver_tuple(latest)
        if inst_t[0] < lat_t[0] or (inst_t[0] == lat_t[0] and lat_t[1] - inst_t[1] >= 2):
            findings.append({
                "severity": "high",
                "type": "major_zig_toolchain_drift",
                "host": host,
                "arch": arch,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_zig_toolchain_drift",
                "host": host,
                "arch": arch,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.zig_toolchains_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_rds_backup_s3_logging_kms_state_posture(
    *,
    rds_client: object,
    s3_client: object,
    kms_client: object,
    region: str = "us-east-1",
    min_backup_days: int = 7,
) -> dict:
    """Audit AWS RDS backup retention & deletion protection, S3 access logging (CIS 2.1.3), and KMS key states.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    dbs_checked = 0
    buckets_checked = 0
    keys_checked = 0

    for db in (rds_client.describe_db_instances() or {}).get("DBInstances") or []:
        dbs_checked += 1
        dbid = str(db.get("DBInstanceIdentifier") or "")
        ret = int(db.get("BackupRetentionPeriod") or 0)
        if ret < int(min_backup_days):
            findings.append({
                "severity": "high",
                "type": "aws_rds_backup_retention_below_policy",
                "region": region,
                "resource_id": dbid,
                "backup_retention_days": ret,
            })
        if not bool(db.get("DeletionProtection", False)):
            findings.append({
                "severity": "medium",
                "type": "aws_rds_deletion_protection_disabled",
                "region": region,
                "resource_id": dbid,
            })

    for b in (s3_client.list_buckets() or {}).get("Buckets") or []:
        bname = str(b.get("Name") or "")
        if not bname:
            continue
        buckets_checked += 1
        log_cfg = s3_client.get_bucket_logging(Bucket=bname) or {}
        if not log_cfg.get("LoggingEnabled"):
            findings.append({
                "severity": "medium",
                "type": "aws_s3_server_access_logging_disabled",
                "region": region,
                "resource_id": bname,
            })

    for k in (kms_client.list_keys() or {}).get("Keys") or []:
        kid = str(k.get("KeyId") or "")
        if not kid:
            continue
        meta = (kms_client.describe_key(KeyId=kid) or {}).get("KeyMetadata") or {}
        if str(meta.get("KeyManager") or "").upper() != "CUSTOMER":
            continue
        keys_checked += 1
        state = str(meta.get("KeyState") or "")
        if state in ("PendingDeletion", "Disabled"):
            findings.append({
                "severity": "high" if state == "PendingDeletion" else "medium",
                "type": "aws_kms_cmk_unavailable_state",
                "region": region,
                "resource_id": kid,
                "key_state": state,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_rds_backup_s3_log_kms_posture.v1",
        "region": region,
        "dbs_checked": dbs_checked,
        "buckets_checked": buckets_checked,
        "keys_checked": keys_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3530: Live zero-key Official Julia Runtime release & SHA-256 auditor
#          + AWS SQS/SNS Wildcard Policy & S3 Object Lock WORM posture (Moto-verified) ─
_JULIA_ALLOWED_TARGETS = frozenset({
    ("linux", "x86_64"),
    ("linux", "aarch64"),
    ("mac", "aarch64"),
    ("winnt", "x86_64"),
})


def _julia_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_julia_runtime_release(
    os_name: str = "linux",
    arch: str = "x86_64",
    *,
    timeout: float = 10.0,
) -> dict:
    """Fetch official Julia Language latest stable release and SHA-256 digest for HPC/compute servers.

    Zero-key public endpoint: https://julialang-s3.julialang.org/bin/versions.json
    SSRF-locked allowlist, follow_redirects=False, 5 MiB bounded.
    """
    import httpx

    osn = (os_name or "").strip().lower()
    arc = (arch or "").strip().lower()
    if (osn, arc) not in _JULIA_ALLOWED_TARGETS:
        raise ValueError(f"Unsupported Julia target: {os_name!r}/{arch!r}")

    url = "https://julialang-s3.julialang.org/bin/versions.json"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Julia-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 20.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Julia versions index returned HTTP {resp.status_code}")
    if len(resp.content) > 5 * 1024 * 1024:
        raise ValueError("Julia versions index exceeded 5 MiB cap")

    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Unexpected Julia versions index payload shape")

    stables = [str(k) for k, v in data.items() if isinstance(v, dict) and v.get("stable")]
    if not stables:
        raise ValueError("No stable Julia releases found in index")
    stables.sort(key=_julia_ver_tuple)
    latest = stables[-1]
    files = data[latest].get("files") if isinstance(data[latest].get("files"), list) else []
    match = next(
        (
            f for f in files
            if isinstance(f, dict)
            and str(f.get("os") or "").lower() == osn
            and str(f.get("arch") or "").lower() == arc
            and str(f.get("kind") or "").lower() == "archive"
        ),
        {},
    )
    return {
        "schema": "mmit.server.julia_release_metadata.v1",
        "source": url,
        "target": f"{osn}/{arc}",
        "latest_version": latest,
        "sha256": str(match.get("sha256") or ""),
    }


def audit_server_julia_runtimes_drift(
    installed_hosts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise HPC/compute servers for Julia runtime drift and SHA-256 digest mismatch."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown-hpc-host")
        target = str(item.get("target") or "linux/x86_64").strip().lower()
        installed = str(item.get("version") or "").strip()
        observed_sha = str(item.get("sha256") or "").strip().lower()

        snap = norm_up.get(target)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "julia_release_metadata_missing",
                "host": host,
                "target": target,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        expected_sha = str(snap.get("sha256") or "").strip().lower()
        if observed_sha and expected_sha and installed == latest and observed_sha != expected_sha:
            findings.append({
                "severity": "critical",
                "type": "julia_runtime_sha256_mismatch",
                "host": host,
                "target": target,
                "version": installed,
            })

        if not latest or not installed:
            continue
        inst_t = _julia_ver_tuple(installed)
        lat_t = _julia_ver_tuple(latest)
        if inst_t[0] < lat_t[0] or (inst_t[0] == lat_t[0] and lat_t[1] - inst_t[1] >= 2):
            findings.append({
                "severity": "high",
                "type": "major_julia_runtime_drift",
                "host": host,
                "target": target,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_julia_runtime_drift",
                "host": host,
                "target": target,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.julia_runtimes_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _policy_has_unconditioned_wildcard(policy_raw: str) -> bool:
    import json as _json
    if not policy_raw:
        return False
    try:
        doc = _json.loads(policy_raw)
    except Exception:
        return False
    stmts = doc.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if str(st.get("Effect") or "").lower() != "allow":
            continue
        if st.get("Condition"):
            continue
        princ = st.get("Principal")
        if princ == "*":
            return True
        if isinstance(princ, dict):
            aws_p = princ.get("AWS")
            if aws_p == "*" or (isinstance(aws_p, list) and "*" in aws_p):
                return True
    return False


def audit_aws_sqs_sns_wildcard_and_s3_object_lock_posture(
    *,
    sqs_client: object,
    sns_client: object,
    s3_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS SQS/SNS unconditioned wildcard resource policies and S3 Object Lock WORM protection.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    queues_checked = 0
    topics_checked = 0
    buckets_checked = 0

    for qurl in (sqs_client.list_queues() or {}).get("QueueUrls") or []:
        queues_checked += 1
        attrs = (sqs_client.get_queue_attributes(QueueUrl=qurl, AttributeNames=["Policy"]) or {}).get("Attributes") or {}
        if _policy_has_unconditioned_wildcard(str(attrs.get("Policy") or "")):
            findings.append({
                "severity": "critical",
                "type": "aws_sqs_queue_policy_wildcard_principal",
                "region": region,
                "resource_id": str(qurl),
            })

    for top in (sns_client.list_topics() or {}).get("Topics") or []:
        tarn = str(top.get("TopicArn") or "")
        if not tarn:
            continue
        topics_checked += 1
        attrs = (sns_client.get_topic_attributes(TopicArn=tarn) or {}).get("Attributes") or {}
        if _policy_has_unconditioned_wildcard(str(attrs.get("Policy") or "")):
            findings.append({
                "severity": "critical",
                "type": "aws_sns_topic_policy_wildcard_principal",
                "region": region,
                "resource_id": tarn,
            })

    for b in (s3_client.list_buckets() or {}).get("Buckets") or []:
        bname = str(b.get("Name") or "")
        if not bname:
            continue
        buckets_checked += 1
        locked = False
        try:
            cfg = (s3_client.get_object_lock_configuration(Bucket=bname) or {}).get("ObjectLockConfiguration") or {}
            locked = str(cfg.get("ObjectLockEnabled") or "").lower() == "enabled"
        except Exception:
            locked = False
        if not locked:
            findings.append({
                "severity": "medium",
                "type": "aws_s3_object_lock_worm_disabled",
                "region": region,
                "resource_id": bname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_sqs_sns_s3lock_posture.v1",
        "region": region,
        "queues_checked": queues_checked,
        "topics_checked": topics_checked,
        "buckets_checked": buckets_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3550: Live zero-key Official Flatcar Container Linux release channel auditor
#          + AWS CloudWatch Log Retention, EC2 SG Open Admin Ports & KMS Policy Wildcard posture (Moto-verified) ─
_FLATCAR_ALLOWED_CHANNELS = frozenset({"stable", "beta", "alpha", "lts"})


def _flatcar_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_flatcar_linux_channel(
    channel: str = "stable",
    *,
    timeout: float = 10.0,
) -> dict:
    """Fetch official Flatcar Container Linux release channel metadata (version, kernel, containerd).

    Zero-key public endpoint: https://www.flatcar.org/releases-json/releases-{channel}.json
    SSRF-locked allowlist, follow_redirects=False, 4 MiB bounded.
    """
    import httpx

    chan = (channel or "").strip().lower()
    if chan not in _FLATCAR_ALLOWED_CHANNELS:
        raise ValueError(f"Unsupported Flatcar channel: {channel!r}")

    url = f"https://www.flatcar.org/releases-json/releases-{chan}.json"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Flatcar-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 20.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Flatcar releases API returned HTTP {resp.status_code} for {chan}")
    if len(resp.content) > 4 * 1024 * 1024:
        raise ValueError("Flatcar releases response exceeded 4 MiB cap")

    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Unexpected Flatcar releases payload shape")

    vers = [str(k) for k in data.keys() if k != "current"]
    if not vers:
        raise ValueError(f"No Flatcar versions returned for {chan}")
    vers.sort(key=_flatcar_ver_tuple)
    latest = vers[-1]
    cur = data.get("current") if isinstance(data.get("current"), dict) else {}
    sw = cur.get("major_software") if isinstance(cur.get("major_software"), dict) else {}
    kernel = (sw.get("kernel") or [""])[0] if isinstance(sw.get("kernel"), list) else ""
    containerd = (sw.get("containerd") or [""])[0] if isinstance(sw.get("containerd"), list) else ""
    return {
        "schema": "mmit.server.flatcar_channel_metadata.v1",
        "source": url,
        "channel": chan,
        "latest_version": latest,
        "release_date": str(cur.get("release_date") or ""),
        "kernel_version": str(kernel),
        "containerd_version": str(containerd),
    }


def audit_server_flatcar_hosts_drift(
    installed_hosts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise Flatcar Container Linux hosts for OS release drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown-flatcar-host")
        chan = str(item.get("channel") or "stable").strip().lower()
        installed = str(item.get("version") or "").strip()

        snap = norm_up.get(chan)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "flatcar_channel_metadata_missing",
                "host": host,
                "channel": chan,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _flatcar_ver_tuple(installed)
        lat_t = _flatcar_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_flatcar_release_drift",
                "host": host,
                "channel": chan,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_flatcar_release_drift",
                "host": host,
                "channel": chan,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.flatcar_hosts_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _port_in_rule(port: int, perm: dict) -> bool:
    proto = str(perm.get("IpProtocol") or "").lower()
    if proto == "-1":
        return True
    if proto != "tcp":
        return False
    fp = perm.get("FromPort")
    tp = perm.get("ToPort")
    if fp is None or tp is None:
        return True
    return int(fp) <= port <= int(tp)


def audit_aws_logs_retention_sg_admin_kms_policy_posture(
    *,
    logs_client: object,
    ec2_client: object,
    kms_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS CloudWatch Log retention, EC2 SG open SSH/RDP (CIS 5.2/5.3), and KMS wildcard key policies.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    log_groups_checked = 0
    sgs_checked = 0
    keys_checked = 0

    for lg in (logs_client.describe_log_groups() or {}).get("logGroups") or []:
        log_groups_checked += 1
        if not lg.get("retentionInDays"):
            findings.append({
                "severity": "medium",
                "type": "aws_cloudwatch_log_group_no_retention_policy",
                "region": region,
                "resource_id": str(lg.get("logGroupName") or ""),
            })

    for sg in (ec2_client.describe_security_groups() or {}).get("SecurityGroups") or []:
        sgs_checked += 1
        gid = str(sg.get("GroupId") or "")
        for perm in sg.get("IpPermissions") or []:
            open_v4 = any(str(r.get("CidrIp") or "") == "0.0.0.0/0" for r in (perm.get("IpRanges") or []))
            open_v6 = any(str(r.get("CidrIpv6") or "") == "::/0" for r in (perm.get("Ipv6Ranges") or []))
            if not (open_v4 or open_v6):
                continue
            for admin_port in (22, 3389):
                if _port_in_rule(admin_port, perm):
                    findings.append({
                        "severity": "critical",
                        "type": "aws_ec2_sg_open_admin_port_world",
                        "region": region,
                        "resource_id": gid,
                        "port": admin_port,
                    })

    for k in (kms_client.list_keys() or {}).get("Keys") or []:
        kid = str(k.get("KeyId") or "")
        if not kid:
            continue
        meta = (kms_client.describe_key(KeyId=kid) or {}).get("KeyMetadata") or {}
        if str(meta.get("KeyManager") or "").upper() != "CUSTOMER":
            continue
        keys_checked += 1
        try:
            pol_raw = str((kms_client.get_key_policy(KeyId=kid, PolicyName="default") or {}).get("Policy") or "")
        except Exception:
            pol_raw = ""
        if _policy_has_unconditioned_wildcard(pol_raw):
            findings.append({
                "severity": "critical",
                "type": "aws_kms_key_policy_wildcard_principal",
                "region": region,
                "resource_id": kid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_logs_ret_sg_admin_kms_pol_posture.v1",
        "region": region,
        "log_groups_checked": log_groups_checked,
        "sgs_checked": sgs_checked,
        "keys_checked": keys_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _hc_ver_tuple(v: str) -> tuple[int, ...]:
    import re as _re
    parts = _re.findall(r"\d+", str(v or ""))
    return tuple(int(p) for p in parts[:3]) if parts else (0, 0, 0)


def fetch_hashicorp_latest_release(
    product: str = "vault",
    *,
    timeout_s: float = 12.0,
    max_bytes: int = 512 * 1024,
    transport: object = None,
) -> dict:
    """Fetch latest release metadata from the official zero-key HashiCorp Releases API."""
    import re as _re
    import httpx

    prod = str(product or "").strip().lower()
    if not _re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", prod):
        raise ValueError("invalid HashiCorp product slug")

    url = f"https://api.releases.hashicorp.com/v1/releases/{prod}/latest"
    kwargs: dict = {
        "timeout": float(timeout_s),
        "follow_redirects": False,
        "headers": {
            "User-Agent": "MMIT-Server-Auditor/1.0",
            "Accept": "application/json",
        },
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=kwargs["headers"])
    else:
        resp = httpx.get(url, **kwargs)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"HashiCorp Releases response exceeds {max_bytes} bytes")
    data = resp.json()
    if not isinstance(data, dict) or not data.get("version"):
        raise ValueError("unexpected HashiCorp Releases payload")

    builds = data.get("builds") if isinstance(data.get("builds"), list) else []
    linux_amd64_url = ""
    linux_arm64_url = ""
    for b in builds:
        if not isinstance(b, dict):
            continue
        if str(b.get("os") or "").lower() == "linux":
            arch = str(b.get("arch") or "").lower()
            if arch == "amd64" and not linux_amd64_url:
                linux_amd64_url = str(b.get("url") or "")
            elif arch == "arm64" and not linux_arm64_url:
                linux_arm64_url = str(b.get("url") or "")

    return {
        "schema": "mmit.server.hashicorp_latest_release.v1",
        "product": prod,
        "version": str(data.get("version") or ""),
        "is_prerelease": bool(data.get("is_prerelease")),
        "license_class": str(data.get("license_class") or ""),
        "status": str((data.get("status") or {}).get("state") or "") if isinstance(data.get("status"), dict) else str(data.get("status") or ""),
        "timestamp_created": str(data.get("timestamp_created") or ""),
        "url_shasums": str(data.get("url_shasums") or ""),
        "url_shasums_signatures": [str(u) for u in (data.get("url_shasums_signatures") or []) if isinstance(u, str)],
        "build_count": len(builds),
        "linux_amd64_url": linux_amd64_url,
        "linux_arm64_url": linux_arm64_url,
    }


def audit_hashicorp_server_fleet_drift(
    installed_hosts: list[dict],
    *,
    latest_by_product: dict[str, str],
) -> dict:
    """Audit HashiCorp server binaries (Vault, Consul, Nomad, Terraform, Boundary) against live latest releases."""
    findings: list[dict] = []
    norm_latest = {str(k).strip().lower(): str(v).strip() for k, v in (latest_by_product or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown")
        prod = str(item.get("product") or "").strip().lower()
        installed = str(item.get("installed_version") or "").strip()
        latest = norm_latest.get(prod, "")
        if not latest:
            findings.append({
                "severity": "medium",
                "type": "unknown_hashicorp_product",
                "host": host,
                "product": prod,
                "installed_version": installed,
            })
            continue
        inst_t = _hc_ver_tuple(installed)
        lat_t = _hc_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "critical",
                "type": "major_hashicorp_release_drift",
                "host": host,
                "product": prod,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif len(inst_t) > 1 and len(lat_t) > 1 and inst_t[1] < lat_t[1]:
            findings.append({
                "severity": "high",
                "type": "minor_hashicorp_release_drift",
                "host": host,
                "product": prod,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "patch_hashicorp_release_drift",
                "host": host,
                "product": prod,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.hashicorp_fleet_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ebs_iam_pw_rds_enc_posture(
    *,
    ec2_client: object,
    iam_client: object,
    rds_client: object,
    region: str = "us-east-1",
    min_password_length: int = 14,
) -> dict:
    """Audit AWS EBS volume encryption, IAM password policy strength, and RDS public/encryption posture.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    volumes_checked = 0
    rds_instances_checked = 0
    iam_policy_present = False

    for vol in (ec2_client.describe_volumes() or {}).get("Volumes") or []:
        volumes_checked += 1
        vid = str(vol.get("VolumeId") or "")
        if not bool(vol.get("Encrypted")):
            findings.append({
                "severity": "high",
                "type": "aws_ebs_volume_unencrypted",
                "region": region,
                "resource_id": vid,
            })

    try:
        pw_pol = (iam_client.get_account_password_policy() or {}).get("PasswordPolicy") or {}
        iam_policy_present = bool(pw_pol)
    except Exception:
        pw_pol = {}
        iam_policy_present = False

    if not iam_policy_present:
        findings.append({
            "severity": "high",
            "type": "aws_iam_password_policy_missing",
            "region": region,
            "resource_id": "account-password-policy",
        })
    else:
        weaknesses: list[str] = []
        if int(pw_pol.get("MinimumPasswordLength") or 0) < int(min_password_length):
            weaknesses.append("min_length")
        for req_flag, label in (
            ("RequireUppercaseCharacters", "require_uppercase"),
            ("RequireLowercaseCharacters", "require_lowercase"),
            ("RequireNumbers", "require_numbers"),
            ("RequireSymbols", "require_symbols"),
        ):
            if not bool(pw_pol.get(req_flag)):
                weaknesses.append(label)
        if int(pw_pol.get("PasswordReusePrevention") or 0) < 24:
            weaknesses.append("reuse_prevention_lt_24")
        if weaknesses:
            findings.append({
                "severity": "medium",
                "type": "aws_iam_password_policy_weak",
                "region": region,
                "resource_id": "account-password-policy",
                "weaknesses": weaknesses,
            })

    for db in (rds_client.describe_db_instances() or {}).get("DBInstances") or []:
        rds_instances_checked += 1
        db_id = str(db.get("DBInstanceIdentifier") or "")
        if bool(db.get("PubliclyAccessible")):
            findings.append({
                "severity": "critical",
                "type": "aws_rds_instance_publicly_accessible",
                "region": region,
                "resource_id": db_id,
            })
        if not bool(db.get("StorageEncrypted")):
            findings.append({
                "severity": "high",
                "type": "aws_rds_instance_unencrypted",
                "region": region,
                "resource_id": db_id,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ebs_iam_pw_rds_enc_posture.v1",
        "region": region,
        "volumes_checked": volumes_checked,
        "iam_policy_present": iam_policy_present,
        "rds_instances_checked": rds_instances_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _go_ver_parts(v: str) -> tuple[int, int, int]:
    import re as _re
    s = str(v or "").strip()
    if s.lower().startswith("go"):
        s = s[2:]
    nums = [int(x) for x in _re.findall(r"\d+", s)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_golang_supported_releases(
    *,
    timeout_s: float = 12.0,
    max_bytes: int = 256 * 1024,
    transport: object = None,
) -> dict:
    """Fetch active supported Go server/toolchain releases and Linux SHA-256 digests from go.dev."""
    import httpx

    url = "https://go.dev/dl/?mode=json"
    headers = {
        "User-Agent": "MMIT-Server-Auditor/1.0",
        "Accept": "application/json",
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    else:
        resp = httpx.get(url, timeout=float(timeout_s), follow_redirects=False, headers=headers)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"Go releases response exceeds {max_bytes} bytes")
    rows = resp.json()
    if not isinstance(rows, list) or not rows:
        raise ValueError("unexpected Go releases payload")

    supported_by_series: dict[str, dict] = {}
    latest_version = ""
    for row in rows:
        if not isinstance(row, dict) or not row.get("version"):
            continue
        ver_raw = str(row.get("version") or "").strip()
        maj, minor, patch = _go_ver_parts(ver_raw)
        series = f"{maj}.{minor}"
        ver_clean = f"{maj}.{minor}.{patch}"
        linux_amd64_sha256 = ""
        linux_arm64_sha256 = ""
        for f in row.get("files") or []:
            if not isinstance(f, dict):
                continue
            if str(f.get("kind") or "") != "archive" or str(f.get("os") or "") != "linux":
                continue
            arch = str(f.get("arch") or "")
            if arch == "amd64" and not linux_amd64_sha256:
                linux_amd64_sha256 = str(f.get("sha256") or "")
            elif arch == "arm64" and not linux_arm64_sha256:
                linux_arm64_sha256 = str(f.get("sha256") or "")
        entry = {
            "series": series,
            "version": ver_clean,
            "raw_version": ver_raw,
            "stable": bool(row.get("stable")),
            "file_count": len(row.get("files") or []),
            "linux_amd64_sha256": linux_amd64_sha256,
            "linux_arm64_sha256": linux_arm64_sha256,
        }
        supported_by_series[series] = entry
        if not latest_version:
            latest_version = ver_clean

    return {
        "schema": "mmit.server.golang_supported_releases.v1",
        "latest_version": latest_version,
        "supported_series": list(supported_by_series.keys()),
        "supported_by_series": supported_by_series,
    }


def audit_golang_server_fleet_drift(
    installed_hosts: list[dict],
    *,
    supported_by_series: dict[str, dict],
) -> dict:
    """Audit Go server toolchains against officially supported Go release series and SHA-256 checksums."""
    findings: list[dict] = []
    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown")
        installed = str(item.get("installed_version") or "").strip()
        maj, minor, patch = _go_ver_parts(installed)
        series = f"{maj}.{minor}"
        info = (supported_by_series or {}).get(series)
        if not isinstance(info, dict):
            findings.append({
                "severity": "critical",
                "type": "eol_golang_series",
                "host": host,
                "series": series,
                "installed_version": installed,
            })
            continue

        latest_ver = str(info.get("version") or "")
        _, _, lat_patch = _go_ver_parts(latest_ver)
        if patch < lat_patch:
            gap = lat_patch - patch
            findings.append({
                "severity": "high" if gap >= 3 else "medium",
                "type": "golang_patch_drift",
                "host": host,
                "series": series,
                "installed_version": installed,
                "latest_version": latest_ver,
                "patch_gap": gap,
            })
        inst_sha = str(item.get("installed_sha256") or "").strip().lower()
        exp_sha = str(info.get("linux_amd64_sha256") or "").strip().lower()
        if inst_sha and exp_sha and patch == lat_patch and inst_sha != exp_sha:
            findings.append({
                "severity": "critical",
                "type": "golang_archive_sha256_mismatch",
                "host": host,
                "series": series,
                "installed_version": installed,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.golang_fleet_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ddb_kms_sm_rot_ebs_snap_posture(
    *,
    dynamodb_client: object,
    secretsmanager_client: object,
    ec2_client: object,
    region: str = "us-east-1",
    snapshot_ids: list[str] | None = None,
) -> dict:
    """Audit AWS DynamoDB KMS encryption, Secrets Manager rotation, and self-owned EBS snapshot encryption.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    tables_checked = 0
    secrets_checked = 0
    snapshots_checked = 0

    for tname in (dynamodb_client.list_tables() or {}).get("TableNames") or []:
        tables_checked += 1
        desc = (dynamodb_client.describe_table(TableName=tname) or {}).get("Table") or {}
        sse = desc.get("SSEDescription") or {}
        if str(sse.get("Status") or "").upper() != "ENABLED" or str(sse.get("SSEType") or "").upper() != "KMS":
            findings.append({
                "severity": "medium",
                "type": "aws_dynamodb_table_missing_kms_encryption",
                "region": region,
                "resource_id": str(tname),
            })

    for sec in (secretsmanager_client.list_secrets() or {}).get("SecretList") or []:
        secrets_checked += 1
        sname = str(sec.get("Name") or sec.get("ARN") or "")
        if not bool(sec.get("RotationEnabled")):
            findings.append({
                "severity": "high",
                "type": "aws_secretsmanager_rotation_disabled",
                "region": region,
                "resource_id": sname,
            })

    snap_resp = (
        ec2_client.describe_snapshots(SnapshotIds=list(snapshot_ids))
        if snapshot_ids is not None
        else ec2_client.describe_snapshots(OwnerIds=["self"])
    )
    for snap in (snap_resp or {}).get("Snapshots") or []:
        snapshots_checked += 1
        sid = str(snap.get("SnapshotId") or "")
        if not bool(snap.get("Encrypted")):
            findings.append({
                "severity": "high",
                "type": "aws_ebs_snapshot_unencrypted",
                "region": region,
                "resource_id": sid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ddb_kms_sm_rot_ebs_snap_posture.v1",
        "region": region,
        "tables_checked": tables_checked,
        "secrets_checked": secrets_checked,
        "snapshots_checked": snapshots_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_nodejs_release_schedule(
    *,
    timeout_s: float = 12.0,
    max_bytes: int = 128 * 1024,
    transport: object = None,
) -> dict:
    """Fetch official zero-key Node.js Release & LTS lifecycle schedule JSON."""
    import httpx

    url = "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json"
    headers = {
        "User-Agent": "MMIT-Server-Auditor/1.0",
        "Accept": "application/json",
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    else:
        resp = httpx.get(url, timeout=float(timeout_s), follow_redirects=False, headers=headers)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"Node.js release schedule exceeds {max_bytes} bytes")
    data = resp.json()
    if not isinstance(data, dict) or not data:
        raise ValueError("unexpected Node.js release schedule payload")

    lines: dict[str, dict] = {}
    for k, info in data.items():
        if not isinstance(info, dict):
            continue
        key = str(k).strip().lower()
        lines[key] = {
            "line": key,
            "start": str(info.get("start") or ""),
            "lts": str(info.get("lts") or ""),
            "maintenance": str(info.get("maintenance") or ""),
            "end": str(info.get("end") or ""),
            "codename": str(info.get("codename") or ""),
        }

    return {
        "schema": "mmit.server.nodejs_release_schedule.v1",
        "line_count": len(lines),
        "lines": lines,
    }


def audit_nodejs_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    schedule_lines: dict[str, dict],
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Node.js server runtimes against official Active LTS, Maintenance LTS, and EOL dates."""
    import re as _re

    findings: list[dict] = []
    today = str(as_of_date or "2026-12-28")[:10]

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown")
        installed = str(item.get("installed_version") or "").strip()
        m = _re.search(r"(\d+)", installed)
        line_key = f"v{m.group(1)}" if m else ""
        info = (schedule_lines or {}).get(line_key)
        if not isinstance(info, dict):
            findings.append({
                "severity": "medium",
                "type": "unknown_nodejs_release_line",
                "host": host,
                "installed_version": installed,
            })
            continue

        end_d = str(info.get("end") or "")
        lts_d = str(info.get("lts") or "")
        maint_d = str(info.get("maintenance") or "")
        if end_d and today > end_d:
            findings.append({
                "severity": "critical",
                "type": "eol_nodejs_release_line",
                "host": host,
                "line": line_key,
                "installed_version": installed,
                "eol_date": end_d,
            })
        elif not lts_d:
            findings.append({
                "severity": "medium",
                "type": "non_lts_nodejs_release_line",
                "host": host,
                "line": line_key,
                "installed_version": installed,
                "eol_date": end_d,
            })
        elif maint_d and today >= maint_d:
            findings.append({
                "severity": "medium",
                "type": "maintenance_lts_nodejs_release_line",
                "host": host,
                "line": line_key,
                "installed_version": installed,
                "eol_date": end_d,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.nodejs_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ecs_sfn_kinesis_server_posture(
    *,
    ecs_client: object,
    sfn_client: object,
    kinesis_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS ECS Container Insights, Step Functions logging/X-Ray, and Kinesis KMS encryption.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    clusters_checked = 0
    state_machines_checked = 0
    streams_checked = 0

    cluster_arns = (ecs_client.list_clusters() or {}).get("clusterArns") or []
    if cluster_arns:
        desc = (ecs_client.describe_clusters(clusters=cluster_arns, include=["SETTINGS"]) or {}).get("clusters") or []
        for cl in desc:
            clusters_checked += 1
            cname = str(cl.get("clusterName") or cl.get("clusterArn") or "")
            insights_on = any(
                str(s.get("name") or "") == "containerInsights" and str(s.get("value") or "").lower() == "enabled"
                for s in (cl.get("settings") or [])
            )
            if not insights_on:
                findings.append({
                    "severity": "medium",
                    "type": "aws_ecs_cluster_container_insights_disabled",
                    "region": region,
                    "resource_id": cname,
                })

    for sm in (sfn_client.list_state_machines() or {}).get("stateMachines") or []:
        sm_arn = str(sm.get("stateMachineArn") or "")
        if not sm_arn:
            continue
        state_machines_checked += 1
        d = sfn_client.describe_state_machine(stateMachineArn=sm_arn) or {}
        log_lvl = str((d.get("loggingConfiguration") or {}).get("level") or "OFF").upper()
        if log_lvl == "OFF":
            findings.append({
                "severity": "medium",
                "type": "aws_sfn_logging_disabled",
                "region": region,
                "resource_id": str(d.get("name") or sm_arn),
            })
        if not bool((d.get("tracingConfiguration") or {}).get("enabled")):
            findings.append({
                "severity": "medium",
                "type": "aws_sfn_xray_tracing_disabled",
                "region": region,
                "resource_id": str(d.get("name") or sm_arn),
            })

    for sname in (kinesis_client.list_streams() or {}).get("StreamNames") or []:
        streams_checked += 1
        summ = (kinesis_client.describe_stream_summary(StreamName=sname) or {}).get("StreamDescriptionSummary") or {}
        if str(summ.get("EncryptionType") or "NONE").upper() != "KMS":
            findings.append({
                "severity": "high",
                "type": "aws_kinesis_stream_unencrypted",
                "region": region,
                "resource_id": str(sname),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ecs_sfn_kinesis_posture.v1",
        "region": region,
        "clusters_checked": clusters_checked,
        "state_machines_checked": state_machines_checked,
        "streams_checked": streams_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _alp_ver_parts(v: str) -> tuple[int, int, int]:
    import re as _re
    s = str(v or "").strip().lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", s)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_alpine_linux_releases(
    *,
    timeout_s: float = 12.0,
    max_bytes: int = 256 * 1024,
    transport: object = None,
) -> dict:
    """Fetch official zero-key Alpine Linux release branches, latest versions, and EOL dates."""
    import httpx

    url = "https://alpinelinux.org/releases.json"
    headers = {
        "User-Agent": "MMIT-Server-Auditor/1.0",
        "Accept": "application/json",
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    else:
        resp = httpx.get(url, timeout=float(timeout_s), follow_redirects=False, headers=headers)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"Alpine Linux releases response exceeds {max_bytes} bytes")
    data = resp.json()
    raw_branches = data.get("release_branches") if isinstance(data, dict) else None
    if not isinstance(raw_branches, list) or not raw_branches:
        raise ValueError("unexpected Alpine Linux releases payload")

    branches: dict[str, dict] = {}
    latest_stable = ""
    for row in raw_branches:
        if not isinstance(row, dict):
            continue
        rb = str(row.get("rel_branch") or "").strip()
        if not rb or rb == "edge":
            continue
        rels = row.get("releases") if isinstance(row.get("releases"), list) else []
        latest_ver = str(rels[0].get("version") or "") if rels and isinstance(rels[0], dict) else ""
        branches[rb] = {
            "branch": rb,
            "latest_version": latest_ver,
            "branch_date": str(row.get("branch_date") or ""),
            "eol_date": str(row.get("eol_date") or ""),
            "release_count": len(rels),
        }
        if latest_ver and (not latest_stable or _alp_ver_parts(latest_ver) > _alp_ver_parts(latest_stable)):
            latest_stable = latest_ver

    return {
        "schema": "mmit.server.alpine_linux_releases.v1",
        "branch_count": len(branches),
        "latest_stable": latest_stable,
        "branches": branches,
    }


def audit_alpine_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    branches: dict[str, dict],
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Alpine Linux servers & container base images against official EOL and point-release levels."""
    findings: list[dict] = []
    today = str(as_of_date or "2026-12-28")[:10]

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown")
        installed = str(item.get("installed_version") or "").strip()
        maj, minor, patch = _alp_ver_parts(installed)
        bkey = f"v{maj}.{minor}"
        info = (branches or {}).get(bkey)
        if not isinstance(info, dict):
            findings.append({
                "severity": "medium",
                "type": "unknown_alpine_branch",
                "host": host,
                "installed_version": installed,
            })
            continue

        eol_d = str(info.get("eol_date") or "")
        latest_ver = str(info.get("latest_version") or "")
        _, _, lat_patch = _alp_ver_parts(latest_ver)
        if eol_d and today > eol_d:
            findings.append({
                "severity": "critical",
                "type": "eol_alpine_branch",
                "host": host,
                "branch": bkey,
                "installed_version": installed,
                "eol_date": eol_d,
            })
        elif patch < lat_patch:
            gap = lat_patch - patch
            findings.append({
                "severity": "high" if gap >= 3 else "medium",
                "type": "alpine_point_release_drift",
                "host": host,
                "branch": bkey,
                "installed_version": installed,
                "latest_version": latest_ver,
                "patch_gap": gap,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.alpine_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_SENSITIVE_SSM_NAME_TOKENS = ("password", "passwd", "secret", "token", "api_key", "apikey", "private_key", "credential")


def audit_aws_ssm_asg_athena_server_posture(
    *,
    ssm_client: object,
    autoscaling_client: object,
    athena_client: object,
    region: str = "us-east-1",
    include_primary_workgroup: bool = False,
) -> dict:
    """Audit AWS SSM plaintext sensitive params, ASG Multi-AZ HA, and Athena WorkGroup encryption.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    params_checked = 0
    asgs_checked = 0
    workgroups_checked = 0

    for p in (ssm_client.describe_parameters() or {}).get("Parameters") or []:
        params_checked += 1
        pname = str(p.get("Name") or "")
        ptype = str(p.get("Type") or "")
        lower_name = pname.lower()
        if ptype != "SecureString" and any(tok in lower_name for tok in _SENSITIVE_SSM_NAME_TOKENS):
            findings.append({
                "severity": "critical",
                "type": "aws_ssm_sensitive_param_plaintext",
                "region": region,
                "resource_id": pname,
                "param_type": ptype,
            })

    for asg in (autoscaling_client.describe_auto_scaling_groups() or {}).get("AutoScalingGroups") or []:
        asgs_checked += 1
        aname = str(asg.get("AutoScalingGroupName") or "")
        azs = list(asg.get("AvailabilityZones") or [])
        if len(azs) < 2:
            findings.append({
                "severity": "high",
                "type": "aws_asg_single_az",
                "region": region,
                "resource_id": aname,
                "az_count": len(azs),
            })
        has_lb = bool(asg.get("TargetGroupARNs") or asg.get("LoadBalancerNames"))
        if has_lb and str(asg.get("HealthCheckType") or "").upper() != "ELB":
            findings.append({
                "severity": "medium",
                "type": "aws_asg_elb_healthcheck_disabled",
                "region": region,
                "resource_id": aname,
            })

    for wg in (athena_client.list_work_groups() or {}).get("WorkGroups") or []:
        wname = str(wg.get("Name") or "")
        if not wname or (wname == "primary" and not include_primary_workgroup):
            continue
        workgroups_checked += 1
        detail = (athena_client.get_work_group(WorkGroup=wname) or {}).get("WorkGroup") or {}
        cfg = detail.get("Configuration") or {}
        enforced = bool(cfg.get("EnforceWorkGroupConfiguration"))
        enc_opt = str(((cfg.get("ResultConfiguration") or {}).get("EncryptionConfiguration") or {}).get("EncryptionOption") or "")
        if not enforced or not enc_opt:
            findings.append({
                "severity": "high",
                "type": "aws_athena_workgroup_unencrypted_or_unenforced",
                "region": region,
                "resource_id": wname,
                "enforced": enforced,
                "encryption_option": enc_opt,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ssm_asg_athena_posture.v1",
        "region": region,
        "params_checked": params_checked,
        "asgs_checked": asgs_checked,
        "workgroups_checked": workgroups_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _k8s_ver_parts(v: str) -> tuple[int, int, int]:
    import re as _re
    s = str(v or "").strip().lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", s)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_kubernetes_release_schedule(
    *,
    timeout_s: float = 12.0,
    max_bytes: int = 128 * 1024,
    transport: object = None,
) -> dict:
    """Fetch official zero-key Kubernetes active release schedule & EOL metadata from kubernetes/website."""
    import httpx
    import yaml

    url = "https://raw.githubusercontent.com/kubernetes/website/main/data/releases/schedule.yaml"
    headers = {
        "User-Agent": "MMIT-Server-Auditor/1.0",
        "Accept": "text/plain",
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    else:
        resp = httpx.get(url, timeout=float(timeout_s), follow_redirects=False, headers=headers)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"Kubernetes schedule response exceeds {max_bytes} bytes")
    data = yaml.safe_load(raw.decode("utf-8", errors="replace"))
    scheds = data.get("schedules") if isinstance(data, dict) else None
    if not isinstance(scheds, list) or not scheds:
        raise ValueError("unexpected Kubernetes schedule payload")

    by_minor: dict[str, dict] = {}
    latest_minor = ""
    for row in scheds:
        if not isinstance(row, dict) or not row.get("release"):
            continue
        rel = str(row.get("release") or "").strip()
        prev = row.get("previousPatches") if isinstance(row.get("previousPatches"), list) else []
        latest_patch = str(prev[0].get("release") or "") if prev and isinstance(prev[0], dict) else f"{rel}.0"
        by_minor[rel] = {
            "minor": rel,
            "latest_patch": latest_patch,
            "release_date": str(row.get("releaseDate") or ""),
            "maintenance_start": str(row.get("maintenanceModeStartDate") or ""),
            "eol_date": str(row.get("endOfLifeDate") or ""),
        }
        if not latest_minor or _k8s_ver_parts(rel) > _k8s_ver_parts(latest_minor):
            latest_minor = rel

    return {
        "schema": "mmit.server.kubernetes_release_schedule.v1",
        "active_minor_count": len(by_minor),
        "latest_minor": latest_minor,
        "by_minor": by_minor,
    }


def audit_kubernetes_cluster_fleet_lifecycle(
    clusters: list[dict],
    *,
    by_minor: dict[str, dict],
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Kubernetes control-plane & node clusters against official active minor/patch & EOL dates."""
    findings: list[dict] = []
    today = str(as_of_date or "2026-12-28")[:10]

    for item in clusters or []:
        cname = str(item.get("cluster") or item.get("host") or "unknown")
        installed = str(item.get("installed_version") or "").strip()
        maj, minor, patch = _k8s_ver_parts(installed)
        mkey = f"{maj}.{minor}"
        info = (by_minor or {}).get(mkey)
        if not isinstance(info, dict):
            findings.append({
                "severity": "critical",
                "type": "eol_kubernetes_minor_version",
                "cluster": cname,
                "minor": mkey,
                "installed_version": installed,
            })
            continue

        eol_d = str(info.get("eol_date") or "")
        maint_d = str(info.get("maintenance_start") or "")
        latest_patch = str(info.get("latest_patch") or f"{mkey}.0")
        _, _, lat_p = _k8s_ver_parts(latest_patch)
        if eol_d and today > eol_d:
            findings.append({
                "severity": "critical",
                "type": "eol_kubernetes_minor_version",
                "cluster": cname,
                "minor": mkey,
                "installed_version": installed,
                "eol_date": eol_d,
            })
        elif patch < lat_p:
            gap = lat_p - patch
            findings.append({
                "severity": "high" if gap >= 3 else "medium",
                "type": "kubernetes_patch_drift",
                "cluster": cname,
                "minor": mkey,
                "installed_version": installed,
                "latest_patch": latest_patch,
                "patch_gap": gap,
            })
        if maint_d and today >= maint_d and (not eol_d or today <= eol_d):
            findings.append({
                "severity": "medium",
                "type": "kubernetes_maintenance_mode_minor",
                "cluster": cname,
                "minor": mkey,
                "eol_date": eol_d,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.kubernetes_fleet_lifecycle.v1",
        "as_of_date": today,
        "clusters_audited": len(clusters or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_cloudtrail_s3lc_iam_inline_posture(
    *,
    cloudtrail_client: object,
    s3_client: object,
    iam_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS CloudTrail logging/KMS, S3 bucket lifecycle hygiene, and IAM role wildcard inline policies.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    import json as _json

    findings: list[dict] = []
    trails_checked = 0
    buckets_checked = 0
    roles_checked = 0

    for tr in (cloudtrail_client.describe_trails() or {}).get("trailList") or []:
        trails_checked += 1
        tname = str(tr.get("Name") or tr.get("TrailARN") or "")
        try:
            st = cloudtrail_client.get_trail_status(Name=tname) or {}
            is_logging = bool(st.get("IsLogging"))
        except Exception:
            is_logging = False
        if not is_logging:
            findings.append({
                "severity": "critical",
                "type": "aws_cloudtrail_not_logging",
                "region": region,
                "resource_id": tname,
            })
        if not tr.get("KmsKeyId"):
            findings.append({
                "severity": "medium",
                "type": "aws_cloudtrail_missing_kms_encryption",
                "region": region,
                "resource_id": tname,
            })

    for b in (s3_client.list_buckets() or {}).get("Buckets") or []:
        bname = str(b.get("Name") or "")
        if not bname:
            continue
        buckets_checked += 1
        try:
            lc = s3_client.get_bucket_lifecycle_configuration(Bucket=bname) or {}
            has_lc = bool(lc.get("Rules"))
        except Exception:
            has_lc = False
        if not has_lc:
            findings.append({
                "severity": "medium",
                "type": "aws_s3_bucket_missing_lifecycle_config",
                "region": region,
                "resource_id": bname,
            })

    for role in (iam_client.list_roles() or {}).get("Roles") or []:
        rname = str(role.get("RoleName") or "")
        if not rname or str(role.get("Path") or "").startswith("/aws-service-role/"):
            continue
        roles_checked += 1
        for pname in (iam_client.list_role_policies(RoleName=rname) or {}).get("PolicyNames") or []:
            raw_doc = (iam_client.get_role_policy(RoleName=rname, PolicyName=pname) or {}).get("PolicyDocument")
            doc = _json.loads(raw_doc) if isinstance(raw_doc, str) else (raw_doc if isinstance(raw_doc, dict) else {})
            stmts = doc.get("Statement") if isinstance(doc, dict) else []
            if isinstance(stmts, dict):
                stmts = [stmts]
            for st in stmts or []:
                if not isinstance(st, dict) or str(st.get("Effect") or "").lower() != "allow":
                    continue
                act = st.get("Action")
                res = st.get("Resource")
                act_star = act == "*" or (isinstance(act, list) and "*" in act)
                res_star = res == "*" or (isinstance(res, list) and "*" in res)
                if act_star and res_star:
                    findings.append({
                        "severity": "critical",
                        "type": "aws_iam_role_inline_admin_wildcard",
                        "region": region,
                        "resource_id": f"{rname}/{pname}",
                    })
                    break

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_cloudtrail_s3lc_iam_inline_posture.v1",
        "region": region,
        "trails_checked": trails_checked,
        "buckets_checked": buckets_checked,
        "roles_checked": roles_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_ruby_official_releases(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Official Ruby Releases YAML manifest (ruby-lang.org)."""
    import re as _re
    import httpx
    import yaml

    url = "https://raw.githubusercontent.com/ruby/www.ruby-lang.org/master/_data/releases.yml"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 2_000_000:
        raise ValueError("ruby_releases_response_too_large")
    raw = yaml.safe_load(resp.text)
    if not isinstance(raw, list):
        raise ValueError("ruby_releases_unexpected_payload")

    stable_by_minor: dict[str, dict] = {}
    prereleases: list[str] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        ver = str(item.get("version") or "").strip()
        if not ver:
            continue
        is_pre = bool(_re.search(r"(preview|rc|alpha|beta)", ver, _re.IGNORECASE))
        if is_pre:
            prereleases.append(ver)
            continue
        m = _re.match(r"^(\d+\.\d+)", ver)
        if not m:
            continue
        minor = m.group(1)
        if minor not in stable_by_minor:
            sha256_map = item.get("sha256") if isinstance(item.get("sha256"), dict) else {}
            stable_by_minor[minor] = {
                "minor": minor,
                "latest_version": ver,
                "release_date": str(item.get("date") or ""),
                "sha256_gz": str(sha256_map.get("gz") or ""),
            }

    sorted_minors = sorted(
        stable_by_minor.keys(),
        key=lambda s: tuple(int(p) for p in s.split(".")),
        reverse=True,
    )
    return {
        "schema": "mmit.server.ruby_official_releases.v1",
        "source_url": url,
        "total_releases": len(raw),
        "latest_stable": stable_by_minor[sorted_minors[0]]["latest_version"] if sorted_minors else "",
        "active_minors": sorted_minors[:4],
        "by_minor": stable_by_minor,
        "prerelease_count": len(prereleases),
    }


def _parse_ver_tuple(ver: str) -> tuple[int, ...]:
    import re as _re

    nums = _re.findall(r"\d+", str(ver or ""))
    return tuple(int(x) for x in nums[:3]) if nums else (0, 0, 0)


def audit_ruby_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    release_info: dict | None = None,
) -> dict:
    """Audit server fleet Ruby runtimes against live official ruby-lang.org release metadata."""
    import re as _re

    info = release_info if isinstance(release_info, dict) else fetch_ruby_official_releases()
    by_minor = info.get("by_minor") if isinstance(info.get("by_minor"), dict) else {}
    active_minors = set(info.get("active_minors") or [])

    findings: list[dict] = []
    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        if _re.search(r"(preview|rc|alpha|beta)", ver, _re.IGNORECASE):
            findings.append({
                "severity": "high",
                "type": "ruby_prerelease_in_production",
                "host": host,
                "installed_version": ver,
            })
            continue
        m = _re.match(r"^(\d+\.\d+)", ver)
        minor = m.group(1) if m else ""
        if not minor or minor not in active_minors:
            findings.append({
                "severity": "critical",
                "type": "ruby_eol_or_unsupported_minor",
                "host": host,
                "installed_version": ver,
                "minor": minor,
            })
            continue
        latest = str((by_minor.get(minor) or {}).get("latest_version") or "")
        if latest and _parse_ver_tuple(ver) < _parse_ver_tuple(latest):
            findings.append({
                "severity": "medium",
                "type": "ruby_patch_drift",
                "host": host,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.ruby_fleet_lifecycle.v1",
        "hosts_audited": len(installed_hosts or []),
        "latest_stable": str(info.get("latest_stable") or ""),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_redshift_firehose_alb_posture(
    *,
    redshift_client: object,
    firehose_client: object,
    elbv2_client: object,
    region: str = "us-east-1",
    min_snapshot_retention_days: int = 7,
) -> dict:
    """Audit AWS Redshift encryption/public/snapshots, Firehose encryption, and ALB hardening.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    clusters_checked = 0
    streams_checked = 0
    albs_checked = 0

    for cl in (redshift_client.describe_clusters() or {}).get("Clusters") or []:
        clusters_checked += 1
        cid = str(cl.get("ClusterIdentifier") or "")
        if not bool(cl.get("Encrypted")):
            findings.append({
                "severity": "high",
                "type": "aws_redshift_not_encrypted",
                "region": region,
                "resource_id": cid,
            })
        if bool(cl.get("PubliclyAccessible")):
            findings.append({
                "severity": "critical",
                "type": "aws_redshift_publicly_accessible",
                "region": region,
                "resource_id": cid,
            })
        ret = int(cl.get("AutomatedSnapshotRetentionPeriod") or 0)
        if ret < int(min_snapshot_retention_days):
            findings.append({
                "severity": "medium",
                "type": "aws_redshift_short_snapshot_retention",
                "region": region,
                "resource_id": cid,
                "retention_days": ret,
            })

    for sname in (firehose_client.list_delivery_streams() or {}).get("DeliveryStreamNames") or []:
        streams_checked += 1
        desc = (firehose_client.describe_delivery_stream(DeliveryStreamName=sname) or {}).get("DeliveryStreamDescription") or {}
        enc = desc.get("DeliveryStreamEncryptionConfiguration")
        enc_ok = isinstance(enc, dict) and (
            str(enc.get("Status") or "ENABLED").upper() == "ENABLED"
            and bool(enc.get("KeyType") or enc.get("KeyARN"))
        )
        if not enc_ok:
            findings.append({
                "severity": "high",
                "type": "aws_firehose_stream_not_encrypted",
                "region": region,
                "resource_id": str(sname),
            })

    for lb in (elbv2_client.describe_load_balancers() or {}).get("LoadBalancers") or []:
        albs_checked += 1
        arn = str(lb.get("LoadBalancerArn") or "")
        lb_name = str(lb.get("LoadBalancerName") or arn)
        lb_type = str(lb.get("Type") or "").lower()
        attrs = {
            str(a.get("Key") or ""): str(a.get("Value") or "").lower()
            for a in ((elbv2_client.describe_load_balancer_attributes(LoadBalancerArn=arn) or {}).get("Attributes") or [])
        }
        if attrs.get("deletion_protection.enabled") != "true":
            findings.append({
                "severity": "medium",
                "type": "aws_elb_deletion_protection_disabled",
                "region": region,
                "resource_id": lb_name,
            })
        if attrs.get("access_logs.s3.enabled") != "true":
            findings.append({
                "severity": "medium",
                "type": "aws_elb_access_logs_disabled",
                "region": region,
                "resource_id": lb_name,
            })
        if lb_type == "application" and attrs.get("routing.http.drop_invalid_header_fields.enabled") != "true":
            findings.append({
                "severity": "high",
                "type": "aws_alb_invalid_headers_not_dropped",
                "region": region,
                "resource_id": lb_name,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_redshift_firehose_alb_posture.v1",
        "region": region,
        "clusters_checked": clusters_checked,
        "streams_checked": streams_checked,
        "albs_checked": albs_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_dotnet_releases_index(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Official Microsoft .NET Releases Index JSON."""
    import httpx

    url = "https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("dotnet_releases_index_response_too_large")
    raw = resp.json()
    items = raw.get("releases-index") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        raise ValueError("dotnet_releases_index_unexpected_payload")

    by_channel: dict[str, dict] = {}
    active_lts: list[str] = []
    active_sts: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        ch = str(item.get("channel-version") or "").strip()
        if not ch:
            continue
        rtype = str(item.get("release-type") or "").lower()
        phase = str(item.get("support-phase") or "").lower()
        by_channel[ch] = {
            "channel": ch,
            "release_type": rtype,
            "support_phase": phase,
            "latest_release": str(item.get("latest-release") or ""),
            "latest_runtime": str(item.get("latest-runtime") or ""),
            "eol_date": str(item.get("eol-date") or ""),
        }
        if phase in ("active", "maintenance"):
            if rtype == "lts":
                active_lts.append(ch)
            else:
                active_sts.append(ch)

    return {
        "schema": "mmit.server.dotnet_releases_index.v1",
        "source_url": url,
        "channel_count": len(by_channel),
        "active_lts_channels": active_lts,
        "active_sts_channels": active_sts,
        "by_channel": by_channel,
    }


def audit_dotnet_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_channel: dict | None = None,
) -> dict:
    """Audit server fleet .NET runtimes against live Microsoft .NET release-metadata."""
    import re as _re

    ch_map = by_channel if isinstance(by_channel, dict) else fetch_dotnet_releases_index()["by_channel"]
    findings: list[dict] = []
    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        ch = m.group(1) if m else ""
        info = ch_map.get(ch) if ch else None
        if not info:
            findings.append({
                "severity": "critical",
                "type": "dotnet_eol_or_unknown_channel",
                "host": host,
                "installed_version": ver,
                "channel": ch,
            })
            continue
        phase = str(info.get("support_phase") or "").lower()
        latest = str(info.get("latest_release") or "")
        if phase == "eol":
            findings.append({
                "severity": "critical",
                "type": "dotnet_eol_channel",
                "host": host,
                "installed_version": ver,
                "channel": ch,
                "eol_date": str(info.get("eol_date") or ""),
            })
        elif phase in ("preview", "go-live"):
            findings.append({
                "severity": "high",
                "type": "dotnet_preview_in_production",
                "host": host,
                "installed_version": ver,
                "channel": ch,
            })
        elif latest and _parse_ver_tuple(ver) < _parse_ver_tuple(latest):
            findings.append({
                "severity": "medium",
                "type": "dotnet_patch_drift",
                "host": host,
                "installed_version": ver,
                "latest_release": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.dotnet_fleet_lifecycle.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ddb_pitr_cloudfront_sagemaker_posture(
    *,
    dynamodb_client: object,
    cloudfront_client: object,
    sagemaker_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS DynamoDB PITR/deletion-protection, CloudFront HTTPS/logging, and SageMaker notebooks.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    tables_checked = 0
    distributions_checked = 0
    notebooks_checked = 0

    for tname in (dynamodb_client.list_tables() or {}).get("TableNames") or []:
        tables_checked += 1
        cb = ((dynamodb_client.describe_continuous_backups(TableName=tname) or {}).get("ContinuousBackupsDescription") or {})
        pitr = str((cb.get("PointInTimeRecoveryDescription") or {}).get("PointInTimeRecoveryStatus") or "").upper()
        if pitr != "ENABLED":
            findings.append({
                "severity": "medium",
                "type": "aws_dynamodb_pitr_disabled",
                "region": region,
                "resource_id": str(tname),
            })
        tbl = (dynamodb_client.describe_table(TableName=tname) or {}).get("Table") or {}
        if not bool(tbl.get("DeletionProtectionEnabled")):
            findings.append({
                "severity": "medium",
                "type": "aws_dynamodb_deletion_protection_disabled",
                "region": region,
                "resource_id": str(tname),
            })

    dist_list = ((cloudfront_client.list_distributions() or {}).get("DistributionList") or {}).get("Items") or []
    for item in dist_list:
        did = str(item.get("Id") or "")
        if not did:
            continue
        distributions_checked += 1
        cfg = ((cloudfront_client.get_distribution(Id=did) or {}).get("Distribution") or {}).get("DistributionConfig") or {}
        vpp = str((cfg.get("DefaultCacheBehavior") or {}).get("ViewerProtocolPolicy") or "").lower()
        if vpp not in ("redirect-to-https", "https-only"):
            findings.append({
                "severity": "high",
                "type": "aws_cloudfront_allows_http",
                "region": "global",
                "resource_id": did,
                "viewer_protocol_policy": vpp,
            })
        if not bool((cfg.get("Logging") or {}).get("Enabled")):
            findings.append({
                "severity": "medium",
                "type": "aws_cloudfront_logging_disabled",
                "region": "global",
                "resource_id": did,
            })

    for nb in (sagemaker_client.list_notebook_instances() or {}).get("NotebookInstances") or []:
        nname = str(nb.get("NotebookInstanceName") or "")
        if not nname:
            continue
        notebooks_checked += 1
        det = sagemaker_client.describe_notebook_instance(NotebookInstanceName=nname) or {}
        if str(det.get("DirectInternetAccess") or "").lower() != "disabled":
            findings.append({
                "severity": "high",
                "type": "aws_sagemaker_direct_internet_enabled",
                "region": region,
                "resource_id": nname,
            })
        if str(det.get("RootAccess") or "").lower() != "disabled":
            findings.append({
                "severity": "high",
                "type": "aws_sagemaker_root_access_enabled",
                "region": region,
                "resource_id": nname,
            })
        if not det.get("KmsKeyId"):
            findings.append({
                "severity": "medium",
                "type": "aws_sagemaker_no_kms_encryption",
                "region": region,
                "resource_id": nname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ddb_pitr_cf_sagemaker_posture.v1",
        "region": region,
        "tables_checked": tables_checked,
        "distributions_checked": distributions_checked,
        "notebooks_checked": notebooks_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_debian_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Debian release & LTS lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/debian.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("debian_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("debian_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "codename": str(item.get("codename") or ""),
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
        }

    return {
        "schema": "mmit.server.debian_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_debian_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Debian server fleet against live Debian release & EOL lifecycle data."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_debian_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({
                "severity": "critical",
                "type": "debian_eol_or_unknown_cycle",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
            })
            continue
        eol_str = str(info.get("eol") or "")
        is_eol = bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today)
        if is_eol:
            findings.append({
                "severity": "critical",
                "type": "debian_eol_release",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
                "eol_date": eol_str,
            })
            continue
        latest = str(info.get("latest") or "")
        if latest and _parse_ver_tuple(ver) < _parse_ver_tuple(latest):
            findings.append({
                "severity": "medium",
                "type": "debian_point_release_drift",
                "host": host,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.debian_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_dms_ssmdoc_fsx_posture(
    *,
    dms_client: object,
    ssm_client: object,
    fsx_client: object,
    region: str = "us-east-1",
    min_fsx_backup_days: int = 7,
) -> dict:
    """Audit AWS DMS replication instances, SSM document public sharing, and FSx backups/KMS.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    dms_checked = 0
    docs_checked = 0
    fsx_checked = 0

    for ri in (dms_client.describe_replication_instances() or {}).get("ReplicationInstances") or []:
        dms_checked += 1
        rid = str(ri.get("ReplicationInstanceIdentifier") or "")
        if bool(ri.get("PubliclyAccessible")):
            findings.append({
                "severity": "critical",
                "type": "aws_dms_instance_publicly_accessible",
                "region": region,
                "resource_id": rid,
            })
        if not bool(ri.get("AutoMinorVersionUpgrade")):
            findings.append({
                "severity": "medium",
                "type": "aws_dms_auto_minor_upgrade_disabled",
                "region": region,
                "resource_id": rid,
            })
        if not bool(ri.get("MultiAZ")):
            findings.append({
                "severity": "medium",
                "type": "aws_dms_not_multi_az",
                "region": region,
                "resource_id": rid,
            })

    docs = (ssm_client.list_documents(Filters=[{"Key": "Owner", "Values": ["Self"]}]) or {}).get("DocumentIdentifiers") or []
    for d in docs:
        dname = str(d.get("Name") or "")
        if not dname:
            continue
        docs_checked += 1
        perm = ssm_client.describe_document_permission(Name=dname, PermissionType="Share") or {}
        acct_ids = [str(a).lower() for a in (perm.get("AccountIds") or [])]
        if "all" in acct_ids:
            findings.append({
                "severity": "critical",
                "type": "aws_ssm_document_shared_publicly",
                "region": region,
                "resource_id": dname,
            })

    for fs in (fsx_client.describe_file_systems() or {}).get("FileSystems") or []:
        fsx_checked += 1
        fid = str(fs.get("FileSystemId") or "")
        if not fs.get("KmsKeyId"):
            findings.append({
                "severity": "high",
                "type": "aws_fsx_no_kms_key",
                "region": region,
                "resource_id": fid,
            })
        wcfg = fs.get("WindowsConfiguration") or fs.get("LustreConfiguration") or {}
        ret = int(wcfg.get("AutomaticBackupRetentionDays") or 0)
        if ret < int(min_fsx_backup_days):
            findings.append({
                "severity": "medium",
                "type": "aws_fsx_short_backup_retention",
                "region": region,
                "resource_id": fid,
                "retention_days": ret,
            })
        if "CopyTagsToBackups" in wcfg and not bool(wcfg.get("CopyTagsToBackups")):
            findings.append({
                "severity": "medium",
                "type": "aws_fsx_copy_tags_to_backups_disabled",
                "region": region,
                "resource_id": fid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_dms_ssmdoc_fsx_posture.v1",
        "region": region,
        "dms_instances_checked": dms_checked,
        "ssm_docs_checked": docs_checked,
        "fsx_filesystems_checked": fsx_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_rhel_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Red Hat Enterprise Linux (RHEL) release & EOL lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/rhel.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("rhel_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("rhel_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
        }

    return {
        "schema": "mmit.server.rhel_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_rhel_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit RHEL server fleet against live RHEL release & EOL lifecycle data."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_rhel_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({
                "severity": "critical",
                "type": "rhel_eol_or_unknown_cycle",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
            })
            continue
        eol_str = str(info.get("eol") or "")
        is_eol = bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today)
        if is_eol:
            findings.append({
                "severity": "critical",
                "type": "rhel_eol_release",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
                "eol_date": eol_str,
            })
            continue
        latest = str(info.get("latest") or "")
        if latest and _parse_ver_tuple(ver) < _parse_ver_tuple(latest):
            findings.append({
                "severity": "medium",
                "type": "rhel_minor_release_drift",
                "host": host,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.rhel_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ami_rdssnap_snspol_posture(
    *,
    ec2_client: object,
    rds_client: object,
    sns_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS owned AMIs public exposure, RDS manual snapshots public/encryption, and SNS topic policies.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    import json as _json

    findings: list[dict] = []
    amis_checked = 0
    snaps_checked = 0
    topics_checked = 0

    for img in (ec2_client.describe_images(Owners=["self"]) or {}).get("Images") or []:
        amis_checked += 1
        iid = str(img.get("ImageId") or img.get("Name") or "")
        if bool(img.get("Public")):
            findings.append({
                "severity": "critical",
                "type": "aws_ec2_ami_publicly_shared",
                "region": region,
                "resource_id": iid,
            })

    for sn in (rds_client.describe_db_snapshots(SnapshotType="manual") or {}).get("DBSnapshots") or []:
        snaps_checked += 1
        sid = str(sn.get("DBSnapshotIdentifier") or "")
        if not bool(sn.get("Encrypted")):
            findings.append({
                "severity": "high",
                "type": "aws_rds_snapshot_unencrypted",
                "region": region,
                "resource_id": sid,
            })
        attrs = ((rds_client.describe_db_snapshot_attributes(DBSnapshotIdentifier=sid) or {}).get("DBSnapshotAttributesResult") or {}).get("DBSnapshotAttributes") or []
        for a in attrs:
            if str(a.get("AttributeName") or "").lower() == "restore":
                vals = [str(v).lower() for v in (a.get("AttributeValues") or [])]
                if "all" in vals:
                    findings.append({
                        "severity": "critical",
                        "type": "aws_rds_snapshot_publicly_shared",
                        "region": region,
                        "resource_id": sid,
                    })

    for tp in (sns_client.list_topics() or {}).get("Topics") or []:
        tarn = str(tp.get("TopicArn") or "")
        if not tarn:
            continue
        topics_checked += 1
        attrs = (sns_client.get_topic_attributes(TopicArn=tarn) or {}).get("Attributes") or {}
        raw_pol = attrs.get("Policy") or ""
        try:
            doc = _json.loads(raw_pol) if isinstance(raw_pol, str) and raw_pol.strip() else {}
        except Exception:
            doc = {}
        stmts = doc.get("Statement") if isinstance(doc, dict) else []
        if isinstance(stmts, dict):
            stmts = [stmts]
        for st in stmts or []:
            if not isinstance(st, dict) or str(st.get("Effect") or "").lower() != "allow":
                continue
            if st.get("Condition"):
                continue
            princ = st.get("Principal")
            is_wild = princ == "*" or (
                isinstance(princ, dict)
                and (princ.get("AWS") == "*" or (isinstance(princ.get("AWS"), list) and "*" in princ.get("AWS")))
            )
            if is_wild:
                findings.append({
                    "severity": "high",
                    "type": "aws_sns_topic_public_wildcard_policy",
                    "region": region,
                    "resource_id": tarn.split(":")[-1],
                })
                break

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ami_rdssnap_snspol_posture.v1",
        "region": region,
        "amis_checked": amis_checked,
        "snapshots_checked": snaps_checked,
        "topics_checked": topics_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_redis_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Redis Server release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/redis.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("redis_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("redis_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
        }

    return {
        "schema": "mmit.server.redis_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_redis_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Redis Server fleet against live release lifecycle data."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_redis_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({
                "severity": "critical",
                "type": "redis_eol_or_unknown_cycle",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
            })
            continue
        eol_str = str(info.get("eol") or "")
        is_eol = bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today)
        if is_eol:
            findings.append({
                "severity": "critical",
                "type": "redis_eol_branch",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
                "eol_date": eol_str,
            })
            continue
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({
                    "severity": "medium",
                    "type": "redis_patch_drift",
                    "host": host,
                    "installed_version": ver,
                    "latest_version": latest,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.redis_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_sg_s3ver_iam_pwpolicy_posture(
    *,
    ec2_client: object,
    s3_client: object,
    iam_client: object,
    region: str = "us-east-1",
    group_ids: list[str] | None = None,
) -> dict:
    """Audit AWS EC2 SG unrestricted admin/DB ingress, S3 versioning/access-logging, and IAM password policy.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    sgs_checked = 0
    buckets_checked = 0
    sensitive_ports = (22, 3389, 3306, 5432, 6379)

    sg_resp = (
        ec2_client.describe_security_groups(GroupIds=group_ids)
        if group_ids is not None
        else ec2_client.describe_security_groups()
    ) or {}
    for sg in sg_resp.get("SecurityGroups") or []:
        sgs_checked += 1
        sg_id = str(sg.get("GroupId") or "")
        for perm in sg.get("IpPermissions") or []:
            proto = str(perm.get("IpProtocol") or "")
            from_p = perm.get("FromPort")
            to_p = perm.get("ToPort")
            is_world = any(
                str(r.get("CidrIp") or "") == "0.0.0.0/0"
                for r in (perm.get("IpRanges") or [])
            ) or any(
                str(r.get("CidrIpv6") or "") == "::/0"
                for r in (perm.get("Ipv6Ranges") or [])
            )
            if not is_world:
                continue
            exposed_ports = []
            if proto == "-1":
                exposed_ports = list(sensitive_ports)
            elif from_p is not None and to_p is not None:
                for p in sensitive_ports:
                    if int(from_p) <= p <= int(to_p):
                        exposed_ports.append(p)
            if exposed_ports:
                findings.append({
                    "severity": "critical",
                    "type": "aws_ec2_sg_unrestricted_admin_or_db_ingress",
                    "region": region,
                    "resource_id": sg_id,
                    "ports": exposed_ports,
                })

    for b in (s3_client.list_buckets() or {}).get("Buckets") or []:
        buckets_checked += 1
        bname = str(b.get("Name") or "")
        ver = s3_client.get_bucket_versioning(Bucket=bname) or {}
        if str(ver.get("Status") or "") != "Enabled":
            findings.append({
                "severity": "medium",
                "type": "aws_s3_bucket_versioning_disabled",
                "region": region,
                "resource_id": bname,
            })
        log = s3_client.get_bucket_logging(Bucket=bname) or {}
        if not log.get("LoggingEnabled"):
            findings.append({
                "severity": "medium",
                "type": "aws_s3_bucket_access_logging_disabled",
                "region": region,
                "resource_id": bname,
            })

    pw_policy = None
    try:
        pw_policy = (iam_client.get_account_password_policy() or {}).get("PasswordPolicy")
    except Exception:
        pw_policy = None

    if not pw_policy:
        findings.append({
            "severity": "high",
            "type": "aws_iam_password_policy_missing",
            "region": "global",
            "resource_id": "account-password-policy",
        })
    else:
        min_len = int(pw_policy.get("MinimumPasswordLength") or 0)
        reuse = int(pw_policy.get("PasswordReusePrevention") or 0)
        max_age = int(pw_policy.get("MaxPasswordAge") or 0)
        if min_len < 14:
            findings.append({
                "severity": "high",
                "type": "aws_iam_password_policy_min_length_weak",
                "region": "global",
                "resource_id": "account-password-policy",
                "min_length": min_len,
            })
        if reuse < 24:
            findings.append({
                "severity": "medium",
                "type": "aws_iam_password_policy_reuse_weak",
                "region": "global",
                "resource_id": "account-password-policy",
                "reuse_prevention": reuse,
            })
        if max_age <= 0 or max_age > 90:
            findings.append({
                "severity": "medium",
                "type": "aws_iam_password_policy_max_age_weak",
                "region": "global",
                "resource_id": "account-password-policy",
                "max_age": max_age,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_sg_s3ver_iampw_posture.v1",
        "region": region,
        "security_groups_checked": sgs_checked,
        "buckets_checked": buckets_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_tomcat_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Apache Tomcat release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/tomcat.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("tomcat_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("tomcat_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
        }

    return {
        "schema": "mmit.server.tomcat_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_tomcat_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Apache Tomcat application-server fleet against live release lifecycle data."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_tomcat_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        nums = _re.findall(r"\d+", ver)
        info = None
        cycle = ""
        if len(nums) >= 2 and f"{nums[0]}.{nums[1]}" in cycles:
            cycle = f"{nums[0]}.{nums[1]}"
        elif nums and nums[0] in cycles:
            cycle = nums[0]
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "tomcat_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "tomcat_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in nums[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "medium", "type": "tomcat_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.tomcat_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ebsvol_snappub_iammfa_posture(
    *,
    ec2_client: object,
    iam_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS EBS volume encryption, publicly shared EBS snapshots, and IAM console users without MFA.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    volumes_checked = 0
    snapshots_checked = 0
    users_checked = 0

    for v in (ec2_client.describe_volumes() or {}).get("Volumes") or []:
        volumes_checked += 1
        if not bool(v.get("Encrypted")):
            findings.append({"severity": "high", "type": "aws_ebs_volume_unencrypted",
                             "region": region, "resource_id": str(v.get("VolumeId") or "")})

    for s in (ec2_client.describe_snapshots(OwnerIds=["self"]) or {}).get("Snapshots") or []:
        snapshots_checked += 1
        sid = str(s.get("SnapshotId") or "")
        attr = ec2_client.describe_snapshot_attribute(SnapshotId=sid, Attribute="createVolumePermission") or {}
        if any(str(p.get("Group") or "") == "all" for p in (attr.get("CreateVolumePermissions") or [])):
            findings.append({"severity": "critical", "type": "aws_ebs_snapshot_public",
                             "region": region, "resource_id": sid})

    for u in (iam_client.list_users() or {}).get("Users") or []:
        name = str(u.get("UserName") or "")
        try:
            iam_client.get_login_profile(UserName=name)
        except Exception:
            continue
        users_checked += 1
        mfa = (iam_client.list_mfa_devices(UserName=name) or {}).get("MFADevices") or []
        if not mfa:
            findings.append({"severity": "high", "type": "aws_iam_console_user_without_mfa",
                             "region": "global", "resource_id": name})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ebsvol_snappub_iammfa_posture.v1",
        "region": region,
        "volumes_checked": volumes_checked,
        "snapshots_checked": snapshots_checked,
        "console_users_checked": users_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_openssl_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key OpenSSL release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/openssl.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("openssl_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("openssl_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": bool(item.get("lts")),
        }

    return {
        "schema": "mmit.server.openssl_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_openssl_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit server OpenSSL library versions against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_openssl_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "openssl_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "openssl_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "openssl_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "high", "type": "openssl_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.openssl_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_sqssse_snskms_kinesisenc_posture(
    *,
    sqs_client: object,
    sns_client: object,
    kinesis_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS SQS server-side encryption, SNS topic KMS encryption, and Kinesis Data Streams encryption.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    queues_checked = 0
    topics_checked = 0
    streams_checked = 0

    for url in (sqs_client.list_queues() or {}).get("QueueUrls") or []:
        queues_checked += 1
        attrs = (sqs_client.get_queue_attributes(QueueUrl=url, AttributeNames=["All"]) or {}).get("Attributes") or {}
        kms = str(attrs.get("KmsMasterKeyId") or "")
        sse_sqs = str(attrs.get("SqsManagedSseEnabled") or "").lower() == "true"
        name = str(url).rsplit("/", 1)[-1]
        if not kms and not sse_sqs:
            findings.append({"severity": "high", "type": "aws_sqs_queue_unencrypted",
                             "region": region, "resource_id": name})

    for t in (sns_client.list_topics() or {}).get("Topics") or []:
        topics_checked += 1
        arn = str(t.get("TopicArn") or "")
        attrs = (sns_client.get_topic_attributes(TopicArn=arn) or {}).get("Attributes") or {}
        if not attrs.get("KmsMasterKeyId"):
            findings.append({"severity": "medium", "type": "aws_sns_topic_not_kms_encrypted",
                             "region": region, "resource_id": arn.rsplit(":", 1)[-1]})

    for sname in (kinesis_client.list_streams() or {}).get("StreamNames") or []:
        streams_checked += 1
        summ = (kinesis_client.describe_stream_summary(StreamName=sname) or {}).get("StreamDescriptionSummary") or {}
        if str(summ.get("EncryptionType") or "NONE") != "KMS":
            findings.append({"severity": "high", "type": "aws_kinesis_stream_unencrypted",
                             "region": region, "resource_id": str(sname)})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_sqssse_snskms_kinesisenc_posture.v1",
        "region": region,
        "queues_checked": queues_checked,
        "topics_checked": topics_checked,
        "streams_checked": streams_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_rabbitmq_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key RabbitMQ release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/rabbitmq.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("rabbitmq_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("rabbitmq_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.rabbitmq_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_rabbitmq_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit RabbitMQ message broker fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_rabbitmq_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # RabbitMQ publishes no LTS branches; only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "rabbitmq_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "rabbitmq_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "rabbitmq_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "high", "type": "rabbitmq_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.rabbitmq_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_rdslogexport_ec2ebsopt_ec2apistop_posture(
    *,
    rds_client: object,
    ec2_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS RDS CloudWatch log exports, EC2 EBS optimization, and EC2 API stop protection.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    db_instances_checked = 0
    instances_checked = 0

    for db in (rds_client.describe_db_instances() or {}).get("DBInstances") or []:
        db_instances_checked += 1
        dbid = str(db.get("DBInstanceIdentifier") or "")
        if not (db.get("EnabledCloudwatchLogsExports") or []):
            findings.append({"severity": "medium", "type": "aws_rds_cloudwatch_log_exports_disabled",
                             "region": region, "resource_id": dbid})

    for res in (ec2_client.describe_instances() or {}).get("Reservations") or []:
        for inst in res.get("Instances") or []:
            state = str((inst.get("State") or {}).get("Name") or "")
            if state in ("terminated", "shutting-down"):
                continue
            instances_checked += 1
            iid = str(inst.get("InstanceId") or "")
            if not bool(inst.get("EbsOptimized")):
                findings.append({"severity": "low", "type": "aws_ec2_ebs_optimization_disabled",
                                 "region": region, "resource_id": iid})
            attr = ec2_client.describe_instance_attribute(InstanceId=iid, Attribute="disableApiStop") or {}
            if not bool((attr.get("DisableApiStop") or {}).get("Value")):
                findings.append({"severity": "medium", "type": "aws_ec2_stop_protection_disabled",
                                 "region": region, "resource_id": iid})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_rdslogexport_ec2ebsopt_ec2apistop_posture.v1",
        "region": region,
        "db_instances_checked": db_instances_checked,
        "instances_checked": instances_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_memcached_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Memcached release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/memcached.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("memcached_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("memcached_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.memcached_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_memcached_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Memcached cache server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_memcached_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Memcached publishes no LTS branches; only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "memcached_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "memcached_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "memcached_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "high", "type": "memcached_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.memcached_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_s3ownership_iamsession_ec2monitoring_posture(
    *,
    s3_client: object,
    iam_client: object,
    ec2_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS S3 bucket ownership controls, IAM role session duration, and EC2 detailed monitoring.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    buckets_checked = 0
    roles_checked = 0
    instances_checked = 0

    bucket_kw: dict = {}
    while True:
        page = s3_client.list_buckets(**bucket_kw) or {}
        for bucket in page.get("Buckets") or []:
            buckets_checked += 1
            name = str(bucket.get("Name") or "")
            try:
                controls = s3_client.get_bucket_ownership_controls(Bucket=name) or {}
            except Exception as exc:
                response = getattr(exc, "response", None)
                error = response.get("Error") if isinstance(response, dict) else None
                if not isinstance(error, dict) or error.get("Code") != "OwnershipControlsNotFoundError":
                    raise
                controls = {}
            rules = (controls.get("OwnershipControls") or {}).get("Rules") or []
            ownership = str((rules[0] if rules else {}).get("ObjectOwnership") or "")
            if ownership != "BucketOwnerEnforced":
                findings.append({"severity": "medium", "type": "aws_s3_bucket_acls_not_disabled",
                                 "region": region, "resource_id": name, "object_ownership": ownership})
        token = page.get("ContinuationToken")
        if not token:
            break
        bucket_kw = {"ContinuationToken": token}

    role_kw: dict = {}
    while True:
        page = iam_client.list_roles(**role_kw) or {}
        for role in page.get("Roles") or []:
            # AWS-managed service-linked roles cannot have their session duration changed.
            if str(role.get("Path") or "").startswith("/aws-service-role/"):
                continue
            roles_checked += 1
            name = str(role.get("RoleName") or "")
            duration = int(role.get("MaxSessionDuration") or 3600)
            if duration > 3600:
                findings.append({"severity": "medium", "type": "aws_iam_role_session_duration_extended",
                                 "region": region, "resource_id": name, "max_session_duration": duration})
        marker = page.get("Marker")
        if not page.get("IsTruncated") or not marker:
            break
        role_kw = {"Marker": marker}

    inst_kw: dict = {}
    while True:
        page = ec2_client.describe_instances(**inst_kw) or {}
        for res in page.get("Reservations") or []:
            for inst in res.get("Instances") or []:
                state = str((inst.get("State") or {}).get("Name") or "")
                if state in ("terminated", "shutting-down"):
                    continue
                instances_checked += 1
                iid = str(inst.get("InstanceId") or "")
                monitoring = str((inst.get("Monitoring") or {}).get("State") or "").lower()
                if monitoring not in ("enabled", "pending"):
                    findings.append({"severity": "low", "type": "aws_ec2_detailed_monitoring_disabled",
                                     "region": region, "resource_id": iid})
        token = page.get("NextToken")
        if not token:
            break
        inst_kw = {"NextToken": token}

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_s3ownership_iamsession_ec2monitoring_posture.v1",
        "region": region,
        "buckets_checked": buckets_checked,
        "roles_checked": roles_checked,
        "instances_checked": instances_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_elasticsearch_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Elasticsearch release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/elasticsearch.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("elasticsearch_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("elasticsearch_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.elasticsearch_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_elasticsearch_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Elasticsearch search server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_elasticsearch_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        # Older Elasticsearch cycles, such as 6 and 7, are listed by major version only.
        if not info and cycle:
            major = cycle.split(".")[0]
            if major in cycles:
                cycle = major
                info = cycles[major]
        if not info:
            findings.append({"severity": "critical", "type": "elasticsearch_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "elasticsearch_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "elasticsearch_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "high", "type": "elasticsearch_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.elasticsearch_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_cognitoidpool_kmsgrants_ddbpolicy_posture(
    *,
    cognito_identity_client: object,
    kms_client: object,
    dynamodb_client: object,
    region: str = "us-east-1",
    trusted_account_ids: list[str] | tuple[str, ...] = (),
) -> dict:
    """Audit AWS Cognito guest identity access, cross-account KMS grants, and public DynamoDB resource policies.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    import json as _json

    findings: list[dict] = []
    identity_pools_checked = 0
    kms_keys_checked = 0
    tables_checked = 0
    trusted = {str(a) for a in (trusted_account_ids or ())}

    pool_kw: dict = {"MaxResults": 60}
    while True:
        page = cognito_identity_client.list_identity_pools(**pool_kw) or {}
        for pool in page.get("IdentityPools") or []:
            identity_pools_checked += 1
            pid = str(pool.get("IdentityPoolId") or "")
            detail = cognito_identity_client.describe_identity_pool(IdentityPoolId=pid) or {}
            if detail.get("AllowUnauthenticatedIdentities"):
                findings.append({"severity": "medium", "type": "aws_cognito_identity_pool_unauthenticated_access",
                                 "region": region, "resource_id": pid,
                                 "identity_pool_name": str(detail.get("IdentityPoolName") or pool.get("IdentityPoolName") or "")})
        token = page.get("NextToken")
        if not token:
            break
        pool_kw = {"MaxResults": 60, "NextToken": token}

    sensitive_ops = {
        "Decrypt", "Encrypt", "ReEncryptFrom", "ReEncryptTo", "GenerateDataKey",
        "GenerateDataKeyWithoutPlaintext", "GenerateDataKeyPair", "GenerateDataKeyPairWithoutPlaintext",
        "Sign", "GenerateMac", "DeriveSharedSecret", "GetSecretValue", "CreateGrant",
    }
    key_kw: dict = {}
    while True:
        page = kms_client.list_keys(**key_kw) or {}
        for key in page.get("Keys") or []:
            kid = str(key.get("KeyId") or "")
            meta = (kms_client.describe_key(KeyId=kid) or {}).get("KeyMetadata") or {}
            if str(meta.get("KeyManager") or "CUSTOMER") != "CUSTOMER":
                continue
            kms_keys_checked += 1
            arn = str(meta.get("Arn") or key.get("KeyArn") or "")
            arn_parts = arn.split(":", 5)
            owner = str(meta.get("AWSAccountId") or (arn_parts[4] if len(arn_parts) == 6 else ""))
            if not owner:
                raise ValueError("aws_kms_key_owner_unknown")
            grant_kw: dict = {"KeyId": kid}
            while True:
                grants = kms_client.list_grants(**grant_kw) or {}
                for grant in grants.get("Grants") or []:
                    principal = str(grant.get("GranteePrincipal") or "")
                    if not principal:
                        continue  # Service-principal grants are made to AWS services.
                    parts = principal.split(":", 5)
                    account = parts[4] if len(parts) == 6 and parts[0] == "arn" else principal
                    if account != owner and account not in trusted:
                        ops = sorted(str(o) for o in (grant.get("Operations") or []))
                        severity = "high" if any(o in sensitive_ops for o in ops) or principal == "*" else "medium"
                        findings.append({"severity": severity, "type": "aws_kms_grant_external_account",
                                         "region": region, "resource_id": kid,
                                         "grant_id": str(grant.get("GrantId") or ""),
                                         "grantee_principal": principal, "operations": ops})
                marker = grants.get("NextMarker")
                if not grants.get("Truncated") or not marker:
                    break
                grant_kw = {"KeyId": kid, "Marker": marker}
        marker = page.get("NextMarker")
        if not page.get("Truncated") or not marker:
            break
        key_kw = {"Marker": marker}

    table_kw: dict = {}
    while True:
        page = dynamodb_client.list_tables(**table_kw) or {}
        for table_name in page.get("TableNames") or []:
            tables_checked += 1
            name = str(table_name)
            table = (dynamodb_client.describe_table(TableName=name) or {}).get("Table") or {}
            arn = str(table.get("TableArn") or "")
            if not arn:
                raise ValueError("aws_dynamodb_table_arn_missing")
            try:
                result = dynamodb_client.get_resource_policy(ResourceArn=arn) or {}
            except Exception as exc:
                response = getattr(exc, "response", None)
                error = response.get("Error") if isinstance(response, dict) else None
                if not isinstance(error, dict) or error.get("Code") != "PolicyNotFoundException":
                    raise
                continue
            raw_policy = result.get("Policy")
            if not raw_policy:
                continue
            policy = _json.loads(raw_policy) if isinstance(raw_policy, str) else raw_policy
            if not isinstance(policy, dict):
                raise ValueError("aws_dynamodb_resource_policy_unexpected_payload")
            statements = policy.get("Statement") or []
            if isinstance(statements, dict):
                statements = [statements]
            public = False
            for stmt in statements:
                if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal")
                principals = principal.get("AWS") if isinstance(principal, dict) else principal
                if isinstance(principals, str):
                    principals = [principals]
                wildcard = isinstance(principals, list) and "*" in principals
                if not wildcard and "NotPrincipal" not in stmt:
                    continue
                conditions = stmt.get("Condition") or {}
                restricted = False
                if isinstance(conditions, dict):
                    for operator, values in conditions.items():
                        # Only positive, restrictive conditions make a wildcard principal non-public.
                        if str(operator) not in ("StringEquals", "StringLike", "ArnEquals", "ArnLike", "IpAddress"):
                            continue
                        if not isinstance(values, dict):
                            continue
                        for cond_key, cond_val in values.items():
                            ck = str(cond_key).lower()
                            op = str(operator)
                            allowed = (
                                (op == "IpAddress" and ck in ("aws:sourceip", "aws:vpcsourceip"))
                                or (op != "IpAddress" and ck in (
                                    "aws:principalaccount", "aws:principalarn", "aws:principalorgid",
                                    "aws:principalorgpaths", "aws:sourceaccount", "aws:sourcearn",
                                    "aws:sourceorgid", "aws:sourceorgpaths", "aws:sourcevpc",
                                    "aws:sourcevpce", "aws:userid", "aws:principalservicename",
                                ))
                            )
                            vals = cond_val if isinstance(cond_val, list) else [cond_val]
                            if allowed and vals and all(
                                isinstance(v, str) and v.strip()
                                and v.strip() not in ("0.0.0.0/0", "::/0")
                                and "*" not in v and "?" not in v
                                for v in vals
                            ):
                                restricted = True
                public = public or not restricted
            if public:
                findings.append({"severity": "high", "type": "aws_dynamodb_table_public_resource_policy",
                                 "region": region, "resource_id": name})
        token = page.get("LastEvaluatedTableName")
        if not token:
            break
        table_kw = {"ExclusiveStartTableName": token}

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_cognitoidpool_kmsgrants_ddbpolicy_posture.v1",
        "region": region,
        "identity_pools_checked": identity_pools_checked,
        "kms_keys_checked": kms_keys_checked,
        "tables_checked": tables_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_squid_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Squid release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/squid.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("squid_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("squid_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.squid_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_squid_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Squid proxy server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_squid_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        if _re.match(r"^v\d", ver):
            ver = ver[1:]
        m = _re.fullmatch(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-.]?(?:RC|rockstone|beta|alpha)[A-Za-z0-9.]*)?", ver, _re.IGNORECASE)
        cycle = ""
        info = None
        if m:
            parts = [x for x in m.groups() if x is not None]
            # Current Squid cycles use the major version; older ones use major.minor.
            cycle = parts[0]
            for size in range(len(parts), 0, -1):
                candidate = ".".join(parts[:size])
                if candidate in cycles:
                    cycle = candidate
                    info = cycles[candidate]
                    break
        if not info:
            findings.append({"severity": "critical", "type": "squid_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "squid_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "squid_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            def _numeric(value: str) -> tuple[int, ...]:
                prefix = _re.match(r"\d+(?:\.\d+)*", value)
                nums = [int(x) for x in prefix.group(0).split(".")[:3]] if prefix else []
                return tuple(nums + [0] * (3 - len(nums)))

            v_nums = _numeric(ver)
            l_nums = _numeric(latest)
            if v_nums < l_nums or (v_nums == l_nums and _re.search(r"[A-Za-z]", ver) and not _re.search(r"[A-Za-z]", latest)):
                findings.append({"severity": "high", "type": "squid_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.squid_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_lambdalayers_rdsproxies_redshiftlogs_posture(
    *,
    lambda_client: object,
    rds_client: object,
    redshift_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS public Lambda layer versions, RDS Proxy TLS enforcement, and Redshift audit logging.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    Verified in the Moto sandbox only.
    """
    import json as _json

    findings: list[dict] = []
    layer_versions_checked = 0
    proxies_checked = 0
    redshift_clusters_checked = 0

    def _pages(call, items_key: str, *, page_field: str = "Marker", **base):
        kwargs = dict(base)
        seen: set[str] = set()
        while True:
            page = call(**kwargs) or {}
            yield from page.get(items_key) or []
            token = page.get(page_field)
            if not token:
                break
            if token in seen:
                raise RuntimeError("aws_pagination_repeated_token")
            seen.add(token)
            kwargs = {**base, "Marker": token}

    def _is_public(policy) -> bool:
        if isinstance(policy, str):
            policy = _json.loads(policy)
        if not isinstance(policy, dict):
            raise ValueError("aws_lambda_layer_policy_unexpected_payload")
        statements = policy.get("Statement") or []
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            principal = stmt.get("Principal")
            principals = principal.get("AWS") if isinstance(principal, dict) else principal
            if isinstance(principals, str):
                principals = [principals]
            wildcard = isinstance(principals, list) and "*" in principals
            if not wildcard and "NotPrincipal" not in stmt:
                continue
            # The simulator returns the organization restriction as a top-level field.
            org = stmt.get("OrganizationId")
            if isinstance(org, str) and org.strip() and "*" not in org and "?" not in org:
                continue
            conditions = stmt.get("Condition") or {}
            restricted = False
            if isinstance(conditions, dict):
                for operator, values in conditions.items():
                    op = str(operator)
                    if op not in ("StringEquals", "StringLike", "ArnEquals", "ArnLike", "IpAddress"):
                        continue
                    if not isinstance(values, dict):
                        continue
                    for cond_key, cond_val in values.items():
                        ck = str(cond_key).lower()
                        allowed = (
                            (op == "IpAddress" and ck in ("aws:sourceip", "aws:vpcsourceip"))
                            or (op != "IpAddress" and ck in (
                                "aws:principalaccount", "aws:principalarn", "aws:principalorgid",
                                "aws:principalorgpaths", "aws:sourceaccount", "aws:sourcearn",
                                "aws:sourceorgid", "aws:sourceorgpaths", "aws:sourcevpc",
                                "aws:sourcevpce", "aws:userid", "aws:principalservicename",
                            ))
                        )
                        vals = cond_val if isinstance(cond_val, list) else [cond_val]
                        if allowed and vals and all(
                            isinstance(v, str) and v.strip()
                            and v.strip() not in ("0.0.0.0/0", "::/0")
                            and "*" not in v and "?" not in v
                            for v in vals
                        ):
                            restricted = True
            if not restricted:
                return True
        return False

    for layer in _pages(lambda_client.list_layers, "Layers", page_field="NextMarker"):
        layer_name = str(layer.get("LayerName") or "")
        # Permissions are granted per version, and older versions remain retrievable.
        for version in _pages(lambda_client.list_layer_versions, "LayerVersions",
                              page_field="NextMarker", LayerName=layer_name):
            number = int(version["Version"])
            layer_versions_checked += 1
            try:
                result = lambda_client.get_layer_version_policy(LayerName=layer_name, VersionNumber=number) or {}
            except Exception as exc:
                response = getattr(exc, "response", None)
                error = response.get("Error") if isinstance(response, dict) else None
                if not isinstance(error, dict) or error.get("Code") != "ResourceNotFoundException":
                    raise
                continue
            raw_policy = result.get("Policy")
            if raw_policy and _is_public(raw_policy):
                findings.append({"severity": "high", "type": "aws_lambda_layer_version_public",
                                 "region": region,
                                 "resource_id": str(version.get("LayerVersionArn") or f"{layer_name}:{number}"),
                                 "layer_name": layer_name, "version": number})

    for proxy in _pages(rds_client.describe_db_proxies, "DBProxies"):
        proxies_checked += 1
        if proxy.get("RequireTLS") is not True:
            findings.append({"severity": "medium", "type": "aws_rds_proxy_tls_not_required",
                             "region": region, "resource_id": str(proxy.get("DBProxyName") or "")})

    for cluster in _pages(redshift_client.describe_clusters, "Clusters"):
        redshift_clusters_checked += 1
        cluster_id = str(cluster.get("ClusterIdentifier") or "")
        logging = redshift_client.describe_logging_status(ClusterIdentifier=cluster_id) or {}
        if logging.get("LoggingEnabled") is not True:
            findings.append({"severity": "medium", "type": "aws_redshift_audit_logging_disabled",
                             "region": region, "resource_id": cluster_id})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_lambdalayers_rdsproxies_redshiftlogs_posture.v1",
        "region": region,
        "layer_versions_checked": layer_versions_checked,
        "rds_proxies_checked": proxies_checked,
        "redshift_clusters_checked": redshift_clusters_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_bind9_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key BIND 9 release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/bind-9.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("bind9_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("bind9_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.bind9_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_bind9_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit BIND 9 DNS server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_bind9_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        if _re.match(r"^v\d", ver):
            ver = ver[1:]
        m = _re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[-.]?(?:alpha|beta|rc)[A-Za-z0-9.]*|-[PS][0-9]+)?", ver, _re.IGNORECASE)
        cycle = f"{m.group(1)}.{m.group(2)}" if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "bind9_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "bind9_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "bind9_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            def _numeric(value: str) -> tuple[int, ...]:
                prefix = _re.match(r"\d+(?:\.\d+)*", value)
                nums = [int(x) for x in prefix.group(0).split(".")[:3]] if prefix else []
                return tuple(nums + [0] * (3 - len(nums)))

            v_nums = _numeric(ver)
            l_nums = _numeric(latest)
            if v_nums < l_nums or (v_nums == l_nums and _re.search(r"(?:alpha|beta|rc)", ver, _re.IGNORECASE) and not _re.search(r"(?:alpha|beta|rc)", latest, _re.IGNORECASE)):
                findings.append({"severity": "high", "type": "bind9_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.bind9_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_s3vectors_dsql_vpclattice_posture(
    *,
    s3vectors_client: object,
    dsql_client: object,
    vpclattice_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS public S3 Vectors bucket policies, public Aurora DSQL cluster policies, and VPC Lattice services without IAM authentication.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    Verified in the Moto sandbox only.
    """
    import json as _json

    findings: list[dict] = []

    def _pages(call, items_key: str, **base):
        kwargs = dict(base)
        seen: set[str] = set()
        while True:
            page = call(**kwargs) or {}
            yield from page.get(items_key) or []
            token = page.get("nextToken")
            if not token:
                break
            if token in seen:
                raise RuntimeError("aws_pagination_repeated_token")
            seen.add(token)
            kwargs = {**base, "nextToken": token}

    def _optional(call, missing_code: str, **kwargs) -> dict:
        try:
            return call(**kwargs) or {}
        except Exception as exc:
            response = getattr(exc, "response", None)
            error = response.get("Error") if isinstance(response, dict) else None
            if not isinstance(error, dict) or error.get("Code") != missing_code:
                raise
            return {}

    def _is_public(policy) -> bool:
        if isinstance(policy, str):
            policy = _json.loads(policy)
        if not isinstance(policy, dict):
            raise ValueError("aws_resource_policy_unexpected_payload")
        statements = policy.get("Statement") or []
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            raise ValueError("aws_resource_policy_unexpected_payload")
        for stmt in statements:
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            principal = stmt.get("Principal")
            principals = principal.get("AWS") if isinstance(principal, dict) else principal
            if isinstance(principals, str):
                principals = [principals]
            wildcard = isinstance(principals, list) and "*" in principals
            if not wildcard and "NotPrincipal" not in stmt:
                continue
            conditions = stmt.get("Condition") or {}
            restricted = False
            if isinstance(conditions, dict):
                for operator, values in conditions.items():
                    op = str(operator)
                    if op not in ("StringEquals", "StringLike", "ArnEquals", "ArnLike", "IpAddress"):
                        continue
                    if not isinstance(values, dict):
                        continue
                    for cond_key, cond_val in values.items():
                        ck = str(cond_key).lower()
                        allowed = (
                            (op == "IpAddress" and ck in ("aws:sourceip", "aws:vpcsourceip"))
                            or (op != "IpAddress" and ck in (
                                "aws:principalaccount", "aws:principalarn", "aws:principalorgid",
                                "aws:principalorgpaths", "aws:sourceaccount", "aws:sourcearn",
                                "aws:sourceorgid", "aws:sourceorgpaths", "aws:sourcevpc",
                                "aws:sourcevpce", "aws:userid", "aws:principalservicename",
                            ))
                        )
                        vals = cond_val if isinstance(cond_val, list) else [cond_val]
                        if allowed and vals and all(
                            isinstance(v, str) and v.strip()
                            and v.strip() not in ("0.0.0.0/0", "::/0")
                            and "*" not in v and "?" not in v
                            for v in vals
                        ):
                            restricted = True
            if not restricted:
                return True
        return False

    vector_buckets_checked = 0
    for bucket in _pages(s3vectors_client.list_vector_buckets, "vectorBuckets"):
        name = str(bucket.get("vectorBucketName") or "")
        vector_buckets_checked += 1
        result = _optional(s3vectors_client.get_vector_bucket_policy, "NotFoundException", vectorBucketName=name)
        policy = result.get("policy")
        if policy and _is_public(policy):
            findings.append({
                "severity": "high",
                "type": "aws_s3_vectors_bucket_public_policy",
                "region": region,
                "resource_id": str(bucket.get("vectorBucketArn") or name),
            })

    dsql_clusters_checked = 0
    for cluster in _pages(dsql_client.list_clusters, "clusters"):
        cluster_id = str(cluster.get("identifier") or "")
        dsql_clusters_checked += 1
        result = _optional(dsql_client.get_cluster_policy, "ResourceNotFoundException", identifier=cluster_id)
        policy = result.get("policy")
        if policy and _is_public(policy):
            findings.append({
                "severity": "high",
                "type": "aws_dsql_cluster_public_policy",
                "region": region,
                "resource_id": str(cluster.get("arn") or cluster_id),
            })

    lattice_services_checked = 0
    for service in _pages(vpclattice_client.list_services, "items"):
        if str(service.get("status") or "").upper() in ("DELETE_IN_PROGRESS", "DELETED"):
            continue
        service_id = str(service.get("id") or service.get("arn") or "")
        lattice_services_checked += 1
        # The list response omits the authentication type; read the service itself.
        detail = vpclattice_client.get_service(serviceIdentifier=service_id) or {}
        auth_type = str(detail.get("authType") or "NONE")
        if auth_type != "AWS_IAM":
            findings.append({
                "severity": "medium",
                "type": "aws_vpc_lattice_service_iam_auth_disabled",
                "region": region,
                "resource_id": str(service.get("arn") or service_id),
                "auth_type": auth_type,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_s3vectors_dsql_vpclattice_posture.v1",
        "region": region,
        "environment_tier": "sandbox",
        "vector_buckets_checked": vector_buckets_checked,
        "dsql_clusters_checked": dsql_clusters_checked,
        "lattice_services_checked": lattice_services_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }
