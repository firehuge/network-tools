"""Software license compliance (SAM): effective license position per product.
Inventory = credentialed-scan software (vulnscan vs_pkgs: Windows programs + Linux packages), CSV imports (SCCM / Intune / Jamf / any
"host,software,version[,user][,cores]" export) and manual rows. Products are matched by regex on the installed name (+ optional version
regex). Metrics: per device, per named user, per core (with per-processor / per-server minimums, e.g. 8 / 16 for Microsoft core licensing)
and per subscription seat. Entitlements carry quantity, dates, PO, unit cost and an optional link to a Finance contract; only active ones
count. Position = entitled - consumed -> Compliant / Under-licensed (exposure = shortfall x unit cost) / Over-licensed (shelfware $).
Prohibited products flag every install. A daily check raises one alert per new shortfall / prohibited install / entitlement expiring in 60 days."""
import re, io, csv, json, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File, HTTPException
from fastapi.responses import Response, JSONResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
from .. import alerts
from .. import security as sec
router = APIRouter()
EDIT = ("Finance", "Server"); VIEW = EDIT + ("Auditor", "ISSO", "PM")
METRICS = ("device", "user", "core", "seat")
SCHEMA = """
CREATE TABLE IF NOT EXISTS sam_products(id INTEGER PRIMARY KEY, name TEXT, publisher TEXT, match_re TEXT, version_re TEXT, metric TEXT DEFAULT 'device',
  core_min_proc INTEGER DEFAULT 0, core_min_server INTEGER DEFAULT 0, prohibited INTEGER DEFAULT 0, notes TEXT);
CREATE TABLE IF NOT EXISTS sam_entitlements(id INTEGER PRIMARY KEY, product_id INTEGER, qty INTEGER, unit_cost REAL, po TEXT, vendor TEXT, start TEXT, end_date TEXT,
  contract_id INTEGER, notes TEXT);
CREATE TABLE IF NOT EXISTS sam_inventory(id INTEGER PRIMARY KEY, source TEXT, host TEXT, asset_id INTEGER, software TEXT, version TEXT, username TEXT, seen TEXT);
CREATE INDEX IF NOT EXISTS sam_inv_i ON sam_inventory(source, host);
CREATE TABLE IF NOT EXISTS sam_hosts(host TEXT PRIMARY KEY, procs INTEGER DEFAULT 1, cores INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sam_users(product_id INTEGER, username TEXT, PRIMARY KEY(product_id, username));
CREATE TABLE IF NOT EXISTS sam_alerted(k TEXT PRIMARY KEY, ts TEXT);
"""
# Tenant-owned named-user assignments and host core counts (sam_users / sam_hosts stay legacy global).
ORG_SCHEMA = """
CREATE TABLE IF NOT EXISTS sam_assign(product_id INTEGER, org_id INTEGER, username TEXT, PRIMARY KEY(product_id, org_id, username));
CREATE TABLE IF NOT EXISTS sam_org_hosts(org_id INTEGER, host TEXT, procs INTEGER DEFAULT 1, cores INTEGER DEFAULT 0, PRIMARY KEY(org_id, host));
"""
def migrate():
    """Additive + idempotent: nullable org_id on inventory/products/entitlements and two new
    org-keyed tables. No backfill: existing NULL rows stay legacy/global (platform-only)."""
    from .. import db as _db
    with _db.conn() as c:
        for t in ("sam_inventory", "sam_products", "sam_entitlements"):
            cols = {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
            if cols and "org_id" not in cols:
                c.execute(f"ALTER TABLE {t} ADD COLUMN org_id INTEGER")
        c.executescript(ORG_SCHEMA)
def today(): return dt.date.today().isoformat()

def sync_scan(org_id=None):
    """Rebuild 'scan' inventory from credentialed scanner package lists.

    Scoped / idempotent + caller-authorized:
      - org_id=<int> under platform / background (no tenant scope): rebuild that org subtree.
      - org_id=<int> under a tenant scope: **must** be in the caller's allowed set; otherwise
        denied (SQL filter alone is not enough — malicious explicit org_id cannot cross tenants).
        Resulting oids are subtree(org_id) ∩ allowed.
      - org_id=None under tenant scope: rebuild caller's allowed orgs the caller can write.
      - org_id=None under platform / background: full rebuild (legacy job behavior).
      - readonly tenant role (no tenant_admin/isso/operator on target): denied — rebuild is a write.
        Trusted `as_org_scope` jobs (job_org_id set) may write.

    Uses q_raw + explicit org filters so SCOPE_HOOK cannot widen a tenant delete into a
    global wipe. Returns {mode, deleted, inserted, org_ids[, error]}.
    Does NOT unlock /licenses — routes stay temporary_denied until full route audit.
    """
    from .. import db as _db
    from . import tenancy as ten
    _WRITE = frozenset({"tenant_admin", "isso", "operator"})

    def _can_write(sc, oid):
        if sc.get("job_org_id") is not None:
            return True
        roles_map = sc.get("roles") or {}
        if not roles_map:
            return False
        parents = {o["id"]: o["parent_id"] for o in ten.q_raw("SELECT id, parent_id FROM orgs")}
        cur, seen = oid, set()
        while cur is not None and cur not in seen:
            seen.add(cur)
            if cur in roles_map:
                return roles_map[cur] in _WRITE
            cur = parents.get(cur)
        return False

    def _denied(err, mode="denied"):
        return {"mode": mode, "deleted": 0, "inserted": 0, "org_ids": [], "error": err}

    sc = ten.current()
    if org_id is not None:
        oid = int(org_id)
        if isinstance(sc, dict):
            if sc.get("deny"):
                return _denied("deny_scope")
            allowed = set(sc.get("allowed") or ())
            if oid not in allowed:
                return _denied("org_out_of_scope")
            if not _can_write(sc, oid):
                return _denied("readonly")
            oids = set(ten.subtree([oid])) & allowed
            if not oids:
                return _denied("org_out_of_scope")
            mode = "org"
        else:
            # platform / unscoped background
            oids = set(ten.subtree([oid]))
            mode = "org"
    elif isinstance(sc, dict) and not sc.get("deny"):
        allowed = set(sc.get("allowed") or ())
        if not allowed:
            return {"mode": "empty", "deleted": 0, "inserted": 0, "org_ids": []}
        if sc.get("job_org_id") is not None:
            oids = allowed
        else:
            oids = {o for o in allowed if _can_write(sc, o)}
            if not oids:
                return _denied("readonly")
        mode = "tenant_scope"
    else:
        oids = None
        mode = "platform"

    try:
        if oids is None:
            rows = ten.q_raw(
                "SELECT t.host, t.asset_id, p.name, p.version, t.last_scan, a.org_id "
                "FROM vs_pkgs p JOIN vs_targets t ON t.id=p.target_id LEFT JOIN assets a ON a.id=t.asset_id")
        else:
            oid_set = set(oids)
            rows = [
                r for r in ten.q_raw(
                    "SELECT t.host, t.asset_id, p.name, p.version, t.last_scan, a.org_id "
                    "FROM vs_pkgs p JOIN vs_targets t ON t.id=p.target_id "
                    "JOIN assets a ON a.id=t.asset_id")
                if r.get("org_id") in oid_set
            ]
    except Exception:
        return {"mode": mode, "deleted": 0, "inserted": 0, "org_ids": sorted(oids or []), "error": "query_failed"}

    with _db.conn() as c:
        deleted = 0
        if oids is None:
            cur = c.execute("DELETE FROM sam_inventory WHERE source='scan'")
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
        else:
            for oid in oids:
                cur = c.execute(
                    "DELETE FROM sam_inventory WHERE source='scan' AND asset_id IN "
                    "(SELECT id FROM assets WHERE org_id=?)", (oid,))
                if cur.rowcount is not None and cur.rowcount >= 0:
                    deleted += cur.rowcount
        inserted = 0
        for r in rows:
            c.execute(
                "INSERT INTO sam_inventory(source,host,asset_id,software,version,seen,org_id) VALUES('scan',?,?,?,?,?,?)",
                (r["host"], r["asset_id"], r["name"], r["version"], r["last_scan"], r["org_id"]))
            inserted += 1
    return {"mode": mode, "deleted": deleted, "inserted": inserted, "org_ids": sorted(oids or [])}



# ---------------- ownership model ----------------
# sam_products      org_id NULL = shared catalog (platform-managed; name/publisher/regex/metric are
#                   intentionally non-sensitive; notes hidden from tenants). org_id set = tenant product.
# sam_entitlements  org_id set = customer entitlement (isolated). NULL = legacy global (platform only).
# sam_inventory     scan rows: owner = asset org (stamped on sync). import rows: owner = stamped org_id.
# sam_assign        customer named-user assignments (product, org, user). sam_users = legacy global.
# sam_org_hosts     customer host cores keyed (org, host). sam_hosts = legacy global (platform only).
# A "view" is None (global admin, all tenants + legacy), LEGACY (NULL-owned only, for jobs) or a set of
# org ids (tenant union / chosen filter). Devices and users are keyed by (owner org, name) so equal
# hostnames in two tenants never merge, and host core data never crosses tenants.
LEGACY = "legacy"
_WR = ("tenant_admin", "isso", "operator")

def _ten():
    from . import tenancy as ten
    return ten
def _R(sql, args=()): return _ten().q_raw(sql, args)
def _W(sql, args=()):
    from .. import db as _db
    with _db.conn() as c:
        cur = c.execute(sql, args); return cur.lastrowid
def _ph(s): return ",".join("?" * len(s))
_EO = "CASE WHEN i.source='scan' THEN COALESCE(i.org_id, a.org_id) ELSE i.org_id END"

def _data(view):
    """Raw rows for a view using q_raw + explicit filters (never SCOPE_HOOK)."""
    inv_all = _R(
        "SELECT i.*, CASE WHEN i.source='scan' THEN COALESCE(i.org_id, a.org_id) ELSE i.org_id END eo "
        "FROM sam_inventory i LEFT JOIN assets a ON a.id=i.asset_id")
    if view is None:
        return dict(prods=_R("SELECT * FROM sam_products ORDER BY name"), ents=_R("SELECT * FROM sam_entitlements"),
                    inv=inv_all, asg=[dict(r, org_id=None) for r in _R("SELECT product_id, username FROM sam_users")] + _R("SELECT * FROM sam_assign"),
                    hosts={(h["org_id"], h["host"]): h for h in _R("SELECT * FROM sam_org_hosts")},
                    ghosts={h["host"]: h for h in _R("SELECT * FROM sam_hosts")})
    if view == LEGACY:
        return dict(prods=_R("SELECT * FROM sam_products WHERE org_id IS NULL ORDER BY name"), ents=_R("SELECT * FROM sam_entitlements WHERE org_id IS NULL"),
                    inv=[r for r in inv_all if r.get("eo") is None], asg=[dict(r, org_id=None) for r in _R("SELECT product_id, username FROM sam_users")],
                    hosts={}, ghosts={h["host"]: h for h in _R("SELECT * FROM sam_hosts")})
    o = {int(x) for x in view}
    if not o: return dict(prods=[], ents=[], inv=[], asg=[], hosts={}, ghosts={})
    return dict(prods=[r for r in _R("SELECT * FROM sam_products ORDER BY name") if r.get("org_id") is None or r.get("org_id") in o],
                ents=[r for r in _R("SELECT * FROM sam_entitlements") if r.get("org_id") in o],
                inv=[r for r in inv_all if r.get("eo") in o],
                asg=[r for r in _R("SELECT * FROM sam_assign") if r.get("org_id") in o],
                hosts={(h["org_id"], h["host"]): h for h in _R("SELECT * FROM sam_org_hosts") if h.get("org_id") in o}, ghosts={})

def _matches(p, inv):
    try: rx = re.compile(p["match_re"], re.I); vx = re.compile(p["version_re"]) if p["version_re"] else None
    except re.error: return []
    return [i for i in inv if rx.search(i["software"] or "") and (not vx or vx.search(i["version"] or ""))]

def position(view=None, tenant=False):
    """Effective license position for a view. tenant=True strips platform-only fields from shared rows."""
    d = _data(view); out = []; td = today(); soon_d = (dt.date.today() + dt.timedelta(days=60)).isoformat()
    for p in d["prods"]:
        m = _matches(p, d["inv"]); keys = sorted({(i["eo"], i["host"]) for i in m}, key=lambda k: (k[0] or 0, k[1] or ""))
        devs = sorted({h for _, h in keys})
        asg = [a for a in d["asg"] if a["product_id"] == p["id"]]
        if p["metric"] == "device": used = len(keys)
        elif p["metric"] == "user": used = len({(a["org_id"], a["username"]) for a in asg} | {(i["eo"], i["username"]) for i in m if i["username"]})
        elif p["metric"] == "core":
            used = 0
            for o, hn in keys:
                h = d["hosts"].get((o, hn)) or (d["ghosts"].get(hn) if o is None else None) or {"procs": 1, "cores": 0}
                procs = max(1, h["procs"] or 1)
                used += max(h["cores"] or 0, procs * (p["core_min_proc"] or 0), p["core_min_server"] or 0)
        else: used = len({(a["org_id"], a["username"]) for a in asg})
        ents = [e for e in d["ents"] if e["product_id"] == p["id"]]
        act = [e for e in ents if (not e["start"] or e["start"] <= td) and (not e["end_date"] or e["end_date"] >= td)]
        owned = sum(e["qty"] or 0 for e in act); costs = [e["unit_cost"] for e in act if e["unit_cost"]]; unit = (sum(costs) / len(costs)) if costs else 0
        soon = [e for e in act if e["end_date"] and e["end_date"] <= soon_d]
        if p["prohibited"]: st = "Prohibited software installed" if devs else "OK (none installed)"
        else: st = "Under-licensed" if used > owned else "Over-licensed" if owned > used else "Compliant"
        row = {**p, "devices": devs, "consumed": used, "entitled": owned, "delta": owned - used, "status": st, "unit_cost": round(unit, 2),
               "exposure": round(max(0, used - owned) * unit, 2) if not p["prohibited"] else 0, "shelfware": round(max(0, owned - used) * unit, 2) if not p["prohibited"] else 0,
               "expiring": soon, "entitlements": ents, "shared": p["org_id"] is None}
        if tenant and p["org_id"] is None: row["notes"] = ""
        out.append(row)
    return out

def unmanaged(view=None, limit=200):
    """Installed software (Windows scan programs + imported rows) not covered by a visible product rule."""
    d = _data(view); win = {r["asset_id"] for r in _R("SELECT asset_id FROM vs_targets WHERE ecosystem='Windows' AND asset_id IS NOT NULL")}
    rx = []
    for p in d["prods"]:
        try: rx.append(re.compile(p["match_re"], re.I))
        except re.error: pass
    cnt = {}
    for i in d["inv"]:
        if i["source"] == "scan" and i["asset_id"] not in win: continue
        cnt.setdefault(i["software"], set()).add((i["eo"], i["host"]))
    rows = sorted(({"software": s, "n": len(h)} for s, h in cnt.items()), key=lambda r: (-r["n"], r["software"] or ""))
    return [r for r in rows if not any(x.search(r["software"] or "") for x in rx)][:limit]

def _sync_unowned():
    """Refresh scan rows only for assets with no owner org (legacy). Never touches tenant rows."""
    rows = _R("SELECT t.host, t.asset_id, p.name, p.version, t.last_scan FROM vs_pkgs p JOIN vs_targets t ON t.id=p.target_id "
              "LEFT JOIN assets a ON a.id=t.asset_id WHERE a.id IS NULL OR a.org_id IS NULL")
    from .. import db as _db
    with _db.conn() as c:
        c.execute("DELETE FROM sam_inventory WHERE source='scan' AND org_id IS NULL AND (asset_id IS NULL OR asset_id NOT IN (SELECT id FROM assets WHERE org_id IS NOT NULL))")
        for r in rows:
            c.execute("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen,org_id) VALUES('scan',?,?,?,?,?,NULL)",
                      (r["host"], r["asset_id"], r["name"], r["version"], r["last_scan"]))

def _alerts_for(view, prefix, label, fire):
    n = 0; oid = next(iter(view)) if isinstance(view, set) and len(view) == 1 else None
    for p in position(view):
        keys = []
        if p["status"] == "Under-licensed": keys.append((f"short:{p['id']}:{p['consumed']}:{p['entitled']}", "warning", f"License shortfall: {p['name']} uses {p['consumed']} {p['metric']}(s), owns {p['entitled']} (exposure ${p['exposure']:,.2f})"))
        if p["prohibited"] and p["devices"]: keys.append((f"prohib:{p['id']}:{','.join(p['devices'])}", "critical", f"Prohibited software {p['name']} installed on: {', '.join(p['devices'][:10])}"))
        try:
            from . import milestones as _ms; _by_engine = _ms.covers("license")
        except Exception: _by_engine = False
        for e in ([] if _by_engine else p["expiring"]): keys.append((f"exp:{e['id']}:{e['end_date']}", "info", f"License entitlement for {p['name']} (PO {e['po'] or '-'}, qty {e['qty']}) expires {e['end_date']}"))
        for k, sev, m in keys:
            k = prefix + k
            if not _R("SELECT 1 FROM sam_alerted WHERE k=?", (k,)):
                _W("INSERT INTO sam_alerted VALUES(?,?)", (k, now())); fire("LICENSE", sev, label + m, org_id=oid); n += 1
    return n

def check(orgs=None, legacy=True, fire=None):
    """Compliance check. Each org is evaluated in its own explicit tenant context (exact org, so a
    parent never re-alerts a child's rows); alert keys and messages carry the org. legacy=True also
    evaluates NULL-owned (pre-tenancy) records with the original key format (no re-alert on upgrade).
    orgs=None -> every org (trusted background job). Callers pass `fire` to suppress delivery in tests."""
    ten = _ten(); fire = fire or alerts.fire; n = 0
    names = {o["id"]: o["name"] for o in _R("SELECT id, name FROM orgs")}
    for oid in (sorted(names) if orgs is None else sorted(set(orgs))):
        if oid not in names: continue
        with ten.as_org_scope(oid):
            sync_scan(oid)
            n += _alerts_for({oid}, f"o{oid}:", f"[{names[oid]}] ", fire)
    if legacy:
        _sync_unowned(); n += _alerts_for(LEGACY, "", "", fire)
    if orgs is None and legacy: setset("sam_last_check", today())
    return n

def tick():
    if setting("sam_last_check", "") != today(): check()

# ---------------- route authorization ----------------
def _view(u, org=0):
    """None = global admin all-tenant view. Else org-id set (tenant union, or chosen filter)."""
    ten = _ten()
    if u.get("is_platform_admin"):
        return None if not org else set(ten.subtree([int(org)]))
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict) or sc.get("deny"): return set()
    allowed = set(sc.get("allowed") or ())
    if org:
        if int(org) not in allowed: raise HTTPException(403, "Out of tenant scope")
        return set(ten.subtree([int(org)])) & allowed
    return allowed

def _orgs_for(u, write=False):
    ten = _ten(); allo = _R("SELECT id, name FROM orgs ORDER BY name")
    if u.get("is_platform_admin"): return allo
    sc = ten.scope_for_user(u["username"]); allowed = set(sc.get("allowed") or ()) if isinstance(sc, dict) else set()
    return [o for o in allo if o["id"] in allowed and (not write or ten.can_write_tenant(u, o["id"]))]

def _target_org(u, org_id):
    """Write target: tenant must name a writable org; platform may omit (legacy/shared NULL)."""
    if u.get("is_platform_admin"):
        return int(org_id) if str(org_id or "").strip().isdigit() else None
    return _ten().require_create_org(u, org_id)

def _owned_write(u, org_id):
    """Authorize mutating an existing row owned by org_id (NULL = platform-only)."""
    if org_id is None:
        if not u.get("is_platform_admin"): raise HTTPException(404, "Not found")
        return None
    if not u.get("is_platform_admin"):
        sc = _ten().scope_for_user(u["username"])
        if not isinstance(sc, dict) or org_id not in (sc.get("allowed") or set()): raise HTTPException(404, "Not found")
    return _ten().require_org_access(u, org_id, write=True)

def _product_for(u, pid, org):
    """Product usable as a reference by a row owned by `org`: shared, or owned by exactly that org.
    Parent/child/sibling tenant products are denied (404 so existence does not leak)."""
    r = _R("SELECT * FROM sam_products WHERE id=?", (pid,))
    if not r: raise HTTPException(404, "Product not found")
    p = r[0]
    if p["org_id"] is None or p["org_id"] == org: return p
    if u.get("is_platform_admin") and org is None: raise HTTPException(400, "Legacy/global rows must reference a shared product")
    raise HTTPException(404, "Product not found")

def _can_edit(u):
    return u["is_admin"] or (bool(set(EDIT) & set(u["group_list"])) and bool(_orgs_for(u, write=True)))

@router.get("/licenses")
def page(request: Request, org: int = 0, u=Depends(user)):
    require(u, *VIEW); v = _view(u, org); pos = position(v, tenant=not u.get("is_platform_admin"))
    tot = {"exposure": round(sum(p["exposure"] for p in pos), 2), "shelfware": round(sum(p["shelfware"] for p in pos), 2),
           "under": sum(1 for p in pos if p["status"] == "Under-licensed"), "prohib": sum(1 for p in pos if p["prohibited"] and p["devices"])}
    from .. import listview
    LIC_COLS = [("name", "Product"), ("publisher", "Publisher"), ("metric", "Metric", "enum", METRICS),
                ("entitled", "Entitled", "int"), ("consumed", "Consumed", "int"), ("delta", "Delta", "int"),
                ("status", "Status"), ("exposure", "Exposure", "money"), ("shelfware", "Shelfware", "money")]
    L = listview.build_py(request, pos, LIC_COLS, "name", "asc", me=u["username"], keep_keys=("org",))
    return render(request, "licenses.html", u, msg=request.query_params.get("msg"), L=L, pos=L["rows"], tot=tot, um=unmanaged(v, 50), metrics=METRICS,
                  contracts=q("SELECT id, name, vendor FROM contracts ORDER BY name") if u.get("is_platform_admin") else [],
                  inv_n=len(_data(v)["inv"]), orgs=_orgs_for(u), worgs=_orgs_for(u, write=True), filter_org=org, can_edit=_can_edit(u))

@router.post("/licenses/products")
def add_product(u=Depends(user), name: str = Form(...), publisher: str = Form(""), match_re: str = Form(...), version_re: str = Form(""), metric: str = Form("device"),
                core_min_proc: str = Form("0"), core_min_server: str = Form("0"), prohibited: str = Form(""), notes: str = Form(""), pid: str = Form(""), org_id: str = Form("")):
    require(u, *EDIT)
    try: re.compile(match_re); version_re and re.compile(version_re)
    except re.error as e: return go("/licenses", f"Bad regex: {e}")
    if metric not in METRICS: metric = "device"
    vals = (name, publisher, match_re, version_re, metric, int(core_min_proc or 0), int(core_min_server or 0), 1 if prohibited else 0, notes)
    if pid:
        r = _R("SELECT org_id FROM sam_products WHERE id=?", (int(pid),))
        if not r: raise HTTPException(404, "Not found")
        _owned_write(u, r[0]["org_id"])
        _W("UPDATE sam_products SET name=?,publisher=?,match_re=?,version_re=?,metric=?,core_min_proc=?,core_min_server=?,prohibited=?,notes=? WHERE id=?", vals + (int(pid),))
        oid = r[0]["org_id"]
    else:
        oid = _target_org(u, org_id)
        _W("INSERT INTO sam_products(name,publisher,match_re,version_re,metric,core_min_proc,core_min_server,prohibited,notes,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)", vals + (oid,))
    audit(u, f"licenses: product saved {name} ({metric}{', PROHIBITED' if prohibited else ''}) org={oid if oid is not None else 'shared'}"); return go("/licenses", "Product saved")

@router.post("/licenses/products/{pid}/delete")
def del_product(pid: int, u=Depends(user)):
    require(u, *EDIT); r = _R("SELECT org_id FROM sam_products WHERE id=?", (pid,))
    if not r: raise HTTPException(404, "Not found")
    _owned_write(u, r[0]["org_id"])
    for s in ("DELETE FROM sam_products WHERE id=?", "DELETE FROM sam_entitlements WHERE product_id=?", "DELETE FROM sam_users WHERE product_id=?", "DELETE FROM sam_assign WHERE product_id=?"):
        _W(s, (pid,))
    audit(u, f"licenses: product {pid} deleted"); return go("/licenses", "Deleted")

@router.post("/licenses/entitlements")
def add_ent(u=Depends(user), product_id: int = Form(...), qty: int = Form(...), unit_cost: str = Form(""), po: str = Form(""), vendor: str = Form(""), start: str = Form(""),
            end_date: str = Form(""), contract_id: str = Form(""), notes: str = Form(""), org_id: str = Form("")):
    require(u, *EDIT); oid = _target_org(u, org_id); _product_for(u, product_id, oid)
    if contract_id and not u.get("is_platform_admin"): raise HTTPException(403, "Finance contracts are not tenant-scoped yet")
    for d in (start, end_date):
        if d and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d): return go("/licenses", "Dates must be YYYY-MM-DD")
    if qty < 0: return go("/licenses", "Quantity must be >= 0")
    _W("INSERT INTO sam_entitlements(product_id,qty,unit_cost,po,vendor,start,end_date,contract_id,notes,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
       (product_id, qty, float(unit_cost) if unit_cost else None, po, vendor, start or None, end_date or None, int(contract_id) if contract_id else None, notes, oid))
    audit(u, f"licenses: entitlement +{qty} for product {product_id} (PO {po}) org={oid}"); return go("/licenses", "Entitlement added")

@router.post("/licenses/entitlements/{eid}/delete")
def del_ent(eid: int, u=Depends(user)):
    require(u, *EDIT); r = _R("SELECT org_id FROM sam_entitlements WHERE id=?", (eid,))
    if not r: raise HTTPException(404, "Not found")
    _owned_write(u, r[0]["org_id"]); _W("DELETE FROM sam_entitlements WHERE id=?", (eid,))
    audit(u, f"licenses: entitlement {eid} deleted"); return go("/licenses", "Deleted")

@router.post("/licenses/users")
def set_users(u=Depends(user), product_id: int = Form(...), usernames: str = Form(""), org_id: str = Form("")):
    require(u, *EDIT); oid = _target_org(u, org_id); _product_for(u, product_id, oid)
    names = sorted({x.strip() for x in re.split(r"[\s,;]+", usernames) if x.strip()})
    from .. import db as _db
    with _db.conn() as c:
        if oid is None:
            c.execute("DELETE FROM sam_users WHERE product_id=?", (product_id,))
            for n in names: c.execute("INSERT OR IGNORE INTO sam_users VALUES(?,?)", (product_id, n))
        else:
            c.execute("DELETE FROM sam_assign WHERE product_id=? AND org_id=?", (product_id, oid))
            for n in names: c.execute("INSERT OR IGNORE INTO sam_assign VALUES(?,?,?)", (product_id, oid, n))
    audit(u, f"licenses: {len(names)} named users assigned to product {product_id} org={oid}"); return go("/licenses", f"{len(names)} users assigned")

def _write_scope(org_id):
    """Authorize an inventory write. Returns (oids|None, err). None oids = platform/global."""
    from . import tenancy as ten
    sc = ten.current()
    if not isinstance(sc, dict):
        return (None if org_id in (None, "") else set(ten.subtree([int(org_id)]))), None
    if sc.get("deny"): return set(), "deny_scope"
    if org_id in (None, ""): return set(), "org_id_required"
    oid = int(org_id); allowed = set(sc.get("allowed") or ())
    if oid not in allowed: return set(), "org_out_of_scope"
    if sc.get("job_org_id") is None:
        roles = sc.get("roles") or {}
        par = {o["id"]: o["parent_id"] for o in ten.q_raw("SELECT id, parent_id FROM orgs")}
        cur, seen, ok = oid, set(), False
        while cur is not None and cur not in seen:
            seen.add(cur)
            if cur in roles: ok = roles[cur] in ("tenant_admin", "isso", "operator"); break
            cur = par.get(cur)
        if not ok: return set(), "readonly"
    return set(ten.subtree([oid])) & allowed, None

def import_inventory(rows, org_id=None, replace=False):
    """Org-scoped CSV inventory import. rows: dicts with host/software/version/username.

    Tenant: org_id required + writable; replace deletes only import rows stamped to that
    org subtree; host→asset match only among in-scope assets; rows stamped org_id.
    Platform with no org_id: legacy global behavior. Never touches source='scan'.
    """
    from .. import db as _db
    from . import tenancy as ten
    oids, err = _write_scope(org_id)
    if err: return {"error": err, "inserted": 0, "deleted": 0}
    stamp = int(org_id) if org_id not in (None, "") else None
    deleted = inserted = 0
    with _db.conn() as c:
        if replace:
            if oids is None:
                cur = c.execute("DELETE FROM sam_inventory WHERE source='import'")
                deleted = max(cur.rowcount or 0, 0)
            else:
                for oid in oids:
                    cur = c.execute("DELETE FROM sam_inventory WHERE source='import' AND org_id=?", (oid,))
                    deleted += max(cur.rowcount or 0, 0)
    oid_set = set(oids) if oids is not None else None
    for r in rows:
        host, sw = (r.get("host") or "").strip(), (r.get("software") or "").strip()
        if not host or not sw: continue
        a = ten.q_raw("SELECT id, org_id FROM assets WHERE name=? OR ip=?", (host, host))
        if oid_set is not None:
            a = [row for row in a if row.get("org_id") in oid_set]
        aid = a[0]["id"] if a else None
        o = stamp if stamp is not None else (a[0]["org_id"] if a else None)
        with _db.conn() as c:
            c.execute("INSERT INTO sam_inventory(source,host,asset_id,software,version,username,seen,org_id) VALUES('import',?,?,?,?,?,?,?)",
                      (host, aid, sw, r.get("version") or "", r.get("username") or "", now(), o))
        inserted += 1
    return {"error": None, "inserted": inserted, "deleted": deleted}

@router.post("/licenses/import")
async def import_inv(u=Depends(user), kind: str = Form("inventory"), replace: str = Form(""), org_id: str = Form(""), file: UploadFile = File(...)):
    require(u, *EDIT); text = (await sec.read_upload_limited(file, allow_ext={".csv", ".txt"})).decode("utf-8-sig", "replace"); rd = csv.DictReader(io.StringIO(text)); n = 0
    hdr = {h.lower().strip(): h for h in (rd.fieldnames or [])}
    def col(r, *names):
        for nm in names:
            if nm in hdr and r.get(hdr[nm]) not in (None, ""): return r[hdr[nm]].strip()
        return ""
    if kind == "inventory":
        if not any(h in hdr for h in ("software", "displayname", "product", "name0", "displayname0", "application")): return go("/licenses", "CSV needs a software / DisplayName / Product column")
        rows = [{"host": col(r, "host", "hostname", "computer", "computername", "netbios_name0", "device name", "devicename"),
                 "software": col(r, "software", "displayname", "product", "displayname0", "application", "name0"),
                 "version": col(r, "version", "displayversion", "version0", "productversion"),
                 "username": col(r, "user", "username", "lastloggedonuser", "primary user"),
                 "cores": col(r, "cores", "numberofcores"), "procs": col(r, "procs", "processors", "numberofprocessors")} for r in rd]
        if not u.get("is_platform_admin"): _ten().require_create_org(u, org_id)
        res = import_inventory(rows, org_id or None, bool(replace))
        if res["error"]: raise HTTPException(403, res["error"])
        n = res["inserted"]
        # Restore pre-PR#3 behavior: optional cores/procs columns feed host core data, in the same owner scope.
        hoid = int(org_id) if str(org_id or "").strip().isdigit() else None
        from .. import db as _db
        with _db.conn() as c:
            for r in rows:
                if not (r["host"] and r["cores"].isdigit()): continue
                pr = int(r["procs"]) if r["procs"].isdigit() else 1
                if hoid is None: c.execute("INSERT INTO sam_hosts(host,procs,cores) VALUES(?,?,?) ON CONFLICT(host) DO UPDATE SET cores=excluded.cores, procs=excluded.procs", (r["host"], pr, int(r["cores"])))
                else: c.execute("INSERT INTO sam_org_hosts(org_id,host,procs,cores) VALUES(?,?,?,?) ON CONFLICT(org_id,host) DO UPDATE SET cores=excluded.cores, procs=excluded.procs", (hoid, r["host"], pr, int(r["cores"])))
    elif kind == "hosts":
        oid = _target_org(u, org_id)
        from .. import db as _db
        with _db.conn() as c:
            for r in rd:
                h = col(r, "host", "hostname", "netbios_name0", "computername"); cc = col(r, "cores", "numberofcores"); p = col(r, "procs", "processors", "numberofprocessors") or "1"
                if not (h and cc.isdigit()): continue
                if oid is None: c.execute("INSERT INTO sam_hosts(host,procs,cores) VALUES(?,?,?) ON CONFLICT(host) DO UPDATE SET cores=excluded.cores, procs=excluded.procs", (h, int(p) if p.isdigit() else 1, int(cc)))
                else: c.execute("INSERT INTO sam_org_hosts(org_id,host,procs,cores) VALUES(?,?,?,?) ON CONFLICT(org_id,host) DO UPDATE SET cores=excluded.cores, procs=excluded.procs", (oid, h, int(p) if p.isdigit() else 1, int(cc)))
                n += 1
    else: raise HTTPException(400)
    audit(u, f"licenses: imported {n} {kind} rows from {file.filename} org={org_id or 'global'}"); return go("/licenses", f"Imported {n} {kind} rows")

@router.post("/licenses/check")
def run_check(u=Depends(user)):
    require(u, *EDIT)
    if u.get("is_platform_admin"): n = check()
    else:
        w = [o["id"] for o in _orgs_for(u, write=True)]
        if not w: raise HTTPException(403, "Read-only tenant role")
        n = check(orgs=w, legacy=False)
    return go("/licenses", f"Compliance check done; {n} new alerts")

def _pos_for(u, org):
    return position(_view(u, org), tenant=not u.get("is_platform_admin"))

@router.get("/licenses/elp.csv")
def elp(org: int = 0, u=Depends(user)):
    require(u, *VIEW); out = io.StringIO(); w = csv.writer(out)
    w.writerow(["product", "publisher", "metric", "entitled", "consumed", "delta", "status", "unit_cost", "exposure", "shelfware", "devices"])
    for p in _pos_for(u, org): w.writerow([p["name"], p["publisher"], p["metric"], p["entitled"], p["consumed"], p["delta"], p["status"], p["unit_cost"], p["exposure"], p["shelfware"], " ".join(p["devices"])])
    return Response(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=effective-license-position.csv"})

@router.get("/api/licenses/position")
def api_pos(org: int = 0, u=Depends(user)):
    require(u, *VIEW); return JSONResponse([{k: v for k, v in p.items() if k not in ("entitlements", "expiring")} for p in _pos_for(u, org)])
JINJA = {}


# ── Pillar 112: Software Asset Management & License Compliance Hygiene ────────

def audit_sam_license_compliance(*, top_n: int = 25) -> dict:
    """Audit sam_products and sam_entitlements for expired license entitlements, zero-quantity entitlements, and prohibited software products."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    today = now_iso[:10]
    try:
        prods = [dict(r) for r in q("SELECT id, name, publisher, prohibited FROM sam_products LIMIT 500")]
    except Exception:
        prods = []
    try:
        ents = [dict(r) for r in q("SELECT id, product_id, qty, vendor, end_date FROM sam_entitlements LIMIT 500")]
    except Exception:
        ents = []
    prohibited = [pr for pr in prods if int(pr.get("prohibited") or 0) == 1]
    expired_ents = [e for e in ents if (e.get("end_date") or "").strip() and (e.get("end_date") or "")[:10] < today]
    zero_qty = [e for e in ents if int(e.get("qty") or 0) <= 0]
    findings = []
    for e in expired_ents[:top_n]:
        findings.append({
            "severity": "high",
            "category": "expired_software_entitlement",
            "entitlement_id": e.get("id"),
            "detail": f"SAM entitlement #{e.get('id')} (product #{e.get('product_id')}, vendor '{e.get('vendor')}') expired on {e.get('end_date')}.",
        })
    for e in zero_qty[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "zero_quantity_entitlement",
            "entitlement_id": e.get("id"),
            "detail": f"SAM entitlement #{e.get('id')} has zero or negative licensed quantity ({e.get('qty')}).",
        })
    for pr in prohibited[:top_n]:
        findings.append({
            "severity": "high",
            "category": "prohibited_software_cataloged",
            "product_id": pr.get("id"),
            "detail": f"Prohibited software product '{pr.get('name')}' ({pr.get('publisher')}) is flagged in SAM catalog.",
        })
    score = 100
    score -= min(40, len(expired_ents) * 15)
    score -= min(35, len(prohibited) * 15)
    score -= min(25, len(zero_qty) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.sam_license_compliance.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_products": len(prods),
            "prohibited_products": len(prohibited),
            "total_entitlements": len(ents),
            "expired_entitlements": len(expired_ents),
            "zero_qty_entitlements": len(zero_qty),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/sam-license-compliance-audit")
def api_sam_license_compliance_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_sam_license_compliance(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Software Asset Management & License Compliance Hygiene ({data['grade']} / {data['score']})",
            f"- Products: {sm['total_products']} (prohibited {sm['prohibited_products']}) | Entitlements: {sm['total_entitlements']} (expired {sm['expired_entitlements']}, zero-qty {sm['zero_qty_entitlements']})",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
