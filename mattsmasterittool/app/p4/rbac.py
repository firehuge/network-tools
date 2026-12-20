"""Role templates and the MSP / customer access model (docs/ACCESS-MODEL.md).

A role template is data: which side it belongs to (msp = provider staff, customer = a customer tenant's own people), which
functional groups it grants (the existing users.groups names that every route's require() and the sidebar already check),
which per-customer role it gets on its customers (org_members.role), and its default customer scope:
  all       - every customer, including ones added later (MSP Super Admin = global admin; other MSP templates may opt in)
  assigned  - only the customers it is explicitly given (MSP staff default)
  own       - its own customer tenant only (customer templates; never 'all')
Applying a template only writes the existing access fields (groups, platform_admin, org_members); routes keep their checks,
and the sidebar (app.nav) and the server gate (allowed()) read the same NAV table, so a hidden page is a forbidden page.

Customer-side accounts never see MSP-internal records (NULL org_id rows such as the internal people directory or internal
Compliance Hub records): tenancy.scope_for_user() marks them msp=False and the SQL scope hides NULL-owned internal rows.
"""
import json, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse
from .. import db
from ..db import q, ex, now, canon_groups
from ..main import user, render, audit
from ..main_p2 import go

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS rbac_templates(key TEXT PRIMARY KEY, name TEXT, side TEXT, groups TEXT, tenant_role TEXT, scope TEXT,
  platform_admin INTEGER DEFAULT 0, auditor INTEGER DEFAULT 0, builtin INTEGER DEFAULT 1, description TEXT);
CREATE TABLE IF NOT EXISTS rbac_assign(username TEXT PRIMARY KEY, template_key TEXT, scope_mode TEXT, source TEXT, ts TEXT, by_user TEXT);
CREATE TABLE IF NOT EXISTS rbac_idp_map(idp_group TEXT PRIMARY KEY, template_key TEXT, ts TEXT, by_user TEXT, org_id INTEGER, scope TEXT);
"""

STAFF = ("Network", "Server", "ISSO", "Help Desk", "Finance", "PM", "Auditor", "HR") + db.BUSINESS_GROUPS   # E-00 business groups are MSP-side
# key, name, side, groups, tenant_role, scope, platform_admin, auditor, description   (alphabetical by name)
TEMPLATES = [
    ("customer_admin", "Customer Admin", "customer", "Help Desk,Network,Server", "tenant_admin", "own", 0, 0,
     "A customer's own IT lead: their tenant's operations data, their users and auditor accounts. Never MSP-internal data or other customers."),
    ("customer_auditor", "Customer Auditor", "customer", "Auditor", "readonly", "own", 0, 1,
     "Read-only, time-boxed auditor for one customer (Admin -> Auditor accounts)."),
    ("customer_user", "Customer User (portal)", "customer", "Customer", "readonly", "own", 0, 0,
     "Requester at a customer: self-service portal, own tickets, published self-service KB, status page."),
    ("msp_business", "MSP Business (Finance / Projects / Capture)", "msp", "Finance,PM", "operator", "assigned", 0, 0,
     "Finance, procurement, projects, capture & growth (proposals need a global admin today)."),
    ("msp_compliance", "MSP Compliance / ISSO", "msp", "ISSO", "isso", "assigned", 0, 0,
     "Security & compliance: findings, POA&M, Compliance Hub, evidence, audit log."),
    ("msp_hr", "MSP HR", "msp", "HR", "readonly", "assigned", 0, 0,
     "Confidential HR cases and the people directory. HR cases stay requester-or-HR only."),
    ("msp_noc", "MSP NOC / Network", "msp", "Network,Server", "operator", "assigned", 0, 0,
     "Inventory, monitoring, alerts, config backups, patching, topology."),
    ("msp_readonly", "MSP Read-only / Auditor", "msp", "Auditor", "readonly", "assigned", 0, 0,
     "Internal read-only reviewer across the customers it is given."),
    ("msp_service_desk", "MSP Service Desk", "msp", "Help Desk", "operator", "assigned", 0, 0,
     "Tickets, changes, problems, KB, catalog, on-call, status page."),
    ("msp_super_admin", "MSP Super Admin", "msp", "Admin", "tenant_admin", "all", 1, 0,
     "Global administrator: every customer and every setting (users.platform_admin)."),
]
TEMPLATE_KEYS = [t[0] for t in TEMPLATES]
SCOPES = ("all", "assigned", "own")

def _cols(t): return {r["name"] for r in db.q(f"PRAGMA table_info({t})")}

def migrate():
    """Idempotent: (re)seed built-in templates, then give every existing user an equivalent template label WITHOUT changing
    their groups / memberships / platform_admin (nobody loses or gains access on upgrade)."""
    with db.conn() as c:
        c.executescript(SCHEMA)
        im = {r[1] for r in c.execute("PRAGMA table_info(rbac_idp_map)").fetchall()}
        for col in ("org_id INTEGER", "scope TEXT"):
            if col.split()[0] not in im: c.execute(f"ALTER TABLE rbac_idp_map ADD COLUMN {col}")
        for k, n, side, g, role, scope, pa, aud, desc in TEMPLATES:
            c.execute("INSERT INTO rbac_templates(key,name,side,groups,tenant_role,scope,platform_admin,auditor,builtin,description) VALUES(?,?,?,?,?,?,?,?,1,?)"
                      " ON CONFLICT(key) DO UPDATE SET name=excluded.name, side=excluded.side, groups=excluded.groups, tenant_role=excluded.tenant_role,"
                      " scope=excluded.scope, platform_admin=excluded.platform_admin, auditor=excluded.auditor, description=excluded.description",
                      (k, n, side, g, role, scope, pa, aud, desc))
        ucols = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
        sel = "SELECT username, groups, COALESCE(platform_admin,0) pa" + (", COALESCE(auditor,0) aud" if "auditor" in ucols else ", 0 aud") + " FROM users"
        have = {r[0] for r in c.execute("SELECT username FROM rbac_assign").fetchall()}
        for r in c.execute(sel).fetchall():
            if r[0] in have: continue
            key, mode = legacy_template(r[1], r[2], r[3], [m[0] for m in c.execute("SELECT role FROM org_members WHERE username=?", (r[0],)).fetchall()])
            c.execute("INSERT OR IGNORE INTO rbac_assign(username,template_key,scope_mode,source,ts,by_user) VALUES(?,?,?,?,?,?)",
                      (r[0], key, mode, "legacy-map", now(), "migration"))

def legacy_template(groups, platform_admin, auditor, roles):
    """Closest template for an existing account. Existing staff-group holders are MSP-side (that is what they could already
    see); accounts with no staff group are customer-side."""
    gl = set(canon_groups(groups or ""))
    if platform_admin: return "msp_super_admin", "all"
    if auditor: return "customer_auditor", "own"
    if not (gl & set(STAFF)): return ("customer_admin" if "tenant_admin" in roles else "customer_user"), "own"
    order = [("ISSO", "msp_compliance"), ("Network", "msp_noc"), ("Server", "msp_noc"), ("Help Desk", "msp_service_desk"),
             ("Finance", "msp_business"), ("PM", "msp_business"), ("HR", "msp_hr"), ("Auditor", "msp_readonly")] + [(g, "msp_business") for g in db.BUSINESS_GROUPS]
    return next(k for g, k in order if g in gl), "assigned"

def template(key):
    return q("SELECT * FROM rbac_templates WHERE key=?", (key,), one=True)

def assignment(username): return _assign_raw(username)

def _assign_raw(username):
    with db.conn() as c:
        r = c.execute("SELECT a.username, a.template_key, a.scope_mode, t.side, t.name tname, t.tenant_role FROM rbac_assign a"
                      " LEFT JOIN rbac_templates t ON t.key=a.template_key WHERE a.username=?", (username,)).fetchone()
    return dict(r) if r else None

def side_of_user_row(r):
    a = _assign_raw(r["username"])
    if a and a.get("side"): return a["side"]
    roles = [x["role"] for x in db.q("SELECT role FROM org_members WHERE username=?", (r["username"],))]
    return "msp" if legacy_template(r.get("groups"), r.get("platform_admin"), r.get("auditor"), roles)[0].startswith("msp_") else "customer"

def side_of(username):
    """'msp' or 'customer'. Unknown/unmapped accounts are judged by groups like the legacy mapper (fail toward customer)."""
    a = _assign_raw(username)
    if a and a.get("side"): return a["side"]
    return "msp"  # rows created before migrate ran keep legacy behaviour until the next start maps them

def all_customers(username):
    a = _assign_raw(username)
    return bool(a and a.get("side") == "msp" and a.get("scope_mode") == "all")

def apply_template(actor, username, key, org_ids=(), scope_mode=None):
    """Write the template into the existing access fields. Only a global admin may do this (checked by the route)."""
    t = template(key)
    if not t: raise HTTPException(400, "Unknown role template")
    scope_mode = scope_mode or t["scope"]
    if scope_mode not in SCOPES: raise HTTPException(400, "Scope must be all, assigned or own")
    if t["side"] == "customer":
        if scope_mode == "all": raise HTTPException(400, "Customer templates are confined to their own customer (scope 'own')")
        scope_mode = "own"
        if len(set(org_ids)) != 1: raise HTTPException(400, "Pick exactly one customer for a customer-side template")
    elif scope_mode == "own":
        scope_mode = "assigned"
    if scope_mode == "assigned" and not t["platform_admin"] and not org_ids:
        raise HTTPException(400, "Pick at least one customer (or scope 'all')")
    u = db.q("SELECT id FROM users WHERE username=?", (username,), one=True)
    if not u: raise HTTPException(404, "No such user")
    with db.conn() as c:
        c.execute("UPDATE users SET groups=?, platform_admin=? WHERE username=?", (t["groups"], 1 if t["platform_admin"] else 0, username))
        if "auditor" in {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()} and t["auditor"]:
            c.execute("UPDATE users SET auditor=1 WHERE username=?", (username,))
        c.execute("DELETE FROM org_members WHERE username=?", (username,))
        if scope_mode != "all":
            for oid in sorted({int(o) for o in org_ids}):
                c.execute("INSERT OR REPLACE INTO org_members(username,org_id,role) VALUES(?,?,?)", (username, oid, t["tenant_role"]))
        c.execute("INSERT INTO rbac_assign(username,template_key,scope_mode,source,ts,by_user) VALUES(?,?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET"
                  " template_key=excluded.template_key, scope_mode=excluded.scope_mode, source=excluded.source, ts=excluded.ts, by_user=excluded.by_user",
                  (username, key, scope_mode, "admin", now(), actor))
    return scope_mode

ROLE_RANK = {"tenant_admin": 3, "isso": 2, "operator": 1, "readonly": 0}

def _setting(k, d=""):
    r = db.q("SELECT v FROM settings WHERE k=?", (k,), one=True); return (r or {}).get("v") or d

def idp_default_access(): return _setting("idp_default_access", "deny")   # deny | portal

def _idp_rows(raw):
    low = {str(g).strip().lower() for g in (raw or []) if str(g).strip()}
    return [r for r in db.q("SELECT * FROM rbac_idp_map ORDER BY idp_group") if r["idp_group"].strip().lower() in low]

def idp_groups_for(raw_groups):
    """Template groups for the IdP groups present (legacy callers). Super Admin is never granted from an IdP."""
    out = set(); keys = []
    for r in _idp_rows(raw_groups):
        t = template(r["template_key"])
        if t and t["key"] != "msp_super_admin": out.update(canon_groups(t["groups"])); keys.append(t["key"])
    return out, keys

def idp_plan(raw_groups, legacy=""):
    """Decide a directory/SSO sign-in from its groups. Raises HTTPException(403) when access must be denied (no mapped group and the
    portal default is off, or the mappings contradict each other). Returns {groups, rows, orgs, key, scope, side} (rows empty = legacy JSON map only)."""
    rows = _idp_rows(raw_groups); tg = set(); sides = set(); orgs = set(); allc = False; best = None
    for r in rows:
        t = template(r["template_key"])
        if not t or t["key"] == "msp_super_admin": continue
        tg.update(canon_groups(t["groups"])); sides.add(t["side"])
        if r.get("org_id"): orgs.add(int(r["org_id"]))
        if t["side"] == "msp" and (r.get("scope") or t["scope"]) == "all": allc = True
        if best is None or ROLE_RANK.get(t["tenant_role"], 0) > ROLE_RANK.get(best["tenant_role"], 0): best = t
    groups = tg | set(canon_groups(legacy or ""))
    if not groups:
        if idp_default_access() != "portal": raise HTTPException(403, "Your directory groups do not map to any MMIT role. Ask an administrator.")
        groups = {"Customer"}
    if sides == {"customer", "msp"}: raise HTTPException(403, "Your directory groups map to both provider and customer roles. Ask an administrator.")
    if "customer" in sides and len(orgs) != 1: raise HTTPException(403, "Customer role groups must name exactly one customer. Ask an administrator.")
    side = "customer" if "customer" in sides else "msp" if "msp" in sides else ("customer" if groups == {"Customer"} else None)
    return {"groups": groups, "rows": rows, "orgs": orgs, "key": best["key"] if best else None, "scope": "all" if allc else ("own" if side == "customer" else "assigned"),
            "side": side, "role": best["tenant_role"] if best else None}

def idp_apply(username, plan, source):
    """Write the plan: groups were set by the caller; here customer membership and the template label (replaced on every sign-in, so removal from
    a group takes effect at the next login). Never touches platform_admin."""
    with db.conn() as c:
        if plan["rows"]:
            c.execute("DELETE FROM org_members WHERE username=?", (username,))
            if plan["scope"] != "all":
                for o in sorted(plan["orgs"]): c.execute("INSERT OR REPLACE INTO org_members(username,org_id,role) VALUES(?,?,?)", (username, o, plan["role"]))
            c.execute("INSERT INTO rbac_assign(username,template_key,scope_mode,source,ts,by_user) VALUES(?,?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET"
                      " template_key=excluded.template_key, scope_mode=excluded.scope_mode, source=excluded.source, ts=excluded.ts, by_user=excluded.by_user",
                      (username, plan["key"], plan["scope"], "idp:" + source, now(), "idp"))
        elif plan["side"] == "customer":
            c.execute("DELETE FROM org_members WHERE username=?", (username,))   # portal default: no customer data
            c.execute("INSERT INTO rbac_assign(username,template_key,scope_mode,source,ts,by_user) VALUES(?,?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET"
                      " template_key=excluded.template_key, scope_mode=excluded.scope_mode, source=excluded.source, ts=excluded.ts, by_user=excluded.by_user",
                      (username, "customer_user", "own", "idp:" + source, now(), "idp"))

def revoke_idp_access(username):
    """A directory/SSO user who no longer maps to any role: sign out their sessions and drop the access the IdP had granted (customer
    membership, IdP-sourced role assignment, role groups), so nothing stale stays visible or usable. Never touches local accounts,
    platform_admin or assignments an administrator made by hand."""
    u = db.q("SELECT source FROM users WHERE username=?", (username,), one=True)
    if not u or (u.get("source") or "local") == "local": return
    with db.conn() as c:
        c.execute("UPDATE users SET sess_epoch=COALESCE(sess_epoch,0)+1, groups='' WHERE username=?", (username,))
        c.execute("DELETE FROM org_members WHERE username=?", (username,))
        c.execute("DELETE FROM rbac_assign WHERE username=? AND source LIKE 'idp:%'", (username,))

# ---------------- matrix (docs + admin page + tests share it) ----------------
def matrix():
    """[(section, href, label, groups)] x template -> allowed (bool) using the same nav rule the sidebar uses."""
    from .. import nav
    rows = [(sec, h, l, g) for h, l, g, sec in nav.all_items()]
    out = {}
    for k, n, side, g, role, scope, pa, aud, _d in TEMPLATES:
        fake = {"username": f"tpl:{k}", "group_list": canon_groups(g), "is_platform_admin": bool(pa), "is_admin": bool(pa),
                "is_tenant_admin": role == "tenant_admin", "tenant_admin_orgs": [1] if role == "tenant_admin" else [], "rbac_side": side}
        out[k] = {h: allowed(fake, h) for _s, h, _l, _g in rows}
    return rows, out

def nav_item_for(path):
    """Longest gated href (nav.gate_items(): the old NAV/EXTRA pages, B-70 registry GATED) that is a prefix of path (None when
    the path is not a gated page)."""
    from .. import nav
    best = None
    cands = nav.gate_items()
    for h, g in cands:
        if h != "/" and (path == h or path.startswith(h.rstrip("/") + "/")) and (best is None or len(h) > len(best[0])): best = (h, g)
    return best

def allowed(u, href):
    """Central permission check for a section/page: the sidebar shows exactly these, and the server gate enforces them."""
    from .. import nav
    return nav.can_open(u, href)

# Own-account pages (MFA enrolment, password, time zone) are never menu-gated: a user forced to enrol in MFA must be able to reach them.
SELF_SERVICE = ("/settings/mfa", "/me", "/settings/theme", "/theme", "/logout")

def gate(request, u):
    """Server-side 'hidden == forbidden': a request under a menu page the user's menu would not show answers 403."""
    if not u or u.get("is_platform_admin"): return
    path = request.url.path or "/"
    if any(path == p or path.startswith(p + "/") for p in SELF_SERVICE): return   # every signed-in user manages their own account
    hit = nav_item_for(path)
    if not hit: return
    # Admin-only sections: the whole subtree. Other menu pages: the page itself (object pages below it keep their own
    # finer rules, e.g. an assigned access reviewer may open their own campaign).
    if hit[1] != "platform" and path != hit[0]: return
    from .. import nav as _nav
    # Tenant administrators keep managing their own customer's users and API clients under /orgs (customer-side admins: only /orgs/<id>/..., the /orgs index stays hidden from them): those routes enforce
    # the tenant scope themselves (admin_orgs), so the menu rule must not lock out a provider-side user who administers a customer.
    if (path.startswith("/orgs/") or (path == "/orgs" and side_of(u.get("username") or "") == "msp")) and _nav._tenant_admin(u): return
    if not allowed(u, hit[0]):
        if isinstance(hit[1], (tuple, list)):   # same friendly "This page is for these roles" page the role checks give
            raise HTTPException(403, "Needs one of groups: " + ", ".join(hit[1]))
        raise HTTPException(403, "Your role does not include this section. Ask an administrator (Admin -> Access & roles).")

# ---------------- admin UI ----------------
def _need_platform(u):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")

@router.get("/settings/access", response_class=HTMLResponse)
def access_page(request: Request, msg: str = "", u=Depends(user)):
    _need_platform(u)
    rows, mx = matrix()
    tpls = db.q("SELECT * FROM rbac_templates ORDER BY name")
    users = db.q("SELECT u.username, u.name, u.groups, COALESCE(u.platform_admin,0) pa, a.template_key, a.scope_mode, a.source FROM users u"
                 " LEFT JOIN rbac_assign a ON a.username=u.username ORDER BY u.username")
    for x in users:
        x["orgs"] = ", ".join(r["name"] for r in db.q("SELECT o.name FROM org_members m JOIN orgs o ON o.id=m.org_id WHERE m.username=? ORDER BY o.name", (x["username"],)))
    orgs = db.q("SELECT id, name FROM orgs ORDER BY name")
    idp = db.q("SELECT m.*, o.name oname FROM rbac_idp_map m LEFT JOIN orgs o ON o.id=m.org_id ORDER BY m.idp_group")
    return render(request, "access.html", u, rows=rows, mx=mx, tpls=tpls, users=users, orgs=orgs, idp=idp, msg=msg, idp_default=idp_default_access())

@router.post("/settings/access/assign")
async def access_assign(request: Request, u=Depends(user)):
    _need_platform(u)
    f = await request.form()
    un = (f.get("username") or "").strip(); key = (f.get("template") or "").strip()
    oids = [int(x) for x in f.getlist("org_ids") if str(x).isdigit()]
    known = {o["id"] for o in db.q("SELECT id FROM orgs")}
    if not set(oids) <= known: raise HTTPException(400, "Unknown customer")
    if un == u["username"] and key != "msp_super_admin": raise HTTPException(400, "You cannot lower your own access here")
    mode = apply_template(u["username"], un, key, oids, (f.get("scope") or "").strip() or None)
    audit(u, f"Access: {un} -> role template {key} (scope {mode}, customers {sorted(oids)})")
    return go("/settings/access", f"{un} now has {template(key)['name']} ({mode}).")

@router.post("/settings/access/idp-map")
def access_idp_map(u=Depends(user), idp_group: str = Form(...), template_key: str = Form(""), remove: str = Form(""), org_id: str = Form(""), scope: str = Form("")):
    _need_platform(u)
    g = idp_group.strip()[:300]
    if not g: raise HTTPException(400, "IdP group is required")
    if remove:
        ex("DELETE FROM rbac_idp_map WHERE idp_group=?", (g,)); audit(u, f"Access: removed IdP group map {g}")
        return go("/settings/access", f"Removed mapping for {g}")
    if template_key not in TEMPLATE_KEYS or template_key == "msp_super_admin": raise HTTPException(400, "Pick a template (Super Admin cannot come from the IdP)")
    t = template(template_key); oid = int(org_id) if org_id.isdigit() else None
    if oid and not db.q("SELECT 1 FROM orgs WHERE id=?", (oid,)): raise HTTPException(400, "Unknown customer")
    if t["side"] == "customer" and not oid: raise HTTPException(400, "A customer-side template needs the customer it applies to")
    if scope not in ("", "all", "assigned", "own"): raise HTTPException(400, "Bad scope")
    if t["side"] == "customer": scope = "own"
    ex("INSERT INTO rbac_idp_map(idp_group,template_key,ts,by_user,org_id,scope) VALUES(?,?,?,?,?,?) ON CONFLICT(idp_group) DO UPDATE SET template_key=excluded.template_key, ts=excluded.ts, by_user=excluded.by_user, org_id=excluded.org_id, scope=excluded.scope",
       (g, template_key, now(), u["username"], oid, scope or None))
    audit(u, f"Access: IdP group {g} -> {template_key} customer {oid} scope {scope or 'default'}")
    return go("/settings/access", f"IdP group {g} now maps to {t['name']}")

@router.post("/settings/access/idp-default")
def access_idp_default(u=Depends(user), mode: str = Form("deny")):
    _need_platform(u)
    v = "portal" if mode == "portal" else "deny"
    ex("INSERT INTO settings(k,v) VALUES('idp_default_access',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (v,))
    audit(u, f"Access: directory/SSO users with no mapped group: {v}"); return go("/settings/access", "Saved")
