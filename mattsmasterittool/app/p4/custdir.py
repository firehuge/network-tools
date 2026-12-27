"""Per-tenant customer contact directory and charge codes.

Reference data only: contact emails and phones are stored for display and
export. This module never sends email, SMS, or notifications.
"""
from __future__ import annotations
import csv, io, json, re
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit
from ..main_p2 import go

router = APIRouter()

SEED_ROLES = (
    "Project Manager", "Finance", "Service Delivery Manager", "Application Owner",
    "Network", "Security", "ISSO", "CISO", "ISSM", "Executive Sponsor",
    "Technical POC", "After-hours/Emergency",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS contact_role_defs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  name TEXT NOT NULL,
  active INTEGER DEFAULT 1
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_contact_role_defs_org_name ON contact_role_defs(IFNULL(org_id,0), name);
CREATE TABLE IF NOT EXISTS customer_contacts(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,            -- NULL = global (MSP/internal) contact, global administrators only
  name TEXT NOT NULL,
  title TEXT,
  email TEXT,
  phone TEXT,
  phone2 TEXT,
  notes TEXT,
  active INTEGER DEFAULT 1,
  ts TEXT,
  updated_ts TEXT,
  updated_by TEXT
);
CREATE TABLE IF NOT EXISTS customer_contact_roles(
  contact_id INTEGER NOT NULL,
  role_id INTEGER NOT NULL,
  is_primary INTEGER DEFAULT 0,
  PRIMARY KEY(contact_id, role_id)
);
CREATE TABLE IF NOT EXISTS charge_codes(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  code TEXT NOT NULL,
  description TEXT,
  start_date TEXT,
  end_date TEXT,
  status TEXT DEFAULT 'active',
  is_default INTEGER DEFAULT 0,
  ts TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_charge_codes_org_code ON charge_codes(org_id, code);
"""

def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        # Older installs created customer_contacts.org_id NOT NULL; global contacts need NULL. Rebuild once, same ids.
        if any(r[1] == "org_id" and r[3] for r in c.execute("PRAGMA table_info(customer_contacts)")):
            cols = "id, org_id, name, title, email, phone, phone2, notes, active, ts, updated_ts, updated_by"
            c.execute("ALTER TABLE customer_contacts RENAME TO customer_contacts_old")
            c.executescript(SCHEMA)
            c.execute("INSERT INTO customer_contacts(id, org_id, name, title, email, phone, phone2, notes, active, ts, updated_ts, updated_by)"
                      " SELECT id, org_id, name, title, email, phone, phone2, notes, active, ts, updated_ts, updated_by FROM customer_contacts_old")
            c.execute("DROP TABLE customer_contacts_old")
        for tbl, col in (("tickets", "charge_code_id"), ("projects", "charge_code_id"),
                         ("contracts", "charge_code_id"), ("budgets", "charge_code_id")):
            cols = {r[1] for r in c.execute(f"PRAGMA table_info({tbl})")}
            if col not in cols:
                c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} INTEGER")
        existing = {r[0] for r in c.execute("SELECT name FROM contact_role_defs WHERE org_id IS NULL")}
        for name in SEED_ROLES:
            if name not in existing:
                c.execute("INSERT INTO contact_role_defs(org_id, name, active) VALUES(NULL, ?, 1)", (name,))

def _ten():
    from . import tenancy as ten
    return ten

def _csrf():
    return "csrf_token"

def _orgs_view(u):
    ten = _ten()
    if u.get("is_platform_admin"):
        return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    allowed = ten.view_orgs(u) or set()
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in allowed]

def _orgs_write(u):
    return _ten().writable_orgs(u)

GLOBAL = "global"          # org selector value for global (no customer) contacts
GLOBAL_LABEL = "Global (internal / MSP)"

def _query_org(raw):
    """Page/query selector -> GLOBAL, an org id, or 0 (none chosen / all in scope)."""
    raw = str(raw or "").strip().lower()
    if raw == GLOBAL: return GLOBAL
    return int(raw) if raw.isdigit() else 0

def _form_org(u, raw):
    """Submitted org_id -> org id, or None for a global contact (global administrators only)."""
    raw = str(raw or "").strip().lower()
    plat = bool(u.get("is_platform_admin"))
    if raw == GLOBAL:
        if not plat: raise HTTPException(403, "Only a global administrator can manage global contacts")
        return None
    if not raw.isdigit(): raise HTTPException(400, "Pick a customer" + (" (or Global)" if plat else ""))
    return int(raw)

def _org_name(oid):
    if oid is None: return GLOBAL_LABEL
    r = _ten().q_raw("SELECT name FROM orgs WHERE id=?", (oid,))
    return r[0]["name"] if r else f"#{oid}"

def _require_view(u, oid):
    return _ten().require_org_access(u, oid, write=False)

def _require_edit(u, oid):
    return _ten().require_org_access(u, oid, write=True)

def role_defs(org_id, include_inactive=False):
    """Global seed roles plus this tenant's extra roles."""
    ten = _ten()
    sql = """SELECT id, org_id, name, active FROM contact_role_defs
             WHERE (org_id IS NULL OR org_id=?) {filt}
             ORDER BY CASE WHEN org_id IS NULL THEN 0 ELSE 1 END, name"""
    filt = "" if include_inactive else "AND COALESCE(active,1)=1"
    return ten.q_raw(sql.format(filt=filt), (org_id,))

def _roles_for_contact(cid):
    return _ten().q_raw(
        """SELECT r.id, r.name, r.org_id, cr.is_primary
           FROM customer_contact_roles cr
           JOIN contact_role_defs r ON r.id=cr.role_id
           WHERE cr.contact_id=? ORDER BY r.name""", (cid,))

def contact_row(c, with_roles=True):
    if with_roles:
        roles = _roles_for_contact(c["id"])
        c = dict(c)
        c["roles"] = roles
        c["roles_label"] = ", ".join(
            (r["name"] + (" (primary)" if r["is_primary"] else "")) for r in roles
        ) or "—"
    c = dict(c)
    c["org_name"] = _org_name(c["org_id"])
    return c

# Allowlisted static query templates for list_contacts(): every optional filter combination is spelled out in full,
# so no SQL text is assembled at runtime. Keys are the tuple of WHERE fragments selected by the request filters.
_CONTACT_LIST_SQL = {
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))',):
        'SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) ORDER BY c.name, c.id',
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', 'c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?)'):
        'SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?) ORDER BY c.name, c.id',
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', 'COALESCE(c.active,1)=1'):
        'SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND COALESCE(c.active,1)=1 ORDER BY c.name, c.id',
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', 'COALESCE(c.active,1)=1', 'c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?)'):
        'SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND COALESCE(c.active,1)=1 AND c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?) ORDER BY c.name, c.id',
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', 'COALESCE(c.active,1)=0'):
        'SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND COALESCE(c.active,1)=0 ORDER BY c.name, c.id',
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', 'COALESCE(c.active,1)=0', 'c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?)'):
        'SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND COALESCE(c.active,1)=0 AND c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?) ORDER BY c.name, c.id',
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', "(c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?)"):
        "SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND (c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?) ORDER BY c.name, c.id",
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', "(c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?)", 'c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?)'):
        "SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND (c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?) AND c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?) ORDER BY c.name, c.id",
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', "(c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?)", 'COALESCE(c.active,1)=1'):
        "SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND (c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?) AND COALESCE(c.active,1)=1 ORDER BY c.name, c.id",
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', "(c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?)", 'COALESCE(c.active,1)=1', 'c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?)'):
        "SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND (c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?) AND COALESCE(c.active,1)=1 AND c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?) ORDER BY c.name, c.id",
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', "(c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?)", 'COALESCE(c.active,1)=0'):
        "SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND (c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?) AND COALESCE(c.active,1)=0 ORDER BY c.name, c.id",
    ('(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))', "(c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?)", 'COALESCE(c.active,1)=0', 'c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?)'):
        "SELECT c.* FROM customer_contacts c WHERE (c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL)) AND (c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?) AND COALESCE(c.active,1)=0 AND c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr\n                         JOIN contact_role_defs r ON r.id=cr.role_id\n                         WHERE r.name=?) ORDER BY c.name, c.id",
}

def list_contacts(u, org=0, qtext="", role="", active=""):
    ten = _ten()
    orgs = _orgs_view(u)
    allowed = {o["id"] for o in orgs}
    plat = bool(u.get("is_platform_admin"))
    if org == GLOBAL:
        if not plat: raise HTTPException(403, "Only a global administrator can view global contacts")
        oids, with_global = [], True
    elif org:
        _require_view(u, org)
        if org not in allowed and not plat:
            raise HTTPException(403, "Out of tenant scope")
        oids, with_global = [int(org)], False
    else:
        oids, with_global = sorted(allowed), plat
    if not oids and not with_global:
        return []
    # Static parameterized scope: org ids arrive as one JSON array via json_each; flags toggle the optional predicates.
    where = ["(c.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) OR (?=1 AND c.org_id IS NULL))"]
    args = [json.dumps([int(o) for o in oids]), 1 if with_global else 0]
    if qtext.strip():
        like = f"%{qtext.strip()}%"
        where.append("(c.name LIKE ? OR IFNULL(c.title,'') LIKE ? OR IFNULL(c.email,'') LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.phone2,'') LIKE ?)")
        args.extend([like] * 5)
    if active == "1":
        where.append("COALESCE(c.active,1)=1")
    elif active == "0":
        where.append("COALESCE(c.active,1)=0")
    if role.strip():
        where.append("""c.id IN (SELECT cr.contact_id FROM customer_contact_roles cr
                         JOIN contact_role_defs r ON r.id=cr.role_id
                         WHERE r.name=?)""")
        args.append(role.strip())
    sql = _CONTACT_LIST_SQL.get(tuple(where))
    if sql is None:  # defensive: every combination above is enumerated
        raise RuntimeError("unexpected contact filter combination")
    rows = ten.q_raw(sql, tuple(args))
    return [contact_row(r) for r in rows]

def _parse_role_ids(form_role_ids):
    out = []
    for x in form_role_ids or []:
        if str(x).strip().isdigit():
            out.append(int(x))
    return out

def _save_roles(cid, org_id, role_ids, primary_ids):
    ten = _ten()
    allowed = {r["id"] for r in role_defs(org_id, include_inactive=False)}
    role_ids = [i for i in role_ids if i in allowed]
    primary_ids = {i for i in primary_ids if i in role_ids}
    ten.q_raw  # keep import path warm
    from ..db import conn as _c
    with _c() as c:
        c.execute("DELETE FROM customer_contact_roles WHERE contact_id=?", (cid,))
        for rid in role_ids:
            c.execute(
                "INSERT INTO customer_contact_roles(contact_id, role_id, is_primary) VALUES(?,?,?)",
                (cid, rid, 1 if rid in primary_ids else 0),
            )
        # At most one primary per role per org
        for rid in primary_ids:
            c.execute(
                """UPDATE customer_contact_roles SET is_primary=0
                   WHERE role_id=? AND contact_id!=? AND contact_id IN
                     (SELECT id FROM customer_contacts WHERE org_id IS ?)""",
                (rid, cid, org_id),
            )

def _clean(s, n=200):
    return (s or "").strip()[:n]

def charge_codes_for(org_id, active_only=True):
    if not org_id:
        return []
    ten = _ten()
    sql = "SELECT * FROM charge_codes WHERE org_id=? {filt} ORDER BY is_default DESC, code"
    filt = "AND status='active'" if active_only else ""
    return ten.q_raw(sql.format(filt=filt), (int(org_id),))

def resolve_charge_code(org_id, charge_code_id):
    """Optional field. Empty -> None. Must belong to the same org."""
    if charge_code_id is None or str(charge_code_id).strip() == "":
        return None
    if not str(charge_code_id).strip().isdigit():
        raise HTTPException(400, "Invalid charge code")
    cid = int(charge_code_id)
    if org_id is None:
        raise HTTPException(400, "Charge codes require a customer")
    row = _ten().q_raw("SELECT * FROM charge_codes WHERE id=? AND org_id=?", (cid, int(org_id)))
    if not row:
        raise HTTPException(400, "Charge code is not in this customer")
    return cid

def set_default_charge_code(org_id, cid):
    ex("UPDATE charge_codes SET is_default=0 WHERE org_id=?", (org_id,))
    if cid:
        ex("UPDATE charge_codes SET is_default=1 WHERE id=? AND org_id=?", (cid, org_id))

# ---------- pages ----------

@router.get("/contacts", response_class=HTMLResponse)
def contacts_page(request: Request, u=Depends(user), org: str = "", q: str = "", role: str = "", active: str = "1", msg: str = ""):
    orgs = _orgs_view(u)
    org = _query_org(org)
    rows = list_contacts(u, org=org, qtext=q, role=role, active=active)
    roles = role_defs(None if org == GLOBAL else org, include_inactive=False) if org else role_defs(orgs[0]["id"] if orgs else 0, include_inactive=False)
    # unique role names for the filter
    names = []
    seen = set()
    for r in (role_defs(o["id"]) for o in orgs) if not org else [roles]:
        for x in r:
            if x["name"] not in seen:
                seen.add(x["name"]); names.append(x["name"])
    can_edit = bool(_orgs_write(u) or u.get("is_platform_admin"))
    return render(request, "contacts.html", u, contacts=rows, orgs=orgs, org=org, q=q, role=role, is_platform=bool(u.get("is_platform_admin")),
                  active=active, role_names=names, can_edit=can_edit, msg=msg,
                  can_edit_roles=bool(u.get("is_platform_admin") or _orgs_write(u)))

@router.get("/contacts.csv")
def contacts_csv(u=Depends(user), org: str = "", q: str = "", role: str = "", active: str = ""):
    org = _query_org(org)
    rows = list_contacts(u, org=org, qtext=q, role=role, active=active)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["org_id", "org", "id", "name", "title", "email", "phone", "phone2", "roles", "notes", "active"])
    for r in rows:
        w.writerow([r["org_id"], r.get("org_name"), r["id"], r["name"], r.get("title") or "",
                    r.get("email") or "", r.get("phone") or "", r.get("phone2") or "",
                    r.get("roles_label") or "", r.get("notes") or "",
                    "active" if r.get("active") else "inactive"])
    audit(u, f"contacts csv org={org or 'scope'} n={len(rows)}")
    data = buf.getvalue().encode()
    return StreamingResponse(io.BytesIO(data), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=mmit_contacts.csv"})

@router.get("/contacts/roles", response_class=HTMLResponse)
def roles_page(request: Request, u=Depends(user), org: int = 0, msg: str = ""):
    orgs = _orgs_write(u) or (_orgs_view(u) if u.get("is_platform_admin") else [])
    if not u.get("is_platform_admin") and not orgs:
        raise HTTPException(403, "Edit permission required")
    oid = int(org) if org else (orgs[0]["id"] if orgs and not u.get("is_platform_admin") else 0)
    if oid:
        _require_edit(u, oid)
    global_roles = _ten().q_raw("SELECT * FROM contact_role_defs WHERE org_id IS NULL ORDER BY name")
    tenant_roles = _ten().q_raw("SELECT * FROM contact_role_defs WHERE org_id=? ORDER BY name", (oid,)) if oid else []
    return render(request, "contact_roles.html", u, orgs=orgs, org=oid, global_roles=global_roles,
                  tenant_roles=tenant_roles, is_platform=bool(u.get("is_platform_admin")), msg=msg)

@router.post("/contacts/roles")
def roles_add(u=Depends(user), name: str = Form(...), org_id: str = Form(""), scope: str = Form("tenant")):
    name = _clean(name, 80)
    if not name:
        raise HTTPException(400, "Role name is required")
    if scope == "global":
        if not u.get("is_platform_admin"):
            raise HTTPException(403, "Platform admin only")
        oid = None
    else:
        if not str(org_id).strip().isdigit():
            raise HTTPException(400, "Pick a customer for a tenant role")
        oid = _require_edit(u, int(org_id))
    existing = _ten().q_raw("SELECT id FROM contact_role_defs WHERE IFNULL(org_id,0)=? AND name=?", (oid or 0, name))
    if existing:
        return go(f"/contacts/roles?org={oid or 0}", "That role already exists")
    ex("INSERT INTO contact_role_defs(org_id,name,active) VALUES(?,?,1)", (oid, name))
    audit(u, f"contact role added {name} org={oid}")
    return go(f"/contacts/roles?org={oid or 0}", "Role added")

@router.post("/contacts/roles/{rid}")
def roles_update(rid: int, u=Depends(user), name: str = Form(""), active: str = Form(""), org_id: str = Form("")):
    row = _ten().q_raw("SELECT * FROM contact_role_defs WHERE id=?", (rid,))
    if not row: raise HTTPException(404, "Role not found")
    row = row[0]
    if row["org_id"] is None:
        if not u.get("is_platform_admin"):
            raise HTTPException(403, "Platform admin only")
    else:
        _require_edit(u, row["org_id"])
    new_name = _clean(name, 80) or row["name"]
    act = row["active"] if active == "" else (1 if active in ("1", "on") else 0)
    ex("UPDATE contact_role_defs SET name=?, active=? WHERE id=?", (new_name, act, rid))
    audit(u, f"contact role {rid} updated")
    return go(f"/contacts/roles?org={row['org_id'] or 0}", "Role saved")

@router.get("/contacts/new", response_class=HTMLResponse)
def contact_new(request: Request, u=Depends(user), org: str = "", msg: str = ""):
    plat = bool(u.get("is_platform_admin"))
    orgs = _orgs_write(u) or (_orgs_view(u) if plat else [])
    if not orgs and not plat:
        raise HTTPException(403, "You do not have edit permission for any customer's contacts")
    oid = _query_org(org)
    if oid == GLOBAL and not plat: raise HTTPException(403, "Only a global administrator can manage global contacts")
    if not oid: oid = orgs[0]["id"] if len(orgs) == 1 and not plat else (GLOBAL if plat and not orgs else 0)
    roles = role_defs(None if oid == GLOBAL else oid) if oid else []
    return render(request, "contact_form.html", u, c=None, orgs=orgs, org=oid, roles=roles, is_platform=plat,
                  selected=[], primaries=[], msg=msg, update_mode=False)

@router.get("/contacts/{cid:int}", response_class=HTMLResponse)
def contact_edit(request: Request, cid: int, u=Depends(user), msg: str = ""):
    row = q("SELECT * FROM customer_contacts WHERE id=?", (cid,), one=True)
    if not row: raise HTTPException(404, "Contact not found")
    _require_view(u, row["org_id"])
    can_edit = bool(_ten().can_write_tenant(u, row["org_id"]) or u.get("is_platform_admin"))
    roles = role_defs(row["org_id"], include_inactive=True)
    selected = _roles_for_contact(cid)
    return render(request, "contact_form.html", u, c=contact_row(row), orgs=_orgs_write(u) or _orgs_view(u),
                  org=GLOBAL if row["org_id"] is None else row["org_id"], is_platform=bool(u.get("is_platform_admin")), roles=roles, selected=[r["id"] for r in selected],
                  primaries=[r["id"] for r in selected if r["is_primary"]], msg=msg,
                  update_mode=False, can_edit=can_edit)

async def _form_roles(request: Request):
    form = await request.form()
    def g(*keys):
        out = []
        for k in keys:
            v = form.getlist(k)
            out.extend(v if isinstance(v, list) else ([v] if v else []))
        return out
    return form, g("role", "roles"), g("primary", "primary_role")

@router.post("/contacts/new")
async def contact_create(request: Request, u=Depends(user)):
    form, role, primary = await _form_roles(request)
    oid = _form_org(u, form.get("org_id"))
    cid = _store_contact(u, None, oid, form.get("name") or "", form.get("title") or "", form.get("email") or "",
                         form.get("phone") or "", form.get("phone2") or "", form.get("notes") or "",
                         form.get("active") or "0", role, primary)
    return go(f"/contacts/{cid}", "Contact saved")

@router.post("/contacts/{cid:int}")
async def contact_update(cid: int, request: Request, u=Depends(user)):
    form, role, primary = await _form_roles(request)
    _store_contact(u, cid, _form_org(u, form.get("org_id")), form.get("name") or "", form.get("title") or "", form.get("email") or "",
                   form.get("phone") or "", form.get("phone2") or "", form.get("notes") or "",
                   form.get("active") or "0", role, primary)
    return go(f"/contacts/{cid}", "Contact saved")

def _store_contact(u, cid, oid, name, title, email, phone, phone2, notes, active, role, primary):
    _require_edit(u, oid)
    name = _clean(name, 160)
    if not name:
        raise HTTPException(400, "Name is required")
    act = 1 if str(active) in ("1", "on", "true", "True") else 0
    role_ids = _parse_role_ids(role if isinstance(role, list) else [role])
    primary_ids = _parse_role_ids(primary if isinstance(primary, list) else [primary])
    if cid:
        row = q("SELECT * FROM customer_contacts WHERE id=?", (cid,), one=True)
        if not row: raise HTTPException(404, "Contact not found")
        if (None if row["org_id"] is None else int(row["org_id"])) != oid:
            raise HTTPException(400, "Cannot move a contact across tenants")
        _require_edit(u, row["org_id"])
        ex("""UPDATE customer_contacts SET name=?, title=?, email=?, phone=?, phone2=?, notes=?, active=?,
              updated_ts=?, updated_by=? WHERE id=?""",
           (_clean(name,160), _clean(title,160), _clean(email,200), _clean(phone,80), _clean(phone2,80),
            _clean(notes,2000), act, now(), u["username"], cid))
    else:
        cid = ex("""INSERT INTO customer_contacts(org_id,name,title,email,phone,phone2,notes,active,ts,updated_ts,updated_by)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                 (oid, _clean(name,160), _clean(title,160), _clean(email,200), _clean(phone,80), _clean(phone2,80),
                  _clean(notes,2000), act, now(), now(), u["username"]))
    _save_roles(cid, oid, role_ids, primary_ids)
    audit(u, f"contact saved #{cid} org={oid}")
    return cid

@router.get("/contacts/update", response_class=HTMLResponse)
def update_our_contacts(request: Request, u=Depends(user), org: str = "", edit: int = 0, msg: str = ""):
    """Simple customer-facing form. No email is sent. Global administrators can also keep global (internal) contacts."""
    plat = bool(u.get("is_platform_admin"))
    orgs = _orgs_view(u)
    if not orgs and not plat:
        return render(request, "contacts_update.html", u, orgs=[], org=0, org_value="", org_label="", contacts=[], c=None,
                      roles=[], selected=[], primaries=[], can_edit=False, is_platform=False,
                      msg=msg or "No customer is assigned to your account yet. Ask a global administrator to add you to a customer.")
    sel = _query_org(org)
    if sel == GLOBAL and not plat: raise HTTPException(403, "Only a global administrator can manage global contacts")
    if not sel: sel = orgs[0]["id"] if len(orgs) == 1 and not plat else (GLOBAL if plat and not orgs else 0)
    oid = None if sel == GLOBAL else sel
    if oid: _require_view(u, oid)
    rows = list_contacts(u, org=sel, active="") if sel else []
    c = None
    selected, primaries = [], []
    if edit and sel:
        c = q("SELECT * FROM customer_contacts WHERE id=? AND org_id IS ?", (edit, oid), one=True)
        if not c: raise HTTPException(404, "Contact not found")
        rs = _roles_for_contact(c["id"])
        selected = [r["id"] for r in rs]
        primaries = [r["id"] for r in rs if r["is_primary"]]
        c = contact_row(c)
    can_edit = plat if sel == GLOBAL else bool(oid and (_ten().can_write_tenant(u, oid) or plat))
    return render(request, "contacts_update.html", u, orgs=orgs, org=sel, org_value=sel or "", org_label=_org_name(oid) if sel else "",
                  contacts=rows, c=c, roles=role_defs(oid) if sel else [], selected=selected, primaries=primaries,
                  can_edit=can_edit, is_platform=plat, msg=msg)

@router.post("/contacts/update")
async def update_our_contacts_post(request: Request, u=Depends(user)):
    form, role, primary = await _form_roles(request)
    oid = _form_org(u, form.get("org_id"))
    contact_id = str(form.get("contact_id") or "")
    cid = int(contact_id) if contact_id.strip().isdigit() else None
    _store_contact(u, cid, oid, form.get("name") or "", form.get("title") or "", form.get("email") or "",
                   form.get("phone") or "", form.get("phone2") or "", form.get("notes") or "",
                   form.get("active") or "0", role, primary)
    return go(f"/contacts/update?org={GLOBAL if oid is None else oid}", "Saved. This is a directory only — no notification was sent.")

# ---------- customer page + charge codes ----------

@router.get("/orgs/{oid:int}/customer", response_class=HTMLResponse)
def customer_page(request: Request, oid: int, u=Depends(user), msg: str = ""):
    _require_view(u, oid)
    org = _ten().q_raw("SELECT * FROM orgs WHERE id=?", (oid,))
    if not org: raise HTTPException(404, "Customer not found")
    contacts = list_contacts(u, org=oid, active="")
    codes = charge_codes_for(oid, active_only=False)
    can_edit = bool(u.get("is_platform_admin") or _ten().can_write_tenant(u, oid))
    return render(request, "customer_page.html", u, org=org[0], contacts=contacts, codes=codes,
                  can_edit=can_edit, msg=msg)

@router.post("/orgs/{oid:int}/charge-codes")
def charge_code_create(oid: int, u=Depends(user), code: str = Form(...), description: str = Form(""),
                       start_date: str = Form(""), end_date: str = Form(""), status: str = Form("active"),
                       is_default: str = Form("")):
    _require_edit(u, oid)
    code = _clean(code, 40)
    if not code:
        raise HTTPException(400, "Code is required")
    st = "active" if status != "inactive" else "inactive"
    existing = _ten().q_raw("SELECT id FROM charge_codes WHERE org_id=? AND code=?", (oid, code))
    if existing:
        return go(f"/orgs/{oid}/customer", "That charge code already exists")
    cid = ex("""INSERT INTO charge_codes(org_id,code,description,start_date,end_date,status,is_default,ts)
                VALUES(?,?,?,?,?,?,0,?)""",
             (oid, code, _clean(description, 200), _clean(start_date, 10), _clean(end_date, 10), st, now()))
    if is_default in ("1", "on"):
        set_default_charge_code(oid, cid)
    audit(u, f"charge code {code} created org={oid}")
    return go(f"/orgs/{oid}/customer", "Charge code saved")

@router.post("/orgs/{oid:int}/charge-codes/{cid:int}")
def charge_code_update(oid: int, cid: int, u=Depends(user), code: str = Form(...), description: str = Form(""),
                       start_date: str = Form(""), end_date: str = Form(""), status: str = Form("active"),
                       is_default: str = Form("")):
    _require_edit(u, oid)
    row = q("SELECT * FROM charge_codes WHERE id=?", (cid,), one=True)
    if not row or int(row["org_id"]) != int(oid):
        raise HTTPException(404, "Charge code not found")
    code = _clean(code, 40)
    if not code:
        raise HTTPException(400, "Code is required")
    st = "active" if status != "inactive" else "inactive"
    ex("""UPDATE charge_codes SET code=?, description=?, start_date=?, end_date=?, status=? WHERE id=? AND org_id=?""",
       (code, _clean(description, 200), _clean(start_date, 10), _clean(end_date, 10), st, cid, oid))
    if is_default in ("1", "on"):
        set_default_charge_code(oid, cid)
    elif row["is_default"]:
        ex("UPDATE charge_codes SET is_default=0 WHERE id=?", (cid,))
    audit(u, f"charge code {cid} updated org={oid}")
    return go(f"/orgs/{oid}/customer", "Charge code saved")

@router.post("/projects/{pid:int}/charge-code")
def project_set_charge_code(pid: int, u=Depends(user), charge_code_id: str = Form("")):
    from ..main_p2 import _project_guard
    p = _project_guard(u, pid, write=True)
    cc = resolve_charge_code(p.get("org_id"), charge_code_id)
    ex("UPDATE projects SET charge_code_id=? WHERE id=?", (cc, pid))
    audit(u, f"project {pid} charge_code={cc}")
    return go(f"/projects/{pid}", "Charge code saved")

def report_sections(org_id: int):
    """Used by the customer report."""
    contacts = [contact_row(r) for r in _ten().q_raw(
        "SELECT * FROM customer_contacts WHERE org_id=? ORDER BY active DESC, name", (org_id,))]
    codes = charge_codes_for(org_id, active_only=False)
    return {"contacts": contacts, "charge_codes": codes}

JINJA = {
    "charge_codes_for": charge_codes_for,
    "resolve_charge_code": resolve_charge_code,
}


# ── Pillar 153: Customer Contact Directory & Billing Charge-Code Hygiene ──────

def audit_customer_directory_chargecode(*, top_n: int = 25) -> dict:
    """Audit customer_contacts and charge_codes for active contacts missing email/phone and active charge codes past end_date."""
    from ..db import q as _q
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    today_ymd = now.strftime("%Y-%m-%d")
    try:
        contacts = [dict(r) for r in _q("SELECT id, org_id, name, email, phone, active FROM customer_contacts WHERE active=1 LIMIT 500")]
    except Exception:
        contacts = []
    try:
        codes = [dict(r) for r in _q("SELECT id, org_id, code, end_date, status FROM charge_codes LIMIT 500")]
    except Exception:
        codes = []
    unreachable = [c for c in contacts if not (c.get("email") or "").strip() and not (c.get("phone") or "").strip()]
    expired_codes = [cc for cc in codes if (cc.get("status") or "").lower() == "active" and (cc.get("end_date") or "") and (cc.get("end_date") or "")[:10] < today_ymd]
    findings = []
    for cc in expired_codes[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "charge_code_active_past_end_date",
            "charge_code_id": cc.get("id"),
            "detail": f"Active charge code '{cc.get('code')}' (org #{cc.get('org_id')}) passed end_date {cc.get('end_date')}.",
        })
    for c in unreachable[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "customer_contact_unreachable",
            "contact_id": c.get("id"),
            "detail": f"Active customer contact '{c.get('name')}' (#{c.get('id')}) has neither email nor phone.",
        })
    score = 100
    score -= min(50, len(expired_codes) * 15)
    score -= min(40, len(unreachable) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.customer_directory_chargecode.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "active_contacts": len(contacts),
            "unreachable_contacts": len(unreachable),
            "total_charge_codes": len(codes),
            "expired_active_charge_codes": len(expired_codes),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/customer-directory-chargecode-audit")
def api_customer_directory_chargecode_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_customer_directory_chargecode(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Customer Contact Directory & Billing Charge-Code Hygiene ({data['grade']} / {data['score']})",
            f"- Active Contacts: {sm['active_contacts']} (unreachable {sm['unreachable_contacts']}) | Expired Active Charge Codes: {sm['expired_active_charge_codes']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
