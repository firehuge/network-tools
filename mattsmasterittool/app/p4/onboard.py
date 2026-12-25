"""Guided customer (tenant) setup + explicit NULL-org data assignment (global admin only).

No automatic ownership guessing. Dry-run never writes. Confirm writes audit + batch ledger with undo.
"""
from __future__ import annotations
import json, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from .. import db
from ..db import q, ex, now, hashpw
from ..main import user, render, audit
from ..main_p2 import go
from . import tenancy as ten

def q_raw(sql, args=()):
    """Unscoped reads (same as tenancy.q_raw); local copy avoids import cycle at register time."""
    with db.conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS customer_setup(
  id INTEGER PRIMARY KEY,
  actor TEXT NOT NULL,
  step TEXT NOT NULL DEFAULT 'name',
  org_id INTEGER,
  org_name TEXT,
  parent_id INTEGER,
  admin_mode TEXT,
  admin_username TEXT,
  draft_json TEXT DEFAULT '{}',
  ts TEXT,
  updated TEXT
);
CREATE TABLE IF NOT EXISTS org_assign_batches(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  actor TEXT NOT NULL,
  note TEXT,
  dry_run INTEGER DEFAULT 0,
  undone INTEGER DEFAULT 0,
  ts TEXT,
  summary_json TEXT
);
CREATE TABLE IF NOT EXISTS org_assign_items(
  id INTEGER PRIMARY KEY,
  batch_id INTEGER NOT NULL,
  table_name TEXT NOT NULL,
  row_pk TEXT NOT NULL,
  prev_org_id INTEGER,
  new_org_id INTEGER
);
"""

# Assignable CMDB-ish tables with org_id. Shared-facility NULL is intentional "shared" — labeled in UI.
ASSIGN_MODULES = [
    ("assets", "Assets (CMDB)", "name", True),
    ("contracts", "Contracts", "name", True),
    ("budgets", "Budgets", "category", True),
    ("projects", "Projects", "name", True),
    ("cloud_accounts", "Cloud accounts", "name", True),
    ("tickets", "Tickets", "title", True),
    ("changes", "Changes", "title", True),
    ("vendors", "Vendors", "name", True),
    ("subnets", "IPAM subnets", "cidr", True),
    ("grc_systems", "GRC systems", "name", True),
    ("kb_articles", "KB articles", "title", True),
    ("oncall_schedules", "On-call schedules", "name", True),
    ("esc_policies", "Escalation policies", "name", True),
    ("sp_components", "Status page components", "name", True),
    ("sp_incidents", "Status page incidents", "title", True),
    ("backup_sources", "Backup sources", "name", True),
    ("backup_jobs", "Backup jobs", "name", True),
    ("dcim_sites", "DCIM sites (NULL = shared facility)", "name", False),
    ("dcim_racks", "DCIM racks (NULL = shared facility)", "name", False),
]

CHILD_NOTES = {
    "cloud_accounts": "Linked cloud_resources and cloud_costs follow via account_id (no org_id column; SCOPE_HOOK).",
    "projects": "Linked tasks, RACI, and time_entries follow via project_id (SCOPE_HOOK).",
    "assets": "Tables keyed by asset_id (circuits with asset, entitlements, findings, …) follow via asset scope — not rewritten.",
}

def migrate():
    with db.conn() as c:
        c.executescript(SCHEMA)

def _plat(u):
    ten.require_platform(u)

def _draft_get(actor, setup_id=None):
    if setup_id:
        r = q_raw("SELECT * FROM customer_setup WHERE id=? AND actor=?", (setup_id, actor))
        return r[0] if r else None
    r = q_raw("SELECT * FROM customer_setup WHERE actor=? AND step!='done' ORDER BY id DESC LIMIT 1", (actor,))
    return r[0] if r else None

def _draft_save(d, **kw):
    for k, v in kw.items():
        d[k] = v
    d["updated"] = now()
    if d.get("id"):
        ex("UPDATE customer_setup SET step=?, org_id=?, org_name=?, parent_id=?, admin_mode=?, admin_username=?, draft_json=?, updated=? WHERE id=?",
           (d["step"], d.get("org_id"), d.get("org_name"), d.get("parent_id"), d.get("admin_mode"), d.get("admin_username"),
            d.get("draft_json") or "{}", d["updated"], d["id"]))
        return d["id"]
    return ex("INSERT INTO customer_setup(actor,step,org_id,org_name,parent_id,admin_mode,admin_username,draft_json,ts,updated) VALUES(?,?,?,?,?,?,?,?,?,?)",
              (d["actor"], d["step"], d.get("org_id"), d.get("org_name"), d.get("parent_id"), d.get("admin_mode"),
               d.get("admin_username"), d.get("draft_json") or "{}", now(), d["updated"]))

def _table_exists(name):
    return bool(q_raw("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)))

def _cols(table):
    if not _table_exists(table): return set()
    return {r["name"] for r in q_raw(f"PRAGMA table_info({table})")}

def _label_expr(table, preferred):
    cols = _cols(table)
    for c in (preferred, "name", "title", "category", "cidr", "username"):
        if c in cols: return c
    return "rowid"

def null_org_counts():
    out = []
    for table, label, pref, _cmdb in ASSIGN_MODULES:
        if "org_id" not in _cols(table):
            continue
        n = q_raw(f"SELECT COUNT(*) c FROM {table} WHERE org_id IS NULL")[0]["c"]
        out.append({"table": table, "label": label, "count": n, "cmdb": _cmdb})
    # circuits: no org_id — report unassigned-asset count only (not assignable here)
    if _table_exists("circuits"):
        n = q_raw("SELECT COUNT(*) c FROM circuits WHERE asset_id IS NULL")[0]["c"]
        out.append({"table": "circuits", "label": "Circuits (no org_id — link asset first; not assignable here)", "count": n, "cmdb": False, "assignable": False})
    return out

def list_null_rows(table, qtext="", limit=200):
    cols = _cols(table)
    if "org_id" not in cols: return []
    lab = _label_expr(table, next((m[2] for m in ASSIGN_MODULES if m[0] == table), "name"))
    pk = "id" if "id" in cols else "rowid"
    sql = f"SELECT {pk} AS pk, {lab} AS label, org_id FROM {table} WHERE org_id IS NULL"
    args = []
    if qtext.strip():
        sql += f" AND CAST({lab} AS TEXT) LIKE ?"
        args.append(f"%{qtext.strip()}%")
    sql += f" ORDER BY {pk} LIMIT ?"
    args.append(limit)
    return q_raw(sql, tuple(args))

def child_preview(table, pks):
    """Describe linked rows that follow without rewriting their org_id."""
    notes = []
    if not pks: return notes
    if table == "cloud_accounts" and _table_exists("cloud_resources"):
        ph = ",".join("?" * len(pks))
        nr = q_raw(f"SELECT COUNT(*) c FROM cloud_resources WHERE account_id IN ({ph})", tuple(pks))[0]["c"]
        nc = q_raw(f"SELECT COUNT(*) c FROM cloud_costs WHERE account_id IN ({ph})", tuple(pks))[0]["c"] if _table_exists("cloud_costs") else 0
        notes.append(f"{nr} cloud_resources + {nc} cloud_costs rows follow via account_id (not rewritten).")
    if table == "projects" and _table_exists("tasks"):
        ph = ",".join("?" * len(pks))
        nt = q_raw(f"SELECT COUNT(*) c FROM tasks WHERE project_id IN ({ph})", tuple(pks))[0]["c"]
        nr = q_raw(f"SELECT COUNT(*) c FROM raci WHERE project_id IN ({ph})", tuple(pks))[0]["c"] if _table_exists("raci") else 0
        nte = 0
        if _table_exists("time_entries"):
            nte = q_raw(f"SELECT COUNT(*) c FROM time_entries WHERE task_id IN (SELECT id FROM tasks WHERE project_id IN ({ph}))", tuple(pks))[0]["c"]
        notes.append(f"{nt} tasks + {nr} raci + {nte} time_entries follow via project_id (not rewritten).")
    if table == "assets":
        notes.append(CHILD_NOTES["assets"])
    if table in CHILD_NOTES and table not in ("assets",):
        if not notes: notes.append(CHILD_NOTES[table])
    return notes

def build_preview(org_id, selections):
    """selections: {table: [pk,...]} — only currently-NULL rows included."""
    org = q_raw("SELECT * FROM orgs WHERE id=?", (org_id,))
    if not org: raise HTTPException(404, "Organization not found")
    items, notes = [], []
    for table, pks in selections.items():
        if table == "circuits" or "org_id" not in _cols(table):
            continue
        cols = _cols(table)
        pkcol = "id" if "id" in cols else "rowid"
        for pk in pks:
            row = q_raw(f"SELECT {pkcol} AS pk, org_id FROM {table} WHERE {pkcol}=?", (pk,))
            if not row: continue
            if row[0]["org_id"] is not None:
                continue  # skip already-owned; never steal
            items.append({"table": table, "pk": str(row[0]["pk"]), "prev": None, "new": org_id})
        notes.extend(child_preview(table, [int(x) if str(x).isdigit() else x for x in pks]))
    return {"org": org[0], "items": items, "notes": notes, "count": len(items)}

def apply_assignment(u, org_id, selections, note="", dry_run=True):
    prev = build_preview(org_id, selections)
    bid = ex("INSERT INTO org_assign_batches(org_id,actor,note,dry_run,undone,ts,summary_json) VALUES(?,?,?,?,0,?,?)",
             (org_id, u["username"], note, 1 if dry_run else 0, now(), json.dumps({"count": prev["count"], "tables": sorted({i['table'] for i in prev['items']})})))
    if dry_run:
        for it in prev["items"]:
            ex("INSERT INTO org_assign_items(batch_id,table_name,row_pk,prev_org_id,new_org_id) VALUES(?,?,?,?,?)",
               (bid, it["table"], it["pk"], it["prev"], it["new"]))
        audit(u, f"org_assign dry-run batch={bid} org={org_id} rows={prev['count']}")
        return bid, prev
    # confirm path: re-read NULL-only and update
    applied = []
    for it in prev["items"]:
        table, pk = it["table"], it["pk"]
        cols = _cols(table)
        pkcol = "id" if "id" in cols else "rowid"
        with db.conn() as c:
            cur = c.execute(f"UPDATE {table} SET org_id=? WHERE {pkcol}=? AND org_id IS NULL", (org_id, pk))
            if cur.rowcount:
                applied.append(it)
                c.execute("INSERT INTO org_assign_items(batch_id,table_name,row_pk,prev_org_id,new_org_id) VALUES(?,?,?,?,?)",
                          (bid, table, str(pk), None, org_id))
    ex("UPDATE org_assign_batches SET dry_run=0, summary_json=? WHERE id=?",
       (json.dumps({"count": len(applied), "tables": sorted({i['table'] for i in applied})}), bid))
    audit(u, f"org_assign confirm batch={bid} org={org_id} rows={len(applied)} note={note[:80]}")
    prev["items"] = applied
    prev["count"] = len(applied)
    return bid, prev

def undo_batch(u, batch_id):
    b = q_raw("SELECT * FROM org_assign_batches WHERE id=?", (batch_id,))
    if not b: raise HTTPException(404, "Batch not found")
    b = b[0]
    if b["dry_run"]: raise HTTPException(400, "Dry-run batches have no live changes to undo")
    if b["undone"]: raise HTTPException(400, "Batch already undone")
    items = q_raw("SELECT * FROM org_assign_items WHERE batch_id=?", (batch_id,))
    n = 0
    for it in items:
        table, pk = it["table_name"], it["row_pk"]
        if "org_id" not in _cols(table): continue
        cols = _cols(table)
        pkcol = "id" if "id" in cols else "rowid"
        # Only revert if still at the assigned org (no clobber of later reassign)
        with db.conn() as c:
            cur = c.execute(f"UPDATE {table} SET org_id=? WHERE {pkcol}=? AND org_id=?",
                            (it["prev_org_id"], pk, it["new_org_id"]))
            n += cur.rowcount
    ex("UPDATE org_assign_batches SET undone=1 WHERE id=?", (batch_id,))
    audit(u, f"org_assign undo batch={batch_id} reverted={n}")
    return n

# ---------- Guided setup ----------
@router.get("/setup/customer", response_class=HTMLResponse)
def setup_customer(request: Request, u=Depends(user), id: int = 0, msg: str = ""):
    _plat(u)
    d = _draft_get(u["username"], id or None)
    if not d:
        d = {"actor": u["username"], "step": "name", "draft_json": "{}"}
    draft = json.loads(d.get("draft_json") or "{}")
    orgs = q_raw("SELECT id, name FROM orgs ORDER BY name")
    users = q_raw("SELECT username, name FROM users ORDER BY username LIMIT 500")
    from ..db import GROUPS
    return render(request, "setup_customer.html", u, d=d, draft=draft, orgs=orgs, users=users,
                  roles=ten.TENANT_ROLES, msg=msg, counts=null_org_counts(), role_choices=[g for g in GROUPS if g != "Admin"])

@router.post("/setup/customer/name")
def setup_name(u=Depends(user), setup_id: str = Form(""), name: str = Form(...), parent_id: str = Form(""),
               notes: str = Form("")):
    _plat(u)
    name = name.strip()
    if len(name) < 2: return go("/setup/customer", "Customer name must be at least 2 characters")
    if len(name) > 120: return go("/setup/customer", "Customer name is too long")
    pid = int(parent_id) if parent_id.strip().isdigit() else None
    if pid and not q_raw("SELECT 1 FROM orgs WHERE id=?", (pid,)):
        return go("/setup/customer", "Parent organization not found — pick another or leave blank")
    d = _draft_get(u["username"], int(setup_id) if setup_id.isdigit() else None) or {"actor": u["username"]}
    existing = q_raw("SELECT id FROM orgs WHERE name=?", (name,))
    if existing:
        # Idempotent resume: attach draft to existing org rather than inventing a duplicate
        oid = existing[0]["id"]
        d.update(step="admin", org_id=oid, org_name=name, parent_id=pid,
                 draft_json=json.dumps({"notes": notes, "resumed_existing": True}))
        sid = _draft_save(d)
        audit(u, f"customer_setup resume existing org={oid} name={name}")
        return RedirectResponse(f"/setup/customer?id={sid}&msg=Resumed+existing+customer+(idempotent)", 303)
    oid = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", (name, pid, now()))
    d.update(step="admin", org_id=oid, org_name=name, parent_id=pid,
             draft_json=json.dumps({"notes": notes}))
    sid = _draft_save(d)
    audit(u, f"customer_setup created org={oid} name={name}")
    return RedirectResponse(f"/setup/customer?id={sid}&msg=Customer+created.+Next:+its+administrator", 303)

@router.post("/setup/customer/admin")
def setup_admin(u=Depends(user), setup_id: str = Form(...), mode: str = Form(...),
                username: str = Form(""), password: str = Form(""), full_name: str = Form(""),
                email: str = Form(""), groups: list[str] = Form([]),
                existing_username: str = Form("")):
    groups = ",".join(g for g in groups if g)  # role checkboxes (several values) or one comma-separated value
    _plat(u)
    d = _draft_get(u["username"], int(setup_id) if setup_id.isdigit() else None)
    if not d or not d.get("org_id"): return go("/setup/customer", "Start with customer name first")
    oid = d["org_id"]
    if mode == "existing":
        un = existing_username.strip()
        if not un or not q_raw("SELECT 1 FROM users WHERE username=?", (un,)):
            return RedirectResponse(f"/setup/customer?id={d['id']}&msg=Pick+an+existing+username", 303)
        tgt = q_raw("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username=?", (un,))[0]
        if tgt["pa"]:
            return RedirectResponse(f"/setup/customer?id={d['id']}&msg=A+global+administrator+cannot+be+a+customer+administrator+here", 303)
        ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?) ON CONFLICT(username, org_id) DO UPDATE SET role=excluded.role",
           (un, oid, "tenant_admin"))
        d.update(step="settings", admin_mode="existing", admin_username=un)
        _draft_save(d)
        audit(u, f"customer_setup org={oid} existing user {un} → tenant_admin")
        return RedirectResponse(f"/setup/customer?id={d['id']}&msg=Customer+administrator+added", 303)
    # create
    un = username.strip()
    if not un or len(un) < 2: return RedirectResponse(f"/setup/customer?id={d['id']}&msg=Username+required", 303)
    from .. import security as sec
    err = sec.validate_new_password(password, un)
    if err:
        from urllib.parse import quote
        return RedirectResponse(f"/setup/customer?id={d['id']}&msg={quote(err)}", 303)
    if ten.has_exact_group(groups, "Admin"):
        return RedirectResponse(f"/setup/customer?id={d['id']}&msg=Admin+group+not+allowed+here", 303)
    if q_raw("SELECT 1 FROM users WHERE username=?", (un,)):
        # Idempotent: if already member of this org as tenant_admin, advance; else error
        m = q_raw("SELECT role FROM org_members WHERE username=? AND org_id=?", (un, oid))
        if m and m[0]["role"] == "tenant_admin":
            d.update(step="settings", admin_mode="create", admin_username=un)
            _draft_save(d)
            return RedirectResponse(f"/setup/customer?id={d['id']}&msg=User+is+already+this+customer%27s+administrator+(resumed)", 303)
        return RedirectResponse(f"/setup/customer?id={d['id']}&msg=Username+exists+—+use+Attach+existing", 303)
    gl = ten.parse_groups(groups)
    ex("INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,0)",
       (un, hashpw(password), full_name, email, ",".join(gl)))
    ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (un, oid, "tenant_admin"))
    d.update(step="settings", admin_mode="create", admin_username=un)
    _draft_save(d)
    audit(u, f"customer_setup org={oid} created user {un} tenant_admin")
    return RedirectResponse(f"/setup/customer?id={d['id']}&msg=Customer+administrator+created", 303)

@router.post("/setup/customer/settings")
def setup_settings(u=Depends(user), setup_id: str = Form(...), starter_groups: str = Form(""),
                   skip: str = Form("")):
    _plat(u)
    d = _draft_get(u["username"], int(setup_id) if setup_id.isdigit() else None)
    if not d or not d.get("org_id"): return go("/setup/customer", "Start with customer name first")
    draft = json.loads(d.get("draft_json") or "{}")
    draft["starter_groups"] = starter_groups.strip()
    draft["skipped_settings"] = bool(skip)
    d.update(step="done", draft_json=json.dumps(draft))
    _draft_save(d)
    audit(u, f"customer_setup complete org={d['org_id']} admin={d.get('admin_username')}")
    return RedirectResponse(f"/setup/customer?id={d['id']}&msg=Customer+setup+complete.", 303)

@router.post("/setup/customer/reset")
def setup_reset(u=Depends(user), setup_id: str = Form("")):
    _plat(u)
    if setup_id.isdigit():
        ex("UPDATE customer_setup SET step='done' WHERE id=? AND actor=?", (int(setup_id), u["username"]))
    return go("/setup/customer", "Started a fresh setup draft")

# ---------- Assignment ----------
@router.get("/setup/assign", response_class=HTMLResponse)
def assign_page(request: Request, u=Depends(user), module: str = "", q: str = "", org: int = 0, msg: str = "",
                batch: int = 0):
    _plat(u)
    counts = null_org_counts()
    rows = list_null_rows(module, q) if module and module != "circuits" else []
    orgs = q_raw("SELECT id, name FROM orgs ORDER BY name")
    batches = q_raw("SELECT * FROM org_assign_batches ORDER BY id DESC LIMIT 20")
    preview = request.session.pop("assign_preview", None)
    return render(request, "setup_assign.html", u, counts=counts, module=module, q=q, rows=rows, orgs=orgs,
                  org=org, msg=msg, batches=batches, preview=preview, child_notes=CHILD_NOTES.get(module, ""),
                  batch_id=batch)

@router.post("/setup/assign/preview")
def assign_preview(request: Request, u=Depends(user), org_id: str = Form(...), module: str = Form(...),
                   note: str = Form("")):
    _plat(u)
    if not org_id.isdigit(): return go("/setup/assign", "Pick a customer organization")
    if module == "circuits": return go("/setup/assign", "Circuits have no org_id — link them to an asset first")
    import anyio
    form = anyio.from_thread.run(request.form)
    pks = [x for x in form.getlist("row") if x]
    if not pks: return RedirectResponse(f"/setup/assign?module={module}&msg=Select+at+least+one+row", 303)
    bid, prev = apply_assignment(u, int(org_id), {module: pks}, note=note, dry_run=True)
    request.session["assign_preview"] = {"batch_id": bid, "org_id": int(org_id), "org_name": prev["org"]["name"],
                                         "module": module, "count": prev["count"], "items": prev["items"][:50],
                                         "notes": prev["notes"], "note": note}
    return RedirectResponse(f"/setup/assign?module={module}&org={org_id}&batch={bid}&msg=Dry-run+ready.+Nothing+changed+yet.", 303)

@router.post("/setup/assign/confirm")
def assign_confirm(request: Request, u=Depends(user), batch_id: str = Form(...)):
    _plat(u)
    if not batch_id.isdigit(): return go("/setup/assign", "Missing dry-run batch")
    b = q_raw("SELECT * FROM org_assign_batches WHERE id=?", (int(batch_id),))
    if not b or not b[0]["dry_run"]: return go("/setup/assign", "Dry-run batch not found or already confirmed")
    items = q_raw("SELECT * FROM org_assign_items WHERE batch_id=?", (int(batch_id),))
    selections = {}
    for it in items:
        selections.setdefault(it["table_name"], []).append(it["row_pk"])
    # New confirm batch (keeps dry-run ledger intact for audit trail)
    bid, prev = apply_assignment(u, b[0]["org_id"], selections, note=b[0].get("note") or "", dry_run=False)
    request.session.pop("assign_preview", None)
    return RedirectResponse(f"/setup/assign?batch={bid}&msg=Assigned+{prev['count']}+row(s).+Undo+available+below.", 303)

@router.post("/setup/assign/undo")
def assign_undo(u=Depends(user), batch_id: str = Form(...)):
    _plat(u)
    if not batch_id.isdigit(): return go("/setup/assign", "Batch required")
    n = undo_batch(u, int(batch_id))
    return go("/setup/assign", f"Undid batch {batch_id}: reverted {n} row(s) to previous org (NULL)")

# Deny non-platform early via same paths — tenancy lock not used; require_platform raises 403


# ---------- First-run setup checklist (platform admin) ----------
CHECKLIST_STEPS = (
    ("customer", "Create a customer", "Add the first customer (tenant organization). The guided setup walks you through it.", "/setup/customer"),
    ("devices", "Add devices", "Put your devices in the CMDB. Monitoring, backups, lifecycle and compliance all start from a device.", "/assets"),
    ("collectors", "Connect devices", "Give MMIT a way to read each device: an agent for servers, or a read-only API/SSH account or SNMPv3 for firewalls, switches and appliances.", "/monitoring/agents"),
    ("configs", "Back up device configs", "Pull the first config backup so drift, compliance and firewall analysis have real data.", "/netcfg"),
    ("backup", "Back up MMIT itself", "Take a full MMIT backup so you can restore this install.", "/settings/backup"),
    ("demo", "Remove demo data", "The sample DEMO devices, tickets and users are for trying MMIT out. Remove them before real use (Settings).", "/settings"),
    ("legal", "Review legal / About", "Read About and acknowledge the legal notice for this version.", "/legal"),
)

def checklist_progress(u):
    """Compute done flags from live DB signals (no separate checklist table)."""
    from . import siteinfo
    orgs_n = (q_raw("SELECT COUNT(*) n FROM orgs") or [{"n": 0}])[0]["n"]
    setup_done = (q_raw("SELECT COUNT(*) n FROM customer_setup WHERE step='done'") or [{"n": 0}])[0]["n"]
    assets_n = (q("SELECT COUNT(*) n FROM assets WHERE COALESCE(demo,0)=0") or [{"n": 0}])[0]["n"]
    agents_n = (q("SELECT COUNT(*) n FROM agents WHERE revoked=0") or [{"n": 0}])[0]["n"]
    enroll_n = 0
    try:
        enroll_n = (q("SELECT COUNT(*) n FROM agent_enrollments") or [{"n": 0}])[0]["n"]
    except Exception:
        enroll_n = 0
    snmp_n = (q("SELECT COUNT(*) n FROM assets WHERE (snmp_v3 IS NOT NULL AND snmp_v3!='') OR snmp_cred_id IS NOT NULL") or [{"n": 0}])[0]["n"]
    def _n(sql):
        try: return (q(sql) or [{"n": 0}])[0]["n"]
        except Exception: return 0
    creds_n = _n("SELECT COUNT(*) n FROM device_creds WHERE enabled=1")
    cfg_n = _n("SELECT COUNT(*) n FROM cfg_versions")
    demo_n = _n("SELECT COUNT(*) n FROM assets WHERE COALESCE(demo,0)=1") + _n("SELECT COUNT(*) n FROM tickets WHERE COALESCE(demo,0)=1")
    backup_ok = False
    try:
        from . import selfbackup as sb
        backup_ok = bool(sb.listing()) or bool(q("SELECT 1 FROM sb_log WHERE ok=1 AND kind IN ('auto','manual','full','full-download') LIMIT 1"))
    except Exception:
        backup_ok = bool(q("SELECT 1 FROM sb_log WHERE ok=1 LIMIT 1"))
    legal_ok = False
    if u:
        row = q("SELECT version FROM legal_acks WHERE username=?", (u["username"],), one=True)
        legal_ok = bool(row and row.get("version") == siteinfo.LEGAL_VERSION)
    done = {
        "customer": bool(orgs_n or setup_done),
        "devices": assets_n > 0,
        "collectors": bool(agents_n or enroll_n or snmp_n or creds_n),
        "configs": cfg_n > 0,
        "demo": demo_n == 0,
        "backup": backup_ok,
        "legal": legal_ok,
    }
    steps = []
    for key, title, blurb, href in CHECKLIST_STEPS:
        # About link companion for legal step
        extra = "/about" if key == "legal" else None
        steps.append({"key": key, "title": title, "blurb": blurb, "href": href, "about_href": extra, "done": done[key]})
    n_done = sum(1 for s in steps if s["done"])
    nxt = next((s for s in steps if not s["done"]), None)
    return {"steps": steps, "done": n_done, "total": len(steps), "pct": int(100 * n_done / len(steps)), "next": nxt}

@router.get("/setup/checklist", response_class=HTMLResponse)
def setup_checklist(request: Request, u=Depends(user), msg: str = ""):
    _plat(u)
    prog = checklist_progress(u)
    return render(request, "setup_checklist.html", u, prog=prog, msg=msg)



# ── Pillar 140: Tenant Onboarding & Org Assignment Governance Hygiene ─────────

def audit_tenant_onboarding_hygiene(*, top_n: int = 25) -> dict:
    """Audit customer_setup and org_assign_batches for stalled onboarding wizards (>7d) and live org-reassignment batches missing justification notes."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    stale_cutoff = (now - timedelta(days=7)).isoformat()
    try:
        setups = [dict(r) for r in q("SELECT id, actor, step, org_name, updated FROM customer_setup LIMIT 500")]
    except Exception:
        setups = []
    try:
        batches = [dict(r) for r in q("SELECT id, org_id, actor, note, dry_run, undone FROM org_assign_batches ORDER BY id DESC LIMIT 500")]
    except Exception:
        batches = []
    stalled = [x for x in setups if (x.get("step") or "").lower() not in ("done", "complete", "completed") and (x.get("updated") or "") < stale_cutoff]
    unnoted_live = [b for b in batches if int(b.get("dry_run") or 0) == 0 and int(b.get("undone") or 0) == 0 and not (b.get("note") or "").strip()]
    findings = []
    for x in stalled[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "stalled_tenant_onboarding",
            "setup_id": x.get("id"),
            "detail": f"Tenant onboarding wizard #{x.get('id')} ('{x.get('org_name')}') has been stalled at step '{x.get('step')}' since {x.get('updated')}.",
        })
    for b in unnoted_live[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "org_reassignment_missing_justification",
            "batch_id": b.get("id"),
            "detail": f"Live org assignment batch #{b.get('id')} (org #{b.get('org_id')} by '{b.get('actor')}') has no audit note.",
        })
    score = 100
    score -= min(45, len(stalled) * 15)
    score -= min(45, len(unnoted_live) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.tenant_onboarding_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "active_onboarding_wizards": len(setups),
            "stalled_onboarding_wizards": len(stalled),
            "total_assign_batches": len(batches),
            "unnoted_live_batches": len(unnoted_live),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/tenant-onboarding-hygiene-audit")
def api_tenant_onboarding_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_tenant_onboarding_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Tenant Onboarding & Org Assignment Governance Hygiene ({data['grade']} / {data['score']})",
            f"- Wizards: {sm['active_onboarding_wizards']} (stalled {sm['stalled_onboarding_wizards']}) | Assign Batches: {sm['total_assign_batches']} (unnoted live {sm['unnoted_live_batches']})",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
