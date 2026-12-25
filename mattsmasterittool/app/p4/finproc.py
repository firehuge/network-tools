"""Finance & Procurement, Capital Budget (CapEx / OpEx), Hardware Stockroom & Receiving, Vendor Management upgrade.

ISO/IEC 20000-1:2018 clauses 8.2.5 (asset management), 8.3.4 (supplier management), 8.4.1 (budgeting and accounting); ITIL Version 5.
* Procurement pipeline: Purchase Request (PR-0001) -> vendor quotes (compare, select winner) -> policy-driven e-signed approval
  (/approvals inbox, thresholds in fin_policy) -> Purchase Order (PO-0001) -> receiving -> invoice (three-way match) -> closed.
* Live suggestion engine: CMDB hardware end of life, contract / circuit renewals, expiring SAM licenses and certificates, retired assets
  still under contract -> "Suggested purchases" with 1-click Create Draft PR (idempotent dedupe keys).
* A received renewal PO moves the linked contract's renewal date (audited); received hardware creates / updates CMDB assets
  (serial, asset tag, PO reference) with assets.lifecycle_state (separate from assets.status, which is monitoring state).
* Capital budget report (planning view): CapEx vs OpEx by fiscal quarter / cost center / customer / project; CSV, XLSX, PDF, printable HTML.
* Stockroom: Ordered -> Received -> In Stock -> Assigned -> Retired -> Wiped -> Disposed, append-only lifecycle + wipe / disposal log.
* Vendors: account rep, 24x7 support, escalation, SLA summary, periodic performance reviews, linked POs / renewals / EOL hardware / incidents.
Every key mutation writes the audit log and an append-only fin_events row (UPDATE / DELETE blocked by triggers)."""
import datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit, require
from .. import nav as _nav
from ..main_p2 import go, setting, setset
from . import tenancy as ten

router = APIRouter()
# Optional extensions (E-11 p2p registers at import): submit(u, r) -> None | {"error"} | {"steps": [{label, group_name, assignee}]};
# may_sign(u, r, step) -> (ok, on_behalf_of, why); inbox_match(u, row) -> bool; received(u, order, line, asset_ids).
HOOKS = {}
FIN_VIEW = ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")
PROC_VIEW = ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO", "Help Desk", "Contracts", "Executive", "FSO")   # E-00 reviewers sign their steps
PROC_CREATE = ("Finance", "PM", "Network", "Server", "ISSO", "Help Desk")
RECEIVE = ("Finance", "Network", "Server", "Help Desk")
STOCK_VIEW = ("Finance", "PM", "Auditor", "Network", "Server", "ISSO", "Help Desk")
STOCK_EDIT = ("Finance", "Network", "Server", "Help Desk")
WIPE = ("Network", "Server", "ISSO", "Help Desk")
VEDIT = ("Network", "Server", "Finance", "ISSO")
CATEGORIES = ["Cloud", "Hardware refresh", "Network", "Other", "Security", "Server", "Software"]
KINDS = ["Circuit", "Hardware", "License / Subscription", "Other", "Services", "Support / Renewal"]
LINE_KINDS = ["Hardware", "License", "Renewal", "Services", "Other"]
PR_STATUSES = ["Draft", "In review", "Approved", "Ordered", "Partially received", "Received", "Closed", "Rejected", "Cancelled"]
LIFECYCLE = ["Ordered", "Received", "In Stock", "Assigned", "Retired", "Wiped", "Disposed"]
NEXT = {None: {"Ordered", "Received", "In Stock"}, "": {"Ordered", "Received", "In Stock"}, "Ordered": {"Received", "In Stock"}, "Received": {"In Stock", "Assigned"},
        "In Stock": {"Assigned", "Retired"}, "Assigned": {"In Stock", "Retired"}, "Retired": {"In Stock"}, "Wiped": set(), "Disposed": set()}
WIPE_METHODS = ["Clear (NIST SP 800-88)", "Destroy (NIST SP 800-88)", "Purge (NIST SP 800-88)", "Vendor certificate of destruction"]
DISPOSAL_METHODS = ["Destroyed / shredded", "Donated", "Recycled (e-waste vendor)", "Returned to vendor / lessor", "Sold"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS fin_seq(prefix TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS fin_requests(id INTEGER PRIMARY KEY, org_id INTEGER, number TEXT UNIQUE, title TEXT NOT NULL, justification TEXT, requester TEXT,
  kind TEXT, category TEXT, fin_class TEXT, status TEXT DEFAULT 'Draft', priority TEXT DEFAULT 'Normal', need_by TEXT, charge_code_id INTEGER, fy INTEGER,
  vendor_id INTEGER, project_id INTEGER, ticket_id INTEGER, source TEXT DEFAULT 'manual', source_ref TEXT, total_est REAL DEFAULT 0, total_sel REAL DEFAULT 0,
  created TEXT, submitted_ts TEXT, approved_ts TEXT, closed_ts TEXT, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS fin_request_lines(id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL, line_no INTEGER, description TEXT, part_no TEXT, qty REAL DEFAULT 1,
  unit_cost REAL DEFAULT 0, line_kind TEXT DEFAULT 'Hardware', fin_class TEXT, asset_id INTEGER, contract_id INTEGER, term_months INTEGER, notes TEXT);
CREATE TABLE IF NOT EXISTS fin_quotes(id INTEGER PRIMARY KEY, request_id INTEGER, vendor_id INTEGER, vendor_name TEXT, quote_no TEXT, quote_date TEXT, valid_until TEXT,
  total REAL, status TEXT DEFAULT 'Received', notes TEXT, selected_by TEXT, selected_ts TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS fin_orders(id INTEGER PRIMARY KEY, org_id INTEGER, po_number TEXT UNIQUE, request_id INTEGER, quote_id INTEGER, vendor_id INTEGER,
  status TEXT DEFAULT 'Issued', issued_date TEXT, issued_by TEXT, terms TEXT, ship_to TEXT, total REAL DEFAULT 0, charge_code_id INTEGER, fy INTEGER, category TEXT,
  fin_class TEXT, project_id INTEGER, created TEXT, received_date TEXT, closed_ts TEXT);
CREATE TABLE IF NOT EXISTS fin_order_lines(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL, request_line_id INTEGER, description TEXT, part_no TEXT, qty REAL,
  unit_cost REAL, received_qty REAL DEFAULT 0, line_kind TEXT, fin_class TEXT, contract_id INTEGER, term_months INTEGER, ref_asset_id INTEGER);
CREATE TABLE IF NOT EXISTS fin_receipts(id INTEGER PRIMARY KEY, order_line_id INTEGER NOT NULL, qty REAL, received_by TEXT, ts TEXT, serials TEXT, asset_ids TEXT, packing_slip TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS fin_invoices(id INTEGER PRIMARY KEY, org_id INTEGER, order_id INTEGER, invoice_no TEXT, invoice_date TEXT, amount REAL,
  status TEXT DEFAULT 'Received', match_flags TEXT, paid_date TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS fin_approvals(id INTEGER PRIMARY KEY, org_id INTEGER, subject_kind TEXT, subject_id INTEGER, step INTEGER, label TEXT, group_name TEXT,
  decision TEXT DEFAULT 'Pending', approver TEXT, ts TEXT, comment TEXT, esign_id INTEGER);
CREATE TABLE IF NOT EXISTS fin_policy(id INTEGER PRIMARY KEY, org_id INTEGER, min_amount REAL, max_amount REAL, category TEXT, steps TEXT, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS fin_suggestions(id INTEGER PRIMARY KEY, org_id INTEGER, kind TEXT, ref_kind TEXT, ref_id INTEGER, title TEXT, est_amount REAL, fin_class TEXT,
  need_by TEXT, fy INTEGER, status TEXT DEFAULT 'New', request_id INTEGER, dedupe_key TEXT UNIQUE, detail TEXT, created TEXT, updated TEXT, snooze_until TEXT);
CREATE TABLE IF NOT EXISTS fin_events(id INTEGER PRIMARY KEY, kind TEXT, ref_id INTEGER, ts TEXT, actor TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS stock_events(id INTEGER PRIMARY KEY, asset_id INTEGER, ts TEXT, actor TEXT, old_state TEXT, new_state TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS stock_disposals(id INTEGER PRIMARY KEY, asset_id INTEGER, action TEXT, method TEXT, cert_ref TEXT, witness TEXT, performed_by TEXT,
  done_date TEXT, notes TEXT, ts TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS vendor_reviews(id INTEGER PRIMARY KEY, vendor_id INTEGER NOT NULL, review_date TEXT, rating INTEGER, sla_met TEXT, notes TEXT, reviewer TEXT, ts TEXT);
CREATE INDEX IF NOT EXISTS ix_fin_events_ref ON fin_events(kind, ref_id);
CREATE INDEX IF NOT EXISTS ix_stock_events_asset ON stock_events(asset_id);
"""
IMMUTABLE = ("fin_events", "stock_events", "stock_disposals", "vendor_reviews")
COLS = {"assets": [("lifecycle_state", "TEXT"), ("assigned_to", "TEXT"), ("stock_location", "TEXT"), ("asset_tag", "TEXT"), ("po_ref", "TEXT"), ("lifecycle_updated", "TEXT")],
        "contracts": [("fin_class", "TEXT"), ("order_id", "INTEGER"), ("request_id", "INTEGER")],
        "asset_property": [("order_line_id", "INTEGER")],
        "fin_approvals": [("assignee", "TEXT"), ("on_behalf_of", "TEXT")],
        "tickets": [("vendor_id", "INTEGER"), ("vendor_case_no", "TEXT")],
        "vendors": [("rep_name", "TEXT"), ("rep_email", "TEXT"), ("rep_phone", "TEXT"), ("support_phone_24x7", "TEXT"), ("escalation_contact", "TEXT"),
                    ("sla_summary", "TEXT"), ("supplier_type", "TEXT"), ("approved", "INTEGER"), ("risk_tier", "TEXT"), ("last_review", "TEXT"), ("next_review", "TEXT")]}

def migrate():
    """Idempotent: CREATE IF NOT EXISTS, guarded ADD COLUMN, immutability triggers, default policy seeded only when empty."""
    with conn() as c:
        c.executescript(SCHEMA)
        for t, cols in COLS.items():
            have = {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
            if not have: continue
            for col, typ in cols:
                if col not in have: c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {typ}")
        for t in IMMUTABLE:
            c.execute(f"CREATE TRIGGER IF NOT EXISTS {t}_no_upd BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END")
            c.execute(f"CREATE TRIGGER IF NOT EXISTS {t}_no_del BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END")
        if not c.execute("SELECT 1 FROM fin_policy LIMIT 1").fetchone():
            for lo, hi, steps in ((0, 1000, "Finance"), (1000, 25000, "Finance,PM"), (25000, None, "Finance,Admin")):
                c.execute("INSERT INTO fin_policy(org_id, min_amount, max_amount, category, steps, active) VALUES(NULL,?,?,NULL,?,1)", (lo, hi, steps))

# ---------- helpers ----------
def _staff(u, roles):
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")
    require(u, *roles)

def _num(s, d=0.0):
    try: return float(str(s).replace("$", "").replace(",", "").strip() or d)
    except ValueError: raise HTTPException(400, "Amounts must be numbers")

def _date(s):
    s = (s or "").strip()
    if not s: return None
    try: return dt.date.fromisoformat(s[:10]).isoformat()
    except ValueError: raise HTTPException(400, "Dates must be YYYY-MM-DD")

def _seq(prefix):
    with conn() as c:
        c.execute("INSERT INTO fin_seq(prefix, n) VALUES(?, 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1", (prefix,))
        return f"{prefix}-{c.execute('SELECT n FROM fin_seq WHERE prefix=?', (prefix,)).fetchone()[0]:04d}"

def event(kind, rid, who, action, detail=""):
    ex("INSERT INTO fin_events(kind, ref_id, ts, actor, action, detail) VALUES(?,?,?,?,?,?)", (kind, rid, now(), who, action, (detail or "")[:500]))

def fiscal_start(): 
    try: m = int(setting("fiscal_start_month", "10")); return m if 1 <= m <= 12 else 10
    except ValueError: return 10
def fy_of(d, start=None):
    if not d: return None
    d = dt.date.fromisoformat(str(d)[:10]); s = start or fiscal_start()
    return d.year if s == 1 else (d.year + 1 if d.month >= s else d.year)
def quarter_of(d, start=None):
    d = dt.date.fromisoformat(str(d)[:10]); s = start or fiscal_start()
    return ((d.month - s) % 12) // 3 + 1
def fy_start_date(fy, start=None):
    s = start or fiscal_start(); return dt.date(fy if s == 1 else fy - 1, s, 1)
def capex_threshold():
    try: return float(setting("fin_capex_threshold", "5000"))
    except ValueError: return 5000.0
def classify(line_kind, unit_cost, explicit=None):
    if explicit in ("capex", "opex"): return explicit
    if line_kind == "Hardware": return "capex" if (unit_cost or 0) >= capex_threshold() else "opex"
    return "opex"

def _write_org(u, org_id):
    if u.get("is_platform_admin"): return
    ten.owned_write(u, org_id)

def _pr(u, rid, write=False):
    r = q("SELECT * FROM fin_requests WHERE id=?", (rid,), one=True)
    if not r: raise HTTPException(404, "Purchase request not found")
    if write: _write_org(u, r.get("org_id"))
    return r
def _po(u, oid, write=False):
    r = q("SELECT * FROM fin_orders WHERE id=?", (oid,), one=True)
    if not r: raise HTTPException(404, "Purchase order not found")
    if write: _write_org(u, r.get("org_id"))
    return r

def recompute(rid):
    t = q("SELECT COALESCE(SUM(qty*unit_cost),0) s FROM fin_request_lines WHERE request_id=?", (rid,), one=True)["s"]
    s = q("SELECT total FROM fin_quotes WHERE request_id=? AND status='Selected'", (rid,), one=True)
    ex("UPDATE fin_requests SET total_est=?, total_sel=? WHERE id=?", (round(t, 2), round((s or {}).get("total") or 0, 2), rid))

def amount_of(r): return r.get("total_sel") or r.get("total_est") or 0

def policy_steps(amount, category, org_id=None):
    rows = q("SELECT * FROM fin_policy WHERE active=1 ORDER BY min_amount")
    hit = None
    for p in rows:
        if (p["min_amount"] or 0) <= amount and (p["max_amount"] is None or amount <= p["max_amount"]) and (not p["category"] or p["category"] == category):
            if hit is None or (p.get("org_id") == org_id and org_id is not None): hit = p
    steps = [s.strip() for s in ((hit or {}).get("steps") or "Finance").split(",") if s.strip()]
    if category == "Security" and "ISSO" not in steps: steps.append("ISSO")
    return steps

def users_groups(u):
    return set(u.get("group_list") or []) | ({"*"} if (u.get("is_admin") or u.get("is_platform_admin")) else set())

def current_step(rid):
    return q("SELECT * FROM fin_approvals WHERE subject_kind='request' AND subject_id=? AND decision='Pending' ORDER BY step LIMIT 1", (rid,), one=True)

def inbox_items(u):
    """Rows for approvals.inbox(): the current pending step of every PR in review whose group the user holds."""
    g = users_groups(u); out = []
    try:
        rows = q("SELECT r.id, r.number, r.title, r.requester, r.total_est, r.total_sel, a.group_name, a.assignee FROM fin_requests r JOIN fin_approvals a ON a.subject_kind='request' AND a.subject_id=r.id "
                 "AND a.id=(SELECT id FROM fin_approvals WHERE subject_kind='request' AND subject_id=r.id AND decision='Pending' ORDER BY step LIMIT 1) WHERE r.status='In review'")
    except Exception: return []
    for r in rows:
        if ("inbox_match" in HOOKS and HOOKS["inbox_match"](u, r)) or ("inbox_match" not in HOOKS and ("*" in g or r["group_name"] in g)):
            out.append({"kind": "finreq", "ref": r["id"], "title": f"{r['number']} {r['title']} (${amount_of(r):,.0f})", "by": r["requester"], "step": r["group_name"], "url": f"/finance/requests/{r['id']}"})
    return out

def snapshot(kind, ref):
    if kind == "finreq":
        o = dict(q("SELECT * FROM fin_requests WHERE id=?", (ref,), one=True) or {})
        o["lines"] = [dict(x) for x in q("SELECT description, part_no, qty, unit_cost, line_kind FROM fin_request_lines WHERE request_id=? ORDER BY line_no, id", (ref,))]
        o["approvals"] = [dict(x) for x in q("SELECT step, group_name, decision, approver FROM fin_approvals WHERE subject_kind='request' AND subject_id=? ORDER BY step", (ref,))]
        return o
    o = dict(q("SELECT * FROM fin_orders WHERE id=?", (ref,), one=True) or {})
    o["lines"] = [dict(x) for x in q("SELECT description, qty, unit_cost FROM fin_order_lines WHERE order_id=? ORDER BY id", (ref,))]
    return o

def _users():
    return [r["username"] for r in q("SELECT username FROM users ORDER BY lower(username)")]

# ---------- Procurement hub ----------
TABS = [("approvals", "Approvals"), ("invoices", "Invoices"), ("orders", "Purchase orders"), ("requests", "Purchase requests"), ("suggestions", "Suggested purchases")]
@router.get("/finance/procurement", response_class=HTMLResponse)
def procurement(request: Request, tab: str = "requests", msg: str = "", u=Depends(user)):
    _staff(u, PROC_VIEW)
    tab = tab if tab in dict(TABS) else "requests"
    reqs = q("SELECT r.*, v.name vendor, (SELECT number FROM fin_requests WHERE 0) x FROM fin_requests r LEFT JOIN vendors v ON v.id=r.vendor_id ORDER BY r.id DESC LIMIT 500")
    orders = q("SELECT o.*, v.name vendor, r.number pr_number FROM fin_orders o LEFT JOIN vendors v ON v.id=o.vendor_id LEFT JOIN fin_requests r ON r.id=o.request_id ORDER BY o.id DESC LIMIT 500")
    invs = q("SELECT i.*, o.po_number FROM fin_invoices i LEFT JOIN fin_orders o ON o.id=i.order_id ORDER BY i.id DESC LIMIT 500")
    sugg = q("SELECT * FROM fin_suggestions WHERE status IN ('New','Snoozed') AND (snooze_until IS NULL OR snooze_until<=?) ORDER BY need_by IS NULL, need_by, id LIMIT 500", (dt.date.today().isoformat(),))
    appr = [i for i in inbox_items(u)]
    kpi = {"open_pr": sum(1 for r in reqs if r["status"] in ("Draft", "In review", "Approved")), "review": sum(1 for r in reqs if r["status"] == "In review"),
           "open_po": sum(1 for o in orders if o["status"] in ("Issued", "Partially received")), "committed": sum(o["total"] or 0 for o in orders if o["status"] in ("Issued", "Partially received")),
           "suggested": len(sugg), "suggested_amt": sum(s["est_amount"] or 0 for s in sugg)}
    return render(request, "finance_procurement.html", u, tab=tab, tabs=TABS, reqs=reqs, orders=orders, invs=invs, sugg=sugg, appr=appr, kpi=kpi, msg=msg,
                  orgs=ten.writable_orgs(u), kinds=KINDS, cats=CATEGORIES, vendors=q("SELECT id, name FROM vendors ORDER BY lower(name)"),
                  policy=q("SELECT * FROM fin_policy WHERE active=1 ORDER BY min_amount"), can_create=_can(u, PROC_CREATE), can_fin=_can(u, ("Finance",)),
                  threshold=capex_threshold(), fstart=fiscal_start(), last_scan=setting("fin_last_scan", ""))

def _can(u, roles):
    if _nav.is_customer_only(u): return False
    if u.get("is_platform_admin") or u.get("is_admin"): return True
    return bool(set(roles) & set(u.get("group_list") or []))

def _create_pr(u, title, justification, kind, category, org_id, need_by=None, vendor_id=None, source="manual", source_ref=None, lines=(), project_id=None, ticket_id=None):
    num = _seq("PR")
    rid = ex("INSERT INTO fin_requests(org_id, number, title, justification, requester, kind, category, status, need_by, fy, vendor_id, project_id, ticket_id, source, source_ref, created) "
             "VALUES(?,?,?,?,?,?,?,'Draft',?,?,?,?,?,?,?,?)", (org_id, num, title[:200], justification[:4000], u["username"], kind, category, need_by, fy_of(need_by) if need_by else fy_of(dt.date.today()),
                                                                vendor_id, project_id, ticket_id, source, source_ref, now()))
    for i, ln in enumerate(lines, 1):
        ex("INSERT INTO fin_request_lines(request_id, line_no, description, part_no, qty, unit_cost, line_kind, fin_class, asset_id, contract_id, term_months) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           (rid, i, ln.get("description"), ln.get("part_no"), ln.get("qty", 1), ln.get("unit_cost", 0), ln.get("line_kind", "Hardware"),
            classify(ln.get("line_kind", "Hardware"), ln.get("unit_cost", 0), ln.get("fin_class")), ln.get("asset_id"), ln.get("contract_id"), ln.get("term_months")))
    recompute(rid); event("request", rid, u["username"], "created", f"{num} source={source}")
    audit(u, f"purchase request {num} created (source {source}) org={org_id}")
    return rid

@router.post("/finance/requests/new")
def pr_new(u=Depends(user), title: str = Form(...), justification: str = Form(""), kind: str = Form("Hardware"), category: str = Form("Network"), org_id: str = Form(""),
           need_by: str = Form(""), vendor_id: str = Form(""), description: str = Form(""), part_no: str = Form(""), qty: str = Form("1"), unit_cost: str = Form("0"), line_kind: str = Form("Hardware")):
    _staff(u, PROC_CREATE)
    if not title.strip(): return go("/finance/procurement", "A title is required")
    oid = ten.target_org(u, org_id)
    vid = int(vendor_id) if vendor_id.isdigit() and q("SELECT 1 FROM vendors WHERE id=?", (int(vendor_id),), one=True) else None
    lines = [{"description": description.strip() or title.strip(), "part_no": part_no.strip(), "qty": _num(qty, 1), "unit_cost": _num(unit_cost), "line_kind": line_kind if line_kind in LINE_KINDS else "Other"}] if (description.strip() or _num(unit_cost)) else []
    rid = _create_pr(u, title.strip(), justification.strip(), kind if kind in KINDS else "Other", category if category in CATEGORIES else "Other", oid, _date(need_by), vid, lines=lines)
    return go(f"/finance/requests/{rid}", "Purchase request created as Draft")

@router.get("/finance/requests/{rid}", response_class=HTMLResponse)
def pr_view(request: Request, rid: int, msg: str = "", u=Depends(user)):
    _staff(u, PROC_VIEW); r = _pr(u, rid)
    lines = q("SELECT l.*, a.name aname, c.name cname FROM fin_request_lines l LEFT JOIN assets a ON a.id=l.asset_id LEFT JOIN contracts c ON c.id=l.contract_id WHERE l.request_id=? ORDER BY l.line_no, l.id", (rid,))
    quotes = q("SELECT * FROM fin_quotes WHERE request_id=? ORDER BY total", (rid,))
    est = r["total_est"] or 0
    for qq in quotes: qq["delta"] = (qq["total"] or 0) - est; qq["expired"] = bool(qq["valid_until"] and qq["valid_until"] < dt.date.today().isoformat())
    steps = q("SELECT * FROM fin_approvals WHERE subject_kind='request' AND subject_id=? ORDER BY step", (rid,))
    cur = current_step(rid); g = users_groups(u)
    can_sign = bool(r["status"] == "In review" and cur and (HOOKS["may_sign"](u, r, cur)[0] if "may_sign" in HOOKS else ("*" in g or cur["group_name"] in g)) and r["requester"] != u["username"]
                    and u["username"] not in {s["approver"] for s in steps if s["decision"] != "Pending"})
    orders = q("SELECT * FROM fin_orders WHERE request_id=? ORDER BY id", (rid,))
    from .approvals import enforced
    return render(request, "finance_request.html", u, r=r, lines=lines, quotes=quotes, steps=steps, cur=cur, can_sign=can_sign, orders=orders, msg=msg,
                  vendors=q("SELECT id, name FROM vendors ORDER BY lower(name)"), line_kinds=LINE_KINDS, can_fin=_can(u, ("Finance",)), can_edit=_can(u, PROC_CREATE),
                  events=q("SELECT * FROM fin_events WHERE kind='request' AND ref_id=? ORDER BY id", (rid,)), esign=enforced(), stages=["Draft", "In review", "Approved", "Ordered", "Received", "Closed"])

@router.post("/finance/requests/{rid}/line")
def pr_line(rid: int, u=Depends(user), description: str = Form(""), part_no: str = Form(""), qty: str = Form("1"), unit_cost: str = Form("0"), line_kind: str = Form("Hardware"),
            fin_class: str = Form(""), asset_id: str = Form(""), contract_id: str = Form(""), term_months: str = Form(""), delete_id: str = Form("")):
    _staff(u, PROC_CREATE); r = _pr(u, rid, write=True)
    if r["status"] != "Draft": return go(f"/finance/requests/{rid}", "Lines can only change while the request is a Draft")
    if delete_id.isdigit():
        ex("DELETE FROM fin_request_lines WHERE id=? AND request_id=?", (int(delete_id), rid)); recompute(rid); event("request", rid, u["username"], "line removed", delete_id)
        return go(f"/finance/requests/{rid}", "Line removed")
    if not description.strip(): return go(f"/finance/requests/{rid}", "Describe the line item")
    lk = line_kind if line_kind in LINE_KINDS else "Other"; uc = _num(unit_cost)
    n = q("SELECT COALESCE(MAX(line_no),0)+1 n FROM fin_request_lines WHERE request_id=?", (rid,), one=True)["n"]
    ex("INSERT INTO fin_request_lines(request_id, line_no, description, part_no, qty, unit_cost, line_kind, fin_class, asset_id, contract_id, term_months) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
       (rid, n, description.strip()[:300], part_no.strip()[:80], _num(qty, 1), uc, lk, classify(lk, uc, fin_class or None),
        int(asset_id) if asset_id.isdigit() else None, int(contract_id) if contract_id.isdigit() else None, int(term_months) if term_months.isdigit() else None))
    recompute(rid); event("request", rid, u["username"], "line added", description.strip()[:200]); return go(f"/finance/requests/{rid}", "Line added")

@router.post("/finance/requests/{rid}/quote")
def pr_quote(rid: int, u=Depends(user), vendor_id: str = Form(""), vendor_name: str = Form(""), quote_no: str = Form(""), quote_date: str = Form(""), valid_until: str = Form(""),
             total: str = Form(...), notes: str = Form("")):
    _staff(u, PROC_CREATE); r = _pr(u, rid, write=True)
    if r["status"] not in ("Draft", "In review"): return go(f"/finance/requests/{rid}", "Quotes can be added until the request is approved")
    if q("SELECT COUNT(*) n FROM fin_quotes WHERE request_id=?", (rid,), one=True)["n"] >= 3: return go(f"/finance/requests/{rid}", "Compare up to 3 quotes; remove one first")
    vid = int(vendor_id) if vendor_id.isdigit() else None
    v = q("SELECT id, name FROM vendors WHERE id=?", (vid,), one=True) if vid else None
    name = (v or {}).get("name") or vendor_name.strip()
    if not name: return go(f"/finance/requests/{rid}", "Pick or type the vendor")
    ex("INSERT INTO fin_quotes(request_id, vendor_id, vendor_name, quote_no, quote_date, valid_until, total, notes, who, ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
       (rid, (v or {}).get("id"), name, quote_no.strip()[:60], _date(quote_date), _date(valid_until), _num(total), notes[:1000], u["username"], now()))
    event("request", rid, u["username"], "quote added", f"{name} ${_num(total):,.2f}"); audit(u, f"purchase request {r['number']}: quote from {name}")
    return go(f"/finance/requests/{rid}#quotes", "Quote added")

@router.post("/finance/requests/{rid}/quote/{qid}/select")
def pr_quote_select(rid: int, qid: int, u=Depends(user)):
    _staff(u, PROC_CREATE); r = _pr(u, rid, write=True)
    if r["status"] not in ("Draft", "In review"): return go(f"/finance/requests/{rid}", "The winning quote is locked once the request is approved")
    qq = q("SELECT * FROM fin_quotes WHERE id=? AND request_id=?", (qid, rid), one=True)
    if not qq: raise HTTPException(404, "Quote not found")
    ex("UPDATE fin_quotes SET status='Received', selected_by=NULL, selected_ts=NULL WHERE request_id=? AND status='Selected'", (rid,))
    ex("UPDATE fin_quotes SET status='Selected', selected_by=?, selected_ts=? WHERE id=?", (u["username"], now(), qid))
    if qq.get("vendor_id"): ex("UPDATE fin_requests SET vendor_id=? WHERE id=?", (qq["vendor_id"], rid))
    recompute(rid); event("request", rid, u["username"], "quote selected", f"{qq['vendor_name']} ${qq['total'] or 0:,.2f}")
    audit(u, f"purchase request {r['number']}: selected quote {qid} ({qq['vendor_name']})"); return go(f"/finance/requests/{rid}#quotes", f"Selected {qq['vendor_name']}")

@router.post("/finance/requests/{rid}/submit")
def pr_submit(rid: int, u=Depends(user)):
    _staff(u, PROC_CREATE); r = _pr(u, rid, write=True)
    if r["status"] != "Draft": return go(f"/finance/requests/{rid}", "Only a Draft can be submitted")
    if not q("SELECT 1 FROM fin_request_lines WHERE request_id=?", (rid,), one=True): return go(f"/finance/requests/{rid}", "Add at least one line item first")
    nq = q("SELECT COUNT(*) n FROM fin_quotes WHERE request_id=?", (rid,), one=True)["n"]
    if nq and not q("SELECT 1 FROM fin_quotes WHERE request_id=? AND status='Selected'", (rid,), one=True): return go(f"/finance/requests/{rid}", "Select the winning quote before submitting")
    plan = HOOKS["submit"](u, r) if "submit" in HOOKS else None
    if plan and plan.get("error"): return go(f"/finance/requests/{rid}", plan["error"])
    chain = plan["steps"] if plan else [{"label": f"Step {i}: {g}", "group_name": g, "assignee": None} for i, g in enumerate(policy_steps(amount_of(r), r["category"], r.get("org_id")), 1)]
    steps = [c["label"] if c.get("assignee") else c["group_name"] for c in chain]
    ex("DELETE FROM fin_approvals WHERE subject_kind='request' AND subject_id=? AND decision='Pending'", (rid,))
    base = q("SELECT COALESCE(MAX(step),0) n FROM fin_approvals WHERE subject_kind='request' AND subject_id=?", (rid,), one=True)["n"]
    for i, c in enumerate(chain, 1):
        ex("INSERT INTO fin_approvals(org_id, subject_kind, subject_id, step, label, group_name, assignee) VALUES(?,?,?,?,?,?,?)",
           (r.get("org_id"), "request", rid, base + i, c["label"] if plan else f"Step {i}: {c['group_name']}", c["group_name"], c.get("assignee")))
    ex("UPDATE fin_requests SET status='In review', submitted_ts=? WHERE id=?", (now(), rid))
    event("request", rid, u["username"], "submitted", "approval path: " + " -> ".join(steps)); audit(u, f"purchase request {r['number']} submitted (${amount_of(r):,.2f}; steps {', '.join(steps)})")
    from . import approvals; approvals.open_request("finreq", rid, r["title"], u)
    return go(f"/finance/requests/{rid}", "Submitted for approval: " + " -> ".join(steps))

@router.post("/finance/requests/{rid}/decide")
def pr_decide(rid: int, u=Depends(user), decision: str = Form(...), comment: str = Form(""), password: str = Form("")):
    _staff(u, PROC_VIEW); r = _pr(u, rid)
    if decision not in ("Approved", "Rejected", "Returned"): raise HTTPException(400, "Unknown decision")
    cur = current_step(rid)
    if r["status"] != "In review" or not cur: return go(f"/finance/requests/{rid}", "Nothing to approve")
    g = users_groups(u); obo = None
    if "may_sign" in HOOKS:
        ok, obo, why = HOOKS["may_sign"](u, r, cur)
        if not ok: raise HTTPException(403, why)
    elif not ("*" in g or cur["group_name"] in g): raise HTTPException(403, f"This step needs the {cur['group_name']} group")
    if r["requester"] == u["username"]: return go(f"/finance/requests/{rid}", "Separation of duties: you can't approve your own request")
    if q("SELECT 1 FROM fin_approvals WHERE subject_kind='request' AND subject_id=? AND approver=? AND decision!='Pending'", (rid, u["username"]), one=True):
        return go(f"/finance/requests/{rid}", "Separation of duties: you already signed an earlier step of this request")
    if decision != "Approved" and not comment.strip(): return go(f"/finance/requests/{rid}", "A comment is required to reject or return a request")
    from . import approvals
    rec, err = approvals.sign(u, password, "finreq", rid, decision, (f"on behalf of {obo}" + (f": {comment}" if comment else "")) if obo else comment)
    if err: return go(f"/finance/requests/{rid}", err)
    ex("UPDATE fin_approvals SET decision=?, approver=?, ts=?, comment=?, esign_id=? WHERE id=?", (decision, u["username"], now(), comment[:1000], (rec or {}).get("id"), cur["id"]))
    if obo: ex("UPDATE fin_approvals SET on_behalf_of=? WHERE id=?", (obo, cur["id"]))
    if decision == "Rejected": ex("UPDATE fin_requests SET status='Rejected' WHERE id=?", (rid,))
    elif decision == "Returned":
        ex("DELETE FROM fin_approvals WHERE subject_kind='request' AND subject_id=? AND decision='Pending'", (rid,)); ex("UPDATE fin_requests SET status='Draft' WHERE id=?", (rid,))
    elif not current_step(rid): ex("UPDATE fin_requests SET status='Approved', approved_ts=? WHERE id=?", (now(), rid))
    event("request", rid, u["username"], f"step {cur['step']} {decision.lower()}", f"{cur['group_name']}" + (f" e-sign #{rec['id']}" if rec else "") + (f": {comment[:200]}" if comment else ""))
    audit(u, f"purchase request {r['number']} step {cur['step']} ({cur['group_name']}) {decision}")
    st = q("SELECT status FROM fin_requests WHERE id=?", (rid,), one=True)["status"]
    return go(f"/finance/requests/{rid}", f"{decision}. Request is now {st}")

@router.post("/finance/requests/{rid}/cancel")
def pr_cancel(rid: int, u=Depends(user), comment: str = Form("")):
    _staff(u, PROC_CREATE); r = _pr(u, rid, write=True)
    if r["status"] not in ("Draft", "In review", "Approved"): return go(f"/finance/requests/{rid}", "Only open requests can be cancelled")
    if r["requester"] != u["username"] and not _can(u, ("Finance",)): raise HTTPException(403, "Only the requester or Finance can cancel")
    ex("UPDATE fin_requests SET status='Cancelled', closed_ts=? WHERE id=?", (now(), rid)); ex("DELETE FROM fin_approvals WHERE subject_kind='request' AND subject_id=? AND decision='Pending'", (rid,))
    event("request", rid, u["username"], "cancelled", comment[:300]); audit(u, f"purchase request {r['number']} cancelled"); return go(f"/finance/requests/{rid}", "Cancelled")

# ---------- Purchase orders ----------
@router.post("/finance/requests/{rid}/order")
def po_issue(rid: int, u=Depends(user), po_number: str = Form(""), terms: str = Form("Net 30"), ship_to: str = Form(""), password: str = Form("")):
    _staff(u, ("Finance",)); r = _pr(u, rid, write=True)
    if r["status"] != "Approved": return go(f"/finance/requests/{rid}", "A purchase order can only be issued for an Approved request")
    if setting("fin_sod_po", "on") == "on" and q("SELECT 1 FROM fin_approvals WHERE subject_kind='request' AND subject_id=? AND approver=?", (rid, u["username"]), one=True):
        return go(f"/finance/requests/{rid}", "Separation of duties: an approver of this request can't also issue its purchase order")
    from . import approvals
    num = po_number.strip()[:40]
    if num and q("SELECT 1 FROM fin_orders WHERE po_number=?", (num,), one=True): return go(f"/finance/requests/{rid}", "That PO number is already used")
    num = num or _seq("PO")
    sel = q("SELECT * FROM fin_quotes WHERE request_id=? AND status='Selected'", (rid,), one=True)
    lines = q("SELECT * FROM fin_request_lines WHERE request_id=? ORDER BY line_no, id", (rid,))
    est = sum((l["qty"] or 0) * (l["unit_cost"] or 0) for l in lines); total = (sel or {}).get("total") or est
    f = (total / est) if est else 1.0
    cls = "capex" if any(l["fin_class"] == "capex" for l in lines) else "opex"
    oid = ex("INSERT INTO fin_orders(org_id, po_number, request_id, quote_id, vendor_id, status, issued_date, issued_by, terms, ship_to, total, charge_code_id, fy, category, fin_class, project_id, created) "
             "VALUES(?,?,?,?,?,'Issued',?,?,?,?,?,?,?,?,?,?,?)", (r.get("org_id"), num, rid, (sel or {}).get("id"), (sel or {}).get("vendor_id") or r.get("vendor_id"), dt.date.today().isoformat(),
                                                                  u["username"], terms[:80], ship_to[:200], round(total, 2), r.get("charge_code_id"), fy_of(dt.date.today()), r["category"], cls, r.get("project_id"), now()))
    for l in lines:
        ex("INSERT INTO fin_order_lines(order_id, request_line_id, description, part_no, qty, unit_cost, line_kind, fin_class, contract_id, term_months, ref_asset_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           (oid, l["id"], l["description"], l["part_no"], l["qty"], round((l["unit_cost"] or 0) * f, 2), l["line_kind"], l["fin_class"], l["contract_id"], l["term_months"], l["asset_id"]))
        if l["contract_id"]: ex("UPDATE contracts SET order_id=?, request_id=? WHERE id=?", (oid, rid, l["contract_id"]))
    rec, err = approvals.sign(u, password, "finpo", oid, "Issued", f"{num} for {r['number']}")
    if err:
        ex("DELETE FROM fin_order_lines WHERE order_id=?", (oid,)); ex("DELETE FROM fin_orders WHERE id=?", (oid,))
        return go(f"/finance/requests/{rid}", err)
    ex("UPDATE fin_requests SET status='Ordered' WHERE id=?", (rid,))
    event("request", rid, u["username"], "PO issued", num); event("order", oid, u["username"], "issued", f"{num} ${total:,.2f}" + (f" e-sign #{rec['id']}" if rec else ""))
    audit(u, f"purchase order {num} issued for {r['number']} (${total:,.2f})"); return go(f"/finance/orders/{oid}", f"Purchase order {num} issued")

@router.get("/finance/orders/{oid}", response_class=HTMLResponse)
def po_view(request: Request, oid: int, msg: str = "", u=Depends(user)):
    _staff(u, PROC_VIEW); o = _po(u, oid)
    lines = q("SELECT l.*, c.name cname, c.renewal_date FROM fin_order_lines l LEFT JOIN contracts c ON c.id=l.contract_id WHERE l.order_id=? ORDER BY l.id", (oid,))
    rec = q("SELECT r.*, l.description FROM fin_receipts r JOIN fin_order_lines l ON l.id=r.order_line_id WHERE l.order_id=? ORDER BY r.id", (oid,))
    invs = q("SELECT * FROM fin_invoices WHERE order_id=? ORDER BY id", (oid,))
    pr = q("SELECT id, number, title FROM fin_requests WHERE id=?", (o["request_id"],), one=True) if o.get("request_id") else None
    v = q("SELECT id, name FROM vendors WHERE id=?", (o["vendor_id"],), one=True) if o.get("vendor_id") else None
    return render(request, "finance_order.html", u, o=o, lines=lines, rec=rec, invs=invs, pr=pr, v=v, msg=msg, can_fin=_can(u, ("Finance",)), can_recv=_can(u, RECEIVE),
                  events=q("SELECT * FROM fin_events WHERE kind='order' AND ref_id=? ORDER BY id", (oid,)))

def receive_line(u, o, line, qty, serials, tags, state, site, note=""):
    """Receive qty of a PO line. Hardware -> one CMDB asset per unit (idempotent on serial); Renewal -> contract renewal date moves by term."""
    qty = min(qty, (line["qty"] or 0) - (line["received_qty"] or 0))
    if qty <= 0: return []
    state = state if state in ("Received", "In Stock") else "In Stock"
    aids = []
    if line["line_kind"] == "Hardware":
        v = q("SELECT name FROM vendors WHERE id=?", (o["vendor_id"],), one=True) if o.get("vendor_id") else None
        for i in range(int(qty)):
            sn = serials[i] if i < len(serials) else ""
            tag = tags[i] if i < len(tags) else ""
            ex_row = q("SELECT id FROM assets WHERE serial=? AND serial!='' AND IFNULL(org_id,0)=IFNULL(?,0)", (sn, o.get("org_id")), one=True) if sn else None
            name = f"{(line['part_no'] or line['description'] or 'item')[:40]}-{sn or tag or (o['po_number'] + '-' + str(line['id']) + '-' + str(i + 1 + int(line['received_qty'] or 0)))}"
            if ex_row:
                aid = ex_row["id"]
                ex("UPDATE assets SET lifecycle_state=?, po_ref=?, asset_tag=COALESCE(NULLIF(?,''),asset_tag), stock_location=COALESCE(NULLIF(?,''),stock_location), cost=?, lifecycle_updated=? WHERE id=?",
                   (state, o["po_number"], tag, site, line["unit_cost"], now(), aid))
            else:
                aid = ex("INSERT INTO assets(name, type, vendor, model, serial, site, cost, org_id, lifecycle_state, asset_tag, po_ref, stock_location, lifecycle_updated, demo) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)",
                         (name, "Hardware", (v or {}).get("name"), line["part_no"] or line["description"], sn, site or None, line["unit_cost"], o.get("org_id"), state, tag or None, o["po_number"], site or None, now()))
            ex("INSERT INTO stock_events(asset_id, ts, actor, old_state, new_state, note) VALUES(?,?,?,?,?,?)", (aid, now(), u["username"], "Ordered", state, f"received on {o['po_number']}"))
            try:
                ex("INSERT INTO asset_property(asset_id, property_tag, acq_date, acq_cost, po_number, capitalized, useful_life_years, order_line_id, updated_by, updated_ts) VALUES(?,?,?,?,?,?,5,?,?,?) "
                   "ON CONFLICT(asset_id) DO UPDATE SET po_number=excluded.po_number, acq_cost=excluded.acq_cost, acq_date=excluded.acq_date, order_line_id=excluded.order_line_id, capitalized=excluded.capitalized",
                   (aid, tag or None, dt.date.today().isoformat(), line["unit_cost"], o["po_number"], 1 if (line["unit_cost"] or 0) >= capex_threshold() else 0, line["id"], u["username"], now()))
            except Exception: pass
            aids.append(aid)
    if line["line_kind"] == "Renewal" and line.get("contract_id"):
        c = q("SELECT * FROM contracts WHERE id=?", (line["contract_id"],), one=True)
        if c:
            base = dt.date.fromisoformat(c["renewal_date"][:10]) if c.get("renewal_date") else dt.date.today()
            m = int(line.get("term_months") or 12); y, mo = divmod(base.month - 1 + m, 12)
            import calendar
            new = dt.date(base.year + y, mo + 1, min(base.day, calendar.monthrange(base.year + y, mo + 1)[1])).isoformat()
            ex("UPDATE contracts SET renewal_date=?, cost=?, order_id=? WHERE id=?", (new, round((line["qty"] or 1) * (line["unit_cost"] or 0), 2), o["id"], c["id"]))
            event("order", o["id"], u["username"], "contract renewed", f"{c['name']}: renewal {c.get('renewal_date') or '-'} -> {new}")
            audit(u, f"contract {c['id']} {c['name']} renewal date {c.get('renewal_date') or '-'} -> {new} via {o['po_number']}")
            ex("UPDATE fin_suggestions SET status='Completed', updated=? WHERE ref_kind='contract' AND ref_id=? AND status IN ('New','Accepted','Snoozed')", (now(), c["id"]))
    ex("UPDATE fin_order_lines SET received_qty=COALESCE(received_qty,0)+? WHERE id=?", (qty, line["id"]))
    ex("INSERT INTO fin_receipts(order_line_id, qty, received_by, ts, serials, asset_ids, note) VALUES(?,?,?,?,?,?,?)",
       (line["id"], qty, u["username"], now(), ",".join(serials[:int(qty)]), ",".join(map(str, aids)), note[:300]))
    if line.get("ref_asset_id"): ex("UPDATE fin_suggestions SET status='Completed', updated=? WHERE ref_kind='asset' AND ref_id=? AND status IN ('New','Accepted','Snoozed')", (now(), line["ref_asset_id"]))
    event("order", o["id"], u["username"], "received", f"{qty:g} x {line['description']}" + (f" -> assets {','.join(map(str, aids))}" if aids else ""))
    if aids and "received" in HOOKS: HOOKS["received"](u, o, line, aids)
    return aids

def _order_status(oid):
    o = q("SELECT * FROM fin_orders WHERE id=?", (oid,), one=True)
    L = q("SELECT qty, received_qty FROM fin_order_lines WHERE order_id=?", (oid,))
    full = all((x["received_qty"] or 0) >= (x["qty"] or 0) for x in L); part = any((x["received_qty"] or 0) > 0 for x in L)
    paid = q("SELECT COALESCE(SUM(amount),0) s FROM fin_invoices WHERE order_id=? AND status='Paid'", (oid,), one=True)["s"]
    st = "Closed" if full and paid >= (o["total"] or 0) - 0.01 else "Received" if full else "Partially received" if part else "Issued"
    if st != o["status"]:
        ex("UPDATE fin_orders SET status=?, received_date=COALESCE(received_date, CASE WHEN ? IN ('Received','Closed') THEN ? END), closed_ts=CASE WHEN ?='Closed' THEN ? ELSE closed_ts END WHERE id=?",
           (st, st, dt.date.today().isoformat(), st, now(), oid))
        if o.get("request_id"):
            ex("UPDATE fin_requests SET status=?, closed_ts=CASE WHEN ?='Closed' THEN ? ELSE closed_ts END WHERE id=?", ({"Issued": "Ordered"}.get(st, st), st, now(), o["request_id"]))
    return st

@router.post("/finance/orders/{oid}/receive")
async def po_receive(request: Request, oid: int, u=Depends(user)):
    _staff(u, RECEIVE); o = _po(u, oid, write=True)
    f = await request.form(); back = str(f.get("back") or f"/finance/orders/{oid}")
    back = back if back.startswith("/") and not back.startswith("//") else f"/finance/orders/{oid}"
    if o["status"] not in ("Issued", "Partially received"): return go(back, "This purchase order is not open for receiving")
    state = str(f.get("state") or "In Stock"); site = str(f.get("site") or "").strip()[:80]; made = 0; got = 0
    for line in q("SELECT * FROM fin_order_lines WHERE order_id=? ORDER BY id", (oid,)):
        n = _num(f.get(f"qty_{line['id']}") or 0)
        if n <= 0: continue
        sp = lambda k: [s.strip() for s in str(f.get(k) or "").replace(",", "\n").splitlines() if s.strip()]
        made += len(receive_line(u, o, line, n, sp(f"serials_{line['id']}"), sp(f"tags_{line['id']}"), state, site, str(f.get("note") or ""))); got += 1
    if not got: return go(back, "Enter a quantity to receive")
    st = _order_status(oid); audit(u, f"purchase order {o['po_number']} received ({made} CMDB asset(s) created/updated) -> {st}")
    return go(back, f"Received on {o['po_number']}: {made} CMDB asset(s) created/updated. PO is {st}")

@router.post("/finance/orders/{oid}/invoice")
def po_invoice(oid: int, u=Depends(user), invoice_no: str = Form(...), invoice_date: str = Form(""), amount: str = Form(...)):
    _staff(u, ("Finance",)); o = _po(u, oid, write=True)
    if o["status"] in ("Cancelled",): return go(f"/finance/orders/{oid}", "Order cancelled")
    amt = _num(amount); tol = float(setting("fin_match_tolerance_pct", "2") or 2) / 100
    billed = q("SELECT COALESCE(SUM(amount),0) s FROM fin_invoices WHERE order_id=? AND status!='Disputed'", (oid,), one=True)["s"] + amt
    recv_val = q("SELECT COALESCE(SUM(received_qty*unit_cost),0) s FROM fin_order_lines WHERE order_id=?", (oid,), one=True)["s"]
    flags = []
    if billed > (o["total"] or 0) * (1 + tol) + 0.01: flags.append(f"billed ${billed:,.2f} exceeds PO ${o['total'] or 0:,.2f} (+{tol*100:g}% tolerance)")
    if billed > recv_val * (1 + tol) + 0.01: flags.append(f"billed ${billed:,.2f} exceeds received value ${recv_val:,.2f}")
    st = "Disputed" if flags else "Matched"
    iid = ex("INSERT INTO fin_invoices(org_id, order_id, invoice_no, invoice_date, amount, status, match_flags, who, ts) VALUES(?,?,?,?,?,?,?,?,?)",
             (o.get("org_id"), oid, invoice_no.strip()[:60], _date(invoice_date) or dt.date.today().isoformat(), amt, st, "; ".join(flags), u["username"], now()))
    event("order", oid, u["username"], f"invoice {st.lower()}", f"{invoice_no} ${amt:,.2f}" + (f" ({'; '.join(flags)})" if flags else ""))
    audit(u, f"invoice {invoice_no} on {o['po_number']}: three-way match {st}"); return go(f"/finance/orders/{oid}", f"Invoice {invoice_no}: {st}" + (f" - {flags[0]}" if flags else " (PO, receipt and invoice agree)"))

@router.post("/finance/invoices/{iid}/pay")
def inv_pay(iid: int, u=Depends(user)):
    _staff(u, ("Finance",))
    i = q("SELECT * FROM fin_invoices WHERE id=?", (iid,), one=True)
    if not i: raise HTTPException(404, "Invoice not found")
    o = _po(u, i["order_id"], write=True)
    if i["status"] != "Matched": return go(f"/finance/orders/{o['id']}", "Only a matched invoice can be marked paid (resolve disputes first)")
    ex("UPDATE fin_invoices SET status='Paid', paid_date=? WHERE id=?", (dt.date.today().isoformat(), iid))
    st = _order_status(o["id"]); event("order", o["id"], u["username"], "invoice paid", i["invoice_no"]); audit(u, f"invoice {i['invoice_no']} on {o['po_number']} paid -> PO {st}")
    return go(f"/finance/orders/{o['id']}", f"Invoice paid. PO is {st}")

@router.post("/finance/policy")
async def policy_save(request: Request, u=Depends(user)):
    _staff(u, ("Finance", "Admin"))
    if not u.get("is_platform_admin"): require(u, "Finance")
    f = await request.form()
    if f.get("capex_threshold") is not None: setset("fin_capex_threshold", str(_num(f.get("capex_threshold"), 5000)))
    if str(f.get("fiscal_start_month") or "").isdigit() and 1 <= int(f.get("fiscal_start_month")) <= 12: setset("fiscal_start_month", str(int(f.get("fiscal_start_month"))))
    for p in q("SELECT id FROM fin_policy WHERE active=1"):
        s = f.get(f"steps_{p['id']}")
        if s is not None:
            steps = ",".join(x.strip() for x in str(s).split(",") if x.strip() in ("Admin", "Finance", "ISSO", "Network", "PM", "Server")) or "Finance"
            ex("UPDATE fin_policy SET steps=? WHERE id=?", (steps, p["id"]))
    audit(u, "finance procurement policy updated (thresholds / approval steps / fiscal start)"); return go("/finance/procurement?tab=approvals", "Policy saved")

# ---------- Suggestion engine ----------
def scan():
    """Idempotent: one suggestion per (kind, source row, date). Read unscoped (background or Refresh), org_id carried from the source."""
    today = dt.date.today(); horizon = (today + dt.timedelta(days=int(setting("fin_horizon_days", "730") or 730))).isoformat()
    win = (today + dt.timedelta(days=int(setting("fin_renewal_window_days", "120") or 120))).isoformat(); n = 0
    def put(kind, ref_kind, ref_id, date, title, amt, cls, org, need_by, detail=""):
        nonlocal n
        key = f"{kind}:{ref_kind}:{ref_id}:{date}"
        with conn() as c:
            cur = c.execute("INSERT OR IGNORE INTO fin_suggestions(org_id, kind, ref_kind, ref_id, title, est_amount, fin_class, need_by, fy, status, dedupe_key, detail, created, updated) "
                            "VALUES(?,?,?,?,?,?,?,?,?,'New',?,?,?,?)", (org, kind, ref_kind, ref_id, title[:200], round(amt or 0, 2), cls, need_by, fy_of(need_by) if need_by else None, key, detail, now(), now()))
            n += cur.rowcount
            c.execute("UPDATE fin_suggestions SET title=?, est_amount=?, updated=? WHERE dedupe_key=? AND status='New'", (title[:200], round(amt or 0, 2), now(), key))
    with ten.as_org_scope(None):
        busy_a = {r["asset_id"] for r in q("SELECT l.asset_id FROM fin_request_lines l JOIN fin_requests r ON r.id=l.request_id WHERE l.asset_id IS NOT NULL AND r.status NOT IN ('Cancelled','Rejected')")}
        busy_c = {r["contract_id"] for r in q("SELECT l.contract_id FROM fin_request_lines l JOIN fin_requests r ON r.id=l.request_id WHERE l.contract_id IS NOT NULL AND r.status NOT IN ('Cancelled','Rejected','Closed')")}
        for a in q("SELECT id, name, vendor, model, cost, eol_date, org_id FROM assets WHERE eol_date IS NOT NULL AND eol_date!='' AND eol_date<=? AND COALESCE(lifecycle_state,'') NOT IN ('Retired','Wiped','Disposed')", (horizon,)):
            if a["id"] in busy_a: continue
            nb = (dt.date.fromisoformat(a["eol_date"][:10]) - dt.timedelta(days=120)).isoformat()
            put("eol", "asset", a["id"], a["eol_date"][:10], f"Replace {a['name']} ({a['model'] or a['vendor'] or 'hardware'}) - end of life {a['eol_date'][:10]}", a["cost"] or 0, classify("Hardware", a["cost"] or 0), a["org_id"], max(nb, today.isoformat()))
        for c in q("SELECT id, name, vendor, kind, cost, renewal_date, org_id, fin_class FROM contracts WHERE renewal_date IS NOT NULL AND renewal_date!='' AND renewal_date<=?", (win,)):
            if c["id"] in busy_c: continue
            nb = (dt.date.fromisoformat(c["renewal_date"][:10]) - dt.timedelta(days=45)).isoformat()
            put("renewal", "contract", c["id"], c["renewal_date"][:10], f"Renew {c['name']} ({c['vendor'] or c['kind'] or 'contract'}) - renews {c['renewal_date'][:10]}", c["cost"] or 0, c.get("fin_class") or "opex", c["org_id"], max(nb, today.isoformat()))
        try:
            for c in q("SELECT c.id, c.carrier, c.circuit_id, c.monthly_cost, c.renewal_date, a.org_id FROM circuits c LEFT JOIN assets a ON a.id=c.asset_id WHERE c.renewal_date IS NOT NULL AND c.renewal_date!='' AND c.renewal_date<=? AND c.contract_id IS NULL", (win,)):
                put("renewal", "circuit", c["id"], c["renewal_date"][:10], f"Renew circuit {c['carrier'] or ''} {c['circuit_id'] or ''} - renews {c['renewal_date'][:10]}", (c["monthly_cost"] or 0) * 12, "opex", c["org_id"], c["renewal_date"][:10])
        except Exception: pass
        try:
            for s in q("SELECT e.id, e.qty, e.unit_cost, e.end_date, e.vendor, p.name pname, p.org_id FROM sam_entitlements e LEFT JOIN sam_products p ON p.id=e.product_id WHERE e.end_date IS NOT NULL AND e.end_date!='' AND e.end_date<=?", (win,)):
                put("license", "sam_entitlement", s["id"], s["end_date"][:10], f"Renew license {s['pname'] or s['vendor'] or ''} x{s['qty'] or 0} - expires {s['end_date'][:10]}", (s["qty"] or 0) * (s["unit_cost"] or 0), "opex", s.get("org_id"), s["end_date"][:10])
        except Exception: pass
        try:
            cut = (today + dt.timedelta(days=60)).isoformat(); cost = float(setting("fin_cert_default_cost", "0") or 0)
            for c in q("SELECT c.id, c.name, c.host, c.not_after, a.org_id FROM certs c LEFT JOIN assets a ON a.id=c.asset_id WHERE c.not_after IS NOT NULL AND c.not_after!='' AND substr(c.not_after,1,10)<=?", (cut,)):
                put("cert", "cert", c["id"], str(c["not_after"])[:10], f"Renew certificate {c['name'] or c['host'] or ''} - expires {str(c['not_after'])[:10]}", cost, "opex", c["org_id"], str(c["not_after"])[:10])
        except Exception: pass
        for c in q("SELECT c.id, c.name, c.cost, c.renewal_date, c.org_id, a.name aname FROM contracts c JOIN assets a ON a.id=c.asset_id WHERE a.lifecycle_state IN ('Retired','Wiped','Disposed') AND c.renewal_date>=?", (today.isoformat(),)):
            put("savings", "contract", c["id"], c["renewal_date"][:10], f"Cancel {c['name']} at renewal - {c['aname']} is retired (planned decommission)", -(c["cost"] or 0), "opex", c["org_id"], c["renewal_date"][:10])
    setset("fin_last_scan", now())
    return n

_last = [0.0]
def tick():
    import time
    if time.time() - _last[0] < 3600: return
    _last[0] = time.time(); scan()

@router.post("/finance/suggestions/refresh")
def sugg_refresh(u=Depends(user)):
    _staff(u, PROC_CREATE); n = scan(); audit(u, f"procurement suggestions refreshed ({n} new)")
    return go("/finance/procurement?tab=suggestions", f"Scanned CMDB end of life, renewals, licenses and certificates: {n} new suggestion(s)")

@router.post("/finance/suggestions/{sid}/pr")
def sugg_pr(sid: int, u=Depends(user)):
    """1-click Create Draft PR (idempotent: an accepted suggestion opens its existing PR)."""
    _staff(u, PROC_CREATE)
    s = q("SELECT * FROM fin_suggestions WHERE id=?", (sid,), one=True)
    if not s: raise HTTPException(404, "Suggestion not found")
    if s.get("request_id"): return go(f"/finance/requests/{s['request_id']}", "Already turned into a purchase request")
    if s["kind"] == "savings": return go("/finance/procurement?tab=suggestions", "Savings suggestions are actions at renewal, not purchases")
    if not u.get("is_platform_admin"): ten.owned_write(u, s.get("org_id"))
    line = {"description": s["title"], "qty": 1, "unit_cost": s["est_amount"] or 0}
    kind, cat = "Hardware", "Hardware refresh"
    if s["ref_kind"] == "asset":
        a = q("SELECT * FROM assets WHERE id=?", (s["ref_id"],), one=True) or {}
        line.update(description=f"Replacement for {a.get('name', '')} ({a.get('model') or 'hardware'})", part_no=a.get("model") or "", line_kind="Hardware", asset_id=s["ref_id"])
    elif s["ref_kind"] == "contract":
        c = q("SELECT * FROM contracts WHERE id=?", (s["ref_id"],), one=True) or {}
        line.update(description=f"Renewal: {c.get('name', '')}", line_kind="Renewal", contract_id=s["ref_id"], term_months=12, fin_class=c.get("fin_class") or "opex"); kind, cat = "Support / Renewal", c.get("category") or "Other"
    elif s["ref_kind"] in ("circuit",): line.update(line_kind="Renewal", fin_class="opex"); kind, cat = "Circuit", "Network"
    else: line.update(line_kind="License", fin_class="opex"); kind, cat = "License / Subscription", "Software"
    vid = None
    if s["ref_kind"] == "contract":
        vn = (q("SELECT vendor FROM contracts WHERE id=?", (s["ref_id"],), one=True) or {}).get("vendor")
        vid = (q("SELECT id FROM vendors WHERE lower(name)=lower(?)", (vn or "",), one=True) or {}).get("id")
    rid = _create_pr(u, s["title"], f"Raised from the live suggestion engine ({s['kind']}): {s['title']}", kind, cat if cat in CATEGORIES else "Other", s.get("org_id"),
                     s.get("need_by"), vid, source=s["kind"], source_ref=s["dedupe_key"], lines=[line])
    ex("UPDATE fin_suggestions SET status='Accepted', request_id=?, updated=? WHERE id=?", (rid, now(), sid))
    return go(f"/finance/requests/{rid}", "Draft purchase request created from the suggestion - review lines, add quotes, then submit")

@router.post("/finance/suggestions/{sid}/dismiss")
def sugg_dismiss(sid: int, u=Depends(user), action: str = Form("dismiss")):
    _staff(u, PROC_CREATE)
    s = q("SELECT * FROM fin_suggestions WHERE id=?", (sid,), one=True)
    if not s: raise HTTPException(404, "Suggestion not found")
    if not u.get("is_platform_admin"): ten.owned_write(u, s.get("org_id"))
    if action.startswith("snooze"):
        d = 90 if action == "snooze90" else 30
        ex("UPDATE fin_suggestions SET status='Snoozed', snooze_until=?, updated=? WHERE id=?", ((dt.date.today() + dt.timedelta(days=d)).isoformat(), now(), sid))
    else: ex("UPDATE fin_suggestions SET status='Dismissed', updated=? WHERE id=?", (now(), sid))
    audit(u, f"procurement suggestion {sid} {action}"); return go("/finance/procurement?tab=suggestions", "Updated")

# ---------- Capital budget ----------
GROUPS = [("cost_center", "Cost center"), ("customer", "Customer"), ("project", "Project"), ("quarter", "Fiscal quarter")]
def capital_lines(fy):
    """Every planned / committed / actual / recurring amount for the fiscal year, each traced to its source (read through SCOPE_HOOK)."""
    start = fiscal_start(); lo, hi = fy_start_date(fy, start).isoformat(), fy_start_date(fy + 1, start).isoformat(); L = []
    orgs = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    try: ccs = {c["id"]: c["code"] for c in ten.q_raw("SELECT id, code FROM charge_codes")}
    except Exception: ccs = {}
    projs = {p["id"]: p["name"] for p in q("SELECT id, name FROM projects")}
    def add(src, ref, title, cls, stage, amt, d, org, cc, proj, href):
        if not d or not (lo <= str(d)[:10] < hi): return
        L.append(dict(source=src, ref=ref, title=title, fin_class=cls, stage=stage, amount=round(amt or 0, 2), date=str(d)[:10], quarter=f"Q{quarter_of(d, start)}",
                      customer=orgs.get(org, "Internal / unassigned"), cost_center=ccs.get(cc, "Unassigned"), project=projs.get(proj, "No project"), href=href))
    taken_a, taken_c = set(), set()
    for r in q("SELECT * FROM fin_requests WHERE status IN ('Draft','In review','Approved')"):
        d = r["need_by"] or (r["created"] or "")[:10]
        for l in q("SELECT * FROM fin_request_lines WHERE request_id=?", (r["id"],)):
            f = (r["total_sel"] / r["total_est"]) if (r["total_sel"] and r["total_est"]) else 1
            add("PR", r["number"], l["description"] or r["title"], l["fin_class"] or classify(l["line_kind"], l["unit_cost"]), "Requested" if r["status"] != "Draft" else "Planned",
                (l["qty"] or 0) * (l["unit_cost"] or 0) * f, d, r["org_id"], r["charge_code_id"], r["project_id"], f"/finance/requests/{r['id']}")
            if l["asset_id"]: taken_a.add(l["asset_id"])
            if l["contract_id"]: taken_c.add(l["contract_id"])
    for o in q("SELECT * FROM fin_orders WHERE status!='Cancelled'"):
        for l in q("SELECT * FROM fin_order_lines WHERE order_id=?", (o["id"],)):
            act = o["status"] in ("Received", "Closed")
            add("PO", o["po_number"], l["description"], l["fin_class"] or classify(l["line_kind"], l["unit_cost"]), "Actual" if act else "Committed", (l["qty"] or 0) * (l["unit_cost"] or 0),
                (o["received_date"] if act and o["received_date"] else o["issued_date"]), o["org_id"], o["charge_code_id"], o["project_id"], f"/finance/orders/{o['id']}")
            if l["ref_asset_id"]: taken_a.add(l["ref_asset_id"])
            if l["contract_id"]: taken_c.add(l["contract_id"])
    for a in q("SELECT id, name, model, cost, eol_date, org_id FROM assets WHERE eol_date IS NOT NULL AND eol_date!='' AND COALESCE(lifecycle_state,'') NOT IN ('Retired','Wiped','Disposed')"):
        if a["id"] in taken_a: continue
        add("EOL forecast", a["name"], f"Replace {a['name']} ({a['model'] or 'hardware'})", classify("Hardware", a["cost"] or 0), "Forecast", a["cost"] or 0, a["eol_date"], a["org_id"], None, None, f"/assets/{a['id']}")
    for c in q("SELECT * FROM contracts"):
        if c["id"] in taken_c or (c.get("order_id") and q("SELECT 1 FROM fin_orders WHERE id=? AND status!='Cancelled'", (c["order_id"],), one=True) and c["id"] in taken_c): continue
        add("Contract", c["name"], f"{c['name']} ({c['kind'] or 'contract'})", c.get("fin_class") or "opex", "Recurring", c["cost"] or 0, c["renewal_date"], c["org_id"], c.get("charge_code_id"), None, "/finance")
    try:
        for c in q("SELECT c.*, a.org_id aorg FROM circuits c JOIN assets a ON a.id=c.asset_id WHERE c.contract_id IS NULL"):
            for qn in range(4):
                d = fy_start_date(fy, start) + dt.timedelta(days=92 * qn + 1)
                add("Circuit", c["circuit_id"] or c["carrier"], f"Circuit {c['carrier'] or ''} {c['circuit_id'] or ''} (3 months)", "opex", "Recurring", (c["monthly_cost"] or 0) * 3, d.isoformat(), c["aorg"], None, None, f"/circuits/{c['id']}")
    except Exception: pass
    try:
        for s in q("SELECT e.*, p.name pname, p.org_id porg FROM sam_entitlements e LEFT JOIN sam_products p ON p.id=e.product_id"):
            add("License", s["pname"] or s["vendor"], f"License renewal {s['pname'] or s['vendor'] or ''} x{s['qty'] or 0}", "opex", "Recurring", (s["qty"] or 0) * (s["unit_cost"] or 0), s["end_date"], s.get("porg"), None, None, "/licenses")
    except Exception: pass
    return sorted(L, key=lambda x: (x["date"], x["source"], x["ref"] or ""))

def capital_summary(lines, group):
    rows = {}
    for l in lines:
        k = l[group]; r = rows.setdefault(k, {"key": k, "capex": 0.0, "opex": 0.0})
        r[l["fin_class"]] = r.get(l["fin_class"], 0) + l["amount"]
    out = sorted(rows.values(), key=lambda r: str(r["key"]).lower())
    for r in out: r["total"] = r["capex"] + r["opex"]
    return out

def _fy_arg(fy): return fy or fy_of(dt.date.today())

@router.get("/finance/capital", response_class=HTMLResponse)
def capital(request: Request, fy: int = 0, group: str = "quarter", printable: int = 0, u=Depends(user)):
    _staff(u, FIN_VIEW); fy = _fy_arg(fy); group = group if group in dict(GROUPS) else "quarter"
    lines = capital_lines(fy); summ = capital_summary(lines, group)
    tot = lambda cls, stages=None: sum(l["amount"] for l in lines if l["fin_class"] == cls and (stages is None or l["stage"] in stages))
    kpi = {"capex": tot("capex"), "opex": tot("opex"), "capex_ca": tot("capex", ("Committed", "Actual")), "capex_fc": tot("capex", ("Forecast", "Planned", "Requested")),
           "opex_run": tot("opex", ("Recurring",))}
    budget = q("SELECT COALESCE(SUM(amount),0) s FROM budgets WHERE fy=?", (fy,), one=True)["s"]
    return render(request, "finance_capital.html", u, fy=fy, group=group, gopts=GROUPS, lines=lines, summ=summ, kpi=kpi, budget=budget, printable=printable,
                  threshold=capex_threshold(), fstart=fiscal_start(), stages=["Actual", "Committed", "Forecast", "Planned", "Recurring", "Requested"])

CAP_COLS = ["Date", "Fiscal quarter", "Class", "Stage", "Source", "Reference", "Description", "Amount", "Cost center", "Customer", "Project"]
@router.get("/finance/capital.{fmt}")
def capital_export(fmt: str, fy: int = 0, u=Depends(user)):
    _staff(u, FIN_VIEW)
    if fmt not in ("csv", "xlsx", "pdf"): raise HTTPException(404, "Use .csv, .xlsx or .pdf")
    fy = _fy_arg(fy); lines = capital_lines(fy)
    rows = [[l["date"], l["quarter"], "CapEx" if l["fin_class"] == "capex" else "OpEx", l["stage"], l["source"], l["ref"], l["title"], l["amount"], l["cost_center"], l["customer"], l["project"]] for l in lines]
    for cls in ("capex", "opex"):
        rows.append(["", "FY total", "CapEx" if cls == "capex" else "OpEx", "", "", "", f"FY{fy} total", round(sum(l["amount"] for l in lines if l["fin_class"] == cls), 2), "", "", ""])
    from ..exports import export
    audit(u, f"capital budget FY{fy} exported as {fmt}")
    return export(f"capital_budget_fy{fy}", fmt, data=(CAP_COLS, rows), title=f"Capital budget FY{fy} (CapEx vs OpEx, planning view)")

# ---------- Stockroom ----------
@router.get("/stockroom", response_class=HTMLResponse)
def stockroom(request: Request, state: str = "", msg: str = "", u=Depends(user)):
    _staff(u, STOCK_VIEW)
    rows = q("SELECT a.id, a.name, a.model, a.vendor, a.serial, a.asset_tag, a.po_ref, a.lifecycle_state, a.assigned_to, a.stock_location, a.lifecycle_updated, a.status, a.cost, a.org_id "
             "FROM assets a WHERE a.lifecycle_state IS NOT NULL AND a.lifecycle_state!='' ORDER BY lower(a.name)")
    counts = {s: sum(1 for r in rows if r["lifecycle_state"] == s) for s in LIFECYCLE}
    shown = [r for r in rows if not state or r["lifecycle_state"] == state]
    open_lines = q("SELECT l.*, o.po_number, o.id oid, o.status ostatus FROM fin_order_lines l JOIN fin_orders o ON o.id=l.order_id WHERE o.status IN ('Issued','Partially received') AND l.line_kind='Hardware' AND COALESCE(l.received_qty,0)<l.qty ORDER BY o.id, l.id")
    disp = q("SELECT d.*, a.name aname, a.serial FROM stock_disposals d JOIN assets a ON a.id=d.asset_id ORDER BY d.id DESC LIMIT 200")
    untracked = q("SELECT id, name FROM assets WHERE (lifecycle_state IS NULL OR lifecycle_state='') ORDER BY lower(name) LIMIT 500")
    return render(request, "stockroom.html", u, rows=shown, counts=counts, states=LIFECYCLE, state=state, open_lines=open_lines, disp=disp, untracked=untracked, msg=msg,
                  can_edit=_can(u, STOCK_EDIT), can_wipe=_can(u, WIPE), can_recv=_can(u, RECEIVE), wipe_methods=WIPE_METHODS, disposal_methods=DISPOSAL_METHODS, users=_users(), nxt=NEXT)

def _asset_w(u, aid):
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Asset not found")
    _write_org(u, a.get("org_id")); return a

def set_state(u, a, new, note="", assigned_to=None, location=None):
    ex("UPDATE assets SET lifecycle_state=?, assigned_to=?, stock_location=?, lifecycle_updated=? WHERE id=?",
       (new, assigned_to if new == "Assigned" else (None if new in ("In Stock", "Retired", "Wiped", "Disposed") else a.get("assigned_to")),
        location if location is not None else a.get("stock_location"), now(), a["id"]))
    ex("INSERT INTO stock_events(asset_id, ts, actor, old_state, new_state, note) VALUES(?,?,?,?,?,?)", (a["id"], now(), u["username"], a.get("lifecycle_state"), new, note[:300]))
    audit(u, f"asset {a['id']} {a['name']} lifecycle {a.get('lifecycle_state') or '-'} -> {new}")

@router.post("/stockroom/{aid}/state")
def stock_state(aid: int, u=Depends(user), state: str = Form(...), assigned_to: str = Form(""), location: str = Form(""), note: str = Form("")):
    _staff(u, STOCK_EDIT); a = _asset_w(u, aid)
    cur = a.get("lifecycle_state") or None
    if state not in NEXT.get(cur, set()): return go("/stockroom", f"{a['name']}: can't move from {cur or 'untracked'} to {state} (wipe and disposal are recorded in the log)")
    if state == "Assigned" and not (assigned_to.strip() or location.strip()): return go("/stockroom", "Assign to an employee or a rack / location")
    set_state(u, a, state, note, assigned_to.strip()[:120] or None, location.strip()[:120] or None)
    return go("/stockroom", f"{a['name']} is now {state}")

@router.post("/stockroom/track")
def stock_track(u=Depends(user), asset_id: int = Form(...), state: str = Form("In Stock"), location: str = Form("")):
    _staff(u, STOCK_EDIT); a = _asset_w(u, asset_id)
    if a.get("lifecycle_state"): return go("/stockroom", "Already tracked")
    if state not in ("In Stock", "Assigned", "Retired"): raise HTTPException(400, "Start tracking as In Stock, Assigned or Retired")
    set_state(u, a, state, "added to stockroom tracking", None, location.strip()[:120] or None); return go("/stockroom", f"{a['name']} added as {state}")

@router.post("/stockroom/{aid}/disposal")
def stock_disposal(aid: int, u=Depends(user), action: str = Form(...), method: str = Form(...), cert_ref: str = Form(""), witness: str = Form(""), done_date: str = Form(""), notes: str = Form("")):
    """Wipe (media sanitization) or disposal record; append-only. Wipe needs Retired; disposal needs Wiped (or a Destroy wipe)."""
    _staff(u, WIPE); a = _asset_w(u, aid); cur = a.get("lifecycle_state")
    if action not in ("Wipe", "Disposal"): raise HTTPException(400, "Unknown action")
    if method not in (WIPE_METHODS if action == "Wipe" else DISPOSAL_METHODS): raise HTTPException(400, "Pick a method from the list")
    if not cert_ref.strip(): return go("/stockroom#disposal", "Certificate / reference number is required for the audit record")
    if not witness.strip() or witness.strip() == u["username"]: return go("/stockroom#disposal", "A witness other than you is required (two-person integrity)")
    need = "Retired" if action == "Wipe" else "Wiped"
    if cur != need: return go("/stockroom#disposal", f"{a['name']} must be {need} before {action.lower()} (now {cur or 'untracked'})")
    d = _date(done_date) or dt.date.today().isoformat()
    ex("INSERT INTO stock_disposals(asset_id, action, method, cert_ref, witness, performed_by, done_date, notes, ts, who) VALUES(?,?,?,?,?,?,?,?,?,?)",
       (aid, action, method, cert_ref.strip()[:120], witness.strip()[:120], u["username"], d, notes[:1000], now(), u["username"]))
    new = "Wiped" if action == "Wipe" else "Disposed"; set_state(u, a, new, f"{method} ref {cert_ref.strip()[:60]} witness {witness.strip()[:60]}")
    if new == "Disposed":
        try:
            ex("INSERT INTO asset_property(asset_id, disposition, disposition_date, updated_by, updated_ts) VALUES(?,?,?,?,?) ON CONFLICT(asset_id) DO UPDATE SET disposition=excluded.disposition, disposition_date=excluded.disposition_date",
               (aid, "Destroyed-Recycled" if method.startswith(("Destroyed", "Recycled")) else "Transferred" if method.startswith(("Donated", "Returned")) else "Sold", d, u["username"], now()))
        except Exception: pass
    return go("/stockroom#disposal", f"{action} recorded for {a['name']} ({new})")

@router.post("/stockroom/disposal")
def stock_disposal_pick(u=Depends(user), asset_id: int = Form(...), action: str = Form(...), method: str = Form(...), cert_ref: str = Form(""), witness: str = Form(""), done_date: str = Form(""), notes: str = Form("")):
    return stock_disposal(asset_id, u, action, method, cert_ref, witness, done_date, notes)

@router.get("/stockroom/disposals.csv")
def stock_disposals_csv(u=Depends(user)):
    _staff(u, STOCK_VIEW)
    rows = [[d["id"], d["aname"], d["serial"], d["action"], d["method"], d["cert_ref"], d["witness"], d["performed_by"], d["done_date"], d["ts"]]
            for d in q("SELECT d.*, a.name aname, a.serial FROM stock_disposals d JOIN assets a ON a.id=d.asset_id ORDER BY d.id")]
    from ..exports import export
    audit(u, "wipe / disposal log exported"); return export("wipe_disposal_log", "csv", data=(["#", "Asset", "Serial", "Action", "Method", "Certificate / reference", "Witness", "Performed by", "Date", "Recorded"], rows))

# ---------- Vendors ----------
@router.get("/vendors/{vid:int}", response_class=HTMLResponse)
def vendor_view(request: Request, vid: int, msg: str = "", u=Depends(user)):
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")
    v = q("SELECT * FROM vendors WHERE id=?", (vid,), one=True)
    if not v: raise HTTPException(404, "Vendor not found")
    nm = v["name"] or ""; first = (nm.split() or [""])[0]
    horizon = (dt.date.today() + dt.timedelta(days=730)).isoformat()
    ctx = dict(v=v, msg=msg, reviews=q("SELECT * FROM vendor_reviews WHERE vendor_id=? ORDER BY review_date DESC, id DESC", (vid,)),
               orders=q("SELECT * FROM fin_orders WHERE vendor_id=? ORDER BY id DESC", (vid,)),
               reqs=q("SELECT * FROM fin_requests WHERE vendor_id=? ORDER BY id DESC", (vid,)),
               contracts=q("SELECT * FROM contracts WHERE lower(vendor)=lower(?) ORDER BY renewal_date", (nm,)),
               eol=q("SELECT id, name, model, eol_date FROM assets WHERE eol_date IS NOT NULL AND eol_date!='' AND eol_date<=? AND (lower(vendor)=lower(?) OR lower(vendor) LIKE lower(?)) ORDER BY eol_date", (horizon, nm, first + "%")),
               incidents=q("SELECT id, ticket_key, title, status, vendor_case_no FROM tickets WHERE vendor_id=? ORDER BY id DESC", (vid,)),
               cases=q("SELECT * FROM vendor_cases WHERE vendor_id=? ORDER BY id DESC", (vid,)),
               can_edit=_can(u, VEDIT), tiers=["High", "Low", "Medium"], types=["Customer acting as supplier", "External", "Internal"])
    ctx["po_total"] = sum(o["total"] or 0 for o in ctx["orders"]); ctx["today"] = dt.date.today().isoformat()
    ctx["avg"] = round(sum(r["rating"] or 0 for r in ctx["reviews"]) / len(ctx["reviews"]), 1) if ctx["reviews"] else None
    return render(request, "vendor_view.html", u, **ctx)

@router.post("/vendors/{vid:int}/profile")
def vendor_profile(vid: int, u=Depends(user), rep_name: str = Form(""), rep_email: str = Form(""), rep_phone: str = Form(""), support_phone_24x7: str = Form(""), portal_url: str = Form(""),
                   escalation_contact: str = Form(""), sla_summary: str = Form(""), supplier_type: str = Form(""), approved: str = Form(""), risk_tier: str = Form(""), next_review: str = Form("")):
    require(u, *VEDIT)
    v = q("SELECT * FROM vendors WHERE id=?", (vid,), one=True)
    if not v: raise HTTPException(404, "Vendor not found")
    ten.owned_write(u, v.get("org_id")) if not u.get("is_platform_admin") else None
    if portal_url and not portal_url.startswith(("https://", "http://")): return go(f"/vendors/{vid}", "Portal URL must start with https://")
    ex("UPDATE vendors SET rep_name=?, rep_email=?, rep_phone=?, support_phone_24x7=?, portal_url=?, escalation_contact=?, sla_summary=?, supplier_type=?, approved=?, risk_tier=?, next_review=? WHERE id=?",
       (rep_name[:120], rep_email[:120], rep_phone[:60], support_phone_24x7[:60], portal_url[:300] or v.get("portal_url"), escalation_contact[:300], sla_summary[:2000],
        supplier_type[:40] or None, 1 if approved == "on" else 0, risk_tier[:20] or None, _date(next_review), vid))
    audit(u, f"vendor {vid} {v['name']} profile updated (supplier management)"); return go(f"/vendors/{vid}", "Vendor profile saved")

@router.post("/vendors/{vid:int}/review")
def vendor_review(vid: int, u=Depends(user), review_date: str = Form(""), rating: int = Form(...), sla_met: str = Form("Yes"), notes: str = Form("")):
    require(u, *VEDIT)
    v = q("SELECT * FROM vendors WHERE id=?", (vid,), one=True)
    if not v: raise HTTPException(404, "Vendor not found")
    ten.owned_write(u, v.get("org_id")) if not u.get("is_platform_admin") else None
    if not 1 <= rating <= 5: raise HTTPException(400, "Rating is 1 to 5")
    if sla_met not in ("No", "Partially", "Yes"): raise HTTPException(400, "SLA met must be Yes, Partially or No")
    d = _date(review_date) or dt.date.today().isoformat()
    ex("INSERT INTO vendor_reviews(vendor_id, review_date, rating, sla_met, notes, reviewer, ts) VALUES(?,?,?,?,?,?,?)", (vid, d, rating, sla_met, notes[:2000], u["username"], now()))
    nxt = (dt.date.fromisoformat(d) + dt.timedelta(days=int(setting("vendor_review_days", "365") or 365))).isoformat()
    ex("UPDATE vendors SET last_review=?, next_review=? WHERE id=?", (d, nxt, vid))
    audit(u, f"vendor {vid} {v['name']} performance review {rating}/5 SLA met {sla_met}"); return go(f"/vendors/{vid}#reviews", "Performance review recorded")

@router.post("/tickets/{tid}/vendor-link")
def ticket_vendor(tid: int, u=Depends(user), vendor_id: str = Form(""), case_no: str = Form("")):
    """Link a vendor + the vendor's case number to an incident (shown on the ticket and the vendor record)."""
    if _nav.is_customer_only(u): raise HTTPException(403, "IT staff only")
    from ..main_p3 import _ticket_or_404, _sysnote
    t = _ticket_or_404(tid, u)
    if t.get("org_id") is not None and not u.get("is_platform_admin"): ten.require_org_access(u, t["org_id"], write=True)
    vid = int(vendor_id) if vendor_id.isdigit() else None
    if vid:
        v = q("SELECT id, name, org_id FROM vendors WHERE id=?", (vid,), one=True)
        if not v: raise HTTPException(404, "Vendor not found")
    ex("UPDATE tickets SET vendor_id=?, vendor_case_no=? WHERE id=?", (vid, case_no.strip()[:80] or None, tid))
    msg = f"vendor case linked: {v['name']} #{case_no.strip() or '(pending)'}" if vid else "vendor case unlinked"
    _sysnote(tid, u["username"], msg); audit(u, f"ticket {tid} {msg}")
    return go(f"/tickets/{tid}", msg[0].upper() + msg[1:])

def ticket_vendor_ctx(t):
    t = dict(t or {})
    v = q("SELECT id, name, support_phone_24x7, phone, portal_url FROM vendors WHERE id=?", (t["vendor_id"],), one=True) if t.get("vendor_id") else None
    return v

def vendors_for_pick(): return q("SELECT id, name FROM vendors ORDER BY lower(name)")

JINJA = {"fin_ticket_vendor": ticket_vendor_ctx, "fin_vendor_pick": vendors_for_pick}


# ── Pillar 166: Procurement, PO Approval & Disposal Chain-of-Custody ────────
def audit_procurement_po_approval() -> dict:
    from ..db import q as _q

    findings = []
    try:
        approvals = _q("SELECT id, subject_kind, subject_id, decision, approver, esign_id FROM fin_approvals")
    except Exception:
        approvals = []
    try:
        invoices = _q("SELECT id, invoice_no, status, match_flags FROM fin_invoices")
    except Exception:
        invoices = []
    try:
        orders = _q("SELECT id, po_number, status, issued_by, charge_code_id FROM fin_orders")
    except Exception:
        orders = []
    try:
        disposals = _q("SELECT id, asset_id, action, method, cert_ref, witness FROM stock_disposals")
    except Exception:
        disposals = []

    unsigned_approvals = [
        a for a in approvals
        if str(a.get("decision") or "").strip().lower() in ("approved", "approve")
        and (not a.get("esign_id") or not str(a.get("approver") or "").strip())
    ]
    match_exceptions = [i for i in invoices if str(i.get("match_flags") or "").strip() not in ("", "[]", "{}")]
    unwitnessed_disposals = [
        d for d in disposals
        if not str(d.get("cert_ref") or "").strip() or not str(d.get("witness") or "").strip()
    ]
    unattributed_orders = [
        o for o in orders
        if not str(o.get("issued_by") or "").strip() or not o.get("charge_code_id")
    ]

    if unsigned_approvals:
        findings.append({
            "id": "FINP-001", "severity": "critical",
            "title": f"{len(unsigned_approvals)} approved procurement steps lack cryptographic e-signature or approver identity",
            "detail": f"Approval IDs: {', '.join(str(a.get('id')) for a in unsigned_approvals[:5])}",
            "recommendation": "Enforce e-signature (esign_id) and approver identity on all procurement approvals for SOX ITGC.",
        })
    if unwitnessed_disposals:
        findings.append({
            "id": "FINP-002", "severity": "high",
            "title": f"{len(unwitnessed_disposals)} asset/media disposals lack sanitization certificate reference or witness",
            "detail": f"Disposal IDs: {', '.join(str(d.get('id')) for d in unwitnessed_disposals[:5])}",
            "recommendation": "Record NIST 800-88 certificate of destruction (cert_ref) and witness on every disposal.",
        })
    if match_exceptions:
        findings.append({
            "id": "FINP-003", "severity": "high",
            "title": f"{len(match_exceptions)} vendor invoices have unresolved 3-way match flags",
            "detail": f"Invoices: {', '.join(str(i.get('invoice_no') or i.get('id')) for i in match_exceptions[:5])}",
            "recommendation": "Resolve PO/receipt/invoice variance flags before authorizing payment disbursement.",
        })
    if unattributed_orders:
        findings.append({
            "id": "FINP-004", "severity": "medium",
            "title": f"{len(unattributed_orders)} purchase orders lack issued_by attribution or charge_code_id",
            "detail": f"POs: {', '.join(str(o.get('po_number') or o.get('id')) for o in unattributed_orders[:5])}",
            "recommendation": "Bind every PO to an authorized buyer and valid charge code.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "procurement_po_approval",
        "title": "Procurement, PO Approval & Disposal Chain-of-Custody",
        "framework": "SOX ITGC / NIST SP 800-88 / FAR 45",
        "score": score, "grade": grade,
        "summary": {
            "approvals_total": len(approvals),
            "unsigned_approvals": len(unsigned_approvals),
            "invoice_match_exceptions": len(match_exceptions),
            "unwitnessed_disposals": len(unwitnessed_disposals),
            "unattributed_orders": len(unattributed_orders),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_procurement_po_approval_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. Procurement approvals and disposal custody records are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/procurement-po-approval-audit")
def api_procurement_po_approval_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_procurement_po_approval()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_procurement_po_approval_md(res), media_type="text/markdown")
    return JSONResponse(res)
