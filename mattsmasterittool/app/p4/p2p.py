"""E-11 Procure-to-pay core (BETA): request -> approval chain -> PO -> receipt -> CMDB asset -> budget, on top of finproc.py (which keeps PRs,
quotes, POs, receiving and invoices). Nothing here needs the network or AI.

* Charging: a PR is Direct (contract + CLIN; with E-06 installed the CLIN must have the funded balance and take materials / ODCs) or
  Indirect (cost center). Budget lines (fin_budget_lines, migrated from the flat budgets table) carry a budget owner.
* Approval chain v2 (setting fin_routing = v2; default legacy keeps the old fin_policy routing exactly): fin_rules match on amount, category,
  line type, charge type, export flag and new vendor, and add steps of kind manager (people.manager_id), budget_owner, group or user.
  Default rules: manager -> budget owner -> IT review -> Contracts -> FSO -> Finance -> Executive. The same person resolving twice signs once.
* Supply chain: every submit calls supplychain.screen_request(org_id, lines, charge_type, taa_required, export_flag) and stores the result in
  fin_requests.supply_chain_status / supply_chain_detail; steps it asks for are added to the chain. If that module is missing or fails, the
  status is not_screened and a "Supply-chain review" step is added: never a silent pass.
* Delegations (fin_delegations): the delegate signs as themselves "on behalf of" the delegator inside the date window (and amount cap);
  the ledger comment and fin_approvals.on_behalf_of show both.
* Attachments on PRs (bounded upload, SHA-256, stored under DATA_DIR, read through the PR's tenant scope).
* Received hardware: the asset gets request_id, order_id, warranty_end (receipt + warranty_months), support_end; support_end feeds the
  milestone reminders (kind p2p_support); an export-flagged purchase tags the asset as controlled (and in E-09's ec_items when present).
* Budget page: budget vs committed (open PO amount not yet invoiced + approved PRs without a PO) vs actual (invoiced) by FY, cost center,
  project and contract; budget_rollup() is the shared number source for dashboards."""
import datetime as dt, hashlib, json, os, re
from fastapi import APIRouter, Request, Depends, HTTPException, Form, UploadFile, File
from fastapi.responses import HTMLResponse, Response
from ..db import q, ex, now, conn
from .. import db as _db
from ..main import user, render, audit
from ..main_p2 import go, setting, setset
from . import entroles as R

router = APIRouter()
LINE_TYPES = ["Hardware", "Software", "SaaS/Cloud", "Service", "Other"]
FROM_KIND = {"Hardware": "Hardware", "License": "Software", "Renewal": "Other", "Services": "Service", "Other": "Other"}
SC_CATEGORY = {"Hardware": "Hardware", "Software": "Software", "SaaS/Cloud": "SaaS", "Service": "Services", "Other": "Other"}
CHARGE_TYPES = ["", "Direct", "Indirect"]
MATERIAL_CLINS = ("ODC", "cost", "T&M")
SUBJECTS = ("request", "quote", "order", "invoice", "receipt")
ATT_EXT = {".pdf", ".png", ".jpg", ".jpeg", ".txt", ".csv", ".xlsx", ".docx", ".msg", ".eml"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS fin_attachments(id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL, subject_kind TEXT NOT NULL, subject_id INTEGER NOT NULL, filename TEXT, sha256 TEXT,
  size INTEGER, uploaded_by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS fin_rules(id INTEGER PRIMARY KEY, priority INTEGER DEFAULT 100, name TEXT, match TEXT DEFAULT '{}', steps TEXT DEFAULT '[]', active INTEGER DEFAULT 1,
  updated_by TEXT, updated_ts TEXT);
CREATE TABLE IF NOT EXISTS fin_delegations(id INTEGER PRIMARY KEY, from_user TEXT NOT NULL, to_user TEXT NOT NULL, start TEXT NOT NULL, end TEXT NOT NULL, scope TEXT DEFAULT 'all',
  max_amount REAL, reason TEXT, created_by TEXT, ts TEXT, revoked_by TEXT, revoked_ts TEXT);
CREATE TABLE IF NOT EXISTS fin_budget_lines(id INTEGER PRIMARY KEY, fy INTEGER, cost_center TEXT, project_id INTEGER, contract_id INTEGER, category TEXT, amount REAL DEFAULT 0,
  owner TEXT, org_id INTEGER, legacy_rowid INTEGER UNIQUE);
"""
REQ_COLS = [("charge_type", "TEXT"), ("contract_id", "INTEGER"), ("clin_id", "INTEGER"), ("cost_center", "TEXT"), ("budget_line_id", "INTEGER"), ("export_flag", "INTEGER DEFAULT 0"),
            ("sb_vendor_type", "TEXT"), ("supply_chain_status", "TEXT DEFAULT 'Not checked'"), ("supply_chain_detail", "TEXT")]
LINE_COLS = [("line_type", "TEXT"), ("manufacturer", "TEXT"), ("country_of_origin", "TEXT"), ("warranty_months", "INTEGER"), ("support_end", "TEXT"), ("license_term_months", "INTEGER"),
             ("networked", "INTEGER DEFAULT 0")]
ASSET_COLS = [("request_id", "INTEGER"), ("order_id", "INTEGER"), ("warranty_end", "TEXT"), ("support_end", "TEXT"), ("renewal_contract_id", "INTEGER"), ("export_controlled", "INTEGER DEFAULT 0")]
DEFAULT_RULES = [
    (10, "Requester's manager", {}, [{"kind": "manager", "label": "Requester's manager"}]),
    (20, "Budget owner", {}, [{"kind": "budget_owner", "label": "Budget owner"}]),
    (30, "IT / security review", {"any": [{"line_type_any": ["Software", "SaaS/Cloud"]}, {"networked_hardware": True}]}, [{"kind": "group", "ref": "IT review", "label": "IT / security review"}]),
    (35, "Security category", {"category": "Security"}, [{"kind": "group", "ref": "ISSO", "label": "ISSO (Security category)"}]),
    (40, "Contracts review", {"any": [{"min_amount": "@contracts_threshold"}, {"charge_type": "Direct"}, {"vendor_new": True}, {"export_flag": True}]},
     [{"kind": "group", "ref": "Contracts", "label": "Contracts"}]),
    (50, "Export review", {"export_flag": True}, [{"kind": "group", "ref": "FSO", "label": "FSO (export-flagged)"}]),
    (60, "Finance", {}, [{"kind": "group", "ref": "Finance", "label": "Finance"}]),
    (70, "Executive", {"min_amount": "@executive_threshold"}, [{"kind": "group", "ref": "Executive", "label": "Executive"}]),
]
try:
    from . import tenancy as _ten
    _ten.EXTRA_TABLE_RULES["fin_attachments"] = "request_id IN (SELECT id FROM main.fin_requests WHERE in_scope(org_id))"
    _ten.EXTRA_TABLE_RULES["fin_budget_lines"] = "in_scope(org_id)"
except Exception: pass


def _raw(sql, args=()):
    with conn() as c: return [dict(r) for r in c.execute(sql, args).fetchall()]


def _cols(t):
    try: return {r["name"] for r in _raw(f"PRAGMA table_info({t})")}
    except Exception: return set()


def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        for t, cols in (("fin_requests", REQ_COLS), ("fin_request_lines", LINE_COLS), ("assets", ASSET_COLS), ("fin_approvals", [("assignee", "TEXT"), ("on_behalf_of", "TEXT")])):
            have = {r[1] for r in c.execute(f"PRAGMA table_info({t})").fetchall()}
            if not have: continue
            for col, decl in cols:
                if col not in have: c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {decl}")
        if not c.execute("SELECT 1 FROM fin_rules LIMIT 1").fetchone():
            for pr, name, m, s in DEFAULT_RULES:
                c.execute("INSERT INTO fin_rules(priority, name, match, steps, active, updated_by, updated_ts) VALUES(?,?,?,?,1,'system',?)", (pr, name, json.dumps(m), json.dumps(s), now()))
        if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='budgets'").fetchone():   # flat budgets -> budget lines (the old table stays for older reports)
            c.execute("INSERT OR IGNORE INTO fin_budget_lines(fy, category, amount, org_id, legacy_rowid) SELECT fy, category, amount, org_id, rowid FROM budgets")


def tick(): pass


try:
    from . import approvals as _ap
    _ap.MEANING.setdefault("finreq", "I approve this purchase request step")
except Exception: pass
try:
    from . import milestones as _ms
    _ms.KINDS.setdefault("p2p_support", ("Hardware support end (procurement)", 1))
    _ms.SOURCES["p2p_support"] = lambda: [(a["id"], a.get("org_id"), dt.date.fromisoformat(a["support_end"][:10]), f"Support ends: {a.get('name') or 'asset ' + str(a['id'])}")
                                          for a in _raw("SELECT id, name, org_id, support_end FROM assets WHERE request_id IS NOT NULL AND support_end IS NOT NULL AND support_end!=''")
                                          if re.match(r"^\d{4}-\d{2}-\d{2}", a["support_end"] or "")]
except Exception: pass


# ---------------- helpers ----------------
def _udict(username):
    r = _raw("SELECT username, groups, platform_admin FROM users WHERE username=?", (username,))
    if not r: return None
    g = [x.strip() for x in (r[0]["groups"] or "").split(",") if x.strip()]
    return {"username": username, "group_list": g, "is_admin": "Admin" in g, "is_platform_admin": bool(r[0]["platform_admin"])}


def _num(v):
    try: return float(v)
    except (TypeError, ValueError): return None


def _usd(v): return "$" + f"{(v or 0):,.2f}"


def _threshold(name, default):
    try: return float(setting(f"fin_{name}", str(default)))
    except ValueError: return float(default)


def lines_of(rid):
    out = []
    for l in _raw("SELECT * FROM fin_request_lines WHERE request_id=? ORDER BY line_no, id", (rid,)):
        l["line_type"] = l.get("line_type") or FROM_KIND.get(l.get("line_kind") or "Other", "Other"); out.append(l)
    return out


def vendor_name(r):
    if r.get("vendor_id"):
        v = _raw("SELECT name FROM vendors WHERE id=?", (r["vendor_id"],))
        if v: return v[0]["name"]
    s = _raw("SELECT vendor_name FROM fin_quotes WHERE request_id=? AND status='Selected'", (r["id"],))
    return (s[0]["vendor_name"] if s else "") or ""


def vendor_new(r):
    if not r.get("vendor_id"): return True
    return not _raw("SELECT 1 FROM fin_orders WHERE vendor_id=? AND request_id!=?", (r["vendor_id"], r["id"]))


def amount(r): return r.get("total_sel") or r.get("total_est") or 0


def manager_of(username):
    if not _cols("people"): return None
    m = _raw("SELECT m.username FROM people p JOIN people m ON m.id=p.manager_id WHERE p.username=? AND m.username IS NOT NULL ORDER BY p.id LIMIT 1", (username,))
    return m[0]["username"] if m else None


def budget_line(r):
    if r.get("budget_line_id"):
        b = _raw("SELECT * FROM fin_budget_lines WHERE id=?", (r["budget_line_id"],))
        if b: return b[0]
    if r.get("cost_center"):
        b = _raw("SELECT * FROM fin_budget_lines WHERE cost_center=? AND (fy=? OR fy IS NULL) ORDER BY fy DESC LIMIT 1", (r["cost_center"], r.get("fy")))
        if b: return b[0]
    return None


def taa_required(r):
    if r.get("charge_type") != "Direct" or not r.get("contract_id") or not _cols("k_contract_clauses"): return False
    return bool(_raw("SELECT 1 FROM k_contract_clauses cc JOIN k_clauses k ON k.id=cc.clause_id WHERE cc.contract_id=? AND k.number LIKE '52.225-5%'", (r["contract_id"],)))


def clin_remaining(clin_id, exclude_rid=None):
    """-> (clin row, remaining funded) using E-06 tables; None when E-06 is not installed."""
    if not _cols("k_clins"): return None
    c = _raw("SELECT * FROM k_clins WHERE id=?", (clin_id,))
    if not c: return (None, 0.0)
    c = c[0]; used = 0.0
    if _cols("k_burn"): used += _raw("SELECT COALESCE(SUM(amount),0) s FROM k_burn WHERE clin_id=?", (clin_id,))[0]["s"]
    for o in _raw("SELECT * FROM fin_requests WHERE clin_id=? AND status NOT IN ('Draft','Rejected','Cancelled') AND id!=?", (clin_id, exclude_rid or 0)): used += amount(o)
    return c, round((c.get("funded") or 0) - used, 2)


def charging_problem(r):
    """None or a message that blocks submit."""
    ct = r.get("charge_type") or ""
    if ct == "Direct":
        if not r.get("contract_id") or not r.get("clin_id"): return "A Direct charge needs a contract and a CLIN"
        res = clin_remaining(r["clin_id"], r["id"])
        if res is None: return None   # E-06 not installed: nothing to check against (Contracts reviews every Direct charge)
        c, rem = res
        if not c: return "Unknown CLIN"
        if c.get("contract_id") != r["contract_id"]: return "That CLIN belongs to another contract"
        if (c.get("type") or "") not in MATERIAL_CLINS: return f"CLIN {c['clin']} is {c.get('type') or 'untyped'} and does not take materials / ODCs"
        if amount(r) > rem + 0.005: return f"CLIN {c['clin']} has {_usd(rem)} funded remaining; this request is {_usd(amount(r))}"
    if ct == "Indirect" and not (r.get("cost_center") or r.get("budget_line_id")): return "An Indirect charge needs a cost center"
    return None


# ---------------- supply chain ----------------
def screen(r, lines=None):
    """Calls supplychain.screen_request; never a silent pass: a missing or failing module gives not_screened."""
    lines = lines if lines is not None else lines_of(r["id"]); vn = vendor_name(r)
    sl = [{"manufacturer": l.get("manufacturer") or "", "vendor": vn, "country": l.get("country_of_origin") or "", "category": SC_CATEGORY.get(l["line_type"], "Other"),
           "networked": bool(l.get("networked"))} for l in lines]
    try:
        from . import supplychain as SC
        fn = SC.screen_request
    except Exception as e:
        return {"status": "not_screened", "findings": [], "steps": [], "error": f"supply-chain module not installed ({type(e).__name__})"}
    try:
        res = fn(r.get("org_id"), sl, r.get("charge_type") or "Indirect", taa_required(r), bool(r.get("export_flag")))
        st = res.get("status") if isinstance(res, dict) else None
        if st not in ("Pass", "Review", "Flagged", "Waived"): raise ValueError(f"unexpected result {st!r}")
        return {"status": st, "findings": list(res.get("findings") or []), "steps": [s for s in (res.get("steps") or []) if s]}
    except Exception as e:
        return {"status": "not_screened", "findings": [], "steps": [], "error": f"screening failed: {str(e)[:200]}"}


# ---------------- rules and chain ----------------
def _val(v):
    if isinstance(v, str) and v.startswith("@"):
        return _threshold(v[1:], 25000 if v == "@contracts_threshold" else 100000)
    return v


def _cond(m, ctx):
    for k, v in m.items():
        if k == "any":
            if not any(_cond(x, ctx) for x in (v or [])): return False
        elif k == "min_amount":
            if ctx["amount"] < float(_val(v)): return False
        elif k == "max_amount":
            if ctx["amount"] > float(_val(v)): return False
        elif k == "category":
            if ctx["category"] not in (v if isinstance(v, list) else [v]): return False
        elif k == "line_type_any":
            if not (set(ctx["line_types"]) & set(v)): return False
        elif k == "networked_hardware":
            if bool(v) != ctx["networked_hw"]: return False
        elif k == "charge_type":
            if ctx["charge_type"] != v: return False
        elif k == "export_flag":
            if bool(v) != ctx["export_flag"]: return False
        elif k == "vendor_new":
            if bool(v) != ctx["vendor_new"]: return False
        else: return False   # the rule editor refuses unknown keys
    return True


COND_KEYS = {"any", "min_amount", "max_amount", "category", "line_type_any", "networked_hardware", "charge_type", "export_flag", "vendor_new"}
STEP_KINDS = {"manager", "budget_owner", "group", "user"}


def context(r, lines):
    return {"amount": amount(r), "category": r.get("category") or "", "line_types": sorted({l["line_type"] for l in lines}),
            "networked_hw": any(l["line_type"] == "Hardware" and l.get("networked") for l in lines), "charge_type": r.get("charge_type") or "",
            "export_flag": bool(r.get("export_flag")), "vendor_new": vendor_new(r)}


def rule_steps(r, lines):
    ctx = context(r, lines); out = []
    for rule in _raw("SELECT * FROM fin_rules WHERE active=1 ORDER BY priority, id"):
        try: m, s = json.loads(rule["match"] or "{}"), json.loads(rule["steps"] or "[]")
        except ValueError: continue
        if _cond(m, ctx): out += [dict(x, rule=rule["name"]) for x in s]
    return out


def resolve(r, raw_steps):
    """raw steps -> [{label, group_name, assignee}] + notes. Same person twice signs once; the requester never resolves as a signer."""
    out, notes, seen_people, seen_groups = [], [], set(), set()
    for s in raw_steps:
        k = s.get("kind"); label = s.get("label") or s.get("ref") or k
        if k in ("manager", "budget_owner", "user"):
            who = manager_of(r["requester"]) if k == "manager" else (budget_line(r) or {}).get("owner") if k == "budget_owner" else s.get("ref")
            if not who: notes.append(f"{label}: nobody on file, step skipped"); continue
            if who == r["requester"]:
                notes.append(f"{label}: the requester can't approve their own request, Finance signs instead")
                if "Finance" not in seen_groups: out.append({"label": f"{label} (Finance for the requester)", "group_name": "Finance", "assignee": None}); seen_groups.add("Finance")
                continue
            if who in seen_people: notes.append(f"{label}: {who} already signs an earlier step, signs once"); continue
            seen_people.add(who); out.append({"label": f"{label}: {who}", "group_name": {"manager": "Manager", "budget_owner": "Budget owner"}.get(k, "User"), "assignee": who})
        else:
            g = s.get("ref") or ""
            if not g or g in seen_groups: continue
            seen_groups.add(g); out.append({"label": label, "group_name": g, "assignee": None})
    return out, notes


def plan(r, lines=None, store=False):
    """The approval chain for PR r as it would be created at submit: {steps, notes, screen, error}."""
    lines = lines if lines is not None else lines_of(r["id"])
    err = charging_problem(r)
    if setting("fin_routing", "legacy") == "v2":
        steps, notes = resolve(r, rule_steps(r, lines))
    else:
        from . import finproc
        steps = [{"label": f"Step {i}: {g}", "group_name": g, "assignee": None} for i, g in enumerate(finproc.policy_steps(amount(r), r.get("category"), r.get("org_id")), 1)]
        notes = ["Legacy routing (fin_policy bands); set fin_routing to v2 on /finance/rules for the rule-based chain"]
    sc = screen(r, lines); have = {s["group_name"] for s in steps}
    extra = [{"label": f"Supply-chain review ({g})", "group_name": g, "assignee": None} for g in sc["steps"] if g not in have]
    if sc["status"] == "not_screened" and "Contracts" not in have and not any(x["group_name"] == "Contracts" for x in extra):
        extra.append({"label": "Supply-chain review (not screened)", "group_name": "Contracts", "assignee": None})
    elif sc["status"] == "not_screened":
        notes.append("Supply chain not screened: the Contracts step must review it")
    if extra:
        at = next((i for i, s in enumerate(steps) if s["group_name"] in ("Finance", "Executive")), len(steps))
        steps = steps[:at] + extra + steps[at:]
    if store:
        ex("UPDATE fin_requests SET supply_chain_status=?, supply_chain_detail=? WHERE id=?", (sc["status"], json.dumps(sc, default=str)[:20000], r["id"]))
    return {"steps": steps, "notes": notes, "screen": sc, "error": err}


def submit_hook(u, r):
    """finproc.pr_submit calls this: {"error": msg} blocks; {"steps": [...]} is what gets created."""
    p = plan(r, store=True)
    if p["error"]: return {"error": p["error"]}
    audit(u, f"purchase request {r['number']} supply chain {p['screen']['status']}" + (f" ({p['screen'].get('error')})" if p["screen"].get("error") else ""))
    return {"steps": p["steps"]}


# ---------------- signing and delegation ----------------
def holds(u, group):
    if not u: return False
    if u.get("is_admin") or u.get("is_platform_admin"): return True
    if group in (u.get("group_list") or []): return True
    if group in R.ENTERPRISE or group == "IT review": return R.can_sign(u, group)
    return False


def active_delegations(to_user, amt=0, today=None):
    t = (today or dt.date.today()).isoformat()
    return [d for d in _raw("SELECT * FROM fin_delegations WHERE to_user=? AND revoked_ts IS NULL AND start<=? AND end>=?", (to_user, t, t))
            if d["scope"] != "max_amount" or amt <= (d["max_amount"] or 0)]


def may_sign(u, r, cur):
    """-> (ok, on_behalf_of, why)."""
    if cur.get("assignee"):
        if u["username"] == cur["assignee"] or u.get("is_platform_admin"): return True, None, ""
    elif holds(u, cur["group_name"]): return True, None, ""
    for d in active_delegations(u["username"], amount(r)):
        if d["from_user"] == r["requester"]: continue
        if (cur.get("assignee") and d["from_user"] == cur["assignee"]) or (not cur.get("assignee") and holds(_udict(d["from_user"]), cur["group_name"])):
            return True, d["from_user"], ""
    return False, None, f"This step is for {cur.get('assignee') or R.label(cur['group_name'])}"


def inbox_match(u, row):
    cur = {"assignee": row.get("assignee"), "group_name": row.get("group_name")}
    return may_sign(u, {"requester": row.get("requester"), "total_sel": row.get("total_sel"), "total_est": row.get("total_est")}, cur)[0]


def add_delegation(u, from_user, to_user, start, end, reason="", max_amount=None):
    if not (R.is_admin(u) or R.has_role(u, "Finance")) and from_user != u["username"]: return None, "You can only delegate your own approvals"
    if from_user == to_user: return None, "Pick someone else"
    if not _udict(to_user): return None, "Unknown user"
    try: s, e = dt.date.fromisoformat(start), dt.date.fromisoformat(end)
    except (TypeError, ValueError): return None, "Dates must be YYYY-MM-DD"
    if e < s: return None, "The end date is before the start date"
    did = ex("INSERT INTO fin_delegations(from_user, to_user, start, end, scope, max_amount, reason, created_by, ts) VALUES(?,?,?,?,?,?,?,?,?)",
             (from_user, to_user, s.isoformat(), e.isoformat(), "max_amount" if max_amount else "all", max_amount, (reason or "")[:300], u["username"], now()))
    audit(u, f"approval delegation #{did} {from_user} -> {to_user} {s}..{e}"); return did, None


# ---------------- receipt -> CMDB ----------------
def _add_months(d, m):
    import calendar
    y, mo = divmod(d.month - 1 + int(m), 12)
    return dt.date(d.year + y, mo + 1, min(d.day, calendar.monthrange(d.year + y, mo + 1)[1]))


def received_hook(u, o, line, aids):
    if not aids or not o.get("request_id"): return
    r = _raw("SELECT * FROM fin_requests WHERE id=?", (o["request_id"],)); r = r[0] if r else {}
    rl = _raw("SELECT * FROM fin_request_lines WHERE id=?", (line.get("request_line_id"),)) if line.get("request_line_id") else []
    rl = rl[0] if rl else {}
    wend = _add_months(dt.date.today(), rl["warranty_months"]).isoformat() if rl.get("warranty_months") else None
    with conn() as c:
        for aid in aids:
            c.execute("UPDATE assets SET request_id=?, order_id=?, warranty_end=COALESCE(?, warranty_end), support_end=COALESCE(?, support_end), export_controlled=? WHERE id=?",
                      (o["request_id"], o["id"], wend, rl.get("support_end") or None, 1 if r.get("export_flag") else 0, aid))
    if r.get("export_flag") and _cols("ec_items"):   # E-09 controlled-item record, regime left for the FSO to classify
        for aid in aids:
            if not _raw("SELECT 1 FROM ec_items WHERE kind='asset' AND ref_id=?", (str(aid),)):
                ex("INSERT INTO ec_items(org_id, kind, ref_id, ref_label, regime, note) VALUES(?, 'asset', ?, ?, 'Unknown', ?)",
                   (o.get("org_id"), str(aid), f"asset {aid}", f"export-flagged purchase {r.get('number')}"))


def procurement_panel(aid):
    a = _raw("SELECT id, request_id, order_id, warranty_end, support_end, cost, renewal_contract_id, export_controlled FROM assets WHERE id=?", (aid,))
    if not a or not (a[0].get("request_id") or a[0].get("order_id")): return None
    a = a[0]
    r = (_raw("SELECT id, number, title, project_id, charge_code_id, charge_type, contract_id, clin_id, cost_center, requester, supply_chain_status FROM fin_requests WHERE id=?", (a["request_id"],)) or [{}])[0]
    o = (_raw("SELECT id, po_number, total, issued_date, received_date FROM fin_orders WHERE id=?", (a["order_id"],)) or [{}])[0] if a.get("order_id") else {}
    proj = (_raw("SELECT id, name FROM projects WHERE id=?", (r.get("project_id"),)) or [{}])[0] if r.get("project_id") else {}
    cc = (_raw("SELECT code FROM charge_codes WHERE id=?", (r.get("charge_code_id"),)) or [{}])[0] if r.get("charge_code_id") else {}
    appr = _raw("SELECT label, decision, approver, on_behalf_of, ts FROM fin_approvals WHERE subject_kind='request' AND subject_id=? ORDER BY step", (a["request_id"],)) if a.get("request_id") else []
    quotes = _raw("SELECT vendor_name, total, status FROM fin_quotes WHERE request_id=? ORDER BY total", (a["request_id"],)) if a.get("request_id") else []
    inv = _raw("SELECT invoice_no, amount, status FROM fin_invoices WHERE order_id=?", (a["order_id"],)) if a.get("order_id") else []
    return {"asset": a, "request": r, "order": o, "project": proj, "charge_code": cc.get("code"), "approvals": appr, "quotes": quotes, "invoices": inv}


JINJA = {"p2p_procurement": procurement_panel}


# ---------------- budget ----------------
def budget_rollup(fy=None):
    """[{line, budget, committed, actual, remaining, requests}] - committed = open PO value not yet invoiced + approved PRs without a PO; actual = invoiced."""
    rows = []
    for b in (q("SELECT * FROM fin_budget_lines WHERE fy=? ORDER BY fy, cost_center, id", (fy,)) if fy else q("SELECT * FROM fin_budget_lines ORDER BY fy, cost_center, id")):
        committed = actual = 0.0; reqs = []
        for r in q("SELECT * FROM fin_requests WHERE budget_line_id=? AND status NOT IN ('Draft','Rejected','Cancelled','In review')", (b["id"],)):
            reqs.append(r); orders = q("SELECT * FROM fin_orders WHERE request_id=?", (r["id"],))
            if not orders:
                if r["status"] == "Approved": committed += amount(r)
                continue
            for o in orders:
                inv = q("SELECT COALESCE(SUM(amount),0) s FROM fin_invoices WHERE order_id=? AND COALESCE(status,'') NOT IN ('Rejected','Void')", (o["id"],), one=True)["s"]
                actual += inv; committed += max((o["total"] or 0) - inv, 0)
        rows.append({"line": b, "budget": b["amount"] or 0, "committed": round(committed, 2), "actual": round(actual, 2), "remaining": round((b["amount"] or 0) - committed - actual, 2), "requests": reqs})
    return rows


def _gate_fin(u):
    if not (R.is_admin(u) or R.has_role(u, "Finance", "Executive")): raise HTTPException(403, "Finance and Executive only")


def _render(request, u, title, sections, msg="", tabs=None, cards=None, subtitle=""):
    return render(request, "ent_page.html", u, title=title, sections=sections, msg=msg, tabs=tabs or [], cards=cards or [], subtitle=subtitle, beta=True)


def _m(v): return "$" + f"{(v or 0):,.0f}"


TOP = [("/finance/procurement", "Procurement"), ("/finance/rules", "Approval rules"), ("/finance/budget", "Budget"), ("/approvals/delegations", "Delegations")]


@router.get("/finance/budget", response_class=HTMLResponse)
def budget_page(request: Request, fy: int = 0, msg: str = "", u=Depends(user)):
    _gate_fin(u); rows = budget_rollup(fy or None)
    tr = [[b["line"]["fy"] or "", b["line"]["cost_center"] or "", b["line"]["category"] or "", b["line"]["project_id"] or "", b["line"]["contract_id"] or "", b["line"]["owner"] or "",
           _m(b["budget"]), _m(b["committed"]), _m(b["actual"]), {"text": _m(b["remaining"]), "pill": "red" if b["remaining"] < 0 else "green"},
           ", ".join(r["number"] for r in b["requests"][:6])] for b in rows]
    secs = [{"h": "Budget vs committed vs actual", "note": "Committed = open PO value not yet invoiced + approved requests without a PO. Actual = invoiced.",
             "table": {"cols": ["FY", "Cost center", "Category", "Project", "Contract", "Budget owner", "Budget", "Committed", "Actual", "Remaining", "Requests"], "rows": tr, "empty": "No budget lines yet."}}]
    if R.is_admin(u) or R.has_role(u, "Finance"):
        secs[0]["forms"] = [{"action": "/finance/budget", "title": "Add a budget line", "button": "Add", "fields": [
            {"name": "fy", "label": "FY", "size": 5, "required": True}, {"name": "cost_center", "label": "Cost center", "size": 8}, {"name": "category", "label": "Category", "size": 10},
            {"name": "project_id", "label": "Project id", "size": 4}, {"name": "contract_id", "label": "Contract id", "size": 4}, {"name": "amount", "label": "Amount", "size": 9, "required": True},
            {"name": "owner", "label": "Budget owner (username)", "size": 10}, {"name": "org_id", "label": "Organization id", "size": 4}]}]
    tot = lambda k: sum(b[k] for b in rows)
    return _render(request, u, "Budget", secs, msg, [(h, l, h == "/finance/budget") for h, l in TOP],
                   [{"label": "Budget", "value": _m(tot("budget"))}, {"label": "Committed", "value": _m(tot("committed")), "tone": "yellow"}, {"label": "Actual", "value": _m(tot("actual"))},
                    {"label": "Remaining", "value": _m(tot("remaining")), "tone": "green" if tot("remaining") >= 0 else "red"}])


@router.post("/finance/budget")
def budget_add(u=Depends(user), fy: str = Form(...), cost_center: str = Form(""), category: str = Form(""), project_id: str = Form(""), contract_id: str = Form(""), amount: str = Form(...), owner: str = Form(""),
               org_id: str = Form("")):
    if not (R.is_admin(u) or R.has_role(u, "Finance")): raise HTTPException(403, "Finance only")
    from . import tenancy as ten
    oid = ten.target_org(u, org_id)   # budget lines are scoped like the old budgets table
    a = _num(amount)
    if a is None or not fy.strip().isdigit(): return go("/finance/budget", "FY and amount must be numbers")
    n = lambda s: int(s) if s.strip().isdigit() else None
    bid = ex("INSERT INTO fin_budget_lines(fy, cost_center, project_id, contract_id, category, amount, owner, org_id) VALUES(?,?,?,?,?,?,?,?)",
             (int(fy), cost_center.strip()[:40] or None, n(project_id), n(contract_id), category.strip()[:60] or None, a, owner.strip()[:60] or None, oid))
    audit(u, f"budget line #{bid} FY{fy} {cost_center} {a:,.2f}"); return go("/finance/budget", "Budget line added")


@router.get("/finance/rules", response_class=HTMLResponse)
def rules_page(request: Request, rid: str = "", msg: str = "", u=Depends(user)):
    _gate_fin(u)
    rows = [[x["id"], x["priority"], x["name"], x["match"], ", ".join(f"{s.get('kind')}:{s.get('ref') or ''}".rstrip(":") for s in json.loads(x["steps"] or "[]")), "yes" if x["active"] else "no"]
            for x in _raw("SELECT * FROM fin_rules ORDER BY priority, id")]
    secs = [{"h": f"Routing: {setting('fin_routing', 'legacy')}", "note": "legacy = the fin_policy amount bands (unchanged); v2 = the rules below. Every submit also runs the supply-chain screen.",
             "table": {"cols": ["#", "Priority", "Name", "Match (JSON)", "Steps", "Active"], "rows": rows}}]
    if R.is_admin(u) or R.has_role(u, "Finance"):
        secs[0]["forms"] = [{"action": "/finance/rules/mode", "title": "Routing mode", "button": "Set", "secondary": True, "fields": [{"name": "mode", "label": "Mode", "type": "select", "options": ["legacy", "v2"], "value": setting("fin_routing", "legacy")}]},
                            {"action": "/finance/rules", "title": "Add or edit a rule", "button": "Save", "fields": [
                                {"name": "rule_id", "label": "Rule # (blank = new)", "size": 4}, {"name": "priority", "label": "Priority", "size": 4, "value": "100"}, {"name": "name", "label": "Name", "size": 16},
                                {"name": "match", "label": "Match JSON", "size": 40, "value": "{}"}, {"name": "steps", "label": "Steps JSON", "size": 40, "value": '[{"kind": "group", "ref": "Finance"}]'},
                                {"name": "active", "label": "Active", "type": "checkbox", "value": "1"}]}]
    if rid.strip().isdigit():
        r = q("SELECT * FROM fin_requests WHERE id=?", (int(rid),), one=True)
        if r:
            p = plan(r)
            note = (("BLOCKED: " + p["error"] + ". ") if p["error"] else "") + f"Supply chain: {p['screen']['status']}. " + " ".join(p["notes"])
            secs.append({"h": f"Simulator: {r['number']} {r['title']} ({_m(amount(r))})", "note": note,
                         "table": {"cols": ["Step", "Signer"], "rows": [[i, s["label"]] for i, s in enumerate(p["steps"], 1)]}})
    secs.append({"h": "Test a request", "note": "Open /finance/rules?rid=<request id> to see the chain a request would get, without submitting it.",
                 "table": {"cols": ["Recent requests"], "rows": [[{"href": f"/finance/rules?rid={x['id']}", "text": f"{x['number']} {x['title']}"}] for x in q("SELECT id, number, title FROM fin_requests ORDER BY id DESC LIMIT 15")]}})
    return _render(request, u, "Approval rules", secs, msg, [(h, l, h == "/finance/rules") for h, l in TOP])


@router.post("/finance/rules/mode")
def rules_mode(u=Depends(user), mode: str = Form("legacy")):
    if not (R.is_admin(u) or R.has_role(u, "Finance")): raise HTTPException(403, "Finance only")
    if mode not in ("legacy", "v2"): raise HTTPException(400, "Unknown mode")
    setset("fin_routing", mode); audit(u, f"procurement routing set to {mode}"); return go("/finance/rules", f"Routing is now {mode}")


def _keys(x):
    if not isinstance(x, dict): return {"?"}
    out = set(x)
    for y in x.get("any") or []: out |= _keys(y)
    return out


def save_rule(u, rule_id, priority, name, match, steps, active=True):
    try: m, s = json.loads(match or "{}"), json.loads(steps or "[]")
    except ValueError: return None, "Match and steps must be JSON"
    bad = _keys(m) - COND_KEYS
    if not isinstance(m, dict) or bad: return None, f"Unknown match keys: {', '.join(sorted(bad))}"
    if not isinstance(s, list) or not s or any(not isinstance(x, dict) or x.get("kind") not in STEP_KINDS or (x["kind"] in ("group", "user") and not x.get("ref")) for x in s):
        return None, "Steps need a kind (manager, budget_owner, group, user) and a ref for group / user"
    vals = (int(priority or 100), (name or "")[:80], json.dumps(m), json.dumps(s), 1 if active else 0, u["username"], now())
    if rule_id: ex("UPDATE fin_rules SET priority=?, name=?, match=?, steps=?, active=?, updated_by=?, updated_ts=? WHERE id=?", vals + (int(rule_id),)); i = int(rule_id)
    else: i = ex("INSERT INTO fin_rules(priority, name, match, steps, active, updated_by, updated_ts) VALUES(?,?,?,?,?,?,?)", vals)
    audit(u, f"procurement rule #{i} saved"); return i, None


@router.post("/finance/rules")
def rules_post(u=Depends(user), rule_id: str = Form(""), priority: str = Form("100"), name: str = Form(""), match: str = Form("{}"), steps: str = Form("[]"), active: str = Form("")):
    if not (R.is_admin(u) or R.has_role(u, "Finance")): raise HTTPException(403, "Finance only")
    i, err = save_rule(u, rule_id if rule_id.strip().isdigit() else None, priority if priority.strip().lstrip("-").isdigit() else 100, name, match, steps, bool(active))
    return go("/finance/rules", err or f"Rule #{i} saved")


@router.get("/approvals/delegations", response_class=HTMLResponse)
def delegations_page(request: Request, msg: str = "", u=Depends(user)):
    if not R.staff(u): raise HTTPException(403, "Provider staff only")
    allv = R.is_admin(u) or R.has_role(u, "Finance")
    ds = _raw("SELECT * FROM fin_delegations ORDER BY id DESC LIMIT 300")
    ds = [d for d in ds if allv or u["username"] in (d["from_user"], d["to_user"])]
    rows = [[d["id"], d["from_user"], d["to_user"], d["start"], d["end"], _m(d["max_amount"]) if d["scope"] == "max_amount" else "all", d["reason"] or "", "revoked" if d["revoked_ts"] else "active"] for d in ds]
    secs = [{"h": "Approval delegations", "note": "The delegate signs as themselves, on behalf of the delegator; both show in the ledger. Nobody approves their own request.",
             "table": {"cols": ["#", "From", "To", "Start", "End", "Limit", "Reason", "State"], "rows": rows, "empty": "No delegations."},
             "forms": [{"action": "/approvals/delegations", "title": "Delegate my approvals", "button": "Delegate", "fields": [
                 {"name": "to_user", "label": "To (username)", "size": 12, "required": True}, {"name": "start", "label": "Start", "type": "date", "required": True},
                 {"name": "end", "label": "End", "type": "date", "required": True}, {"name": "max_amount", "label": "Max amount (optional)", "size": 8}, {"name": "reason", "label": "Reason", "size": 20}]
                 + ([{"name": "from_user", "label": "From (Finance: anyone)", "size": 12}] if allv else [])},
                {"action": "/approvals/delegations/revoke", "title": "Revoke", "button": "Revoke", "secondary": True, "fields": [{"name": "did", "label": "Delegation #", "size": 4, "required": True}]}]}]
    return _render(request, u, "Delegations", secs, msg, [(h, l, h == "/approvals/delegations") for h, l in TOP])


@router.post("/approvals/delegations")
def delegations_post(u=Depends(user), to_user: str = Form(...), start: str = Form(...), end: str = Form(...), max_amount: str = Form(""), reason: str = Form(""), from_user: str = Form("")):
    if not R.staff(u): raise HTTPException(403, "Provider staff only")
    _, err = add_delegation(u, from_user.strip() or u["username"], to_user.strip(), start, end, reason, _num(max_amount) if max_amount.strip() else None)
    return go("/approvals/delegations", err or "Delegation saved")


@router.post("/approvals/delegations/revoke")
def delegations_revoke(u=Depends(user), did: int = Form(...)):
    d = _raw("SELECT * FROM fin_delegations WHERE id=?", (did,))
    if not d or not (d[0]["from_user"] == u["username"] or R.is_admin(u) or R.has_role(u, "Finance")): raise HTTPException(404, "Not found")
    ex("UPDATE fin_delegations SET revoked_by=?, revoked_ts=? WHERE id=?", (u["username"], now(), did)); audit(u, f"approval delegation #{did} revoked")
    return go("/approvals/delegations", "Revoked")


# ---------------- request details: charging, supply chain, attachments, chain preview ----------------
def _pr(u, rid, write=False):
    from . import finproc
    return finproc._pr(u, rid, write)   # tenant scope: another tenant's PR is a 404


@router.get("/finance/requests/{rid}/details", response_class=HTMLResponse)
def details(request: Request, rid: int, msg: str = "", u=Depends(user)):
    if not R.staff(u) and not R.is_admin(u): raise HTTPException(403, "Procurement details are for provider staff")
    r = _pr(u, rid); lines = lines_of(rid); p = plan(r, lines)
    try: det = json.loads(r.get("supply_chain_detail") or "{}")
    except ValueError: det = {}
    edit = r["status"] == "Draft" and (r["requester"] == u["username"] or R.is_admin(u) or R.has_role(u, "Finance"))
    att = q("SELECT * FROM fin_attachments WHERE request_id=? ORDER BY id", (rid,))
    secs = [{"h": "Charging", "table": {"cols": ["Charge type", "Contract", "CLIN", "Cost center", "Budget line", "Export flag", "SB vendor type"],
             "rows": [[r.get("charge_type") or "(not set)", r.get("contract_id") or "", r.get("clin_id") or "", r.get("cost_center") or "", r.get("budget_line_id") or "", "yes" if r.get("export_flag") else "no", r.get("sb_vendor_type") or ""]]},
             "note": ("Blocks submit: " + p["error"]) if p["error"] else "OK to submit.",
             "forms": [{"action": f"/finance/requests/{rid}/charging", "title": "Set charging", "button": "Save", "fields": [
                 {"name": "charge_type", "label": "Charge type", "type": "select", "options": CHARGE_TYPES, "value": r.get("charge_type") or ""},
                 {"name": "contract_id", "label": "Contract id", "size": 4, "value": r.get("contract_id") or ""}, {"name": "clin_id", "label": "CLIN id", "size": 4, "value": r.get("clin_id") or ""},
                 {"name": "cost_center", "label": "Cost center", "size": 8, "value": r.get("cost_center") or ""}, {"name": "budget_line_id", "label": "Budget line id", "size": 4, "value": r.get("budget_line_id") or ""},
                 {"name": "export_flag", "label": "Export-controlled item", "type": "checkbox", "value": "1"}, {"name": "sb_vendor_type", "label": "SB vendor type", "size": 10, "value": r.get("sb_vendor_type") or ""}]}] if edit else []},
            {"h": "Line details", "table": {"cols": ["#", "Description", "Type", "Manufacturer", "Country of origin", "Networked", "Warranty (months)", "Support end"],
             "rows": [[l["id"], l["description"] or "", l["line_type"], l.get("manufacturer") or "", l.get("country_of_origin") or "", "yes" if l.get("networked") else "", l.get("warranty_months") or "", l.get("support_end") or ""] for l in lines]},
             "forms": [{"action": f"/finance/requests/{rid}/linedetail", "title": "Set line details", "button": "Save", "fields": [
                 {"name": "line_id", "label": "Line #", "size": 4, "required": True}, {"name": "line_type", "label": "Type", "type": "select", "options": LINE_TYPES},
                 {"name": "manufacturer", "label": "Manufacturer", "size": 12}, {"name": "country_of_origin", "label": "Country", "size": 8}, {"name": "networked", "label": "Networked", "type": "checkbox", "value": "1"},
                 {"name": "warranty_months", "label": "Warranty months", "size": 3}, {"name": "support_end", "label": "Support end", "type": "date"}]}] if edit else []},
            {"h": f"Supply chain: {r.get('supply_chain_status') or 'Not checked'}" + (" (stored at submit)" if r.get("supply_chain_detail") else ""),
             "note": f"Preview now: {p['screen']['status']}" + (f" - {p['screen'].get('error')}" if p["screen"].get("error") else ""),
             "table": {"cols": ["Line", "Rule", "Severity", "Detail", "Step"], "rows": [[f.get("line"), f.get("rule"), f.get("severity"), f.get("detail"), f.get("step")] for f in (det.get("findings") or p["screen"]["findings"])],
                       "empty": "No findings."}},
            {"h": "Approval chain preview", "note": " ".join(p["notes"]), "table": {"cols": ["Step", "Signer"], "rows": [[i, s["label"]] for i, s in enumerate(p["steps"], 1)]}},
            {"h": "Attachments", "table": {"cols": ["File", "For", "SHA-256", "Size", "By", "When"], "rows": [[{"href": f"/finance/attachments/{a['id']}", "text": a["filename"]}, f"{a['subject_kind']} #{a['subject_id']}",
                                                                                                          a["sha256"][:16] + "...", a["size"], a["uploaded_by"], a["ts"]] for a in att], "empty": "No attachments."},
             "forms": [{"action": f"/finance/requests/{rid}/attach", "title": "Attach a quote or document", "button": "Upload", "multipart": True, "fields": [
                 {"name": "subject_kind", "label": "For", "type": "select", "options": list(SUBJECTS), "value": "request"}, {"name": "subject_id", "label": "Quote / PO id (blank = this request)", "size": 5},
                 {"name": "file", "label": "File", "type": "file", "required": True}]}]}]
    return _render(request, u, f"{r['number']} procurement details", secs, msg, [(f"/finance/requests/{rid}", "Request", False), (f"/finance/requests/{rid}/details", "Details", True)] +
                   [(h, l, False) for h, l in TOP[1:]])


def set_charging(u, rid, **kw):
    r = _pr(u, rid, write=True)
    if r["status"] != "Draft": return "Charging can only change while the request is a Draft"
    if (kw.get("charge_type") or "") not in CHARGE_TYPES: return "Unknown charge type"
    ex("UPDATE fin_requests SET charge_type=?, contract_id=?, clin_id=?, cost_center=?, budget_line_id=?, export_flag=?, sb_vendor_type=? WHERE id=?",
       (kw.get("charge_type") or None, kw.get("contract_id"), kw.get("clin_id"), kw.get("cost_center") or None, kw.get("budget_line_id"), 1 if kw.get("export_flag") else 0, kw.get("sb_vendor_type") or None, rid))
    from . import finproc
    finproc.event("request", rid, u["username"], "charging set", f"{kw.get('charge_type') or '-'} contract={kw.get('contract_id')} clin={kw.get('clin_id')} cc={kw.get('cost_center')} export={bool(kw.get('export_flag'))}")
    audit(u, f"purchase request {r['number']} charging set"); return None


@router.post("/finance/requests/{rid}/charging")
def charging_post(rid: int, u=Depends(user), charge_type: str = Form(""), contract_id: str = Form(""), clin_id: str = Form(""), cost_center: str = Form(""), budget_line_id: str = Form(""),
                  export_flag: str = Form(""), sb_vendor_type: str = Form("")):
    n = lambda s: int(s) if s.strip().isdigit() else None
    err = set_charging(u, rid, charge_type=charge_type, contract_id=n(contract_id), clin_id=n(clin_id), cost_center=cost_center.strip()[:40], budget_line_id=n(budget_line_id),
                       export_flag=bool(export_flag), sb_vendor_type=sb_vendor_type.strip()[:40])
    return go(f"/finance/requests/{rid}/details", err or "Charging saved")


def set_line(u, rid, line_id, **kw):
    r = _pr(u, rid, write=True)
    if r["status"] != "Draft": return "Lines can only change while the request is a Draft"
    if not _raw("SELECT 1 FROM fin_request_lines WHERE id=? AND request_id=?", (line_id, rid)): return "Unknown line"
    if kw.get("line_type") and kw["line_type"] not in LINE_TYPES: return "Unknown line type"
    ex("UPDATE fin_request_lines SET line_type=COALESCE(?, line_type), manufacturer=?, country_of_origin=?, networked=?, warranty_months=?, support_end=? WHERE id=?",
       (kw.get("line_type") or None, kw.get("manufacturer") or None, kw.get("country_of_origin") or None, 1 if kw.get("networked") else 0, kw.get("warranty_months"), kw.get("support_end") or None, line_id))
    return None


@router.post("/finance/requests/{rid}/linedetail")
def line_post(rid: int, u=Depends(user), line_id: int = Form(...), line_type: str = Form(""), manufacturer: str = Form(""), country_of_origin: str = Form(""), networked: str = Form(""),
              warranty_months: str = Form(""), support_end: str = Form("")):
    sd = support_end.strip()[:10]
    if sd and not re.match(r"^\d{4}-\d{2}-\d{2}$", sd): return go(f"/finance/requests/{rid}/details", "Support end must be YYYY-MM-DD")
    err = set_line(u, rid, line_id, line_type=line_type, manufacturer=manufacturer.strip()[:80], country_of_origin=country_of_origin.strip()[:60], networked=bool(networked),
                   warranty_months=int(warranty_months) if warranty_months.strip().isdigit() else None, support_end=sd)
    return go(f"/finance/requests/{rid}/details", err or "Line saved")


def _att_dir():
    d = os.path.join(_db.DATA_DIR, "fin_attachments"); os.makedirs(d, exist_ok=True); return d


def attach(u, rid, filename, raw, subject_kind="request", subject_id=None):
    r = _pr(u, rid, write=True)
    if subject_kind not in SUBJECTS: return None, "Unknown attachment subject"
    sid = subject_id or rid
    if subject_kind == "quote" and not _raw("SELECT 1 FROM fin_quotes WHERE id=? AND request_id=?", (sid, rid)): return None, "That quote is not on this request"
    if subject_kind in ("order", "invoice", "receipt") and subject_id and not _raw("SELECT 1 FROM fin_orders WHERE id=? AND request_id=?", (sid, rid)): return None, "That PO is not on this request"
    h = hashlib.sha256(raw).hexdigest()
    with open(os.path.join(_att_dir(), h), "wb") as f: f.write(raw)
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", os.path.basename(filename or "file"))[:120] or "file"
    aid = ex("INSERT INTO fin_attachments(request_id, subject_kind, subject_id, filename, sha256, size, uploaded_by, ts) VALUES(?,?,?,?,?,?,?,?)",
             (rid, subject_kind, sid, name, h, len(raw), u["username"], now()))
    from . import finproc
    finproc.event("request", rid, u["username"], "attachment added", f"{name} sha256={h[:16]}"); audit(u, f"purchase request {r['number']} attachment {name} ({len(raw)} bytes)")
    return aid, None


@router.post("/finance/requests/{rid}/attach")
async def attach_post(rid: int, u=Depends(user), subject_kind: str = Form("request"), subject_id: str = Form(""), file: UploadFile = File(...)):
    from ..security import read_upload_limited
    raw = await read_upload_limited(file, max_bytes=20 * 1024 * 1024, allow_ext=ATT_EXT)
    _, err = attach(u, rid, file.filename, raw, subject_kind, int(subject_id) if subject_id.strip().isdigit() else None)
    return go(f"/finance/requests/{rid}/details", err or "Attached")


@router.get("/finance/attachments/{aid:int}")
def attachment_get(aid: int, u=Depends(user)):
    a = q("SELECT * FROM fin_attachments WHERE id=?", (aid,), one=True)   # tenant-scoped through the parent request
    if not a: raise HTTPException(404, "Not found")
    _pr(u, a["request_id"])
    p = os.path.join(_att_dir(), a["sha256"])
    if not re.match(r"^[0-9a-f]{64}$", a["sha256"] or "") or not os.path.exists(p): raise HTTPException(404, "File missing")
    with open(p, "rb") as f: data = f.read()
    return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{a["filename"]}"', "X-Content-Type-Options": "nosniff"})


try:   # register with finproc (it calls these when present; without this module finproc behaves exactly as before)
    from . import finproc as _fp
    _fp.HOOKS.update(submit=submit_hook, may_sign=may_sign, inbox_match=inbox_match, received=received_hook)
except Exception: pass


# ── Pillar 167: Procure-to-Pay Delegation, Budget & Attachment Custody ──────
def audit_p2p_delegation_budget() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        delegations = _q("SELECT id, from_user, to_user, start, end, scope, max_amount, revoked_ts FROM fin_delegations")
    except Exception:
        delegations = []
    try:
        attachments = _q("SELECT id, filename, sha256 FROM fin_attachments")
    except Exception:
        attachments = []
    try:
        budgets = _q("SELECT id, cost_center, amount, owner FROM fin_budget_lines")
    except Exception:
        budgets = []

    active_del = [d for d in delegations if not str(d.get("revoked_ts") or "").strip()]
    unlimited_del = [d for d in active_del if d.get("max_amount") is None or float(d.get("max_amount") or 0) <= 0]
    expired_del = [d for d in active_del if str(d.get("end") or "") and str(d.get("end"))[:10] < today]
    unhashed_att = [a for a in attachments if not str(a.get("sha256") or "").strip()]
    bad_budgets = [b for b in budgets if not str(b.get("owner") or "").strip() or float(b.get("amount") or 0) < 0]

    if unlimited_del:
        findings.append({
            "id": "P2P-001", "severity": "critical",
            "title": f"{len(unlimited_del)} active approval delegations have no monetary cap (max_amount)",
            "detail": f"Delegates: {', '.join(str(d.get('to_user')) for d in unlimited_del[:5])}",
            "recommendation": "Set explicit max_amount thresholds on every financial approval delegation.",
        })
    if expired_del:
        findings.append({
            "id": "P2P-002", "severity": "high",
            "title": f"{len(expired_del)} expired approval delegations have not been formally revoked",
            "detail": f"Delegation IDs: {', '.join(str(d.get('id')) for d in expired_del[:5])}",
            "recommendation": "Revoke expired delegations promptly to maintain strict Segregation of Duties.",
        })
    if unhashed_att:
        findings.append({
            "id": "P2P-003", "severity": "medium",
            "title": f"{len(unhashed_att)} procurement attachments lack SHA-256 integrity digests",
            "detail": f"Files: {', '.join(str(a.get('filename') or a.get('id')) for a in unhashed_att[:5])}",
            "recommendation": "Compute and store SHA-256 hashes on all quotes, POs, and invoice attachments.",
        })
    if bad_budgets:
        findings.append({
            "id": "P2P-004", "severity": "medium",
            "title": f"{len(bad_budgets)} budget lines lack an owner or carry negative allocation",
            "detail": f"Cost centers: {', '.join(str(b.get('cost_center') or b.get('id')) for b in bad_budgets[:5])}",
            "recommendation": "Assign accountable budget owners and reconcile negative budget lines.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "p2p_delegation_budget",
        "title": "Procure-to-Pay Delegation, Budget & Attachment Custody",
        "framework": "SOX 404 / COSO ICFR / NIST AU-9",
        "score": score, "grade": grade,
        "summary": {
            "active_delegations": len(active_del),
            "unlimited_delegations": len(unlimited_del),
            "expired_unrevoked_delegations": len(expired_del),
            "unhashed_attachments": len(unhashed_att),
            "invalid_budget_lines": len(bad_budgets),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_p2p_delegation_budget_md(res: dict) -> str:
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
        lines.append("- None. P2P delegations, budgets, and attachment custody are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/p2p-delegation-budget-audit")
def api_p2p_delegation_budget_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_p2p_delegation_budget()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_p2p_delegation_budget_md(res), media_type="text/markdown")
    return JSONResponse(res)
