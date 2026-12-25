"""New Business & Proposals (BD / capture; strictly internal-only). ISO/IEC 20000-1:2018 clauses 8.3.2 (business relationship) and
8.4.2 (demand); ITIL Version 5. Pipeline Target / Watch -> Bid / No-Bid -> Active Proposal -> Submitted / BAFO -> Won / Lost / No-Bid,
weighted Bid / No-Bid scorecard (e-signed decision), compliance matrix, BOM & pricing estimate (optional live CMDB cost lookup),
pipeline dashboard, and a 1-click Won -> Launch Transition Project wizard (preview, then one atomic transaction: customer org,
revenue contract + initial budget, draft baseline-BOM purchase requests, Contract Transition project). Every bd_* table is
platform-internal (org_id NULL): /proposals is global-admin only (GLOBAL_ONLY_PREFIXES) and tenant SQL scope hides bd_* rows."""
import json, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse, Response
import csv, io
from pydantic import BaseModel, Field
from .. import csvsafe
from . import tenancy
from ..db import q, ex, now, conn
from ..main import user, render, audit
from .. import nav as _nav
from ..main_p2 import go

router = APIRouter()
STAGES = ["Target / Watch", "Bid / No-Bid", "Active Proposal", "Submitted / BAFO", "Won", "Lost", "No-Bid"]
OPEN = STAGES[:4]; CLOSED = ("Won", "Lost", "No-Bid")
P_WIN = {"Target / Watch": 10, "Bid / No-Bid": 25, "Active Proposal": 50, "Submitted / BAFO": 60, "Won": 100, "Lost": 0, "No-Bid": 0}
TYPES = ["Direct quote / SOW", "Renewal / Expansion", "RFI", "RFP", "RFQ"]
GLOSSARY = {"BAFO": "Best and Final Offer: the customer's last call to improve price or terms before they decide.",
            "RFI": "Request for Information: the customer asks what you can do. No price and no commitment yet.",
            "RFP": "Request for Proposal: a full written answer (approach, team and price) scored against other bidders.",
            "RFQ": "Request for Quote: price and availability for a defined list of items or services.",
            "SOW": "Statement of Work: exactly what we will do, by when, and for how much."}
CRITERIA = [("Can we deliver (technical fit)", 3), ("Competition / incumbent", 2), ("Contract terms and risk", 2), ("Customer relationship", 2), ("Margin / price", 3), ("Resources available", 2), ("Schedule fit", 1)]
REQ_STATUS = ["Compliant", "Drafting", "Exception", "In review", "Not started", "Partial"]
PRICE_CATS = ["Hardware", "Labor", "Other", "Services", "Software", "Travel"]
REASONS = ["Compliance gap", "Customer cancelled", "Incumbent advantage", "Internal capacity", "Other", "Past performance", "Price", "Relationship", "Schedule", "Technical fit"]
TABS = [("overview", "Overview"), ("compliance", "Compliance matrix"), ("pricing", "BOM & pricing"), ("scorecard", "Bid / No-Bid scorecard"), ("activity", "Activity")]

SCHEMA = """
CREATE TABLE IF NOT EXISTS bd_opps(id INTEGER PRIMARY KEY, org_id INTEGER, number TEXT UNIQUE, name TEXT NOT NULL, customer_name TEXT, customer_org_id INTEGER, opp_type TEXT,
  stage TEXT DEFAULT 'Target / Watch', solicitation_no TEXT, est_value REAL DEFAULT 0, p_win INTEGER, owner TEXT, due_ts TEXT, qa_deadline TEXT, bafo_due TEXT, submitted_ts TEXT,
  pop_start TEXT, pop_months INTEGER DEFAULT 12, scope_summary TEXT, assumptions TEXT, risks TEXT, outcome_reason TEXT, outcome_note TEXT, outcome_ts TEXT,
  decision TEXT, decision_score INTEGER, won_org_id INTEGER, won_project_id INTEGER, won_contract_id INTEGER, handoff_ts TEXT, created TEXT, created_by TEXT);
CREATE TABLE IF NOT EXISTS bd_criteria(id INTEGER PRIMARY KEY, name TEXT UNIQUE, weight INTEGER DEFAULT 1, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS bd_scores(opp_id INTEGER, criterion_id INTEGER, score INTEGER, who TEXT, ts TEXT, PRIMARY KEY(opp_id, criterion_id));
CREATE TABLE IF NOT EXISTS bd_requirements(id INTEGER PRIMARY KEY, opp_id INTEGER, ref TEXT, text TEXT, req_type TEXT DEFAULT 'Must', response_status TEXT DEFAULT 'Not started', owner TEXT, response TEXT, sort INTEGER);
CREATE TABLE IF NOT EXISTS bd_pricing(id INTEGER PRIMARY KEY, opp_id INTEGER, category TEXT, description TEXT, part_no TEXT, qty REAL DEFAULT 1, unit_cost REAL DEFAULT 0, markup_pct REAL DEFAULT 0, source TEXT DEFAULT 'manual', notes TEXT);
CREATE TABLE IF NOT EXISTS bd_activity(id INTEGER PRIMARY KEY, opp_id INTEGER, ts TEXT, who TEXT, kind TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS bd_handoffs(id INTEGER PRIMARY KEY, opp_id INTEGER UNIQUE, status TEXT, created_ids TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS bd_win_loss(
  id INTEGER PRIMARY KEY, opp_id INTEGER, opp_number TEXT DEFAULT '', title TEXT NOT NULL,
  customer_agency TEXT DEFAULT '', outcome TEXT NOT NULL DEFAULT 'Won', primary_reason TEXT DEFAULT 'Technical fit',
  our_price REAL DEFAULT 0, winning_price REAL DEFAULT 0, bp_cost REAL DEFAULT 0,
  winner_name TEXT DEFAULT '', debrief_type TEXT DEFAULT 'FAR 15.506 Post-Award', debrief_date TEXT DEFAULT '',
  strengths TEXT DEFAULT '', weaknesses TEXT DEFAULT '', lessons_learned TEXT DEFAULT '',
  created_by TEXT DEFAULT '', created_ts TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, opp_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT DEFAULT 'Active', notes TEXT, created TEXT);
"""
INTERNAL = ("bd_opps", "bd_criteria", "bd_scores", "bd_requirements", "bd_pricing", "bd_activity", "bd_handoffs", "bd_win_loss")

def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        for n, w in CRITERIA: c.execute("INSERT OR IGNORE INTO bd_criteria(name, weight) VALUES(?,?)", (n, w))
        c.execute("CREATE TRIGGER IF NOT EXISTS bd_activity_no_upd BEFORE UPDATE ON bd_activity BEGIN SELECT RAISE(ABORT, 'bd_activity is append-only'); END")
        c.execute("CREATE TRIGGER IF NOT EXISTS bd_activity_no_del BEFORE DELETE ON bd_activity BEGIN SELECT RAISE(ABORT, 'bd_activity is append-only'); END")

WRITE_ROLES = ("Finance", "PM", "Proposal")   # E-03: Proposal has full access to /proposals
READ_ROLES = WRITE_ROLES + ("BD",)             # E-03: BD reads /proposals (the outline pages are not built yet)

def _provider(u):
    from . import tenancy as _t
    return not _nav.is_customer_only(u) and bool(_t._rbac_side(u["username"])[0])

def can_write(u):
    """May change opportunities: global administrators, and provider-side Finance, PM or Proposal staff."""
    return bool(u.get("is_platform_admin")) or (_provider(u) and bool(set(WRITE_ROLES) & set(u.get("group_list") or [])))

def _gate(u, admin_only=False, write=True):
    """Internal-only (BD / capture): global administrators, and provider-side Business staff (Finance or PM role; MSP Business template),
    plus the Proposal role (full) and, for reading, the BD role (E-03). Customer-side accounts are always refused.
    write=False marks a read (GET) handler. The Won hand-off (creates customers, budgets, contracts) stays global-administrator only."""
    if u.get("is_platform_admin"): return
    if write and not admin_only and _provider(u) and "BD" in set(u.get("group_list") or []) and not can_write(u):
        raise HTTPException(403, "The BD role can read Proposals but cannot create, edit or delete.")
    roles = READ_ROLES if not write else WRITE_ROLES
    ok = not admin_only and _provider(u) and bool(set(roles) & set(u.get("group_list") or []))
    if not ok: raise HTTPException(403, "New Business & Proposals is internal-only (provider Finance / PM / Proposal staff, BD read-only, and global administrators)." if not admin_only else "Launching the Won transition needs a global administrator.")
def _num(s, d=0.0):
    try: return float(str(s).replace("$", "").replace(",", "").strip() or d)
    except ValueError: raise HTTPException(400, "Amounts must be numbers")
def _date(s):
    s = (s or "").strip()
    if not s: return None
    try: return dt.date.fromisoformat(s[:10]).isoformat()
    except ValueError: raise HTTPException(400, "Dates must be YYYY-MM-DD")
def act(oid, who, kind, note): ex("INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES(?,?,?,?,?)", (oid, now(), who, kind, note[:1000]))
def _opp(oid):
    o = q("SELECT * FROM bd_opps WHERE id=?", (oid,), one=True)
    if not o: raise HTTPException(404, "Opportunity not found")
    return o

def score(oid):
    """-> (weighted %, recommendation) from 0-5 scores x weights. Bid >= 70, Discuss 50-69, No-Bid < 50."""
    cr = q("SELECT c.id, c.name, c.weight, s.score FROM bd_criteria c LEFT JOIN bd_scores s ON s.criterion_id=c.id AND s.opp_id=? WHERE c.active=1 ORDER BY lower(c.name)", (oid,))
    mx = sum(5 * (c["weight"] or 1) for c in cr); got = sum((c["score"] or 0) * (c["weight"] or 1) for c in cr)
    pct = round(100 * got / mx) if mx else 0; done = all(c["score"] is not None for c in cr)
    return pct, ("Bid" if pct >= 70 else "Discuss" if pct >= 50 else "No-Bid") if done else "Incomplete", cr

def pricing(oid):
    lines = q("SELECT * FROM bd_pricing WHERE opp_id=? ORDER BY category, id", (oid,))
    for l in lines: l["cost"] = round((l["qty"] or 0) * (l["unit_cost"] or 0), 2); l["price"] = round(l["cost"] * (1 + (l["markup_pct"] or 0) / 100), 2)
    cost = sum(l["cost"] for l in lines); price = sum(l["price"] for l in lines)
    return lines, {"cost": cost, "price": price, "margin": round(100 * (price - cost) / price, 1) if price else 0}

def dashboard():
    ops = q("SELECT * FROM bd_opps ORDER BY COALESCE(due_ts,'9999'), id")
    for o in ops: o["pw"] = o["p_win"] if o["p_win"] is not None else P_WIN.get(o["stage"], 0)
    won = [o for o in ops if o["stage"] == "Won"]; lost = [o for o in ops if o["stage"] == "Lost"]
    today = dt.date.today(); soon = (today + dt.timedelta(days=30)).isoformat()
    dl = []
    for o in ops:
        if o["stage"] in CLOSED: continue
        for k, l in (("due_ts", "Proposal due"), ("qa_deadline", "Q&A deadline"), ("bafo_due", "BAFO due")):
            if o.get(k) and today.isoformat() <= o[k][:10] <= soon: dl.append({"o": o, "label": l, "day": o[k][:10], "days": (dt.date.fromisoformat(o[k][:10]) - today).days})
    return {"ops": ops, "weighted": sum((o["est_value"] or 0) * o["pw"] / 100 for o in ops if o["stage"] in OPEN), "open_n": sum(1 for o in ops if o["stage"] in OPEN),
            "active": sum(1 for o in ops if o["stage"] == "Active Proposal"), "win_rate": round(100 * len(won) / (len(won) + len(lost))) if (won or lost) else None,
            "won_value": sum(o["est_value"] or 0 for o in won), "deadlines": sorted(dl, key=lambda x: x["day"])}

@router.get("/proposals", response_class=HTMLResponse)
def proposals(request: Request, view: str = "board", msg: str = "", u=Depends(user)):
    _gate(u, write=False)
    return render(request, "proposals.html", u, can_write=can_write(u), d=dashboard(), stages=STAGES, types=TYPES, glossary=GLOSSARY, view=view if view in ("board", "deadlines", "list") else "board", msg=msg,
                  users=q("SELECT username FROM users ORDER BY lower(username)"))

@router.post("/proposals/new")
def opp_new(u=Depends(user), name: str = Form(...), customer_name: str = Form(""), opp_type: str = Form("RFP"), est_value: str = Form("0"), due_ts: str = Form(""), owner: str = Form(""), solicitation_no: str = Form("")):
    _gate(u)
    if not name.strip(): return go("/proposals", "A name is required")
    n = (q("SELECT COUNT(*) n FROM bd_opps", one=True) or {}).get("n", 0) + 1
    num = f"OPP-{n:04d}"
    while q("SELECT 1 FROM bd_opps WHERE number=?", (num,), one=True): n += 1; num = f"OPP-{n:04d}"
    oid = ex("INSERT INTO bd_opps(org_id, number, name, customer_name, opp_type, stage, solicitation_no, est_value, owner, due_ts, created, created_by) VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?)",
             (num, name.strip()[:200], customer_name.strip()[:200], opp_type if opp_type in TYPES else "RFP", "Target / Watch", solicitation_no[:80], _num(est_value), owner or u["username"], _date(due_ts), now(), u["username"]))
    act(oid, u["username"], "created", f"{num} created"); audit(u, f"opportunity {num} created"); return go(f"/proposals/{oid}", f"{num} created")

@router.get("/proposals/{oid:int}", response_class=HTMLResponse)
def opp_view(request: Request, oid: int, tab: str = "overview", msg: str = "", u=Depends(user)):
    _gate(u, write=False); o = _opp(oid); pct, rec, cr = score(oid); lines, tot = pricing(oid)
    reqs = q("SELECT * FROM bd_requirements WHERE opp_id=? ORDER BY sort, id", (oid,))
    coverage = {"n": len(reqs), "done": sum(1 for r in reqs if r["response_status"] == "Compliant"), "must_open": sum(1 for r in reqs if r["req_type"] == "Must" and r["response_status"] not in ("Compliant",))}
    models = q("SELECT vendor, model, ROUND(AVG(cost),2) cost, COUNT(*) n FROM assets WHERE cost>0 AND model IS NOT NULL AND model<>'' GROUP BY vendor, model ORDER BY lower(vendor), lower(model) LIMIT 200")
    return render(request, "proposal.html", u, can_write=can_write(u), o=o, tab=tab if tab in dict(TABS) else "overview", tabs=TABS, pct=pct, rec=rec, cr=cr, lines=lines, tot=tot, reqs=reqs, coverage=coverage, stages=STAGES,
                  types=TYPES, glossary=GLOSSARY, req_status=REQ_STATUS, cats=PRICE_CATS, reasons=REASONS, models=models, msg=msg,
                  activity=q("SELECT * FROM bd_activity WHERE opp_id=? ORDER BY id DESC", (oid,)), users=q("SELECT username FROM users ORDER BY lower(username)"))

@router.post("/proposals/{oid:int}/edit")
def opp_edit(oid: int, u=Depends(user), name: str = Form(...), customer_name: str = Form(""), opp_type: str = Form("RFP"), est_value: str = Form("0"), p_win: str = Form(""), owner: str = Form(""),
             due_ts: str = Form(""), qa_deadline: str = Form(""), bafo_due: str = Form(""), pop_start: str = Form(""), pop_months: str = Form("12"), scope_summary: str = Form(""),
             assumptions: str = Form(""), risks: str = Form(""), solicitation_no: str = Form("")):
    _gate(u); _opp(oid)
    pw = int(_num(p_win)) if p_win.strip() else None
    ex("UPDATE bd_opps SET name=?, customer_name=?, opp_type=?, est_value=?, p_win=?, owner=?, due_ts=?, qa_deadline=?, bafo_due=?, pop_start=?, pop_months=?, scope_summary=?, assumptions=?, risks=?, solicitation_no=? WHERE id=?",
       (name.strip()[:200], customer_name[:200], opp_type if opp_type in TYPES else "RFP", _num(est_value), max(0, min(100, pw)) if pw is not None else None, owner, _date(due_ts), _date(qa_deadline), _date(bafo_due),
        _date(pop_start), int(_num(pop_months, 12)), scope_summary[:4000], assumptions[:4000], risks[:4000], solicitation_no[:80], oid))
    act(oid, u["username"], "edited", "details saved"); return go(f"/proposals/{oid}", "Saved")

@router.post("/proposals/{oid:int}/stage")
def opp_stage(request: Request, oid: int, u=Depends(user), stage: str = Form(...), reason: str = Form(""), note: str = Form("")):
    _gate(u); o = _opp(oid)
    if stage not in STAGES: raise HTTPException(400, "Unknown stage")
    if stage in CLOSED and not reason:
        msg = "Won / Lost / No-Bid needs a reason code"
        if "application/json" in (request.headers.get("accept") or ""): return JSONResponse({"ok": False, "error": msg, "url": f"/proposals/{oid}?tab=overview"}, 409)
        return go(f"/proposals/{oid}", msg)
    ex("UPDATE bd_opps SET stage=?, outcome_reason=?, outcome_note=?, outcome_ts=?, submitted_ts=COALESCE(submitted_ts, ?) WHERE id=?",
       (stage, reason if stage in CLOSED else None, note[:1000] if stage in CLOSED else None, now() if stage in CLOSED else None, now() if stage == "Submitted / BAFO" else None, oid))
    act(oid, u["username"], "stage", f"{o['stage']} -> {stage}" + (f" ({reason})" if reason else "")); audit(u, f"opportunity {o['number']} stage {stage}")
    if "application/json" in (request.headers.get("accept") or ""): return JSONResponse({"ok": True})
    return go(f"/proposals/{oid}/won" if stage == "Won" else f"/proposals/{oid}", "Marked Won. Review the transition plan below." if stage == "Won" else f"Moved to {stage}")

@router.post("/proposals/{oid:int}/score")
async def opp_score(request: Request, oid: int, u=Depends(user)):
    _gate(u); _opp(oid); f = await request.form()
    for c in q("SELECT id FROM bd_criteria WHERE active=1"):
        v = f.get(f"c_{c['id']}")
        if v not in (None, ""):
            s = max(0, min(5, int(v)))
            ex("INSERT INTO bd_scores(opp_id, criterion_id, score, who, ts) VALUES(?,?,?,?,?) ON CONFLICT(opp_id, criterion_id) DO UPDATE SET score=excluded.score, who=excluded.who, ts=excluded.ts", (oid, c["id"], s, u["username"], now()))
    pct, rec, _ = score(oid); ex("UPDATE bd_opps SET decision_score=? WHERE id=?", (pct, oid))
    act(oid, u["username"], "scorecard", f"{pct}% -> {rec}"); return go(f"/proposals/{oid}?tab=scorecard", f"Scorecard saved: {pct}% ({rec})")

@router.post("/proposals/{oid:int}/decision")
def opp_decision(oid: int, u=Depends(user), decision: str = Form(...), password: str = Form(""), comment: str = Form("")):
    _gate(u); o = _opp(oid); pct, rec, _ = score(oid)
    if decision not in ("Bid", "No-Bid"): raise HTTPException(400, "Bid or No-Bid")
    if rec == "Incomplete": return go(f"/proposals/{oid}?tab=scorecard", "Score every criterion first")
    from . import approvals
    r, err = approvals.sign(u, password, "bidnobid", oid, decision, comment, force=True)
    if err: return go(f"/proposals/{oid}?tab=scorecard", err)
    ex("UPDATE bd_opps SET decision=?, decision_score=?, stage=? WHERE id=?", (decision, pct, "Active Proposal" if decision == "Bid" else "No-Bid", oid))
    if decision == "No-Bid": ex("UPDATE bd_opps SET outcome_reason=COALESCE(outcome_reason,'Other'), outcome_ts=? WHERE id=?", (now(), oid))
    act(oid, u["username"], "decision", f"{decision} at {pct}% (e-sign #{r['id']})"); audit(u, f"opportunity {o['number']} {decision} e-signed")
    return go(f"/proposals/{oid}?tab=scorecard", f"{decision} decision e-signed")

@router.post("/proposals/{oid:int}/requirements")
def req_add(oid: int, u=Depends(user), lines: str = Form(...), req_type: str = Form("Must"), owner: str = Form("")):
    """Paste one requirement per line (optional 'REF<tab>text' or 'REF | text')."""
    _gate(u); _opp(oid); n = 0; base = (q("SELECT COUNT(*) n FROM bd_requirements WHERE opp_id=?", (oid,), one=True) or {}).get("n", 0)
    for ln in lines.splitlines():
        ln = ln.strip()
        if not ln: continue
        ref, txt = (ln.split("\t", 1) if "\t" in ln else ln.split(" | ", 1) if " | " in ln else (f"R-{base + n + 1:03d}", ln))
        ex("INSERT INTO bd_requirements(opp_id, ref, text, req_type, owner, sort) VALUES(?,?,?,?,?,?)", (oid, ref.strip()[:40], txt.strip()[:2000], req_type if req_type in ("Information", "Must", "Should") else "Must", owner, base + n + 1)); n += 1
    act(oid, u["username"], "compliance", f"{n} requirement(s) added"); return go(f"/proposals/{oid}?tab=compliance", f"{n} requirement(s) added")

@router.post("/proposals/{oid:int}/requirements/{rid:int}")
def req_edit(oid: int, rid: int, u=Depends(user), response_status: str = Form(...), owner: str = Form(""), response: str = Form("")):
    _gate(u)
    if response_status not in REQ_STATUS: raise HTTPException(400, "Unknown status")
    ex("UPDATE bd_requirements SET response_status=?, owner=?, response=? WHERE id=? AND opp_id=?", (response_status, owner, response[:4000], rid, oid)); return go(f"/proposals/{oid}?tab=compliance", "Saved")

@router.post("/proposals/{oid:int}/pricing")
def price_add(oid: int, u=Depends(user), category: str = Form("Hardware"), description: str = Form(""), part_no: str = Form(""), qty: str = Form("1"), unit_cost: str = Form("0"), markup_pct: str = Form("0"), model: str = Form("")):
    _gate(u); _opp(oid); src = "manual"
    if model:   # optional live lookup: average CMDB cost for vendor|model
        v, m = (model.split("|", 1) + [""])[:2]
        r = q("SELECT AVG(cost) c FROM assets WHERE COALESCE(vendor,'')=? AND model=? AND cost>0", (v, m), one=True)
        if r and r["c"]: unit_cost = str(r["c"]); description = description or f"{v} {m}".strip(); part_no = part_no or m; src = "cmdb"
    if not description.strip(): return go(f"/proposals/{oid}?tab=pricing", "A description is required")
    ex("INSERT INTO bd_pricing(opp_id, category, description, part_no, qty, unit_cost, markup_pct, source) VALUES(?,?,?,?,?,?,?,?)",
       (oid, category if category in PRICE_CATS else "Other", description.strip()[:200], part_no[:80], _num(qty, 1), _num(unit_cost), _num(markup_pct), src))
    act(oid, u["username"], "pricing", f"line added ({src}): {description[:80]}"); return go(f"/proposals/{oid}?tab=pricing", "Line added" + (" (unit cost from CMDB)" if src == "cmdb" else ""))

@router.post("/proposals/{oid:int}/pricing/{lid:int}/delete")
def price_del(oid: int, lid: int, u=Depends(user)):
    _gate(u); ex("DELETE FROM bd_pricing WHERE id=? AND opp_id=?", (lid, oid)); act(oid, u["username"], "pricing", f"line #{lid} removed"); return go(f"/proposals/{oid}?tab=pricing", "Line removed")

# ---------- Won -> Launch Transition Project ----------
def handoff_plan(o, org_mode, org_name, org_id, start, contract_value, months, budget):
    from . import pm_templates as PT
    lines, tot = pricing(o["id"]); pl = PT.plan("Contract Transition / Onboarding", start)
    bom = [l for l in lines if l["category"] in ("Hardware", "Software")]
    end = (dt.date.fromisoformat(start) + dt.timedelta(days=int(30.44 * months))).isoformat()
    from .finproc import fy_of
    return {"org": {"mode": org_mode, "name": org_name, "id": org_id}, "contract": {"name": f"{o['number']} {o['name']}", "value": contract_value, "start": start, "end": end, "months": months},
            "budget": {"fy": fy_of(start), "category": "Other", "amount": budget}, "prs": bom, "project": {"name": f"Transition: {o['name']}", "start": start, "finish": pl["finish"], "tasks": len(pl["tasks"]),
            "raid": len([x for x in (o.get("assumptions") or "").splitlines() if x.strip()]) + len([x for x in (o.get("risks") or "").splitlines() if x.strip()])}, "tot": tot}

def _wiz_args(o, org_mode, org_name, org_id, start, contract_value, months, budget):
    lines, tot = pricing(o["id"])
    oid_ = int(org_id) if str(org_id).isdigit() else (o.get("customer_org_id") or None)
    mode = org_mode if org_mode in ("new", "existing") else ("existing" if oid_ else "new")
    s = _date(start) or (o.get("pop_start") or dt.date.today().isoformat())
    cv = _num(contract_value) if str(contract_value).strip() else (o["est_value"] or tot["price"])
    bg = _num(budget) if str(budget).strip() else tot["cost"]
    return mode, (org_name or o.get("customer_name") or o["name"]).strip(), oid_, s, cv, int(_num(months, o.get("pop_months") or 12)), bg

@router.get("/proposals/{oid:int}/won", response_class=HTMLResponse)
def won_preview(request: Request, oid: int, org_mode: str = "", org_name: str = "", org_id: str = "", start: str = "", contract_value: str = "", months: str = "", budget: str = "", msg: str = "", u=Depends(user)):
    _gate(u, True); o = _opp(oid)
    if o["stage"] != "Won": return go(f"/proposals/{oid}", "Mark the opportunity Won first")
    h = q("SELECT * FROM bd_handoffs WHERE opp_id=? AND status='Launched'", (oid,), one=True)
    args = _wiz_args(o, org_mode, org_name, org_id, start, contract_value, months, budget)
    return render(request, "proposal_won.html", u, o=o, plan=handoff_plan(o, *args), args=args, done=json.loads(h["created_ids"]) if h else None,
                  orgs=q("SELECT id, name FROM orgs ORDER BY lower(name)"), msg=msg)

@router.post("/proposals/{oid:int}/won/launch")
def won_launch(oid: int, u=Depends(user), org_mode: str = Form("new"), org_name: str = Form(""), org_id: str = Form(""), start: str = Form(""), contract_value: str = Form(""), months: str = Form("12"), budget: str = Form("")):
    _gate(u, True); o = _opp(oid)
    if o["stage"] != "Won": raise HTTPException(409, "Only a Won opportunity can launch a transition")
    if q("SELECT 1 FROM bd_handoffs WHERE opp_id=? AND status='Launched'", (oid,), one=True): return go(f"/proposals/{oid}/won", "Already launched (idempotent: nothing duplicated)")
    mode, name, org_i, s, cv, mo, bg = _wiz_args(o, org_mode, org_name, org_id, start, contract_value, months, budget)
    pl = handoff_plan(o, mode, name, org_i, s, cv, mo, bg)
    from . import pm_templates as PT
    from .finproc import classify
    ts = now(); who = u["username"]; ids = {}
    with conn() as c:   # one atomic transaction: everything or nothing
        if mode == "existing":
            if not org_i or not c.execute("SELECT 1 FROM orgs WHERE id=?", (org_i,)).fetchone(): raise HTTPException(400, "Pick an existing customer organization")
            ids["org_id"] = org_i; ids["org_created"] = False
        else:
            if not name: raise HTTPException(400, "Customer organization name is required")
            ex_org = c.execute("SELECT id FROM orgs WHERE lower(name)=lower(?)", (name,)).fetchone()
            ids["org_id"] = ex_org[0] if ex_org else c.execute("INSERT INTO orgs(name, parent_id, ts) VALUES(?, NULL, ?)", (name[:120], ts)).lastrowid; ids["org_created"] = not ex_org
        org = ids["org_id"]
        ids["contract_id"] = c.execute("INSERT INTO fin_customer_contracts(org_id, opp_id, name, kind, start, end_date, value, status, notes, created) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                       (org, oid, pl["contract"]["name"], o["opp_type"], s, pl["contract"]["end"], cv, "Active", "Created by the Won -> Transition wizard", ts)).lastrowid
        b = pl["budget"]; row = c.execute("SELECT rowid, amount FROM budgets WHERE org_id=? AND fy=? AND category=?", (org, b["fy"], b["category"])).fetchone()
        if row: c.execute("UPDATE budgets SET amount=? WHERE rowid=?", ((row[1] or 0) + bg, row[0]))
        else: c.execute("INSERT INTO budgets(fy, category, amount, org_id) VALUES(?,?,?,?)", (b["fy"], b["category"], bg, org))
        ids["budget"] = {"fy": b["fy"], "category": b["category"], "amount": bg}
        pid = PT.instantiate(c, "Contract Transition / Onboarding", pl["project"]["name"][:200], s, org, o["owner"] or who, who, kind="transition", opp_id=oid,
                             description=(o.get("scope_summary") or f"Transition for {o['number']} {o['name']}")[:4000], budget=bg)
        ids["project_id"] = pid
        for kind, txt in (("Assumption", o.get("assumptions")), ("Risk", o.get("risks"))):
            for ln in (txt or "").splitlines():
                if ln.strip(): c.execute("INSERT INTO pm_raid(project_id, kind, title, owner, probability, impact, score, created, updated, who) VALUES(?,?,?,?,3,3,9,?,?,?)", (pid, kind, ln.strip()[:200], o["owner"], ts, ts, who))
        ids["prs"] = []
        for l in pl["prs"]:
            c.execute("INSERT INTO fin_seq(prefix, n) VALUES('PR', 1) ON CONFLICT(prefix) DO UPDATE SET n=n+1")
            num = f"PR-{c.execute('SELECT n FROM fin_seq WHERE prefix=?', ('PR',)).fetchone()[0]:04d}"
            lk = "Hardware" if l["category"] == "Hardware" else "License"; amt = round((l["qty"] or 0) * (l["unit_cost"] or 0), 2)
            rid = c.execute("INSERT INTO fin_requests(org_id, number, title, justification, requester, kind, category, status, need_by, fy, project_id, source, source_ref, total_est, total_sel, created) VALUES(?,?,?,?,?,?,?,'Draft',?,?,?,?,?,?,0,?)",
                            (org, num, f"Baseline BOM: {l['description']}"[:200], f"Won {o['number']} baseline bill of materials", who, "Hardware" if lk == "Hardware" else "License / Subscription",
                             "Hardware refresh" if lk == "Hardware" else "Software", s, b["fy"], pid, "proposal", o["number"], amt, ts)).lastrowid
            c.execute("INSERT INTO fin_request_lines(request_id, line_no, description, part_no, qty, unit_cost, line_kind, fin_class) VALUES(?,?,?,?,?,?,?,?)",
                      (rid, 1, l["description"], l["part_no"], l["qty"], l["unit_cost"], lk, classify(lk, l["unit_cost"])))
            c.execute("INSERT INTO fin_events(kind, ref_id, ts, actor, action, detail) VALUES('request',?,?,?,?,?)", (rid, ts, who, "created", f"{num} source=proposal {o['number']}"))
            c.execute("INSERT OR IGNORE INTO pm_links(project_id, task_id, kind, ref_id, who, ts) VALUES(?,NULL,'fin_request',?,?,?)", (pid, rid, who, ts))
            ids["prs"].append({"id": rid, "number": num})
        c.execute("UPDATE bd_opps SET won_org_id=?, won_project_id=?, won_contract_id=?, handoff_ts=?, customer_org_id=? WHERE id=?", (org, pid, ids["contract_id"], ts, org, oid))
        c.execute("INSERT INTO bd_handoffs(opp_id, status, created_ids, who, ts) VALUES(?, 'Launched', ?, ?, ?) ON CONFLICT(opp_id) DO UPDATE SET status='Launched', created_ids=excluded.created_ids, who=excluded.who, ts=excluded.ts",
                  (oid, json.dumps(ids), who, ts))
        c.execute("INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES(?,?,?,?,?)", (oid, ts, who, "handoff", f"Transition launched: org #{org}, contract #{ids['contract_id']}, project #{pid}, {len(ids['prs'])} draft PR(s)"))
    audit(u, f"opportunity {o['number']} won -> transition launched: org #{ids['org_id']}{' (new)' if ids['org_created'] else ''}, contract #{ids['contract_id']}, budget FY{ids['budget']['fy']}, project #{ids['project_id']}, PRs {','.join(p['number'] for p in ids['prs']) or 'none'}")
    return go(f"/projects/{ids['project_id']}", f"Transition launched from {o['number']}: customer org, contract, budget, {len(ids['prs'])} draft PR(s) and the transition project")

def snapshot(kind, ref):
    o = dict(q("SELECT id, number, name, stage, est_value, decision_score FROM bd_opps WHERE id=?", (ref,), one=True) or {})
    o["scores"] = [dict(x) for x in q("SELECT criterion_id, score FROM bd_scores WHERE opp_id=? ORDER BY criterion_id", (ref,))]; return o



# ---------------- Win/Loss & FAR 15.505/15.506 Debriefing Analytics (v0.76) ----------------

WL_OUTCOMES = ("Won", "Lost", "No-Bid")
DEBRIEF_TYPES = ("FAR 15.506 Post-Award", "FAR 15.505 Pre-Award", "Commercial Feedback", "Internal Review")

COLS_WIN_LOSS = [
    ("id", "Debrief record ID", "int"),
    ("opp_id", "Linked opportunity ID", "int"),
    ("opp_number", "Opportunity number", "text"),
    ("title", "Opportunity / proposal title", "text"),
    ("customer_agency", "Customer or federal agency", "text"),
    ("outcome", "Won, Lost, or No-Bid", "text"),
    ("primary_reason", "Primary win/loss root cause", "text"),
    ("our_price", "Our submitted price ($)", "num"),
    ("winning_price", "Awarded / winning price ($)", "num"),
    ("bp_cost", "Bid & Proposal (B&P) spend ($)", "num"),
    ("winner_name", "Awardee / incumbent name", "text"),
    ("debrief_type", "FAR 15.506 / 15.505 / Commercial", "text"),
    ("debrief_date", "Debrief date (YYYY-MM-DD)", "text"),
    ("strengths", "Evaluator-cited strengths", "text"),
    ("weaknesses", "Evaluator-cited weaknesses/deficiencies", "text"),
    ("lessons_learned", "Actionable capture/proposal lessons", "text"),
    ("created_by", "Recorded by", "text"),
    ("created_ts", "Recorded timestamp", "text"),
]


class WinLossIn(BaseModel):
    opp_id: int | None = None
    opp_number: str = ""
    title: str = Field(..., min_length=1, max_length=200)
    customer_agency: str = ""
    outcome: str = "Won"
    primary_reason: str = "Technical fit"
    our_price: float = 0.0
    winning_price: float = 0.0
    bp_cost: float = 0.0
    winner_name: str = ""
    debrief_type: str = "FAR 15.506 Post-Award"
    debrief_date: str = ""
    strengths: str = ""
    weaknesses: str = ""
    lessons_learned: str = ""


def compute_win_loss_summary(rows: list[dict]) -> dict:
    """Compute executive win-rate (count & dollar), B&P ROI, PTW delta, and root-cause breakdown."""
    won = [r for r in rows if r.get("outcome") == "Won"]
    lost = [r for r in rows if r.get("outcome") == "Lost"]
    no_bid = [r for r in rows if r.get("outcome") == "No-Bid"]
    decided = len(won) + len(lost)

    won_val = round(sum(float(r.get("our_price") or 0) for r in won), 2)
    lost_val = round(sum(float(r.get("our_price") or 0) for r in lost), 2)
    decided_val = won_val + lost_val
    bp_total = round(sum(float(r.get("bp_cost") or 0) for r in rows), 2)

    deltas = []
    for r in rows:
        op = float(r.get("our_price") or 0)
        wp = float(r.get("winning_price") or 0)
        if op > 0 and wp > 0:
            deltas.append(((op - wp) / wp) * 100.0)

    by_reason: dict[str, dict] = {}
    for r in rows:
        k = (r.get("primary_reason") or "Other").strip() or "Other"
        b = by_reason.setdefault(k, {"reason": k, "count": 0, "won": 0, "lost": 0, "value": 0.0})
        b["count"] += 1
        if r.get("outcome") == "Won":
            b["won"] += 1
        elif r.get("outcome") == "Lost":
            b["lost"] += 1
        b["value"] = round(b["value"] + float(r.get("our_price") or 0), 2)

    return {
        "total": len(rows),
        "won": len(won),
        "lost": len(lost),
        "no_bid": len(no_bid),
        "decided": decided,
        "win_rate_count_pct": round((len(won) / decided) * 100.0, 1) if decided else 0.0,
        "win_rate_value_pct": round((won_val / decided_val) * 100.0, 1) if decided_val else 0.0,
        "won_value": won_val,
        "lost_value": lost_val,
        "total_bp_cost": bp_total,
        "bp_roi": round(won_val / bp_total, 1) if bp_total > 0 else 0.0,
        "avg_price_delta_pct": round(sum(deltas) / len(deltas), 1) if deltas else 0.0,
        "by_reason": sorted(by_reason.values(), key=lambda x: (-x["count"], x["reason"])),
    }


def _can_wl_read(u):
    if not u:
        raise HTTPException(401, "Login required")
    gs = set(u.get("groups") or [])
    if u.get("platform_admin") or "Admin" in gs or any(r in gs for r in READ_ROLES):
        return
    raise HTTPException(403, "BD/Proposal role required")


def _can_wl_write(u):
    if not u:
        raise HTTPException(401, "Login required")
    gs = set(u.get("groups") or [])
    if u.get("platform_admin") or "Admin" in gs or any(r in gs for r in WRITE_ROLES):
        return
    raise HTTPException(403, "Proposal/Admin role required")


@router.get("/proposals/win-loss", response_class=HTMLResponse)
def proposals_win_loss_page(request: Request, u=Depends(user), outcome: str = ""):
    _can_wl_read(u)
    all_rows = [dict(r) for r in q("SELECT * FROM bd_win_loss ORDER BY debrief_date DESC, id DESC")]
    summary = compute_win_loss_summary(all_rows)
    shown = [r for r in all_rows if not outcome or r.get("outcome") == outcome]
    return render(
        request,
        "proposals_win_loss.html",
        u,
        rows=shown,
        summary=summary,
        outcome_filter=outcome,
        outcomes=WL_OUTCOMES,
        reasons=REASONS,
        debrief_types=DEBRIEF_TYPES,
    )


@router.post("/proposals/win-loss")
def proposals_win_loss_create(
    request: Request,
    u=Depends(user),
    opp_number: str = Form(""),
    title: str = Form(...),
    customer_agency: str = Form(""),
    outcome: str = Form("Won"),
    primary_reason: str = Form("Technical fit"),
    our_price: float = Form(0.0),
    winning_price: float = Form(0.0),
    bp_cost: float = Form(0.0),
    winner_name: str = Form(""),
    debrief_type: str = Form("FAR 15.506 Post-Award"),
    debrief_date: str = Form(""),
    strengths: str = Form(""),
    weaknesses: str = Form(""),
    lessons_learned: str = Form(""),
):
    _can_wl_write(u)
    out = outcome if outcome in WL_OUTCOMES else "Won"
    dt_kind = debrief_type if debrief_type in DEBRIEF_TYPES else "FAR 15.506 Post-Award"
    ex(
        """INSERT INTO bd_win_loss(opp_number, title, customer_agency, outcome, primary_reason, our_price,
           winning_price, bp_cost, winner_name, debrief_type, debrief_date, strengths, weaknesses,
           lessons_learned, created_by, created_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            opp_number.strip()[:40], title.strip()[:200], customer_agency.strip()[:160], out,
            primary_reason.strip()[:80], max(0.0, float(our_price)), max(0.0, float(winning_price)),
            max(0.0, float(bp_cost)), winner_name.strip()[:160], dt_kind,
            debrief_date.strip()[:20], strengths.strip()[:1000], weaknesses.strip()[:1000],
            lessons_learned.strip()[:1000], u["username"], now(),
        ),
    )
    audit(u, f"win_loss recorded: {out} {title.strip()[:80]}")
    return go("/proposals/win-loss", "Win/Loss debrief recorded")


@router.get("/proposals/win-loss/export.csv")
def proposals_win_loss_csv(request: Request, u=Depends(user)):
    _can_wl_read(u)
    rows = [dict(r) for r in q("SELECT * FROM bd_win_loss ORDER BY debrief_date DESC, id DESC")]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Opp #", "Title", "Customer/Agency", "Outcome", "Primary Reason", "Our Price", "Winning Price", "B&P Cost", "Winner", "Debrief Type", "Debrief Date", "Lessons Learned"])
    for r in rows:
        w.writerow([
            csvsafe.safe_cell(r.get("opp_number") or ""),
            csvsafe.safe_cell(r.get("title") or ""),
            csvsafe.safe_cell(r.get("customer_agency") or ""),
            csvsafe.safe_cell(r.get("outcome") or ""),
            csvsafe.safe_cell(r.get("primary_reason") or ""),
            r.get("our_price") or 0,
            r.get("winning_price") or 0,
            r.get("bp_cost") or 0,
            csvsafe.safe_cell(r.get("winner_name") or ""),
            csvsafe.safe_cell(r.get("debrief_type") or ""),
            csvsafe.safe_cell(r.get("debrief_date") or ""),
            csvsafe.safe_cell(r.get("lessons_learned") or ""),
        ])
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-win-loss-debriefs.csv"'},
    )


@router.get("/api/v1/proposals/win-loss")
def api_list_win_loss(request: Request, outcome: str = "", agency: str = "", limit: int = 100, offset: int = 0):
    tenancy.api_auth(request, "proposals:read")
    lim = min(max(int(limit), 1), 1000)
    off = max(int(offset), 0)
    all_rows = [dict(r) for r in q("SELECT * FROM bd_win_loss ORDER BY id DESC")]
    if outcome and outcome in WL_OUTCOMES:
        all_rows = [r for r in all_rows if r.get("outcome") == outcome]
    if agency.strip():
        needle = agency.strip().lower()
        all_rows = [r for r in all_rows if needle in (r.get("customer_agency") or "").lower()]
    total = len(all_rows)
    page = all_rows[off : off + lim]
    return JSONResponse(
        {"items": page, "count": len(page), "total": total},
        headers={"X-Page-Limit": str(lim), "X-Total-Count": str(total)},
    )


@router.post("/api/v1/proposals/win-loss", status_code=201)
def api_create_win_loss(request: Request, body: WinLossIn):
    tok = tenancy.api_auth(request, "proposals:write")
    out = body.outcome if body.outcome in WL_OUTCOMES else "Won"
    dt_kind = body.debrief_type if body.debrief_type in DEBRIEF_TYPES else "FAR 15.506 Post-Award"
    wid = ex(
        """INSERT INTO bd_win_loss(opp_id, opp_number, title, customer_agency, outcome, primary_reason,
           our_price, winning_price, bp_cost, winner_name, debrief_type, debrief_date, strengths,
           weaknesses, lessons_learned, created_by, created_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            body.opp_id, body.opp_number.strip()[:40], body.title.strip()[:200],
            body.customer_agency.strip()[:160], out, body.primary_reason.strip()[:80],
            max(0.0, float(body.our_price)), max(0.0, float(body.winning_price)),
            max(0.0, float(body.bp_cost)), body.winner_name.strip()[:160], dt_kind,
            body.debrief_date.strip()[:20], body.strengths.strip()[:1000],
            body.weaknesses.strip()[:1000], body.lessons_learned.strip()[:1000],
            tok.get("name") or "api", now(),
        ),
    )
    row = dict(q("SELECT * FROM bd_win_loss WHERE id=?", (wid,), one=True) or {"id": wid})
    return JSONResponse(row, status_code=201)


@router.get("/api/v1/proposals/win-loss/summary")
def api_win_loss_summary(request: Request):
    tenancy.api_auth(request, "proposals:read")
    rows = [dict(r) for r in q("SELECT * FROM bd_win_loss ORDER BY debrief_date DESC, id DESC")]
    return JSONResponse(compute_win_loss_summary(rows))

JINJA = {"BD_GLOSSARY": GLOSSARY}


# ── Pillar 170: Proposal Pipeline, Compliance Matrix & Contract Hygiene ───────
def audit_proposal_pipeline_pricing() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        opps = _q("SELECT id, number, name, stage, owner, due_ts FROM bd_opps")
    except Exception:
        opps = []
    try:
        reqs = _q("SELECT id, opp_id, ref, req_type, response_status FROM bd_requirements")
    except Exception:
        reqs = []
    try:
        pricing = _q("SELECT id, opp_id, description, qty, unit_cost FROM bd_pricing")
    except Exception:
        pricing = []
    try:
        contracts = _q("SELECT id, name, end_date, status FROM fin_customer_contracts")
    except Exception:
        contracts = []

    closed_stages = {"won", "lost", "no-bid", "canceled", "cancelled", "archived", "closed"}
    open_opps = [o for o in opps if str(o.get("stage") or "").strip().lower() not in closed_stages]
    overdue_opps = [o for o in open_opps if str(o.get("due_ts") or "").strip() and str(o.get("due_ts"))[:10] < today]
    unstarted_must = [
        r for r in reqs
        if str(r.get("req_type") or "").strip().lower() == "must"
        and str(r.get("response_status") or "").strip().lower() in ("", "not started", "open")
    ]
    expired_active_contracts = [
        c for c in contracts
        if str(c.get("status") or "").strip().lower() == "active"
        and str(c.get("end_date") or "").strip() and str(c.get("end_date"))[:10] < today
    ]
    bad_pricing = [p for p in pricing if float(p.get("qty") or 0) <= 0 or float(p.get("unit_cost") or 0) < 0]

    if expired_active_contracts:
        findings.append({
            "id": "PROP-001", "severity": "critical",
            "title": f"{len(expired_active_contracts)} active customer contracts are past their period-of-performance end_date",
            "detail": f"Contracts: {', '.join(str(c.get('name') or c.get('id')) for c in expired_active_contracts[:5])}",
            "recommendation": "Execute option/modification or close out expired contracts immediately to prevent unauthorized work.",
        })
    if overdue_opps:
        findings.append({
            "id": "PROP-002", "severity": "high",
            "title": f"{len(overdue_opps)} open proposal opportunities are past their submission due date",
            "detail": f"Opps: {', '.join(str(o.get('number') or o.get('name') or o.get('id')) for o in overdue_opps[:5])}",
            "recommendation": "Disposition overdue proposals (Submitted/Won/Lost/No-Bid) to keep pipeline forecasts accurate.",
        })
    if unstarted_must:
        findings.append({
            "id": "PROP-003", "severity": "high",
            "title": f"{len(unstarted_must)} mandatory ('Must') proposal compliance requirements remain Not Started",
            "detail": f"Refs: {', '.join(str(r.get('ref') or r.get('id')) for r in unstarted_must[:5])}",
            "recommendation": "Assign volume leads to address every mandatory RFP compliance matrix requirement.",
        })
    if bad_pricing:
        findings.append({
            "id": "PROP-004", "severity": "medium",
            "title": f"{len(bad_pricing)} proposal pricing lines have non-positive qty or negative unit_cost",
            "detail": f"Line IDs: {', '.join(str(p.get('id')) for p in bad_pricing[:5])}",
            "recommendation": "Audit BOE/pricing lines before Pink/Red Team cost volume sign-off.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "proposal_pipeline_pricing",
        "title": "Proposal Pipeline, Compliance Matrix & Contract Hygiene",
        "framework": "FAR Part 15 / Shipley Capture / GovCon Contract PoP",
        "score": score, "grade": grade,
        "summary": {
            "open_opps": len(open_opps),
            "overdue_opps": len(overdue_opps),
            "unstarted_must_reqs": len(unstarted_must),
            "expired_active_contracts": len(expired_active_contracts),
            "invalid_pricing_lines": len(bad_pricing),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_proposal_pipeline_pricing_md(res: dict) -> str:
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
        lines.append("- None. Proposal pipeline, compliance matrix, and customer contracts are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/proposal-pipeline-pricing-audit")
def api_proposal_pipeline_pricing_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_proposal_pipeline_pricing()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_proposal_pipeline_pricing_md(res), media_type="text/markdown")
    return JSONResponse(res)
