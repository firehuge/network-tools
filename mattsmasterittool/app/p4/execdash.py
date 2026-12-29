"""Executive and Persona Dashboards + Quarterly Board Pack.

Pulls live, tenant-scoped metrics from existing MMIT tables (pipeline, backlog,
revenue run-rate & planning-grade margin, department utilization, compliance
posture, decisions waiting, top risks, service health, and budget rollup),
provides role-tailored persona landing tiles with per-user pin/hide preferences,
and generates reproducible SHA-256 Board Pack snapshots (offline HTML, PDF,
formula-safe CSV, and canonical JSON) with full /api/v1 parity.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import sqlite3
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import csvsafe
from .. import db
from .. import nav as _nav
from ..db import ex, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import entroles as R
from . import tenancy as ten

router = APIRouter()

# Register REST API v1 scopes
ten.SCOPES.update({
    "exec:read": "Executive KPIs, persona dashboards, and board pack snapshots",
    "exec:write": "Create board pack snapshots and update persona tile preferences",
})

SCHEMA = """
CREATE TABLE IF NOT EXISTS exec_tile_prefs(
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    org_id INTEGER NOT NULL DEFAULT 0,
    persona TEXT NOT NULL,
    tile_key TEXT NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    hidden INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 100,
    updated_ts TEXT NOT NULL,
    UNIQUE(username, org_id, persona, tile_key)
);
CREATE INDEX IF NOT EXISTS ix_exec_tile_prefs_user ON exec_tile_prefs(username, org_id, persona);

CREATE TABLE IF NOT EXISTS exec_board_packs(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 0,
    quarter TEXT NOT NULL,
    title TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_exec_board_packs_org ON exec_board_packs(org_id, created_ts);

CREATE TABLE IF NOT EXISTS exec_roi_scenarios(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL,
    archetype TEXT NOT NULL DEFAULT 'custom',
    assets_count INTEGER NOT NULL DEFAULT 500,
    it_headcount INTEGER NOT NULL DEFAULT 12,
    hourly_rate REAL NOT NULL DEFAULT 115.0,
    mmit_annual_cost REAL NOT NULL DEFAULT 24000.0,
    categories_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_exec_roi_org ON exec_roi_scenarios(org_id, created_ts);
"""

MONEY_ROLES = frozenset({"Admin", "Executive", "Finance", "Pricing"})

# Persona metadata: key -> (title, subtitle, required_roles)
# required_roles: None = any provider staff, or tuple of roles (Admin always allowed)
PERSONA_META: dict[str, dict[str, Any]] = {
    "executive": {
        "title": "Executive Overview",
        "subtitle": "Company-wide pipeline, backlog, burn, utilization, and compliance posture.",
        "roles": ("Executive",),
    },
    "bd": {
        "title": "Business Development",
        "subtitle": "Active opportunities by gate, feed inbox, response deadlines, and recompete radar.",
        "roles": ("BD", "Executive", "Proposal"),
    },
    "proposal": {
        "title": "Proposal Operations",
        "subtitle": "Active proposals with deadlines, compliance matrix progress, and Q&A due dates.",
        "roles": ("Proposal", "BD", "Executive"),
    },
    "contracts": {
        "title": "Contracts Administration",
        "subtitle": "Pending options, contract modifications, CPARS windows, clauses, and subcontract flowdowns.",
        "roles": ("Contracts", "Executive", "Finance", "PM"),
    },
    "pm": {
        "title": "Program Management",
        "subtitle": "Active projects, contract run-outs, open risks, team utilization, and timesheet status.",
        "roles": ("PM", "Executive", "Finance"),
    },
    "finance": {
        "title": "Finance & Procurement",
        "subtitle": "Committed versus actual versus plan, purchase approvals, invoices awaiting match, and late timesheets.",
        "roles": ("Finance", "Executive", "Pricing"),
    },
    "isso": {
        "title": "Security & Compliance",
        "subtitle": "CMMC status, SPRS score, DFARS incident clocks, open POA&M items, and export reviews.",
        "roles": ("ISSO", "FSO", "Auditor", "Executive"),
    },
    "helpdesk": {
        "title": "Service Desk",
        "subtitle": "Open ticket queue, SLA breaches, major incidents, and knowledge base.",
        "roles": ("Help Desk", "Network", "Server", "PM"),
    },
    "engineer": {
        "title": "IT Operations & Engineering",
        "subtitle": "Scheduled changes, failed compliance checks, end-of-life assets, and assigned tickets.",
        "roles": ("Network", "Server", "ISSO"),
    },
    "hr": {
        "title": "People & HR",
        "subtitle": "Open HR requests, people directory, timesheet approvals, and org structure.",
        "roles": ("HR", "TimeApprover", "PM"),
    },
    "admin": {
        "title": "Platform Administration",
        "subtitle": "Feed health and daily budget, backup status, user directory, and system diagnostics.",
        "roles": ("Admin",),
    },
}

PERSONA_ORDER = (
    "executive",
    "bd",
    "proposal",
    "contracts",
    "pm",
    "finance",
    "isso",
    "helpdesk",
    "engineer",
    "hr",
    "admin",
)

COLS_TILE_PREFS = [
    ("id", "Preference ID"),
    ("username", "Username"),
    ("org_id", "Organization ID"),
    ("persona", "Persona key"),
    ("tile_key", "Tile key"),
    ("pinned", "Pinned flag"),
    ("hidden", "Hidden flag"),
    ("sort_order", "Display order"),
    ("updated_ts", "Last updated timestamp"),
]

COLS_BOARD_PACKS = [
    ("id", "Board pack ID"),
    ("org_id", "Organization ID"),
    ("quarter", "Reporting quarter (e.g. 2026-Q4)"),
    ("title", "Board pack title"),
    ("sha256", "Canonical snapshot SHA-256 digest"),
    ("created_by", "Created by"),
    ("created_ts", "Created timestamp"),
]


# ---------------------------------------------------------------------------
# Helpers: safe DB access, RBAC, tenancy, formatting
# ---------------------------------------------------------------------------
def _raw(sql: str, args: tuple = ()) -> list[dict[str, Any]]:
    try:
        with db.conn() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]
    except sqlite3.OperationalError:
        return []


def _raw_one(sql: str, args: tuple = ()) -> dict[str, Any]:
    rows = _raw(sql, args)
    return rows[0] if rows else {}


def _money(v: float | int | None) -> str:
    n = float(v or 0)
    if abs(n) >= 1_000_000:
        return f"${n / 1_000_000:,.2f}M"
    return f"${n:,.0f}"


def _money_exact(v: float | int | None) -> str:
    return f"${float(v or 0):,.2f}"


def _pct(v: float | int | None) -> str:
    if v is None:
        return "N/A"
    return f"{float(v):.1f}%"


def _can_see_money(u: dict[str, Any]) -> bool:
    if R.is_admin(u):
        return True
    if not R.staff(u):
        return False
    return bool(MONEY_ROLES & R.groups(u))


def _gate_exec(u: dict[str, Any]) -> None:
    """Executive dashboard & board pack: provider-side Executive or global Admin only."""
    if not u:
        raise HTTPException(401, "Sign in required")
    if R.is_admin(u):
        return
    if not R.staff(u):
        raise HTTPException(403, "Executive dashboard is restricted to provider executives")
    if "Executive" not in R.groups(u):
        raise HTTPException(403, "Executive role required")


def _gate_persona(u: dict[str, Any], persona: str) -> str:
    """Provider-side staff only; non-admins may only open personas matching their roles."""
    if not u:
        raise HTTPException(401, "Sign in required")
    if not R.staff(u):
        raise HTTPException(403, "Role dashboards are for provider staff only")
    key = (persona or "").strip().lower()
    if key not in PERSONA_META:
        raise HTTPException(404, "Unknown persona")
    if R.is_admin(u):
        return key
    meta = PERSONA_META[key]
    req_roles = meta.get("roles")
    if req_roles and not (set(req_roles) & R.groups(u)):
        raise HTTPException(403, "Your role does not have access to this persona view")
    return key


def _default_persona(u: dict[str, Any]) -> str:
    if R.is_admin(u):
        return "executive"
    g = R.groups(u)
    role_map = (
        ("Executive", "executive"),
        ("BD", "bd"),
        ("Proposal", "proposal"),
        ("Contracts", "contracts"),
        ("Finance", "finance"),
        ("Pricing", "finance"),
        ("PM", "pm"),
        ("ISSO", "isso"),
        ("FSO", "isso"),
        ("Auditor", "isso"),
        ("Help Desk", "helpdesk"),
        ("Network", "engineer"),
        ("Server", "engineer"),
        ("HR", "hr"),
        ("TimeApprover", "hr"),
    )
    for role, pkey in role_map:
        if role in g:
            return pkey
    return "helpdesk"


def _allowed_personas(u: dict[str, Any]) -> list[str]:
    if R.is_admin(u):
        return list(PERSONA_ORDER)
    g = R.groups(u)
    out = []
    for k in PERSONA_ORDER:
        req = PERSONA_META[k].get("roles")
        if not req or (set(req) & g):
            out.append(k)
    return out


def _web_org_scope(u: dict[str, Any], requested_org: Optional[int] = None) -> tuple[Optional[int], Optional[set[int]]]:
    """Return (primary_org_id, allowed_orgs_set_or_None). None allowed_orgs = platform admin all-orgs."""
    if R.is_admin(u):
        if requested_org is not None and requested_org > 0:
            return int(requested_org), {int(requested_org)}
        return None, None
    sc = ten.scope_for_user(u["username"])
    allowed = set(sc.get("allowed") or []) if sc else set()
    if requested_org is not None and requested_org > 0:
        if int(requested_org) not in allowed:
            raise HTTPException(403, "Requested organization is outside your scope")
        return int(requested_org), {int(requested_org)}
    primary = min(allowed) if allowed else 0
    return primary, allowed


def _api_allowed_orgs(tok: dict[str, Any]) -> set[int]:
    """Return allowed org_ids for an API token."""
    raw = tok.get("allowed")
    if raw is not None:
        return {int(x) for x in raw}
    oid = tok.get("org_id")
    return {int(oid)} if oid is not None else set()


def _org_match(row_org: Any, allowed_orgs: Optional[set[int]], *, include_null: bool = True) -> bool:
    if allowed_orgs is None:
        return True
    if row_org is None or row_org == 0:
        return include_null
    return int(row_org) in allowed_orgs


def _current_quarter(today: Optional[dt.date] = None) -> str:
    d = today or dt.date.today()
    qtr = (d.month - 1) // 3 + 1
    return f"{d.year}-Q{qtr}"


def _quarter_of(date_str: str) -> Optional[str]:
    if not date_str or len(date_str) < 7:
        return None
    try:
        y = int(date_str[:4])
        m = int(date_str[5:7])
        if 1 <= m <= 12:
            return f"{y}-Q{(m - 1) // 3 + 1}"
    except ValueError:
        return None
    return None


def _last_four_quarters(today: Optional[dt.date] = None) -> list[str]:
    d = today or dt.date.today()
    y = d.year
    qtr = (d.month - 1) // 3 + 1
    out = []
    for _ in range(4):
        out.append(f"{y}-Q{qtr}")
        qtr -= 1
        if qtr == 0:
            qtr = 4
            y -= 1
    out.reverse()
    return out


def _classify_customer_type(kind: str, notes: str = "") -> str:
    s = f"{kind or ''} {notes or ''}".lower()
    if any(w in s for w in ("federal", "dod", "gsa", "va", "dhs", "agency", "idiq", "bpa", "ffp", "t&m", "cpff")):
        if "state" in s and "federal" not in s:
            return "State"
        if "local" in s or "municipal" in s or "county" in s:
            return "Local"
        return "Federal"
    if "state" in s:
        return "State"
    if "local" in s or "municipal" in s or "county" in s or "city" in s:
        return "Local"
    return "Commercial"


# ---------------------------------------------------------------------------
# Live Executive KPI Aggregation
# ---------------------------------------------------------------------------
def compute_exec_summary(
    *,
    org_id: Optional[int] = None,
    allowed_orgs: Optional[set[int]] = None,
    as_of: Optional[dt.date] = None,
) -> dict[str, Any]:
    """Compute all Executive Dashboard KPIs directly from live SQLite tables."""
    today = as_of or dt.date.today()
    today_iso = today.isoformat()
    d30_ago = (today - dt.timedelta(days=30)).isoformat()
    d60_fwd = (today + dt.timedelta(days=60)).isoformat()
    d90_fwd = (today + dt.timedelta(days=90)).isoformat()
    d365_ago = (today - dt.timedelta(days=365)).isoformat()
    d365_fwd = (today + dt.timedelta(days=365)).isoformat()
    ym_12m_ago = (today - dt.timedelta(days=365)).strftime("%Y-%m")
    ym_3m_ago = (today - dt.timedelta(days=90)).strftime("%Y-%m")

    if org_id is not None and org_id > 0:
        eff_orgs: Optional[set[int]] = {int(org_id)}
    else:
        eff_orgs = allowed_orgs

    # 1. Pipeline & Book-to-Bill (bd_opps)
    opps_all = [
        o for o in _raw("SELECT * FROM bd_opps")
        if _org_match(o.get("org_id") or o.get("customer_org_id"), eff_orgs, include_null=(eff_orgs is None))
    ]
    closed_stages = {"Won", "Lost", "No-Bid", "Cancelled"}
    active_opps = [o for o in opps_all if (o.get("stage") or "") not in closed_stages]
    weighted_pipeline = 0.0
    unweighted_pipeline = 0.0
    stage_map: dict[str, dict[str, Any]] = {}
    for o in active_opps:
        val = float(o.get("est_value") or 0)
        pwin = float(o["p_win"]) if o.get("p_win") is not None else 10.0
        w = val * pwin / 100.0
        weighted_pipeline += w
        unweighted_pipeline += val
        st = (o.get("stage") or "Target / Watch").strip()
        ent = stage_map.setdefault(st, {"stage": st, "count": 0, "unweighted": 0.0, "weighted": 0.0})
        ent["count"] += 1
        ent["unweighted"] += val
        ent["weighted"] += w
    pipeline_by_stage = sorted(stage_map.values(), key=lambda x: -x["weighted"])

    won_ttm = 0.0
    won_count_ttm = 0
    for o in opps_all:
        if (o.get("stage") or "") == "Won":
            ots = (o.get("outcome_ts") or o.get("created") or "")[:10]
            if not ots or ots >= d365_ago:
                won_ttm += float(o.get("est_value") or 0)
                won_count_ttm += 1

    # 2. Contracts, Backlog & Burn (fin_customer_contracts, k_clins, k_burn)
    contracts = [
        c for c in _raw("SELECT * FROM fin_customer_contracts")
        if _org_match(c.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
    ]
    active_contracts = [c for c in contracts if (c.get("status") or "Active").lower() not in ("closed", "cancelled", "terminated", "expired")]
    active_cids = {c["id"] for c in active_contracts}
    all_cids = {c["id"] for c in contracts}

    clins = [cl for cl in _raw("SELECT * FROM k_clins") if cl["contract_id"] in active_cids]
    burns = [b for b in _raw("SELECT * FROM k_burn") if b["contract_id"] in all_cids]

    burn_by_contract: dict[int, float] = {}
    revenue_ttm = 0.0
    revenue_3m = 0.0
    burn_by_quarter: dict[str, float] = {}
    for b in burns:
        amt = float(b.get("amount") or 0)
        cid = b["contract_id"]
        burn_by_contract[cid] = burn_by_contract.get(cid, 0.0) + amt
        mo = (b.get("month") or "")[:7]
        if mo >= ym_12m_ago:
            revenue_ttm += amt
        if mo >= ym_3m_ago:
            revenue_3m += amt
        qlabel = _quarter_of(mo)
        if qlabel:
            burn_by_quarter[qlabel] = burn_by_quarter.get(qlabel, 0.0) + amt

    ceiling_total = 0.0
    funded_total = 0.0
    billed_active = 0.0
    clin_by_contract: dict[int, tuple[float, float]] = {}
    for cl in clins:
        cid = cl["contract_id"]
        prev_c, prev_f = clin_by_contract.get(cid, (0.0, 0.0))
        clin_by_contract[cid] = (prev_c + float(cl.get("ceiling") or 0), prev_f + float(cl.get("funded") or 0))

    cust_type_backlog: dict[str, dict[str, Any]] = {
        k: {"customer_type": k, "contracts": 0, "funded_backlog": 0.0, "unfunded_backlog": 0.0, "total_backlog": 0.0}
        for k in ("Federal", "State", "Local", "Commercial")
    }
    for c in active_contracts:
        cid = c["id"]
        if cid in clin_by_contract:
            c_ceil, c_fund = clin_by_contract[cid]
        else:
            c_ceil = float(c.get("value") or 0)
            c_fund = float(c.get("funded") or c_ceil)
        c_billed = burn_by_contract.get(cid, 0.0)
        ceiling_total += c_ceil
        funded_total += c_fund
        billed_active += c_billed
        fb = max(0.0, c_fund - c_billed)
        ufb = max(0.0, c_ceil - c_fund)
        tb = max(0.0, c_ceil - c_billed)
        ctype = _classify_customer_type(c.get("kind") or "", c.get("notes") or "")
        bucket = cust_type_backlog[ctype]
        bucket["contracts"] += 1
        bucket["funded_backlog"] += fb
        bucket["unfunded_backlog"] += ufb
        bucket["total_backlog"] += tb

    funded_backlog = max(0.0, funded_total - billed_active)
    unfunded_backlog = max(0.0, ceiling_total - funded_total)
    total_backlog = max(0.0, ceiling_total - billed_active)
    book_to_bill = round(won_ttm / revenue_ttm, 2) if revenue_ttm > 0 else None

    # 3. Revenue Run-Rate & Planning-Grade Margin
    revenue_run_rate = round(revenue_3m * 4.0, 2) if revenue_3m > 0 else round(revenue_ttm, 2)
    opp_ids = {o["id"] for o in opps_all}
    pricing_rows = [p for p in _raw("SELECT opp_id, qty, unit_cost, markup_pct FROM bd_pricing") if p["opp_id"] in opp_ids]
    tot_cost = 0.0
    tot_price = 0.0
    for pr in pricing_rows:
        qty = float(pr.get("qty") or 0)
        uc = float(pr.get("unit_cost") or 0)
        mk = float(pr.get("markup_pct") or 0)
        c_val = qty * uc
        p_val = c_val * (1.0 + mk / 100.0)
        tot_cost += c_val
        tot_price += p_val
    margin_pct: Optional[float] = round((tot_price - tot_cost) / tot_price * 100.0, 1) if tot_price > 0 else None

    # 4. Utilization by Department (last 30 days)
    people_rows = [
        p for p in _raw("SELECT username, department, org_id FROM people")
        if _org_match(p.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
    ]
    dept_of = {p["username"]: (p.get("department") or "Unassigned") for p in people_rows if p.get("username")}
    allowed_users = set(dept_of.keys()) if eff_orgs is not None else None
    code_kind = {c["id"]: (c.get("kind") or "Indirect") for c in _raw("SELECT id, kind FROM ts_codes")}
    ts_rows = _raw(
        "SELECT username, code_id, hours FROM ts_entries WHERE day >= ? AND COALESCE(reverses_id, 0) = 0",
        (d30_ago,),
    )
    dept_util: dict[str, dict[str, float]] = {}
    total_direct_h = 0.0
    total_all_h = 0.0
    for tr in ts_rows:
        un = tr.get("username") or ""
        if allowed_users is not None and un not in allowed_users:
            continue
        hrs = float(tr.get("hours") or 0)
        if hrs <= 0:
            continue
        is_direct = str(code_kind.get(tr.get("code_id"), "")).lower() == "direct"
        dept = dept_of.get(un, "Unassigned")
        d_ent = dept_util.setdefault(dept, {"direct_hours": 0.0, "total_hours": 0.0})
        d_ent["total_hours"] += hrs
        total_all_h += hrs
        if is_direct:
            d_ent["direct_hours"] += hrs
            total_direct_h += hrs

    utilization_by_dept = [
        {
            "department": d,
            "direct_hours": round(v["direct_hours"], 1),
            "total_hours": round(v["total_hours"], 1),
            "utilization_pct": round(v["direct_hours"] / v["total_hours"] * 100.0, 1) if v["total_hours"] > 0 else 0.0,
        }
        for d, v in sorted(dept_util.items())
    ]
    overall_utilization = round(total_direct_h / total_all_h * 100.0, 1) if total_all_h > 0 else 0.0

    # 5. Compliance Posture
    cmmc_rows = [
        a for a in _raw("SELECT id, org_id, name, level, score, status FROM cmmc_assessments ORDER BY id DESC")
        if _org_match(a.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
    ]
    latest_cmmc = cmmc_rows[0] if cmmc_rows else None
    sprs_score = latest_cmmc.get("score") if latest_cmmc else None
    aff_rows = _raw("SELECT assessment_id, next_due, date FROM cmmc_affirmations ORDER BY id DESC")
    cmmc_ids = {a["id"] for a in cmmc_rows}
    aff_match = [a for a in aff_rows if a.get("assessment_id") in cmmc_ids]
    affirmation_due = aff_match[0].get("next_due") if aff_match else None

    poam_rows = [
        p for p in _raw("SELECT id, org_id, status FROM cmp_poam")
        if _org_match(p.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (p.get("status") or "Open").lower() not in ("closed", "completed", "verified", "done")
    ]
    open_poam_count = len(poam_rows)

    conmon_rows = [
        t for t in _raw("SELECT id, org_id, status, due_date FROM conmon_tasks")
        if _org_match(t.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
    ]
    conmon_overdue = sum(
        1 for t in conmon_rows
        if (t.get("status") or "").lower() not in ("done", "closed", "completed")
        and (t.get("due_date") or "") and str(t["due_date"])[:10] < today_iso
    )
    conmon_status = "Overdue" if conmon_overdue > 0 else ("Current" if conmon_rows else "No tasks")

    dfars_rows = [
        i for i in _raw("SELECT id, org_id, status, report_due_ts, reported_ts FROM dfars_incidents")
        if _org_match(i.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
    ]
    now_iso = now()
    overdue_7012 = sum(
        1 for i in dfars_rows
        if (i.get("status") or "Open").lower() == "open"
        and not (i.get("reported_ts") or "").strip()
        and (i.get("report_due_ts") or "")
        and str(i["report_due_ts"]) < now_iso
    )

    ec_open_reviews = sum(
        1 for r in _raw("SELECT id, org_id, status FROM ec_reviews")
        if _org_match(r.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (r.get("status") or "Open").lower() == "open"
    )
    expiring_certs = sum(
        1 for c in _raw("SELECT id, org_id, not_after FROM certs")
        if _org_match(c.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (c.get("not_after") or "")
        and today_iso <= str(c["not_after"])[:10] <= d60_fwd
    )

    # 6. Decisions Waiting
    pending_gates = [
        o for o in active_opps
        if (o.get("stage") or "") in ("Qualify", "Capture", "Active Proposal", "Bid Review")
        and not (o.get("decision") or "").strip()
    ]
    pending_prs = [
        r for r in _raw("SELECT id, org_id, number, title, status, total_est FROM fin_requests")
        if _org_match(r.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (r.get("status") or "") in ("Submitted", "Pending Approval", "Pending")
    ]
    pending_options = [
        o for o in _raw("SELECT o.id, o.contract_id, o.period, o.value, o.exercise_by, c.name, c.org_id FROM k_options o JOIN fin_customer_contracts c ON c.id=o.contract_id WHERE o.status='Pending'")
        if _org_match(o.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (o.get("exercise_by") or "")
        and str(o["exercise_by"])[:10] <= d90_fwd
    ]

    # 7. Top Risks
    projects_allowed = {
        p["id"] for p in _raw("SELECT id, org_id FROM projects")
        if _org_match(p.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
    }
    high_raid = [
        r for r in _raw("SELECT id, project_id, kind, title, score, status, due FROM pm_raid ORDER BY score DESC")
        if r.get("project_id") in projects_allowed
        and (r.get("status") or "Open").lower() != "closed"
        and int(r.get("score") or 0) >= 12
    ][:10]
    runout_contracts = [
        {
            "id": c["id"],
            "name": c.get("name") or f"Contract #{c['id']}",
            "end_date": str(c.get("end_date") or "")[:10],
            "value": float(c.get("value") or 0),
        }
        for c in active_contracts
        if (c.get("end_date") or "") and today_iso <= str(c["end_date"])[:10] <= d60_fwd
    ]
    recompetes_12m = [
        a for a in _raw("SELECT id, org_id, award_id, agency_code, agency_path, recipient_name, current_end, potential_end, potential_value FROM intel_awards")
        if _org_match(a.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (a.get("current_end") or a.get("potential_end") or "")
        and today_iso <= str(a.get("current_end") or a.get("potential_end"))[:10] <= d365_fwd
    ]

    # 8. Service Health (tickets)
    tickets = [
        t for t in _raw("SELECT id, org_id, status, priority, created, resolved_ts, due, closed, response_due, responded_ts FROM tickets")
        if _org_match(t.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
    ]
    open_tickets = [t for t in tickets if (t.get("status") or "").lower() not in ("closed", "resolved", "done")]
    open_p1_p2 = sum(
        1 for t in open_tickets
        if str(t.get("priority") or "").upper() in ("P1", "P2", "CRITICAL", "HIGH", "URGENT")
    )
    def _is_breached(t):
        due = str(t.get("due") or "")[:19]
        cls = str(t.get("closed") or t.get("resolved_ts") or "")[:19]
        rdue = str(t.get("response_due") or "")[:19]
        rresp = str(t.get("responded_ts") or "")[:19]
        if due and cls and cls > due:
            return True
        if due and not cls and due[:10] < today_iso:
            return True
        if rdue and rresp and rresp > rdue:
            return True
        return False
    breached_count = sum(1 for t in tickets if _is_breached(t))
    sla_met_pct = round((len(tickets) - breached_count) / len(tickets) * 100.0, 1) if tickets else 100.0
    mttr_vals = []
    for t in tickets:
        cr = t.get("created") or ""
        rs = t.get("resolved_ts") or t.get("closed") or ""
        if cr and rs:
            try:
                t1 = dt.datetime.fromisoformat(str(cr).replace("Z", "+00:00")[:19])
                t2 = dt.datetime.fromisoformat(str(rs).replace("Z", "+00:00")[:19])
                diff_h = (t2 - t1).total_seconds() / 3600.0
                if diff_h >= 0:
                    mttr_vals.append(diff_h)
            except ValueError:
                pass
    mttr_hours = round(sum(mttr_vals) / len(mttr_vals), 1) if mttr_vals else None

    # 9. Budget Rollup (shared E-11 source from p2p.budget_rollup)
    budget_rows: list[dict[str, Any]] = []
    try:
        from . import p2p as _p2p
        raw_b = _p2p.budget_rollup()
        for b in raw_b:
            if _org_match(b["line"].get("org_id"), eff_orgs, include_null=(eff_orgs is None)):
                budget_rows.append(b)
    except Exception:
        budget_rows = []
    budget_planned = round(sum(float(b.get("budget") or 0) for b in budget_rows), 2)
    budget_committed = round(sum(float(b.get("committed") or 0) for b in budget_rows), 2)
    budget_actual = round(sum(float(b.get("actual") or 0) for b in budget_rows), 2)
    budget_remaining = round(sum(float(b.get("remaining") or 0) for b in budget_rows), 2)

    # 10. 4-Quarter Trend
    quarters = _last_four_quarters(today)
    won_by_q: dict[str, float] = {qr: 0.0 for qr in quarters}
    for o in opps_all:
        if (o.get("stage") or "") == "Won":
            ql = _quarter_of(str(o.get("outcome_ts") or o.get("created") or ""))
            if ql in won_by_q:
                won_by_q[ql] += float(o.get("est_value") or 0)
    trend = [
        {
            "quarter": qr,
            "awards_won": round(won_by_q.get(qr, 0.0), 2),
            "revenue_burn": round(burn_by_quarter.get(qr, 0.0), 2),
        }
        for qr in quarters
    ]

    return {
        "as_of": today_iso,
        "quarter": _current_quarter(today),
        "org_id": org_id,
        "headlines": {
            "weighted_pipeline": round(weighted_pipeline, 2),
            "unweighted_pipeline": round(unweighted_pipeline, 2),
            "active_opportunities": len(active_opps),
            "awards_won_ttm": round(won_ttm, 2),
            "awards_won_count_ttm": won_count_ttm,
            "book_to_bill": book_to_bill,
            "funded_backlog": round(funded_backlog, 2),
            "unfunded_backlog": round(unfunded_backlog, 2),
            "total_backlog": round(total_backlog, 2),
            "active_contracts": len(active_contracts),
            "revenue_run_rate": revenue_run_rate,
            "revenue_ttm": round(revenue_ttm, 2),
            "margin_pct": margin_pct,
            "margin_note": "Planning-grade estimate from proposal pricing and contract burn; not GAAP accounting data.",
            "utilization_pct": overall_utilization,
            "sprs_score": sprs_score,
            "affirmation_due": affirmation_due,
            "open_poam": open_poam_count,
            "conmon_status": conmon_status,
            "conmon_overdue": conmon_overdue,
            "overdue_7012": overdue_7012,
            "open_export_reviews": ec_open_reviews,
            "expiring_certs_60d": expiring_certs,
        },
        "pipeline_by_stage": pipeline_by_stage,
        "backlog_by_customer_type": list(cust_type_backlog.values()),
        "utilization_by_dept": utilization_by_dept,
        "decisions_waiting": {
            "bid_gates": len(pending_gates),
            "purchase_approvals": len(pending_prs),
            "purchase_approvals_value": round(sum(float(r.get("total_est") or 0) for r in pending_prs), 2),
            "contract_options_90d": len(pending_options),
        },
        "top_risks": {
            "high_raid": high_raid,
            "high_raid_count": len(high_raid),
            "contract_runouts_60d": runout_contracts,
            "contract_runouts_count": len(runout_contracts),
            "recompetes_12m_count": len(recompetes_12m),
        },
        "service_health": {
            "open_tickets": len(open_tickets),
            "open_p1_p2": open_p1_p2,
            "sla_met_pct": sla_met_pct,
            "mttr_hours": mttr_hours,
        },
        "budget": {
            "planned": budget_planned,
            "committed": budget_committed,
            "actual": budget_actual,
            "remaining": budget_remaining,
            "line_count": len(budget_rows),
        },
        "trend_4q": trend,
    }


# ---------------------------------------------------------------------------
# Persona Tiles & Per-User Pin / Hide Preferences
# ---------------------------------------------------------------------------
def _tile_prefs(username: str, org_id: int, persona: str) -> dict[str, dict[str, Any]]:
    rows = _raw(
        "SELECT * FROM exec_tile_prefs WHERE username=? AND org_id=? AND persona=?",
        (username, int(org_id or 0), persona),
    )
    return {r["tile_key"]: r for r in rows}


def save_tile_pref(
    username: str,
    org_id: int,
    persona: str,
    tile_key: str,
    *,
    pinned: int = 0,
    hidden: int = 0,
    sort_order: int = 100,
) -> dict[str, Any]:
    pkey = (persona or "").strip().lower()
    if pkey not in PERSONA_META:
        raise HTTPException(400, "Unknown persona")
    tkey = (tile_key or "").strip()[:64]
    if not tkey:
        raise HTTPException(400, "tile_key is required")
    ts = now()
    ex(
        """INSERT INTO exec_tile_prefs(username, org_id, persona, tile_key, pinned, hidden, sort_order, updated_ts)
           VALUES(?,?,?,?,?,?,?,?)
           ON CONFLICT(username, org_id, persona, tile_key)
           DO UPDATE SET pinned=excluded.pinned, hidden=excluded.hidden, sort_order=excluded.sort_order, updated_ts=excluded.updated_ts""",
        (username, int(org_id or 0), pkey, tkey, 1 if pinned else 0, 1 if hidden else 0, int(sort_order), ts),
    )
    return _raw_one(
        "SELECT * FROM exec_tile_prefs WHERE username=? AND org_id=? AND persona=? AND tile_key=?",
        (username, int(org_id or 0), pkey, tkey),
    )


def persona_tiles(
    u: dict[str, Any],
    persona: str,
    *,
    org_id: Optional[int] = None,
    allowed_orgs: Optional[set[int]] = None,
    include_hidden: bool = False,
) -> list[dict[str, Any]]:
    """Build live role-tailored tiles for a persona, enforcing money-tile RBAC and user pin/hide prefs."""
    summary = compute_exec_summary(org_id=org_id, allowed_orgs=allowed_orgs)
    h = summary["headlines"]
    dec = summary["decisions_waiting"]
    risks = summary["top_risks"]
    svc = summary["service_health"]
    bud = summary["budget"]
    today_iso = summary["as_of"]
    d7_fwd = (dt.date.today() + dt.timedelta(days=7)).isoformat()

    eff_orgs = {int(org_id)} if (org_id is not None and org_id > 0) else allowed_orgs
    un = (u or {}).get("username") or ""

    # Supplemental counts for specific personas
    feed_new = len(_raw("SELECT id FROM bd_feed_items WHERE status='new'"))
    due_week = sum(
        1 for o in _raw("SELECT id, org_id, due_ts, stage FROM bd_opps")
        if _org_match(o.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (o.get("stage") or "") not in ("Won", "Lost", "No-Bid", "Cancelled")
        and (o.get("due_ts") or "")
        and today_iso <= str(o["due_ts"])[:10] <= d7_fwd
    )
    qa_due = sum(
        1 for o in _raw("SELECT id, org_id, qa_deadline, stage FROM bd_opps")
        if _org_match(o.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (o.get("stage") or "") not in ("Won", "Lost", "No-Bid", "Cancelled")
        and (o.get("qa_deadline") or "")
        and str(o["qa_deadline"])[:10] >= today_iso
    )
    cpars_open = len(_raw("SELECT id FROM k_cpars WHERE status='Open'"))
    mods_count = len(_raw("SELECT id FROM k_mods"))
    subs_count = len(_raw("SELECT id FROM k_subs WHERE status='Active'"))
    invoices_unmatched = sum(
        1 for inv in _raw("SELECT id, org_id, status FROM fin_invoices")
        if _org_match(inv.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (inv.get("status") or "").lower() in ("pending", "unmatched", "received", "exception")
    )
    late_ts = len(_raw("SELECT id FROM ts_sheets WHERE status='Open'"))
    open_changes = sum(
        1 for ch in _raw("SELECT id, org_id, status FROM changes")
        if _org_match(ch.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (ch.get("status") or "").lower() not in ("closed", "completed", "cancelled")
    )
    open_hr = sum(
        1 for hr in _raw("SELECT id, org_id, status FROM hr_requests")
        if _org_match(hr.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (hr.get("status") or "").lower() not in ("closed", "completed", "cancelled")
    )
    my_tickets = sum(
        1 for t in _raw("SELECT id, org_id, assignee, status FROM tickets")
        if _org_match(t.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
        and (t.get("assignee") or "") == un
        and (t.get("status") or "").lower() not in ("closed", "resolved", "done")
    )
    kb_count = len(_raw("SELECT id FROM kb_articles"))
    people_rows = [
        p for p in _raw("SELECT id, org_id FROM people")
        if _org_match(p.get("org_id"), eff_orgs, include_null=(eff_orgs is None))
    ]
    failed_checks = sum(
        1 for r in _raw("SELECT id, result FROM linux_evid_results")
        if (r.get("result") or "").lower() in ("fail", "failed", "open")
    )

    catalog: dict[str, list[dict[str, Any]]] = {
        "executive": [
            {"key": "exec_pipeline", "label": "Weighted Pipeline", "metric": _money(h["weighted_pipeline"]), "count": h["active_opportunities"], "href": "/proposals/capture", "description": "Active opportunities weighted by win probability.", "money": True},
            {"key": "exec_backlog", "label": "Total Backlog", "metric": _money(h["total_backlog"]), "count": h["active_contracts"], "href": "/contracts", "description": "Funded and unfunded backlog across active contracts.", "money": True},
            {"key": "exec_budget", "label": "Budget Remaining", "metric": _money(bud["remaining"]), "count": bud["line_count"], "href": "/finance/budget", "description": "Remaining plan after committed and actual spend.", "money": True},
            {"key": "exec_util", "label": "Utilization (30d)", "metric": _pct(h["utilization_pct"]), "count": len(summary["utilization_by_dept"]), "href": "/time/reports", "description": "Direct billable hours versus total logged hours.", "money": False},
            {"key": "exec_compliance", "label": "Open POA&M", "metric": str(h["open_poam"]), "count": h["open_poam"], "href": "/compliance/poam", "description": "Open compliance findings and POA&M items.", "money": False},
            {"key": "exec_board_pack", "label": "Board Pack", "metric": summary["quarter"], "count": 0, "href": "/exec", "description": "Generate or review quarterly executive board packs.", "money": True},
        ],
        "bd": [
            {"key": "bd_pipeline", "label": "Active Opportunities", "metric": str(h["active_opportunities"]), "count": h["active_opportunities"], "href": "/proposals/capture", "description": "Pursuits grouped by bid decision gate.", "money": False},
            {"key": "bd_weighted", "label": "Weighted Pipeline", "metric": _money(h["weighted_pipeline"]), "count": h["active_opportunities"], "href": "/proposals/capture", "description": "Probability-weighted pursuit value.", "money": True},
            {"key": "bd_feed", "label": "Feed Inbox", "metric": str(feed_new), "count": feed_new, "href": "/proposals/feed", "description": "New government notices awaiting triage.", "money": False},
            {"key": "bd_due_week", "label": "Deadlines This Week", "metric": str(due_week), "count": due_week, "href": "/proposals", "description": "Proposals due in the next 7 days.", "money": False},
            {"key": "bd_recompetes", "label": "Recompete Radar (12m)", "metric": str(risks["recompetes_12m_count"]), "count": risks["recompetes_12m_count"], "href": "/intel/recompetes", "description": "Tracked incumbent awards expiring within 12 months.", "money": False},
        ],
        "proposal": [
            {"key": "prop_active", "label": "Active Proposals", "metric": str(h["active_opportunities"]), "count": h["active_opportunities"], "href": "/proposals", "description": "Active solicitations and submission countdowns.", "money": False},
            {"key": "prop_due_week", "label": "Due Within 7 Days", "metric": str(due_week), "count": due_week, "href": "/proposals", "description": "Urgent submission deadlines.", "money": False},
            {"key": "prop_qa", "label": "Upcoming Q&A Deadlines", "metric": str(qa_due), "count": qa_due, "href": "/proposals/capture", "description": "Active solicitations with open Q&A windows.", "money": False},
            {"key": "prop_gates", "label": "Pending Bid Gates", "metric": str(dec["bid_gates"]), "count": dec["bid_gates"], "href": "/proposals/capture", "description": "Opportunities awaiting Bid / No-Bid sign-off.", "money": False},
        ],
        "contracts": [
            {"key": "ctr_active", "label": "Active Contracts", "metric": str(h["active_contracts"]), "count": h["active_contracts"], "href": "/contracts", "description": "Active customer contracts and CLIN tracking.", "money": False},
            {"key": "ctr_options", "label": "Options Due (90d)", "metric": str(dec["contract_options_90d"]), "count": dec["contract_options_90d"], "href": "/contracts", "description": "Pending option periods approaching exercise date.", "money": False},
            {"key": "ctr_cpars", "label": "Open CPARS Windows", "metric": str(cpars_open), "count": cpars_open, "href": "/contracts", "description": "Past performance evaluations open for response.", "money": False},
            {"key": "ctr_mods", "label": "Contract Modifications", "metric": str(mods_count), "count": mods_count, "href": "/contracts", "description": "Recorded contract modifications.", "money": False},
            {"key": "ctr_subs", "label": "Active Subcontracts", "metric": str(subs_count), "count": subs_count, "href": "/contracts/clauses", "description": "Subcontractors and mandatory clause flowdowns.", "money": False},
        ],
        "pm": [
            {"key": "pm_runouts", "label": "Contracts Ending (60d)", "metric": str(risks["contract_runouts_count"]), "count": risks["contract_runouts_count"], "href": "/contracts", "description": "Active contracts approaching period of performance end.", "money": False},
            {"key": "pm_raid", "label": "High RAID Risks", "metric": str(risks["high_raid_count"]), "count": risks["high_raid_count"], "href": "/projects", "description": "Open project risks and issues scored 12 or higher.", "money": False},
            {"key": "pm_util", "label": "Team Utilization (30d)", "metric": _pct(h["utilization_pct"]), "count": len(summary["utilization_by_dept"]), "href": "/time/reports", "description": "Billable utilization across departments.", "money": False},
            {"key": "pm_timesheets", "label": "Open Timesheets", "metric": str(late_ts), "count": late_ts, "href": "/time/approve", "description": "Timesheets not yet certified or approved.", "money": False},
        ],
        "finance": [
            {"key": "fin_budget_rem", "label": "Budget Remaining", "metric": _money(bud["remaining"]), "count": bud["line_count"], "href": "/finance/budget", "description": "Plan minus committed and actual spend.", "money": True},
            {"key": "fin_committed", "label": "Committed Spend", "metric": _money(bud["committed"]), "count": bud["line_count"], "href": "/finance/budget", "description": "Open purchase orders and approved requisitions.", "money": True},
            {"key": "fin_prs", "label": "Purchase Approvals", "metric": str(dec["purchase_approvals"]), "count": dec["purchase_approvals"], "href": "/finance/procurement", "description": "Purchase requests waiting on approval.", "money": True},
            {"key": "fin_invoices", "label": "Invoices Awaiting Match", "metric": str(invoices_unmatched), "count": invoices_unmatched, "href": "/finance/procurement", "description": "Vendor invoices pending three-way match.", "money": True},
            {"key": "fin_late_ts", "label": "Open Timesheets", "metric": str(late_ts), "count": late_ts, "href": "/time/reports", "description": "Uncertified timesheets impacting billing.", "money": False},
        ],
        "isso": [
            {"key": "isso_sprs", "label": "SPRS Score", "metric": str(h["sprs_score"]) if h["sprs_score"] is not None else "Unscored", "count": h["sprs_score"] or 0, "href": "/sprs", "description": "Latest NIST SP 800-171 assessment score.", "money": False},
            {"key": "isso_poam", "label": "Open POA&M", "metric": str(h["open_poam"]), "count": h["open_poam"], "href": "/compliance/poam", "description": "Open Plan of Action and Milestones items.", "money": False},
            {"key": "isso_dfars", "label": "Overdue 7012 Clocks", "metric": str(h["overdue_7012"]), "count": h["overdue_7012"], "href": "/dfars/incidents", "description": "Cyber incidents past the 72-hour reporting deadline.", "money": False},
            {"key": "isso_export", "label": "Open Export Reviews", "metric": str(h["open_export_reviews"]), "count": h["open_export_reviews"], "href": "/export-control", "description": "Export control and clearance reviews awaiting action.", "money": False},
            {"key": "isso_certs", "label": "Certs Expiring (60d)", "metric": str(h["expiring_certs_60d"]), "count": h["expiring_certs_60d"], "href": "/certs", "description": "Certificates nearing expiration.", "money": False},
        ],
        "helpdesk": [
            {"key": "hd_open", "label": "Open Ticket Queue", "metric": str(svc["open_tickets"]), "count": svc["open_tickets"], "href": "/tickets", "description": "Active service desk tickets.", "money": False},
            {"key": "hd_p1p2", "label": "Open P1 / P2", "metric": str(svc["open_p1_p2"]), "count": svc["open_p1_p2"], "href": "/tickets", "description": "High-priority and critical open tickets.", "money": False},
            {"key": "hd_sla", "label": "SLA Met Rate", "metric": _pct(svc["sla_met_pct"]), "count": svc["open_tickets"], "href": "/tickets", "description": "Percentage of tickets meeting response SLA.", "money": False},
            {"key": "hd_kb", "label": "Knowledge Articles", "metric": str(kb_count), "count": kb_count, "href": "/kb", "description": "Published self-service and runbook articles.", "money": False},
        ],
        "engineer": [
            {"key": "eng_changes", "label": "Active Changes", "metric": str(open_changes), "count": open_changes, "href": "/changes", "description": "Scheduled and in-progress change requests.", "money": False},
            {"key": "eng_checks", "label": "Failed Config Checks", "metric": str(failed_checks), "count": failed_checks, "href": "/compliance/findings", "description": "Open compliance and hardening failures.", "money": False},
            {"key": "eng_tickets", "label": "My Assigned Tickets", "metric": str(my_tickets), "count": my_tickets, "href": "/tickets", "description": "Open tickets assigned directly to you.", "money": False},
            {"key": "eng_certs", "label": "Certs Expiring (60d)", "metric": str(h["expiring_certs_60d"]), "count": h["expiring_certs_60d"], "href": "/certs", "description": "Device and service certificates expiring soon.", "money": False},
        ],
        "hr": [
            {"key": "hr_reqs", "label": "Open HR Requests", "metric": str(open_hr), "count": open_hr, "href": "/hr", "description": "Onboarding, offboarding, and role change requests.", "money": False},
            {"key": "hr_ts", "label": "Open Timesheets", "metric": str(late_ts), "count": late_ts, "href": "/time/approve", "description": "Timesheets pending approval.", "money": False},
            {"key": "hr_people", "label": "People Directory", "metric": str(len(people_rows)), "count": len(people_rows), "href": "/people", "description": "Active staff directory and departments.", "money": False},
        ],
        "admin": [
            {"key": "adm_diag", "label": "System Diagnostics", "metric": "Online", "count": 1, "href": "/diagnostics", "description": "Health checks, queues, and scheduler status.", "money": False},
            {"key": "adm_backup", "label": "Backup & Restore", "metric": "Verify", "count": 0, "href": "/settings/backup", "description": "Database backups and integrity verification.", "money": False},
            {"key": "adm_users", "label": "Users & Access", "metric": "Manage", "count": 0, "href": "/admin/users", "description": "Accounts, role templates, and API keys.", "money": False},
            {"key": "adm_feed", "label": "Feed Inbox", "metric": str(feed_new), "count": feed_new, "href": "/proposals/feed", "description": "Opportunity feed sync status and new items.", "money": False},
        ],
    }

    can_money = _can_see_money(u)
    pref_org = int(org_id or 0)
    prefs = _tile_prefs(un, pref_org, persona)
    raw_tiles = catalog.get(persona, [])

    out = []
    for idx, t in enumerate(raw_tiles):
        if t.get("money") and not can_money:
            continue
        p = prefs.get(t["key"])
        pinned = int(p["pinned"]) if p else 0
        hidden = int(p["hidden"]) if p else 0
        order = int(p["sort_order"]) if p else (idx + 1) * 10
        if hidden and not include_hidden:
            continue
        out.append({
            **t,
            "pinned": bool(pinned),
            "hidden": bool(hidden),
            "sort_order": order,
        })

    out.sort(key=lambda x: (0 if x["pinned"] else 1, x["sort_order"], x["key"]))
    return out


# ---------------------------------------------------------------------------
# Board Pack Snapshots & Deterministic Exports (HTML, PDF, CSV, JSON)
# ---------------------------------------------------------------------------
def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def create_board_pack(
    *,
    org_id: int,
    quarter: Optional[str],
    title: Optional[str],
    created_by: str,
    allowed_orgs: Optional[set[int]] = None,
) -> dict[str, Any]:
    qtr = (quarter or _current_quarter()).strip()[:16]
    summary = compute_exec_summary(
        org_id=org_id if org_id > 0 else None,
        allowed_orgs=allowed_orgs,
    )
    summary["quarter"] = qtr
    ttl = (title or f"Executive Board Pack - {qtr}").strip()[:160]
    canonical = _canonical_json(summary)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    ts = now()
    pid = ex(
        """INSERT INTO exec_board_packs(org_id, quarter, title, payload_json, sha256, created_by, created_ts)
           VALUES(?,?,?,?,?,?,?)""",
        (int(org_id or 0), qtr, ttl, canonical, digest, created_by, ts),
    )
    return _raw_one("SELECT * FROM exec_board_packs WHERE id=?", (pid,))


def get_board_pack(pack_id: int, allowed_orgs: Optional[set[int]]) -> dict[str, Any]:
    row = _raw_one("SELECT * FROM exec_board_packs WHERE id=?", (int(pack_id),))
    if not row:
        raise HTTPException(404, "Board pack not found")
    if allowed_orgs is not None:
        if int(row.get("org_id") or 0) not in allowed_orgs:
            raise HTTPException(404, "Board pack not found")
    return row


def list_board_packs(allowed_orgs: Optional[set[int]]) -> list[dict[str, Any]]:
    rows = _raw("SELECT id, org_id, quarter, title, sha256, created_by, created_ts FROM exec_board_packs ORDER BY id DESC LIMIT 200")
    if allowed_orgs is None:
        return rows
    return [r for r in rows if int(r.get("org_id") or 0) in allowed_orgs]


def render_board_pack_csv(pack: dict[str, Any]) -> bytes:
    payload = json.loads(pack["payload_json"])
    h = payload["headlines"]
    bud = payload["budget"]
    svc = payload["service_health"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([csvsafe.safe_cell(c) for c in ("Section", "Metric", "Value", "Notes")])
    rows = [
        ("Snapshot", "Title", pack["title"], f"Quarter {pack['quarter']}"),
        ("Snapshot", "SHA-256", pack["sha256"], f"As of {payload.get('as_of', '')}"),
        ("Pipeline", "Weighted Pipeline", f"{h['weighted_pipeline']:.2f}", f"{h['active_opportunities']} active opportunities"),
        ("Pipeline", "Book-to-Bill (TTM)", "" if h["book_to_bill"] is None else f"{h['book_to_bill']:.2f}", f"Awards won TTM: {h['awards_won_ttm']:.2f}"),
        ("Backlog", "Funded Backlog", f"{h['funded_backlog']:.2f}", f"{h['active_contracts']} active contracts"),
        ("Backlog", "Unfunded Backlog", f"{h['unfunded_backlog']:.2f}", ""),
        ("Backlog", "Total Backlog", f"{h['total_backlog']:.2f}", ""),
        ("Revenue", "Annualized Run-Rate", f"{h['revenue_run_rate']:.2f}", h.get("margin_note", "")),
        ("Revenue", "Planning Margin %", "" if h["margin_pct"] is None else f"{h['margin_pct']:.1f}", "Planning-grade"),
        ("Utilization", "Overall Utilization %", f"{h['utilization_pct']:.1f}", "Trailing 30 days"),
        ("Compliance", "SPRS Score", "" if h["sprs_score"] is None else str(h["sprs_score"]), f"Affirmation due: {h.get('affirmation_due') or 'N/A'}"),
        ("Compliance", "Open POA&M", str(h["open_poam"]), f"ConMon: {h['conmon_status']}"),
        ("Compliance", "Overdue 7012 Clocks", str(h["overdue_7012"]), f"Open export reviews: {h['open_export_reviews']}"),
        ("Budget", "Planned", f"{bud['planned']:.2f}", ""),
        ("Budget", "Committed", f"{bud['committed']:.2f}", ""),
        ("Budget", "Actual", f"{bud['actual']:.2f}", ""),
        ("Budget", "Remaining", f"{bud['remaining']:.2f}", ""),
        ("Service Health", "SLA Met %", f"{svc['sla_met_pct']:.1f}", f"Open P1/P2: {svc['open_p1_p2']}"),
    ]
    for st in payload.get("pipeline_by_stage") or []:
        rows.append(("Pipeline by Stage", st["stage"], f"{st['weighted']:.2f}", f"Count: {st['count']}, Unweighted: {st['unweighted']:.2f}"))
    for bt in payload.get("backlog_by_customer_type") or []:
        rows.append(("Backlog by Customer Type", bt["customer_type"], f"{bt['total_backlog']:.2f}", f"Funded: {bt['funded_backlog']:.2f}, Unfunded: {bt['unfunded_backlog']:.2f}"))
    for r in rows:
        w.writerow([csvsafe.safe_cell(c) for c in r])
    return ("﻿" + buf.getvalue()).encode("utf-8")


def render_board_pack_pdf(pack: dict[str, Any]) -> bytes:
    """Offline deterministic ReportLab PDF built strictly from the stored snapshot JSON."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    payload = json.loads(pack["payload_json"])
    h = payload["headlines"]
    bud = payload["budget"]
    svc = payload["service_health"]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=pack["title"],
        author="MMIT Executive Dashboard",
    )
    styles = getSampleStyleSheet()
    h1 = styles["Heading1"]
    h2 = styles["Heading2"]
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8, textColor=colors.grey)
    normal = styles["Normal"]

    story = [
        Paragraph(pack["title"], h1),
        Paragraph(f"Quarter: {pack['quarter']} | As of: {payload.get('as_of', '')} | Snapshot SHA-256: {pack['sha256'][:24]}...", small),
        Spacer(1, 0.15 * inch),
        Paragraph("Headline Metrics", h2),
    ]

    kpi_data = [
        ["Metric", "Value", "Detail"],
        ["Weighted Pipeline", _money_exact(h["weighted_pipeline"]), f"{h['active_opportunities']} active; Book-to-Bill: {h['book_to_bill'] if h['book_to_bill'] is not None else 'N/A'}"],
        ["Backlog (Funded / Unfunded)", f"{_money_exact(h['funded_backlog'])} / {_money_exact(h['unfunded_backlog'])}", f"Total: {_money_exact(h['total_backlog'])} ({h['active_contracts']} contracts)"],
        ["Revenue Run-Rate & Margin", f"{_money_exact(h['revenue_run_rate'])} | {_pct(h['margin_pct'])}", "Planning-grade estimate (not GAAP accounting data)"],
        ["Utilization (30d)", _pct(h["utilization_pct"]), f"{len(payload.get('utilization_by_dept') or [])} departments"],
        ["Compliance Posture", f"SPRS {h['sprs_score'] if h['sprs_score'] is not None else 'N/A'} | POA&M {h['open_poam']}", f"ConMon: {h['conmon_status']} | Overdue 7012: {h['overdue_7012']}"],
        ["Budget (Plan / Committed / Actual / Rem)", f"{_money(bud['planned'])} / {_money(bud['committed'])} / {_money(bud['actual'])} / {_money(bud['remaining'])}", f"{bud['line_count']} budget lines"],
        ["Service Health", f"SLA {_pct(svc['sla_met_pct'])} | Open P1/P2: {svc['open_p1_p2']}", f"Open tickets: {svc['open_tickets']}"],
    ]
    tbl = Table(kpi_data, colWidths=[2.1 * inch, 2.2 * inch, 3.0 * inch])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 0.2 * inch))

    # 4-Quarter Trend
    story.append(Paragraph("4-Quarter Trend", h2))
    t_rows = [["Quarter", "Awards Won", "Revenue / Burn"]]
    for tr in payload.get("trend_4q") or []:
        t_rows.append([tr["quarter"], _money_exact(tr["awards_won"]), _money_exact(tr["revenue_burn"])])
    t_tbl = Table(t_rows, colWidths=[1.8 * inch, 2.75 * inch, 2.75 * inch])
    t_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
    ]))
    story.append(t_tbl)
    story.append(Spacer(1, 0.2 * inch))

    # Backlog by customer type
    story.append(Paragraph("Backlog by Customer Type", h2))
    b_rows = [["Customer Type", "Contracts", "Funded Backlog", "Unfunded Backlog", "Total Backlog"]]
    for bt in payload.get("backlog_by_customer_type") or []:
        b_rows.append([bt["customer_type"], str(bt["contracts"]), _money_exact(bt["funded_backlog"]), _money_exact(bt["unfunded_backlog"]), _money_exact(bt["total_backlog"])])
    b_tbl = Table(b_rows, colWidths=[1.5 * inch, 0.9 * inch, 1.6 * inch, 1.6 * inch, 1.7 * inch])
    b_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
    ]))
    story.append(b_tbl)
    story.append(Spacer(1, 0.15 * inch))
    story.append(Paragraph(f"Full SHA-256: {pack['sha256']}", normal))

    doc.build(story)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Web Routes
# ---------------------------------------------------------------------------
@router.get("/exec", response_class=HTMLResponse)
def exec_dashboard_page(
    request: Request,
    org_id: str = "",
    msg: str = "",
    u=Depends(user),
):
    _gate_exec(u)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    primary_oid, allowed_orgs = _web_org_scope(u, req_oid)
    summary = compute_exec_summary(org_id=req_oid, allowed_orgs=allowed_orgs)
    packs = list_board_packs(allowed_orgs)
    orgs = _raw("SELECT id, name FROM orgs ORDER BY name") if R.is_admin(u) else [
        o for o in _raw("SELECT id, name FROM orgs ORDER BY name")
        if allowed_orgs is None or o["id"] in allowed_orgs
    ]
    return render(
        request,
        "exec_dashboard.html",
        u,
        summary=summary,
        packs=packs,
        orgs=orgs,
        selected_org=req_oid or 0,
        default_quarter=_current_quarter(),
        money=_money,
        money_exact=_money_exact,
        pct=_pct,
        msg=msg,
    )


@router.post("/exec/board-pack/create")
def exec_board_pack_create(
    u=Depends(user),
    quarter: str = Form(""),
    title: str = Form(""),
    org_id: str = Form("0"),
):
    _gate_exec(u)
    req_oid = int(org_id) if str(org_id or "").isdigit() else 0
    primary_oid, allowed_orgs = _web_org_scope(u, req_oid if req_oid > 0 else None)
    target_org = req_oid if req_oid > 0 else int(primary_oid or 0)
    pack = create_board_pack(
        org_id=target_org,
        quarter=quarter or _current_quarter(),
        title=title or None,
        created_by=u.get("username") or "",
        allowed_orgs=allowed_orgs,
    )
    audit(u, f"board pack #{pack['id']} created for {pack['quarter']} sha256={pack['sha256'][:12]}")
    return RedirectResponse(f"/exec/board-pack/{pack['id']}?msg=Board+pack+snapshot+created", status_code=303)


# Register extension routes BEFORE {pack_id:int} so Starlette matches them first
@router.get("/exec/board-pack/{pack_id:int}.pdf")
def exec_board_pack_pdf(pack_id: int, u=Depends(user)):
    _gate_exec(u)
    _, allowed_orgs = _web_org_scope(u)
    pack = get_board_pack(pack_id, allowed_orgs)
    pdf_bytes = render_board_pack_pdf(pack)
    fn = f"board-pack-{pack['quarter']}-{pack['id']}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{fn}"'},
    )


@router.get("/exec/board-pack/{pack_id:int}.csv")
def exec_board_pack_csv(pack_id: int, u=Depends(user)):
    _gate_exec(u)
    _, allowed_orgs = _web_org_scope(u)
    pack = get_board_pack(pack_id, allowed_orgs)
    csv_bytes = render_board_pack_csv(pack)
    fn = f"board-pack-{pack['quarter']}-{pack['id']}.csv"
    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fn}"'},
    )


@router.get("/exec/board-pack/{pack_id:int}.json")
def exec_board_pack_json(pack_id: int, u=Depends(user)):
    _gate_exec(u)
    _, allowed_orgs = _web_org_scope(u)
    pack = get_board_pack(pack_id, allowed_orgs)
    return JSONResponse({
        "id": pack["id"],
        "org_id": pack["org_id"],
        "quarter": pack["quarter"],
        "title": pack["title"],
        "sha256": pack["sha256"],
        "created_by": pack["created_by"],
        "created_ts": pack["created_ts"],
        "payload": json.loads(pack["payload_json"]),
    })


@router.get("/exec/board-pack/{pack_id:int}", response_class=HTMLResponse)
def exec_board_pack_view(request: Request, pack_id: int, msg: str = "", u=Depends(user)):
    _gate_exec(u)
    _, allowed_orgs = _web_org_scope(u)
    pack = get_board_pack(pack_id, allowed_orgs)
    payload = json.loads(pack["payload_json"])
    return render(
        request,
        "exec_board_pack.html",
        u,
        pack=pack,
        summary=payload,
        money=_money,
        money_exact=_money_exact,
        pct=_pct,
        msg=msg,
    )


@router.get("/persona", response_class=HTMLResponse)
def persona_default_page(request: Request, show_hidden: str = "", msg: str = "", u=Depends(user)):
    if not u:
        raise HTTPException(401, "Sign in required")
    if not R.staff(u):
        raise HTTPException(403, "Role dashboards are for provider staff only")
    pkey = _default_persona(u)
    return persona_detail_page(request, pkey, show_hidden=show_hidden, msg=msg, u=u)


@router.get("/persona/{persona}", response_class=HTMLResponse)
def persona_detail_page(
    request: Request,
    persona: str,
    show_hidden: str = "",
    msg: str = "",
    u=Depends(user),
):
    pkey = _gate_persona(u, persona)
    primary_oid, allowed_orgs = _web_org_scope(u)
    inc_hidden = show_hidden in ("1", "true", "yes")
    tiles = persona_tiles(
        u,
        pkey,
        org_id=primary_oid if primary_oid else None,
        allowed_orgs=allowed_orgs,
        include_hidden=inc_hidden,
    )
    all_tiles = persona_tiles(
        u,
        pkey,
        org_id=primary_oid if primary_oid else None,
        allowed_orgs=allowed_orgs,
        include_hidden=True,
    )
    hidden_count = sum(1 for t in all_tiles if t["hidden"])
    return render(
        request,
        "persona_dashboard.html",
        u,
        persona=pkey,
        meta=PERSONA_META[pkey],
        allowed_personas=[(k, PERSONA_META[k]["title"]) for k in _allowed_personas(u)],
        tiles=tiles,
        hidden_count=hidden_count,
        show_hidden=inc_hidden,
        can_exec=R.is_admin(u) or "Executive" in R.groups(u),
        msg=msg,
    )


@router.post("/persona/tiles/pref")
def persona_tile_pref_post(
    u=Depends(user),
    persona: str = Form(...),
    tile_key: str = Form(...),
    action: str = Form(...),
):
    pkey = _gate_persona(u, persona)
    primary_oid, _ = _web_org_scope(u)
    org_id = int(primary_oid or 0)
    existing = _tile_prefs(u["username"], org_id, pkey).get(tile_key) or {}
    pinned = int(existing.get("pinned") or 0)
    hidden = int(existing.get("hidden") or 0)
    act = (action or "").strip().lower()
    if act == "pin":
        pinned = 1
        hidden = 0
    elif act == "unpin":
        pinned = 0
    elif act == "hide":
        hidden = 1
        pinned = 0
    elif act == "show":
        hidden = 0
    else:
        raise HTTPException(400, "Unknown tile action")
    save_tile_pref(u["username"], org_id, pkey, tile_key, pinned=pinned, hidden=hidden)
    return go(f"/persona/{pkey}", f"Updated tile preference ({act})")


# ---------------------------------------------------------------------------
# REST API v1 Parity
# ---------------------------------------------------------------------------
class TilePrefIn(BaseModel):
    persona: str = Field(..., min_length=1, max_length=32, description="Persona key (e.g. executive, bd, finance)")
    tile_key: str = Field(..., min_length=1, max_length=64, description="Tile identifier")
    pinned: bool = Field(False, description="Pin tile to top")
    hidden: bool = Field(False, description="Hide tile from default view")
    sort_order: int = Field(100, ge=0, le=10000, description="Display sort order")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


class BoardPackCreateIn(BaseModel):
    quarter: Optional[str] = Field(None, max_length=16, description="Reporting quarter (e.g. 2026-Q4)")
    title: Optional[str] = Field(None, max_length=160, description="Board pack title")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


@router.get("/api/v1/exec/summary")
def api_exec_summary(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "exec:read")
    allowed = _api_allowed_orgs(tok)
    req_oid_raw = request.query_params.get("org_id")
    target_oid: Optional[int] = None
    if req_oid_raw:
        try:
            target_oid = int(req_oid_raw)
        except ValueError:
            raise apiq.ApiError(400, "invalid_parameter", "org_id must be an integer")
        if target_oid not in allowed:
            raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    elif tok.get("org_id") is not None:
        target_oid = int(tok["org_id"])
    return JSONResponse(compute_exec_summary(org_id=target_oid, allowed_orgs=allowed))


@router.get("/api/v1/exec/personas/{persona}")
def api_exec_persona(request: Request, persona: str):
    from . import apiq

    tok = ten.api_auth(request, "exec:read")
    pkey = (persona or "").strip().lower()
    if pkey not in PERSONA_META:
        raise apiq.ApiError(404, "not_found", "Unknown persona")
    allowed = _api_allowed_orgs(tok)
    oid = int(tok["org_id"]) if tok.get("org_id") is not None else (min(allowed) if allowed else 0)
    fake_u = {"username": f"api:{tok['client_id']}", "is_platform_admin": False, "group_list": ["Executive", "Finance", "BD", "Contracts", "PM", "ISSO", "Help Desk", "Network", "HR"], "rbac_side": "msp"}
    tiles = persona_tiles(fake_u, pkey, org_id=oid or None, allowed_orgs=allowed, include_hidden=False)
    return JSONResponse({
        "persona": pkey,
        "title": PERSONA_META[pkey]["title"],
        "subtitle": PERSONA_META[pkey]["subtitle"],
        "org_id": oid,
        "tiles": tiles,
    })


@router.get("/api/v1/exec/tile-prefs")
def api_list_tile_prefs(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "exec:read")
    allowed = _api_allowed_orgs(tok)
    p = request.query_params
    rows = [
        r for r in _raw("SELECT id, username, org_id, persona, tile_key, pinned, hidden, sort_order, updated_ts FROM exec_tile_prefs ORDER BY id DESC")
        if int(r.get("org_id") or 0) in allowed
        and (not p.get("persona") or r["persona"] == p.get("persona"))
        and (not p.get("username") or r["username"] == p.get("username"))
    ]
    return apiq.listing_py(request, tok, "Persona tile preferences", rows, COLS_TILE_PREFS, tuple(c[0] for c in COLS_TILE_PREFS))


@router.post("/api/v1/exec/tile-prefs")
async def api_save_tile_pref(request: Request, body: TilePrefIn):
    from . import apiq

    tok = ten.api_auth(request, "exec:write")
    allowed = _api_allowed_orgs(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    if body.persona.strip().lower() not in PERSONA_META:
        raise apiq.ApiError(400, "invalid_parameter", "Unknown persona")

    payload = body.model_dump()

    def _run():
        row = save_tile_pref(
            f"api:{tok['client_id']}",
            int(target_org),
            body.persona,
            body.tile_key,
            pinned=1 if body.pinned else 0,
            hidden=1 if body.hidden else 0,
            sort_order=body.sort_order,
        )
        return 201, row, {}

    return apiq.idempotent(request, tok, payload, _run)


@router.get("/api/v1/exec/board-packs")
def api_list_board_packs(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "exec:read")
    allowed = _api_allowed_orgs(tok)
    rows = list_board_packs(allowed)
    return apiq.listing_py(request, tok, "Executive board packs", rows, COLS_BOARD_PACKS, tuple(c[0] for c in COLS_BOARD_PACKS))


@router.post("/api/v1/exec/board-packs")
async def api_create_board_pack(request: Request, body: BoardPackCreateIn):
    from . import apiq

    tok = ten.api_auth(request, "exec:write")
    allowed = _api_allowed_orgs(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")

    payload = body.model_dump()

    def _run():
        pack = create_board_pack(
            org_id=int(target_org),
            quarter=body.quarter or _current_quarter(),
            title=body.title,
            created_by=f"api:{tok['client_id']}",
            allowed_orgs={int(target_org)},
        )
        out = {k: pack[k] for k, _ in COLS_BOARD_PACKS}
        return 201, out, {}

    return apiq.idempotent(request, tok, payload, _run)


@router.get("/api/v1/exec/board-packs/{pack_id}")
def api_get_board_pack(request: Request, pack_id: int):
    from . import apiq

    tok = ten.api_auth(request, "exec:read")
    allowed = _api_allowed_orgs(tok)
    try:
        pack = get_board_pack(pack_id, allowed)
    except HTTPException as e:
        raise apiq.ApiError(e.status_code, "not_found", str(e.detail))
    return JSONResponse({
        **{k: pack[k] for k, _ in COLS_BOARD_PACKS},
        "payload": json.loads(pack["payload_json"]),
    })


# ---------------------------------------------------------------------------
# Enterprise Tool-Consolidation & ROI / TCO Calculator (v0.71)
# ---------------------------------------------------------------------------
COLS_ROI_SCENARIOS = [
    ("id", "ROI scenario ID"),
    ("org_id", "Organization ID"),
    ("name", "Scenario name"),
    ("archetype", "Buyer archetype preset key"),
    ("assets_count", "Managed assets / endpoints"),
    ("it_headcount", "IT & security engineering headcount"),
    ("hourly_rate", "Fully loaded engineering hourly rate (USD)"),
    ("mmit_annual_cost", "Annual MMIT hosting & enterprise support cost (USD)"),
    ("incumbent_annual_spend", "Annual incumbent software stack spend (USD)"),
    ("annual_license_savings", "Annual software license savings (USD)"),
    ("annual_hours_saved", "Engineering hours saved per year"),
    ("annual_labor_savings", "Annual engineering labor value saved (USD)"),
    ("year1_net_savings", "Total Year-1 net savings (USD)"),
    ("three_year_savings", "3-Year cumulative net savings (USD)"),
    ("payback_months", "Estimated payback period in months"),
    ("three_year_roi_pct", "3-Year return on investment (%)"),
    ("tools_consolidated", "Number of standalone tools consolidated"),
    ("created_by", "Created by"),
    ("created_ts", "Created timestamp"),
]

# 14 enterprise IT / Cyber / GovCon tool categories MMIT consolidates.
# Each entry: (key, label, typical_incumbents, base_annual_usd, per_asset_usd, hours_saved_per_eng_yr)
ROI_CATEGORIES: list[dict[str, Any]] = [
    {"key": "itsm", "label": "ITSM & Service Desk", "incumbents": "Enterprise SaaS ITSM / Ticketing", "base_usd": 36000.0, "per_asset_usd": 24.0, "hrs_per_eng": 28.0},
    {"key": "cmdb_dcim", "label": "CMDB, Asset Inventory & DCIM", "incumbents": "Standalone CMDB + Rack/Power DCIM", "base_usd": 24000.0, "per_asset_usd": 14.0, "hrs_per_eng": 22.0},
    {"key": "fw_config", "label": "Firewall Policy, Drift & CAB Prep", "incumbents": "Network Policy & Firewall Audit Suite", "base_usd": 42000.0, "per_asset_usd": 18.0, "hrs_per_eng": 36.0},
    {"key": "pki_certs", "label": "PKI & Certificate Auto-Renewal", "incumbents": "Enterprise CLM / Cert Lifecycle SaaS", "base_usd": 28000.0, "per_asset_usd": 12.0, "hrs_per_eng": 24.0},
    {"key": "vuln_sbom", "label": "SBOM, Vulnerability & EOL Radar", "incumbents": "Vuln Scanner + SBOM/SCA Platform", "base_usd": 34000.0, "per_asset_usd": 20.0, "hrs_per_eng": 30.0},
    {"key": "grc_cmmc", "label": "GRC, CMMC / NIST / STIG Compliance", "incumbents": "Compliance & Audit Evidence GRC SaaS", "base_usd": 48000.0, "per_asset_usd": 10.0, "hrs_per_eng": 40.0},
    {"key": "monitoring", "label": "Status Page, Uptime & Cloud Radar", "incumbents": "Synthetic Monitoring + Status SaaS", "base_usd": 16000.0, "per_asset_usd": 8.0, "hrs_per_eng": 16.0},
    {"key": "threat_edl", "label": "Threat Intel & Firewall EDL Feeds", "incumbents": "TIP / Commercial IOC Feed Aggregator", "base_usd": 30000.0, "per_asset_usd": 6.0, "hrs_per_eng": 18.0},
    {"key": "agent_ops", "label": "Multi-OS Agent Script Runner & Patching", "incumbents": "RMM / Endpoint Automation Suite", "base_usd": 22000.0, "per_asset_usd": 18.0, "hrs_per_eng": 32.0},
    {"key": "backup_dr", "label": "Backup Verification & DR Testing", "incumbents": "DR Orchestration & Audit Tooling", "base_usd": 18000.0, "per_asset_usd": 8.0, "hrs_per_eng": 14.0},
    {"key": "govcon_bd", "label": "GovCon Capture, Pipeline & Gate Reviews", "incumbents": "Federal BD / Capture CRM SaaS", "base_usd": 38000.0, "per_asset_usd": 4.0, "hrs_per_eng": 20.0},
    {"key": "contracts_evm", "label": "Contracts, CLINs, EVM & Transition-In", "incumbents": "CLM + ANSI/EIA-748 EVM Suite", "base_usd": 44000.0, "per_asset_usd": 4.0, "hrs_per_eng": 24.0},
    {"key": "finops_time", "label": "FinOps, Budgets, Procurement & Timekeeping", "incumbents": "ITFM / Spend & Project Time SaaS", "base_usd": 26000.0, "per_asset_usd": 6.0, "hrs_per_eng": 18.0},
    {"key": "exec_bi", "label": "Executive Dashboards & Board Packs", "incumbents": "BI Reporting & Governance Portal", "base_usd": 20000.0, "per_asset_usd": 4.0, "hrs_per_eng": 16.0},
]

ROI_PRESETS: dict[str, dict[str, Any]] = {
    "midmarket_msp": {
        "key": "midmarket_msp",
        "name": "Mid-Market IT Services / MSP (300 Assets)",
        "description": "Managed service provider consolidating ITSM, CMDB, firewall audit, certs, patching, monitoring, and FinOps.",
        "assets_count": 300,
        "it_headcount": 10,
        "hourly_rate": 105.0,
        "mmit_annual_cost": 18000.0,
        "enabled_keys": ["itsm", "cmdb_dcim", "fw_config", "pki_certs", "vuln_sbom", "monitoring", "agent_ops", "backup_dr", "finops_time", "exec_bi"],
    },
    "govcon_prime": {
        "key": "govcon_prime",
        "name": "Tier-1 Federal Systems Integrator / GovCon (1,500 Assets)",
        "description": "Full Capture-to-Delivery defense contractor consolidating all 14 IT, cyber, CMMC/STIG, BD, and EVM/Contracts platforms.",
        "assets_count": 1500,
        "it_headcount": 35,
        "hourly_rate": 135.0,
        "mmit_annual_cost": 48000.0,
        "enabled_keys": [c["key"] for c in ROI_CATEGORIES],
    },
    "high_velocity_ops": {
        "key": "high_velocity_ops",
        "name": "High-Velocity Aerospace / AI Infra Operations (2,500 Assets)",
        "description": "First-principles engineering org eliminating bloated multi-vendor SaaS across data centers, firewalls, PKI, SBOM, and threat EDLs.",
        "assets_count": 2500,
        "it_headcount": 45,
        "hourly_rate": 155.0,
        "mmit_annual_cost": 60000.0,
        "enabled_keys": ["itsm", "cmdb_dcim", "fw_config", "pki_certs", "vuln_sbom", "grc_cmmc", "monitoring", "threat_edl", "agent_ops", "backup_dr", "finops_time", "exec_bi"],
    },
}


def compute_roi_tco(
    assets_count: int,
    it_headcount: int,
    hourly_rate: float,
    mmit_annual_cost: float,
    enabled_keys: Optional[list[str]] = None,
    custom_spends: Optional[dict[str, float]] = None,
) -> dict[str, Any]:
    """Pure deterministic Enterprise Tool-Consolidation ROI & 3-Year TCO model."""
    assets = max(1, min(int(assets_count or 1), 1_000_000))
    headcount = max(1, min(int(it_headcount or 1), 50_000))
    rate = max(10.0, min(float(hourly_rate or 115.0), 1000.0))
    mmit_cost = max(0.0, min(float(mmit_annual_cost or 0.0), 10_000_000.0))
    enabled = set(enabled_keys) if enabled_keys is not None else {c["key"] for c in ROI_CATEGORIES}
    overrides = custom_spends or {}

    breakdown: list[dict[str, Any]] = []
    incumbent_total = 0.0
    hours_total = 0.0
    tools_count = 0

    for cat in ROI_CATEGORIES:
        k = cat["key"]
        is_on = k in enabled
        default_spend = round(cat["base_usd"] + cat["per_asset_usd"] * assets, 2)
        spend = round(max(0.0, float(overrides[k])), 2) if k in overrides and overrides[k] is not None else default_spend
        hrs = round(cat["hrs_per_eng"] * headcount, 1) if is_on else 0.0
        labor_usd = round(hrs * rate, 2)
        if is_on:
            incumbent_total += spend
            hours_total += hrs
            tools_count += 1
        breakdown.append({
            "key": k,
            "label": cat["label"],
            "incumbents": cat["incumbents"],
            "enabled": is_on,
            "annual_spend": spend if is_on else 0.0,
            "default_spend": default_spend,
            "hours_saved": hrs,
            "labor_savings": labor_usd,
        })

    incumbent_total = round(incumbent_total, 2)
    hours_total = round(hours_total, 1)
    annual_license_savings = round(incumbent_total - mmit_cost, 2)
    license_reduction_pct = round((annual_license_savings / incumbent_total) * 100.0, 1) if incumbent_total > 0 else 0.0
    annual_labor_savings = round(hours_total * rate, 2)
    year1_net_savings = round(annual_license_savings + annual_labor_savings, 2)
    three_year_savings = round(year1_net_savings * 3.0, 2)
    three_year_mmit_cost = round(mmit_cost * 3.0, 2)
    if mmit_cost <= 0:
        payback_months = 0.0
        three_year_roi_pct = 999.9 if three_year_savings > 0 else 0.0
    elif year1_net_savings > 0:
        payback_months = round((mmit_cost / (year1_net_savings + mmit_cost)) * 12.0, 1)
        three_year_roi_pct = round((three_year_savings / three_year_mmit_cost) * 100.0, 1)
    else:
        payback_months = 0.0
        three_year_roi_pct = round((three_year_savings / three_year_mmit_cost) * 100.0, 1)

    return {
        "assets_count": assets,
        "it_headcount": headcount,
        "hourly_rate": rate,
        "mmit_annual_cost": mmit_cost,
        "incumbent_annual_spend": incumbent_total,
        "annual_license_savings": annual_license_savings,
        "license_reduction_pct": license_reduction_pct,
        "annual_hours_saved": hours_total,
        "annual_labor_savings": annual_labor_savings,
        "year1_net_savings": year1_net_savings,
        "three_year_savings": three_year_savings,
        "three_year_mmit_cost": three_year_mmit_cost,
        "payback_months": payback_months,
        "three_year_roi_pct": three_year_roi_pct,
        "tools_consolidated": tools_count,
        "breakdown": breakdown,
    }


def _flatten_roi_row(row: dict[str, Any]) -> dict[str, Any]:
    s = json.loads(row.get("summary_json") or "{}")
    return {
        "id": row["id"],
        "org_id": row["org_id"],
        "name": row["name"],
        "archetype": row["archetype"],
        "assets_count": row["assets_count"],
        "it_headcount": row["it_headcount"],
        "hourly_rate": row["hourly_rate"],
        "mmit_annual_cost": row["mmit_annual_cost"],
        "incumbent_annual_spend": s.get("incumbent_annual_spend", 0.0),
        "annual_license_savings": s.get("annual_license_savings", 0.0),
        "annual_hours_saved": s.get("annual_hours_saved", 0.0),
        "annual_labor_savings": s.get("annual_labor_savings", 0.0),
        "year1_net_savings": s.get("year1_net_savings", 0.0),
        "three_year_savings": s.get("three_year_savings", 0.0),
        "payback_months": s.get("payback_months", 0.0),
        "three_year_roi_pct": s.get("three_year_roi_pct", 0.0),
        "tools_consolidated": s.get("tools_consolidated", 0),
        "notes": row.get("notes", ""),
        "created_by": row["created_by"],
        "created_ts": row["created_ts"],
    }


def list_roi_scenarios(allowed_orgs: Optional[set[int]]) -> list[dict[str, Any]]:
    rows = _raw("SELECT * FROM exec_roi_scenarios ORDER BY id DESC")
    if allowed_orgs is not None:
        rows = [r for r in rows if int(r.get("org_id") or 0) in allowed_orgs]
    return [_flatten_roi_row(r) for r in rows]


def save_roi_scenario(
    org_id: int,
    name: str,
    archetype: str,
    assets_count: int,
    it_headcount: int,
    hourly_rate: float,
    mmit_annual_cost: float,
    enabled_keys: Optional[list[str]],
    custom_spends: Optional[dict[str, float]],
    notes: str,
    created_by: str,
) -> dict[str, Any]:
    calc = compute_roi_tco(assets_count, it_headcount, hourly_rate, mmit_annual_cost, enabled_keys, custom_spends)
    ts = now()
    clean_name = (name or "Enterprise Consolidation Scenario").strip()[:140]
    clean_arch = (archetype or "custom").strip()[:40]
    clean_notes = (notes or "").strip()[:500]
    with db.conn() as c:
        cur = c.execute(
            """INSERT INTO exec_roi_scenarios
               (org_id, name, archetype, assets_count, it_headcount, hourly_rate, mmit_annual_cost,
                categories_json, summary_json, notes, created_by, created_ts)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                int(org_id),
                clean_name,
                clean_arch,
                calc["assets_count"],
                calc["it_headcount"],
                calc["hourly_rate"],
                calc["mmit_annual_cost"],
                json.dumps(calc["breakdown"], separators=(",", ":")),
                json.dumps({k: v for k, v in calc.items() if k != "breakdown"}, separators=(",", ":")),
                clean_notes,
                created_by,
                ts,
            ),
        )
        sid = cur.lastrowid
        row = dict(c.execute("SELECT * FROM exec_roi_scenarios WHERE id=?", (sid,)).fetchone())
    out = _flatten_roi_row(row)
    out["breakdown"] = calc["breakdown"]
    return out


class RoiScenarioCreateIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=140, description="Scenario name")
    archetype: str = Field("custom", max_length=40, description="Buyer archetype preset key")
    assets_count: int = Field(500, ge=1, le=1_000_000, description="Managed assets / endpoints")
    it_headcount: int = Field(12, ge=1, le=50_000, description="IT & security engineering headcount")
    hourly_rate: float = Field(115.0, ge=10.0, le=1000.0, description="Loaded hourly rate (USD)")
    mmit_annual_cost: float = Field(24000.0, ge=0.0, le=10_000_000.0, description="Annual MMIT hosting & support cost (USD)")
    enabled_keys: Optional[list[str]] = Field(None, description="Enabled consolidation category keys (defaults to all 14)")
    custom_spends: Optional[dict[str, float]] = Field(None, description="Optional per-category annual spend overrides (USD)")
    notes: str = Field("", max_length=500, description="Scenario notes")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


@router.get("/exec/roi", response_class=HTMLResponse)
def exec_roi_page(
    request: Request,
    preset: str = "",
    assets_count: str = "",
    it_headcount: str = "",
    hourly_rate: str = "",
    mmit_annual_cost: str = "",
    msg: str = "",
    u=Depends(user),
):
    _gate_exec(u)
    primary_oid, allowed_orgs = _web_org_scope(u, None)
    p = ROI_PRESETS.get(preset) or ROI_PRESETS["govcon_prime"]
    a_cnt = int(assets_count) if assets_count.isdigit() else p["assets_count"]
    h_cnt = int(it_headcount) if it_headcount.isdigit() else p["it_headcount"]
    try:
        rate = float(hourly_rate) if hourly_rate else p["hourly_rate"]
    except ValueError:
        rate = p["hourly_rate"]
    try:
        m_cost = float(mmit_annual_cost) if mmit_annual_cost else p["mmit_annual_cost"]
    except ValueError:
        m_cost = p["mmit_annual_cost"]
    calc = compute_roi_tco(a_cnt, h_cnt, rate, m_cost, p["enabled_keys"])
    scenarios = list_roi_scenarios(allowed_orgs)
    return render(
        request,
        "exec_roi.html",
        u,
        calc=calc,
        presets=list(ROI_PRESETS.values()),
        active_preset=p["key"],
        active_preset_name=p["name"],
        scenarios=scenarios,
        primary_org=primary_oid,
        money=_money,
        money_exact=_money_exact,
        pct=_pct,
        msg=msg,
    )


@router.post("/exec/roi/save")
async def exec_roi_save(request: Request, u=Depends(user)):
    _gate_exec(u)
    primary_oid, allowed_orgs = _web_org_scope(u, None)
    form = await request.form()
    name = str(form.get("name") or "Enterprise Consolidation Scenario").strip()
    archetype = str(form.get("archetype") or "custom").strip()
    assets_count = int(form.get("assets_count") or 500)
    it_headcount = int(form.get("it_headcount") or 12)
    hourly_rate = float(form.get("hourly_rate") or 115.0)
    mmit_annual_cost = float(form.get("mmit_annual_cost") or 24000.0)
    notes = str(form.get("notes") or "")
    enabled_keys = [str(v) for v in form.getlist("cat_enabled")]
    if not enabled_keys:
        enabled_keys = [c["key"] for c in ROI_CATEGORIES]
    custom_spends: dict[str, float] = {}
    for c in ROI_CATEGORIES:
        raw_v = form.get(f"spend_{c['key']}")
        if raw_v is not None and str(raw_v).strip() != "":
            try:
                custom_spends[c["key"]] = float(raw_v)
            except ValueError:
                pass
    if primary_oid is None:
        _o = _raw("SELECT id FROM orgs ORDER BY id LIMIT 1")
        primary_oid = int(_o[0]["id"]) if _o else 0
    saved = save_roi_scenario(
        org_id=primary_oid,
        name=name,
        archetype=archetype,
        assets_count=assets_count,
        it_headcount=it_headcount,
        hourly_rate=hourly_rate,
        mmit_annual_cost=mmit_annual_cost,
        enabled_keys=enabled_keys,
        custom_spends=custom_spends,
        notes=notes,
        created_by=u["username"],
    )
    audit(u, f"exec_roi_save:{saved['id']} {saved['name']}")
    return go("/exec/roi", f"Saved ROI scenario: {saved['name']}")


@router.post("/exec/roi/{sid:int}/delete")
def exec_roi_delete(sid: int, u=Depends(user)):
    _gate_exec(u)
    _, allowed_orgs = _web_org_scope(u, None)
    rows = _raw("SELECT id, org_id, name FROM exec_roi_scenarios WHERE id=?", (sid,))
    if not rows:
        raise HTTPException(404, "ROI scenario not found")
    if allowed_orgs is not None and int(rows[0]["org_id"]) not in allowed_orgs:
        raise HTTPException(404, "ROI scenario not found")
    ex("DELETE FROM exec_roi_scenarios WHERE id=?", (sid,))
    audit(u, f"exec_roi_delete:{sid} {rows[0]['name']}")
    return go("/exec/roi", "ROI scenario deleted")


@router.get("/exec/roi/{sid:int}.csv")
def exec_roi_csv(sid: int, u=Depends(user)):
    _gate_exec(u)
    _, allowed_orgs = _web_org_scope(u, None)
    rows = _raw("SELECT * FROM exec_roi_scenarios WHERE id=?", (sid,))
    if not rows:
        raise HTTPException(404, "ROI scenario not found")
    r = rows[0]
    if allowed_orgs is not None and int(r["org_id"]) not in allowed_orgs:
        raise HTTPException(404, "ROI scenario not found")
    flat = _flatten_roi_row(r)
    breakdown = json.loads(r["categories_json"] or "[]")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([csvsafe.safe_cell(x) for x in ("Section", "Item", "Incumbent Tools", "Enabled", "Annual Spend (USD)", "Hours Saved/Yr", "Labor Value Saved (USD)")])
    w.writerow([csvsafe.safe_cell(x) for x in ("Summary", flat["name"], flat["archetype"], f"{flat['tools_consolidated']} tools", flat["incumbent_annual_spend"], flat["annual_hours_saved"], flat["annual_labor_savings"])])
    w.writerow([csvsafe.safe_cell(x) for x in ("Summary", "MMIT Annual Cost", "Self-Hosted Offline-First", "Yes", flat["mmit_annual_cost"], "", "")])
    w.writerow([csvsafe.safe_cell(x) for x in ("Summary", "Year-1 Net Savings", "", "", flat["year1_net_savings"], "", f"Payback: {flat['payback_months']} mo")])
    w.writerow([csvsafe.safe_cell(x) for x in ("Summary", "3-Year Cumulative Savings", "", "", flat["three_year_savings"], "", f"3-Yr ROI: {flat['three_year_roi_pct']}%")])
    for b in breakdown:
        w.writerow([csvsafe.safe_cell(x) for x in ("Category", b["label"], b["incumbents"], "Yes" if b["enabled"] else "No", b["annual_spend"], b["hours_saved"], b["labor_savings"])])
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-roi-scenario-{sid}.csv"'},
    )


@router.get("/api/v1/exec/roi/presets")
def api_exec_roi_presets(request: Request):
    ten.api_auth(request, "exec:read")
    out = []
    for p in ROI_PRESETS.values():
        calc = compute_roi_tco(p["assets_count"], p["it_headcount"], p["hourly_rate"], p["mmit_annual_cost"], p["enabled_keys"])
        out.append({**p, "computed": {k: v for k, v in calc.items() if k != "breakdown"}})
    return JSONResponse({"presets": out, "categories": ROI_CATEGORIES})


@router.get("/api/v1/exec/roi/scenarios")
def api_exec_roi_scenarios(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "exec:read")
    allowed = _api_allowed_orgs(tok)
    rows = list_roi_scenarios(allowed)
    return apiq.listing_py(request, tok, "Executive ROI & TCO scenarios", rows, COLS_ROI_SCENARIOS, tuple(c[0] for c in COLS_ROI_SCENARIOS))


@router.post("/api/v1/exec/roi/scenarios")
async def api_create_exec_roi_scenario(request: Request, body: RoiScenarioCreateIn):
    from . import apiq
    tok = ten.api_auth(request, "exec:write")
    allowed = _api_allowed_orgs(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")

    payload = body.model_dump()

    def _run():
        saved = save_roi_scenario(
            org_id=int(target_org),
            name=body.name,
            archetype=body.archetype,
            assets_count=body.assets_count,
            it_headcount=body.it_headcount,
            hourly_rate=body.hourly_rate,
            mmit_annual_cost=body.mmit_annual_cost,
            enabled_keys=body.enabled_keys,
            custom_spends=body.custom_spends,
            notes=body.notes,
            created_by=f"api:{tok['client_id']}",
        )
        out = {k: saved[k] for k, _ in COLS_ROI_SCENARIOS}
        out["breakdown"] = saved["breakdown"]
        return 201, out, {}

    return apiq.idempotent(request, tok, payload, _run)


# ── Pillar 154: Executive Board Pack Cryptographic Custody & Currency ─────────

def audit_exec_board_pack_custody(*, top_n: int = 25) -> dict:
    """Audit exec_board_packs for invalid/missing SHA-256 digests and stale executive reporting (>120d)."""
    from ..db import q as _q
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    stale_cutoff = (now - timedelta(days=120)).isoformat()
    try:
        packs = [dict(r) for r in _q("SELECT id, org_id, quarter, title, sha256, created_by, created_ts FROM exec_board_packs ORDER BY id DESC LIMIT 500")]
    except Exception:
        packs = []
    bad_hash = [pk for pk in packs if len((pk.get("sha256") or "").strip()) != 64]
    stale = [pk for pk in packs if (pk.get("created_ts") or "") and (pk.get("created_ts") or "") < stale_cutoff]
    findings = []
    for pk in bad_hash[:top_n]:
        findings.append({
            "severity": "high",
            "category": "exec_board_pack_invalid_sha256",
            "pack_id": pk.get("id"),
            "detail": f"Executive board pack #{pk.get('id')} ('{pk.get('title')}', {pk.get('quarter')}) has missing/invalid SHA-256 digest.",
        })
    for pk in stale[:top_n]:
        findings.append({
            "severity": "low",
            "category": "exec_board_pack_stale",
            "pack_id": pk.get("id"),
            "detail": f"Executive board pack #{pk.get('id')} ('{pk.get('title')}') is older than 120 days ({pk.get('created_ts')}).",
        })
    score = 100
    score -= min(60, len(bad_hash) * 25)
    score -= min(30, len(stale) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.exec_board_pack_custody.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_board_packs": len(packs),
            "invalid_sha256_packs": len(bad_hash),
            "stale_board_packs": len(stale),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/exec-board-pack-custody-audit")
def api_exec_board_pack_custody_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_exec_board_pack_custody(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Executive Board Pack Cryptographic Custody & Currency ({data['grade']} / {data['score']})",
            f"- Board Packs: {sm['total_board_packs']} | Invalid SHA-256: {sm['invalid_sha256_packs']} | Stale (>120d): {sm['stale_board_packs']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
