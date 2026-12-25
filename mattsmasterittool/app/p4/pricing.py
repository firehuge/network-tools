"""Labor pricing, basis of estimate (BOE), wrap-rate modeling, GSA CALC+ benchmarking, and teaming agreements.

Provides:
- Configurable wrap-rate sets (fringe, onsite/offsite overhead, G&A, fee, escalation) with exact Decimal math
- Labor category (LCAT) catalog with offline/manual or opt-in GSA CALC+ ceiling-rate benchmarking and P75 flagging
- Opportunity price models with multi-year escalation, CLIN/WBS labor grid, ODCs, hardware BOM rollup, and PTW comparison
- Strict RBAC: Pricing full access, Executive e-signed price approval (separation of duties from pricer),
  BD/Proposal totals-only view (never rates), Contracts teaming access, Customer side 403
- Formula-safe XLSX price volume workbook (tied out per period), CSV exports, and rate-free BOE reports
- Teaming agreements & NDAs register with workshare / FAR 52.219-14 50% prime compliance check,
  E-02 SAM.gov exclusion badge join, and milestone expiry reminders
"""
from __future__ import annotations
import os
import urllib.error
import urllib.parse
import urllib.request

import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import logging
import re
import socket
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Callable, Optional
from urllib.parse import urlencode, urlparse

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from ..db import q, ex, now, conn
from ..main import user, render, audit
from ..main_p2 import go
from ..nav import is_customer_only
from . import apiq, tenancy

log = logging.getLogger("mmit.pricing")
router = APIRouter()

# Register API scopes on tenancy.SCOPES at import time
tenancy.SCOPES.update({
    "pricing:read": "Read proposal price totals, BOE summaries, and teaming agreements (no rate tables)",
    "pricing:rates": "Read restricted labor rate sets, wrap rates, LCATs, and loaded rates",
    "pricing:write": "Create and update rate sets, LCATs, price models, labor/ODC lines, and teaming records",
})

SCHEMA = """
CREATE TABLE IF NOT EXISTS price_rates(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    pool TEXT NOT NULL DEFAULT 'onsite',
    fringe_pct TEXT NOT NULL DEFAULT '0',
    overhead_pct TEXT NOT NULL DEFAULT '0',
    overhead_pools_json TEXT NOT NULL DEFAULT '{}',
    ga_pct TEXT NOT NULL DEFAULT '0',
    fee_pct TEXT NOT NULL DEFAULT '0',
    escalation_pct TEXT NOT NULL DEFAULT '3.00',
    effective_from TEXT DEFAULT '',
    approved_by TEXT DEFAULT '',
    esign_id INTEGER,
    created_by TEXT DEFAULT '',
    created_ts TEXT DEFAULT '',
    updated_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_price_rates_org ON price_rates(org_id);

CREATE TABLE IF NOT EXISTS price_lcats(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    min_years INTEGER NOT NULL DEFAULT 0,
    education TEXT DEFAULT 'Bachelors',
    direct_rate_low TEXT NOT NULL DEFAULT '0',
    direct_rate_high TEXT NOT NULL DEFAULT '0',
    calc_benchmark TEXT DEFAULT '{}',
    benchmark_ts TEXT DEFAULT '',
    created_ts TEXT DEFAULT '',
    updated_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_price_lcats_org ON price_lcats(org_id);

CREATE TABLE IF NOT EXISTS price_models(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    opp_id INTEGER NOT NULL,
    name TEXT NOT NULL DEFAULT 'Base Price Model',
    contract_type TEXT NOT NULL DEFAULT 'T&M',
    periods TEXT NOT NULL DEFAULT '[]',
    rate_set_id INTEGER,
    status TEXT NOT NULL DEFAULT 'Draft',
    version INTEGER NOT NULL DEFAULT 1,
    priced_by TEXT DEFAULT '',
    approved_by TEXT DEFAULT '',
    approved_ts TEXT DEFAULT '',
    esign_id INTEGER,
    created_ts TEXT DEFAULT '',
    updated_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_price_models_org_opp ON price_models(org_id, opp_id);

CREATE TABLE IF NOT EXISTS price_labor(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    model_id INTEGER NOT NULL,
    clin TEXT NOT NULL DEFAULT '0001',
    wbs TEXT NOT NULL DEFAULT '1.0',
    lcat_id INTEGER NOT NULL,
    person_id INTEGER,
    pool TEXT NOT NULL DEFAULT 'onsite',
    period TEXT NOT NULL DEFAULT 'Base',
    hours TEXT NOT NULL DEFAULT '0',
    direct_rate TEXT NOT NULL DEFAULT '0',
    loaded_rate TEXT NOT NULL DEFAULT '0',
    extended_total TEXT NOT NULL DEFAULT '0',
    boe_text TEXT DEFAULT '',
    boe_method TEXT NOT NULL DEFAULT 'Engineering estimate',
    source_ref TEXT DEFAULT '',
    created_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_price_labor_model ON price_labor(org_id, model_id);

CREATE TABLE IF NOT EXISTS price_odcs(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    model_id INTEGER NOT NULL,
    clin TEXT NOT NULL DEFAULT '0002',
    kind TEXT NOT NULL DEFAULT 'Other',
    description TEXT DEFAULT '',
    period TEXT NOT NULL DEFAULT 'Base',
    amount TEXT NOT NULL DEFAULT '0',
    boe_text TEXT DEFAULT '',
    source_ref TEXT DEFAULT '',
    created_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_price_odcs_model ON price_odcs(org_id, model_id);
CREATE TABLE IF NOT EXISTS price_perdiem_cache(
    zip_code TEXT NOT NULL,
    fiscal_year INTEGER NOT NULL,
    city TEXT DEFAULT '',
    state TEXT DEFAULT '',
    county TEXT DEFAULT '',
    meals REAL DEFAULT 68,
    lodging_json TEXT DEFAULT '{}',
    fetched_ts TEXT DEFAULT '',
    source TEXT DEFAULT 'cache',
    PRIMARY KEY(zip_code, fiscal_year)
);
CREATE TABLE IF NOT EXISTS price_bls_cpi_cache(
    series_id TEXT PRIMARY KEY,
    latest_year INTEGER NOT NULL DEFAULT 2026,
    latest_period TEXT DEFAULT '',
    latest_value REAL DEFAULT 0,
    prior_year_value REAL DEFAULT 0,
    yoy_pct REAL DEFAULT 3.0,
    observations_json TEXT DEFAULT '[]',
    fetched_ts TEXT DEFAULT '',
    source TEXT DEFAULT 'cache'
);
CREATE TABLE IF NOT EXISTS price_fed_holidays_cache(
    year INTEGER PRIMARY KEY,
    country TEXT NOT NULL DEFAULT 'US',
    federal_count INTEGER NOT NULL DEFAULT 11,
    weekday_holidays INTEGER NOT NULL DEFAULT 11,
    holidays_json TEXT DEFAULT '[]',
    fetched_ts TEXT DEFAULT '',
    source TEXT DEFAULT 'cache'
);

CREATE TABLE IF NOT EXISTS price_treasury_rates_cache(
    record_date TEXT NOT NULL,
    security_desc TEXT NOT NULL,
    avg_interest_rate_amt REAL NOT NULL DEFAULT 3.451,
    fetched_ts TEXT DEFAULT '',
    source TEXT DEFAULT 'cache',
    PRIMARY KEY(record_date, security_desc)
);

CREATE TABLE IF NOT EXISTS teaming(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    partner_uei TEXT DEFAULT '',
    partner_name TEXT NOT NULL,
    opp_id INTEGER,
    kind TEXT NOT NULL DEFAULT 'Teaming agreement',
    role TEXT NOT NULL DEFAULT 'Sub',
    workshare_pct TEXT NOT NULL DEFAULT '0',
    sb_category TEXT DEFAULT '',
    exclusivity TEXT DEFAULT 'Non-exclusive',
    signed_date TEXT DEFAULT '',
    expires TEXT DEFAULT '',
    doc_ref TEXT DEFAULT '',
    doc_sha256 TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Active',
    exclusion_checked_ts TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT '',
    updated_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_teaming_org ON teaming(org_id, opp_id);
CREATE INDEX IF NOT EXISTS idx_teaming_expires ON teaming(expires);
"""

CONTRACT_TYPES = ("T&M", "FFP", "LH", "CPFF", "CPAF", "IDIQ")
BOE_METHODS = ("Historical actuals", "Engineering estimate", "Analogy", "Parametric")
ODC_KINDS = ("Travel", "Materials", "Subcontract", "License", "Other")
EDUCATIONS = ("Any", "High School", "Associates", "Bachelors", "Masters", "PhD")
POOLS = ("onsite", "offsite")
TEAMING_KINDS = ("NDA", "Teaming agreement", "Subcontract plan")
TEAMING_ROLES = ("Prime", "Sub")
TEAMING_STATUSES = ("Draft", "Active", "Expired", "Terminated")
EXCLUSIVITIES = ("Non-exclusive", "Exclusive", "Mutual")
SB_CATEGORIES = ("", "Small Business", "8(a)", "HUBZone", "SDVOSB", "WOSB", "Large", "Other")

DEFAULT_PERIODS = [
    {"key": "Base", "label": "Base Year", "months": 12, "option_index": 0},
    {"key": "OY1", "label": "Option Year 1", "months": 12, "option_index": 1},
    {"key": "OY2", "label": "Option Year 2", "months": 12, "option_index": 2},
]

_CENT = Decimal("0.01")
_PCT4 = Decimal("0.0001")
_HUNDRED = Decimal("100")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
DEFAULT_CALC_URL = "https://api.gsa.gov/acquisition/calc/v3/api/ceilingrates/"

# Column definitions for OpenAPI 3.1 / apispec.py
COLS_RATES = [
    ("id", "Rate set ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("name", "Rate set name"),
    ("pool", "Default overhead pool"),
    ("fringe_pct", "Fringe percentage"),
    ("overhead_pct", "Default overhead percentage"),
    ("ga_pct", "G&A percentage"),
    ("fee_pct", "Fee/profit percentage"),
    ("escalation_pct", "Annual escalation percentage"),
    ("effective_from", "Effective date"),
    ("approved_by", "Approver username"),
    ("esign_id", "E-signature ledger ID", "int"),
]

COLS_LCATS = [
    ("id", "LCAT ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("name", "Labor category title"),
    ("description", "Labor category description"),
    ("min_years", "Minimum years of experience", "int"),
    ("education", "Minimum education level"),
    ("direct_rate_low", "Direct hourly rate low"),
    ("direct_rate_high", "Direct hourly rate high"),
    ("benchmark_ts", "Last benchmark timestamp"),
]

COLS_LABOR = [
    ("id", "Labor line ID", "int"),
    ("model_id", "Price model ID", "int"),
    ("clin", "CLIN"),
    ("wbs", "WBS element"),
    ("lcat_id", "LCAT ID", "int"),
    ("pool", "Overhead pool"),
    ("period", "Performance period key"),
    ("hours", "Estimated hours"),
    ("direct_rate", "Direct hourly rate"),
    ("loaded_rate", "Fully loaded hourly rate"),
    ("extended_total", "Extended line total"),
    ("boe_method", "Basis of estimate method"),
    ("boe_text", "Basis of estimate narrative"),
    ("source_ref", "Source reference"),
]

COLS_ODCS = [
    ("id", "ODC line ID", "int"),
    ("model_id", "Price model ID", "int"),
    ("clin", "CLIN"),
    ("kind", "ODC category"),
    ("description", "Description"),
    ("period", "Performance period key"),
    ("amount", "Extended amount"),
    ("boe_text", "Basis of estimate narrative"),
    ("source_ref", "Source reference"),
]

COLS_TEAMING = [
    ("id", "Teaming record ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("partner_uei", "Partner UEI"),
    ("partner_name", "Partner legal name"),
    ("opp_id", "Opportunity ID", "int"),
    ("kind", "Agreement type"),
    ("role", "Partner role (Prime or Sub)"),
    ("workshare_pct", "Workshare percentage"),
    ("sb_category", "Small business category"),
    ("exclusivity", "Exclusivity terms"),
    ("signed_date", "Signed date"),
    ("expires", "Expiration date"),
    ("status", "Agreement status"),
    ("exclusion_flag", "Active SAM.gov exclusion flag", "bool"),
    ("exclusion_detail", "Exclusion detail"),
]


# ------------------------------------------------------------------ helpers
def _s(v: Any, n: int = 500) -> str:
    return ("" if v is None else str(v)).strip()[:n]


def _dec(v: Any, default: str = "0") -> Decimal:
    if isinstance(v, Decimal):
        return v
    raw = ("" if v is None else str(v)).strip().replace(",", "").replace("$", "")
    if not raw:
        return Decimal(default)
    try:
        return Decimal(raw)
    except (InvalidOperation, ValueError):
        return Decimal(default)


def _money(v: Decimal) -> Decimal:
    return v.quantize(_CENT, rounding=ROUND_HALF_UP)


def _fmt2(v: Decimal) -> str:
    return f"{_money(v):.2f}"


def _csv_safe(v: Any) -> str:
    s = "" if v is None else str(v)
    if s and s[0] in _FORMULA_PREFIXES:
        return "'" + s
    return s


def _groups(u: Optional[dict]) -> set[str]:
    if not u:
        return set()
    if u.get("group_list") is not None:
        return set(u.get("group_list") or [])
    from ..db import canon_groups
    return set(canon_groups(u.get("groups") or ""))


def _is_admin(u: Optional[dict]) -> bool:
    return bool(u and (u.get("is_platform_admin") or u.get("platform_admin")))


def _web_org_id(u: dict) -> int:
    try:
        oid = tenancy.active_org(u)
        if oid:
            return int(oid)
    except Exception:
        pass
    try:
        orgs = tenancy.user_orgs(u)
        if orgs:
            return int(orgs[0])
    except Exception:
        pass
    return 1


def _can_edit_rates(u: Optional[dict]) -> bool:
    if not u or is_customer_only(u):
        return False
    return _is_admin(u) or "Pricing" in _groups(u)


def _can_view_rates(u: Optional[dict]) -> bool:
    if not u or is_customer_only(u):
        return False
    return _is_admin(u) or bool(_groups(u) & {"Pricing", "Executive"})


def _can_view_totals(u: Optional[dict]) -> bool:
    if not u or is_customer_only(u):
        return False
    return _can_view_rates(u) or bool(_groups(u) & {"BD", "Proposal"})


def _can_approve_price(u: Optional[dict]) -> bool:
    if not u or is_customer_only(u):
        return False
    return _is_admin(u) or "Executive" in _groups(u)


def _can_teaming_read(u: Optional[dict]) -> bool:
    if not u or is_customer_only(u):
        return False
    return _is_admin(u) or bool(_groups(u) & {"Contracts", "Pricing", "Executive", "BD", "Proposal"})


def _can_teaming_write(u: Optional[dict]) -> bool:
    if not u or is_customer_only(u):
        return False
    return _is_admin(u) or bool(_groups(u) & {"Contracts", "Pricing", "Executive"})


def _require_rates_read(u: dict) -> None:
    if not _can_view_rates(u):
        raise HTTPException(403, "Pricing or Executive role required to view rate tables.")


def _require_rates_write(u: dict) -> None:
    if not _can_edit_rates(u):
        raise HTTPException(403, "Pricing role required to modify rates or price models.")


def _require_totals_read(u: dict) -> None:
    if not _can_view_totals(u):
        raise HTTPException(403, "Pricing, Executive, BD, or Proposal role required.")


def _require_teaming_read(u: dict) -> None:
    if not _can_teaming_read(u):
        raise HTTPException(403, "Contracts, Pricing, Executive, BD, or Proposal role required.")


def _require_teaming_write(u: dict) -> None:
    if not _can_teaming_write(u):
        raise HTTPException(403, "Contracts, Pricing, or Executive role required to edit teaming records.")


def _opp_or_404(oid: int) -> dict:
    with conn() as c:
        o = c.execute("SELECT * FROM bd_opps WHERE id=?", (oid,)).fetchone()
    if not o:
        raise HTTPException(404, "Opportunity not found")
    return dict(o)


def _act(oid: int, who: str, kind: str, note: str) -> None:
    try:
        ex(
            "INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES(?,?,?,?,?)",
            (oid, now(), who, kind, note[:500]),
        )
    except Exception:
        pass


# ------------------------------------------------------------------ exact Decimal pricing math
def get_pool_overhead(rate_set: dict, pool: str = "onsite") -> Decimal:
    """Resolve overhead % for a specific pool (onsite/offsite) from overhead_pools_json, falling back to overhead_pct."""
    pools_raw = rate_set.get("overhead_pools_json") or "{}"
    try:
        pools = json.loads(pools_raw) if isinstance(pools_raw, str) else dict(pools_raw)
    except Exception:
        pools = {}
    key = (pool or rate_set.get("pool") or "onsite").strip().lower()
    if key in pools and str(pools[key]).strip() != "":
        return _dec(pools[key])
    return _dec(rate_set.get("overhead_pct"), "0")


def escalation_factor(escalation_pct: Decimal, option_index: int) -> Decimal:
    """Compound escalation factor: (1 + esc/100) ** option_index."""
    idx = max(0, int(option_index))
    if idx == 0:
        return Decimal("1")
    return (Decimal("1") + (escalation_pct / _HUNDRED)) ** idx


def compute_loaded_rate(
    direct_rate: Decimal,
    fringe_pct: Decimal,
    overhead_pct: Decimal,
    ga_pct: Decimal,
    fee_pct: Decimal,
    escalation_pct: Decimal = Decimal("0"),
    option_index: int = 0,
) -> dict[str, Decimal]:
    """Exact Decimal wrap-rate calculation:
    loaded = direct * (1 + fringe) * (1 + overhead) * (1 + G&A) * (1 + fee) * (1 + esc)^option_index.
    Returns unrounded factors plus cent-quantized loaded_rate and cost_before_fee.
    """
    f_fringe = Decimal("1") + (fringe_pct / _HUNDRED)
    f_oh = Decimal("1") + (overhead_pct / _HUNDRED)
    f_ga = Decimal("1") + (ga_pct / _HUNDRED)
    f_fee = Decimal("1") + (fee_pct / _HUNDRED)
    f_esc = escalation_factor(escalation_pct, option_index)
    wrap_no_fee = f_fringe * f_oh * f_ga
    wrap_total = wrap_no_fee * f_fee
    cost_before_fee = _money(direct_rate * wrap_no_fee * f_esc)
    loaded = _money(direct_rate * wrap_total * f_esc)
    fee_per_hour = loaded - cost_before_fee
    return {
        "direct_rate": _money(direct_rate),
        "f_fringe": f_fringe,
        "f_oh": f_oh,
        "f_ga": f_ga,
        "f_fee": f_fee,
        "f_esc": f_esc,
        "wrap_multiplier": wrap_total.quantize(_PCT4, rounding=ROUND_HALF_UP),
        "cost_before_fee": cost_before_fee,
        "loaded_rate": loaded,
        "fee_per_hour": fee_per_hour,
    }


def parse_periods(raw: Any) -> list[dict]:
    if isinstance(raw, list) and raw:
        out = []
        for idx, item in enumerate(raw):
            if isinstance(item, dict):
                key = _s(item.get("key") or f"P{idx}", 24)
                label = _s(item.get("label") or key, 64)
                months = max(1, min(60, int(item.get("months") or 12)))
                opt_idx = int(item.get("option_index") if item.get("option_index") is not None else idx)
                out.append({"key": key, "label": label, "months": months, "option_index": max(0, opt_idx)})
        if out:
            return out
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list) and parsed:
                return parse_periods(parsed)
        except Exception:
            pass
    return [dict(p) for p in DEFAULT_PERIODS]


def period_option_index(periods: list[dict], period_key: str) -> int:
    for p in periods:
        if p["key"].lower() == (period_key or "").strip().lower():
            return int(p.get("option_index", 0))
    return 0


# ------------------------------------------------------------------ GSA CALC+ benchmark math & SSRF-safe client
def _percentile(sorted_vals: list[Decimal], pct: Decimal) -> Decimal:
    """Linear-interpolated percentile (0..100) using exact Decimal arithmetic."""
    if not sorted_vals:
        return Decimal("0")
    n = len(sorted_vals)
    if n == 1:
        return _money(sorted_vals[0])
    pos = (pct / _HUNDRED) * Decimal(n - 1)
    lo = int(pos)
    hi = min(lo + 1, n - 1)
    frac = pos - Decimal(lo)
    val = sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac
    return _money(val)


def compute_benchmark_stats(rates: list[Any], query: str = "", source: str = "manual") -> dict[str, Any]:
    """Compute min, P25, median, P75, max from a list of ceiling hourly rates."""
    cleaned: list[Decimal] = []
    for r in rates:
        d = _dec(r, "-1")
        if d > 0:
            cleaned.append(_money(d))
    cleaned.sort()
    if not cleaned:
        return {
            "count": 0,
            "min": "0.00",
            "p25": "0.00",
            "median": "0.00",
            "p75": "0.00",
            "max": "0.00",
            "query": query,
            "source": source,
        }
    return {
        "count": len(cleaned),
        "min": _fmt2(cleaned[0]),
        "p25": _fmt2(_percentile(cleaned, Decimal("25"))),
        "median": _fmt2(_percentile(cleaned, Decimal("50"))),
        "p75": _fmt2(_percentile(cleaned, Decimal("75"))),
        "max": _fmt2(cleaned[-1]),
        "query": query,
        "source": source,
    }


def is_above_p75(rate: Decimal, benchmark: Optional[dict]) -> bool:
    if not benchmark or not benchmark.get("count"):
        return False
    p75 = _dec(benchmark.get("p75"), "0")
    return p75 > 0 and _money(rate) > p75


def validate_outbound_url(url: str) -> str:
    """Validate an outbound HTTP(S) URL against SSRF (blocks loopback, link-local, metadata, private LANs)."""
    u = urlparse((url or "").strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Outbound URL must use http:// or https:// with a valid host.")
    host = u.hostname.lower()
    if host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        raise ValueError("Loopback and metadata hosts are blocked.")
    try:
        ip = ipaddress.ip_address(host)
        ips = [ip]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, u.port or (443 if u.scheme == "https" else 80), type=socket.SOCK_STREAM)
            ips = [ipaddress.ip_address(info[4][0]) for info in infos]
        except Exception:
            ips = []
    for ip in ips:
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"Blocked non-routable target IP: {ip}")
        rfc5737 = (
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
        )
        if ip.is_private and not any(ip in net for net in rfc5737):
            raise ValueError(f"Blocked private network target IP: {ip}")
    return url.strip()


def feeds_enabled() -> bool:
    """GSA CALC+ / BLS ECI outbound feeds are OFF by default unless explicitly enabled."""
    if os.environ.get("MMIT_PRICING_FEEDS_ENABLED", "").strip() in ("1", "true", "yes"):
        return True
    row = q("SELECT v FROM settings WHERE k='pricing_feeds_enabled'", one=True)
    return bool(row and str(row["v"]).strip() in ("1", "true", "yes"))


def fetch_calc_benchmark(
    query: str,
    *,
    education: str = "",
    min_years: int = 0,
    base_url: str = "",
    http_get: Optional[Callable[[str, float], Any]] = None,
    allow_live: bool = False,
) -> dict[str, Any]:
    """Query GSA CALC+ (or a mock CALC+ server) for ceiling rates matching an LCAT.
    Refuses outbound calls unless feeds_enabled() or allow_live=True or a custom http_get stub is supplied.
    """
    if http_get is None and not allow_live and not feeds_enabled():
        raise HTTPException(
            409,
            "Outbound GSA CALC+ feed is disabled by default. Import benchmark rates manually or enable pricing feeds.",
        )
    target_base = (base_url or os.environ.get("MMIT_CALC_BASE_URL") or DEFAULT_CALC_URL).strip()
    try:
        validate_outbound_url(target_base)
    except ValueError as exc:
        raise HTTPException(400, f"Invalid CALC+ URL: {exc}")

    params: dict[str, Any] = {"keyword": query.strip(), "page": 1, "page_size": 100}
    filters: list[str] = []
    if education and education.lower() != "any":
        filters.append(f"education_level:{education}")
    if min_years and int(min_years) > 0:
        filters.append(f"experience_range:{int(min_years)},45")
    if filters:
        params["filter"] = ",".join(filters)
    sep = "&" if "?" in target_base else "?"
    full_url = f"{target_base}{sep}{urlencode(params)}"

    if http_get is not None:
        payload = http_get(full_url, 10.0)
    else:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            resp = client.get(full_url, headers={"Accept": "application/json", "User-Agent": "MMIT-Pricing/0.53"})
            if resp.status_code >= 400:
                raise HTTPException(502, f"CALC+ upstream returned HTTP {resp.status_code}")
            payload = resp.json()

    raw_rates: list[Any] = []
    if isinstance(payload, dict):
        hits_obj = payload.get("hits")
        es_hits = hits_obj.get("hits") if isinstance(hits_obj, dict) else None
        items = es_hits or payload.get("results") or payload.get("rates") or payload.get("items") or []
        for item in items:
            if isinstance(item, dict):
                src = item.get("_source") if isinstance(item.get("_source"), dict) else item
                val = src.get("current_price") or src.get("rate") or src.get("hourly_rate") or src.get("price")
                if val is not None:
                    raw_rates.append(val)
            else:
                raw_rates.append(item)
    elif isinstance(payload, list):
        raw_rates = payload

    return compute_benchmark_stats(raw_rates, query=query.strip(), source="calc+")


# ------------------------------------------------------------------ model & rollup helpers
def _ensure_model(org_id: int, oid: int, actor: str = "") -> dict:
    row = q(
        "SELECT * FROM price_models WHERE org_id=? AND opp_id=? ORDER BY version DESC, id DESC LIMIT 1",
        (org_id, oid),
        one=True,
    )
    if row:
        return dict(row)
    rs = q("SELECT id FROM price_rates WHERE org_id=? ORDER BY id DESC LIMIT 1", (org_id,), one=True)
    rs_id = rs["id"] if rs else None
    ts = now()
    mid = ex(
        """INSERT INTO price_models(org_id, opp_id, name, contract_type, periods, rate_set_id, status, version, priced_by, created_ts, updated_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (org_id, oid, "Base Price Model", "T&M", json.dumps(DEFAULT_PERIODS), rs_id, "Draft", 1, actor, ts, ts),
    )
    return dict(q("SELECT * FROM price_models WHERE id=?", (mid,), one=True))


def _recalculate_model_labor(org_id: int, model: dict) -> None:
    """Recompute loaded_rate and extended_total for all labor lines in a model after rate_set or period changes."""
    rs = None
    if model.get("rate_set_id"):
        rs = q("SELECT * FROM price_rates WHERE id=? AND org_id=?", (model["rate_set_id"], org_id), one=True)
    periods = parse_periods(model.get("periods"))
    lines = q("SELECT * FROM price_labor WHERE org_id=? AND model_id=?", (org_id, model["id"]))
    for ln in lines:
        direct = _dec(ln["direct_rate"])
        hrs = _dec(ln["hours"])
        opt_idx = period_option_index(periods, ln["period"])
        if rs:
            calc = compute_loaded_rate(
                direct,
                _dec(rs["fringe_pct"]),
                get_pool_overhead(dict(rs), ln["pool"]),
                _dec(rs["ga_pct"]),
                _dec(rs["fee_pct"]),
                _dec(rs["escalation_pct"]),
                opt_idx,
            )
            loaded = calc["loaded_rate"]
        else:
            loaded = _money(direct)
        ext = _money(hrs * loaded)
        ex(
            "UPDATE price_labor SET loaded_rate=?, extended_total=? WHERE id=? AND org_id=?",
            (_fmt2(loaded), _fmt2(ext), ln["id"], org_id),
        )


def _bom_materials_for_opp(oid: int) -> list[dict]:
    """Roll in hardware BOM lines from bd_pricing as Materials ODCs."""
    rows = q("SELECT * FROM bd_pricing WHERE opp_id=? ORDER BY id ASC", (oid,))
    out = []
    for r in rows:
        qty = _dec(r.get("qty"), "1")
        unit = _dec(r.get("unit_cost"), "0")
        markup = _dec(r.get("markup_pct"), "0")
        amt = _money(qty * unit * (Decimal("1") + markup / _HUNDRED))
        unit_s = _fmt2(unit)
        out.append({
            "id": None,
            "clin": "0002",
            "kind": "Materials",
            "description": f"[BOM] {r.get('description') or r.get('part_no') or 'Hardware item'}",
            "period": "Base",
            "amount": _fmt2(amt),
            "boe_text": f"Rolled in from BOM ({qty} x ${unit_s} @ {markup}% markup)",
            "source_ref": f"bd_pricing:{r['id']}",
            "from_bom": True,
        })
    return out


def build_price_summary(org_id: int, oid: int, model: dict, *, include_rates: bool) -> dict[str, Any]:
    """Compute full pricing rollup: totals by period, by CLIN, grand total, margin, PTW comparison.
    When include_rates=False (BD/Proposal), strips all direct_rate, loaded_rate, and wrap-rate details!
    """
    periods = parse_periods(model.get("periods"))
    rs = None
    if model.get("rate_set_id"):
        r = q("SELECT * FROM price_rates WHERE id=? AND org_id=?", (model["rate_set_id"], org_id), one=True)
        rs = dict(r) if r else None

    lcat_map = {
        r["id"]: dict(r)
        for r in q("SELECT * FROM price_lcats WHERE org_id=?", (org_id,))
    }
    raw_labor = q("SELECT * FROM price_labor WHERE org_id=? AND model_id=? ORDER BY period, clin, wbs, id", (org_id, model["id"]))
    raw_odcs = q("SELECT * FROM price_odcs WHERE org_id=? AND model_id=? ORDER BY period, clin, id", (org_id, model["id"]))
    bom_odcs = _bom_materials_for_opp(oid)

    by_period: dict[str, dict[str, Decimal]] = {
        p["key"]: {"labor": Decimal("0"), "odc": Decimal("0"), "total": Decimal("0"), "hours": Decimal("0"), "cost": Decimal("0"), "fee": Decimal("0")}
        for p in periods
    }
    by_clin: dict[str, dict[str, Decimal]] = {}

    labor_rows: list[dict[str, Any]] = []
    p75_warnings = 0

    for ln in raw_labor:
        p_key = ln["period"] or "Base"
        if p_key not in by_period:
            by_period[p_key] = {"labor": Decimal("0"), "odc": Decimal("0"), "total": Decimal("0"), "hours": Decimal("0"), "cost": Decimal("0"), "fee": Decimal("0")}
        hrs = _dec(ln["hours"])
        direct = _dec(ln["direct_rate"])
        opt_idx = period_option_index(periods, p_key)
        if rs:
            calc = compute_loaded_rate(
                direct,
                _dec(rs["fringe_pct"]),
                get_pool_overhead(rs, ln["pool"]),
                _dec(rs["ga_pct"]),
                _dec(rs["fee_pct"]),
                _dec(rs["escalation_pct"]),
                opt_idx,
            )
            loaded = calc["loaded_rate"]
            cost_hr = calc["cost_before_fee"]
        else:
            loaded = _money(_dec(ln["loaded_rate"] or ln["direct_rate"]))
            cost_hr = loaded
        ext = _money(hrs * loaded)
        cost_ext = _money(hrs * cost_hr)
        fee_ext = ext - cost_ext

        by_period[p_key]["labor"] += ext
        by_period[p_key]["total"] += ext
        by_period[p_key]["hours"] += hrs
        by_period[p_key]["cost"] += cost_ext
        by_period[p_key]["fee"] += fee_ext

        clin = ln["clin"] or "0001"
        by_clin.setdefault(clin, {"labor": Decimal("0"), "odc": Decimal("0"), "total": Decimal("0"), "hours": Decimal("0")})
        by_clin[clin]["labor"] += ext
        by_clin[clin]["total"] += ext
        by_clin[clin]["hours"] += hrs

        lcat = lcat_map.get(ln["lcat_id"], {})
        bench = {}
        try:
            bench = json.loads(lcat.get("calc_benchmark") or "{}")
        except Exception:
            bench = {}
        above_p75 = is_above_p75(loaded, bench)
        if above_p75:
            p75_warnings += 1

        row_out: dict[str, Any] = {
            "id": ln["id"],
            "clin": clin,
            "wbs": ln["wbs"],
            "lcat_id": ln["lcat_id"],
            "lcat_name": lcat.get("name") or f"LCAT #{ln['lcat_id']}",
            "pool": ln["pool"],
            "period": p_key,
            "hours": _fmt2(hrs),
            "extended_total": _fmt2(ext),
            "boe_method": ln["boe_method"],
            "boe_text": ln["boe_text"] or "",
            "source_ref": ln["source_ref"] or "",
        }
        if include_rates:
            row_out["direct_rate"] = _fmt2(direct)
            row_out["loaded_rate"] = _fmt2(loaded)
            row_out["above_p75"] = above_p75
            row_out["calc_p75"] = bench.get("p75") or ""
        labor_rows.append(row_out)

    odc_rows: list[dict[str, Any]] = []
    for o_ln in [dict(r) for r in raw_odcs] + bom_odcs:
        p_key = o_ln["period"] or "Base"
        if p_key not in by_period:
            by_period[p_key] = {"labor": Decimal("0"), "odc": Decimal("0"), "total": Decimal("0"), "hours": Decimal("0"), "cost": Decimal("0"), "fee": Decimal("0")}
        amt = _money(_dec(o_ln["amount"]))
        by_period[p_key]["odc"] += amt
        by_period[p_key]["total"] += amt
        by_period[p_key]["cost"] += amt

        clin = o_ln.get("clin") or "0002"
        by_clin.setdefault(clin, {"labor": Decimal("0"), "odc": Decimal("0"), "total": Decimal("0"), "hours": Decimal("0")})
        by_clin[clin]["odc"] += amt
        by_clin[clin]["total"] += amt

        odc_rows.append({
            "id": o_ln.get("id"),
            "clin": clin,
            "kind": o_ln["kind"],
            "description": o_ln.get("description") or "",
            "period": p_key,
            "amount": _fmt2(amt),
            "boe_text": o_ln.get("boe_text") or "",
            "source_ref": o_ln.get("source_ref") or "",
            "from_bom": bool(o_ln.get("from_bom")),
        })

    total_labor = sum((v["labor"] for v in by_period.values()), Decimal("0"))
    total_odc = sum((v["odc"] for v in by_period.values()), Decimal("0"))
    grand_total = total_labor + total_odc
    total_hours = sum((v["hours"] for v in by_period.values()), Decimal("0"))
    total_fee = sum((v["fee"] for v in by_period.values()), Decimal("0"))
    margin_pct = _money((total_fee / grand_total) * _HUNDRED) if grand_total > 0 else Decimal("0.00")

    plan = q("SELECT ptw_low, ptw_high FROM bd_capture_plan WHERE opp_id=?", (oid,), one=True)
    ptw_low = _money(_dec(plan["ptw_low"])) if plan and plan["ptw_low"] is not None else None
    ptw_high = _money(_dec(plan["ptw_high"])) if plan and plan["ptw_high"] is not None else None
    ptw_status = "Not set"
    if ptw_low is not None or ptw_high is not None:
        if ptw_high is not None and grand_total > ptw_high:
            ptw_status = "Above PTW"
        elif ptw_low is not None and grand_total < ptw_low:
            ptw_status = "Below PTW"
        else:
            ptw_status = "Within PTW"

    period_totals = [
        {
            "key": k,
            "hours": _fmt2(v["hours"]),
            "labor": _fmt2(v["labor"]),
            "odc": _fmt2(v["odc"]),
            "total": _fmt2(v["total"]),
        }
        for k, v in by_period.items()
    ]
    clin_totals = [
        {
            "clin": k,
            "hours": _fmt2(v["hours"]),
            "labor": _fmt2(v["labor"]),
            "odc": _fmt2(v["odc"]),
            "total": _fmt2(v["total"]),
        }
        for k, v in sorted(by_clin.items())
    ]

    result: dict[str, Any] = {
        "model": {
            "id": model["id"],
            "opp_id": model["opp_id"],
            "name": model["name"],
            "contract_type": model["contract_type"],
            "status": model["status"],
            "version": model["version"],
            "priced_by": model.get("priced_by") or "",
            "approved_by": model.get("approved_by") or "",
            "approved_ts": model.get("approved_ts") or "",
            "esign_id": model.get("esign_id"),
            "rate_set_id": model.get("rate_set_id") if include_rates else None,
        },
        "periods": periods,
        "period_totals": period_totals,
        "clin_totals": clin_totals,
        "labor": labor_rows,
        "odcs": odc_rows,
        "totals": {
            "hours": _fmt2(total_hours),
            "labor": _fmt2(total_labor),
            "odc": _fmt2(total_odc),
            "grand_total": _fmt2(grand_total),
            "fee": _fmt2(total_fee) if include_rates else None,
            "margin_pct": _fmt2(margin_pct) if include_rates else None,
        },
        "ptw": {
            "low": _fmt2(ptw_low) if ptw_low is not None else "",
            "high": _fmt2(ptw_high) if ptw_high is not None else "",
            "status": ptw_status,
        },
        "include_rates": include_rates,
        "p75_warnings": p75_warnings if include_rates else 0,
    }
    if include_rates and rs:
        result["rate_set"] = {
            "id": rs["id"],
            "name": rs["name"],
            "pool": rs["pool"],
            "fringe_pct": rs["fringe_pct"],
            "overhead_pct": rs["overhead_pct"],
            "overhead_pools_json": rs["overhead_pools_json"],
            "ga_pct": rs["ga_pct"],
            "fee_pct": rs["fee_pct"],
            "escalation_pct": rs["escalation_pct"],
            "approved_by": rs.get("approved_by") or "",
            "esign_id": rs.get("esign_id"),
        }
    return result


# ------------------------------------------------------------------ Teaming + Workshare + Exclusions
def list_teaming_enriched(org_id: int, opp_id: Optional[int] = None) -> tuple[list[dict], dict[str, Any]]:
    """Return teaming rows joined with E-02 intel_entities exclusion flags + workshare / LOS 50% summary."""
    sql = """
        SELECT t.*,
               o.number AS opp_number,
               o.name AS opp_name,
               COALESCE(e.exclusion_flag, 0) AS exclusion_flag,
               COALESCE(e.exclusion_detail, '') AS exclusion_detail,
               COALESCE(e.exclusion_checked_ts, t.exclusion_checked_ts, '') AS live_excl_ts
        FROM teaming t
        LEFT JOIN bd_opps o ON o.id = t.opp_id
        LEFT JOIN intel_entities e ON e.org_id = t.org_id AND UPPER(e.uei) = UPPER(t.partner_uei) AND t.partner_uei <> ''
        WHERE t.org_id = ?
    """
    args: list[Any] = [org_id]
    if opp_id is not None:
        sql += " AND t.opp_id = ?"
        args.append(opp_id)
    sql += " ORDER BY t.expires ASC, t.id DESC"
    rows = [dict(r) for r in q(sql, tuple(args))]

    sub_pct = Decimal("0")
    prime_explicit = Decimal("0")
    sb_breakdown: dict[str, Decimal] = {}
    excluded_count = 0
    for r in rows:
        r["exclusion_flag"] = bool(r.get("exclusion_flag"))
        if r["exclusion_flag"]:
            excluded_count += 1
        if r.get("status") in ("Active", "Draft"):
            ws = _dec(r.get("workshare_pct"), "0")
            if r.get("role") == "Sub":
                sub_pct += ws
            elif r.get("role") == "Prime":
                prime_explicit += ws
            cat = (r.get("sb_category") or "").strip()
            if cat and ws > 0:
                sb_breakdown[cat] = sb_breakdown.get(cat, Decimal("0")) + ws

    implied_prime = prime_explicit if prime_explicit > 0 else max(Decimal("0"), _HUNDRED - sub_pct)
    los_compliant = (implied_prime >= Decimal("50")) and (sub_pct <= Decimal("50"))
    summary = {
        "sub_workshare_pct": _fmt2(sub_pct),
        "prime_workshare_pct": _fmt2(implied_prime),
        "los_50_compliant": los_compliant,
        "excluded_count": excluded_count,
        "sb_breakdown": {k: _fmt2(v) for k, v in sorted(sb_breakdown.items())},
    }
    return rows, summary


# ------------------------------------------------------------------ XLSX / CSV Exports
def build_price_xlsx(opp: dict, summary: dict, teaming_rows: list[dict]) -> bytes:
    """Build an openpyxl XLSX Price Volume Workbook with exact tie-out per period."""
    import openpyxl
    from openpyxl.styles import Font

    wb = openpyxl.Workbook()
    bold = Font(bold=True)

    # Sheet 1: Summary
    ws_sum = wb.active
    ws_sum.title = "Summary"
    ws_sum.append(["Price Volume Summary", _csv_safe(f"{opp.get('number') or ''} - {opp.get('name') or ''}")])
    ws_sum.append(["Contract Type", _csv_safe(summary["model"]["contract_type"])])
    ws_sum.append(["Status", _csv_safe(summary["model"]["status"])])
    if summary.get("rate_set"):
        rs = summary["rate_set"]
        ws_sum.append([
            "Rate Set",
            _csv_safe(f"{rs['name']} (Fringe {rs['fringe_pct']}% | OH {rs['overhead_pct']}% | G&A {rs['ga_pct']}% | Fee {rs['fee_pct']}% | Esc {rs['escalation_pct']}%)"),
        ])
    ws_sum.append([])
    ws_sum.append(["Period", "Hours", "Labor Total", "ODC & Materials", "Period Total"])
    for cell in ws_sum[ws_sum.max_row]:
        cell.font = bold
    for pt in summary["period_totals"]:
        ws_sum.append([
            _csv_safe(pt["key"]),
            float(_dec(pt["hours"])),
            float(_dec(pt["labor"])),
            float(_dec(pt["odc"])),
            float(_dec(pt["total"])),
        ])
    ws_sum.append([
        "GRAND TOTAL",
        float(_dec(summary["totals"]["hours"])),
        float(_dec(summary["totals"]["labor"])),
        float(_dec(summary["totals"]["odc"])),
        float(_dec(summary["totals"]["grand_total"])),
    ])
    for cell in ws_sum[ws_sum.max_row]:
        cell.font = bold
    ws_sum.append([])
    ws_sum.append(["CLIN", "Hours", "Labor Total", "ODC Total", "CLIN Total"])
    for cell in ws_sum[ws_sum.max_row]:
        cell.font = bold
    for ct in summary["clin_totals"]:
        ws_sum.append([
            _csv_safe(ct["clin"]),
            float(_dec(ct["hours"])),
            float(_dec(ct["labor"])),
            float(_dec(ct["odc"])),
            float(_dec(ct["total"])),
        ])

    # Sheet 2: Labor Grid
    ws_lab = wb.create_sheet("Labor Grid")
    ws_lab.append(["CLIN", "WBS", "LCAT", "Period", "Pool", "Hours", "Direct Rate", "Loaded Rate", "Extended Total"])
    for cell in ws_lab[1]:
        cell.font = bold
    for ln in summary["labor"]:
        ws_lab.append([
            _csv_safe(ln["clin"]),
            _csv_safe(ln["wbs"]),
            _csv_safe(ln["lcat_name"]),
            _csv_safe(ln["period"]),
            _csv_safe(ln["pool"]),
            float(_dec(ln["hours"])),
            float(_dec(ln.get("direct_rate", "0"))),
            float(_dec(ln.get("loaded_rate", "0"))),
            float(_dec(ln["extended_total"])),
        ])

    # Sheet 3: ODCs & Materials
    ws_odc = wb.create_sheet("ODCs & Materials")
    ws_odc.append(["CLIN", "Kind", "Description", "Period", "Amount", "Source", "BOE"])
    for cell in ws_odc[1]:
        cell.font = bold
    for o_ln in summary["odcs"]:
        ws_odc.append([
            _csv_safe(o_ln["clin"]),
            _csv_safe(o_ln["kind"]),
            _csv_safe(o_ln["description"]),
            _csv_safe(o_ln["period"]),
            float(_dec(o_ln["amount"])),
            _csv_safe(o_ln["source_ref"]),
            _csv_safe(o_ln["boe_text"]),
        ])

    # Sheet 4: BOE Report (NO rate columns)
    ws_boe = wb.create_sheet("BOE Report")
    ws_boe.append(["CLIN", "WBS", "LCAT", "Period", "Hours", "BOE Method", "Source Ref", "Basis of Estimate Narrative"])
    for cell in ws_boe[1]:
        cell.font = bold
    for ln in summary["labor"]:
        ws_boe.append([
            _csv_safe(ln["clin"]),
            _csv_safe(ln["wbs"]),
            _csv_safe(ln["lcat_name"]),
            _csv_safe(ln["period"]),
            float(_dec(ln["hours"])),
            _csv_safe(ln["boe_method"]),
            _csv_safe(ln["source_ref"]),
            _csv_safe(ln["boe_text"]),
        ])

    # Sheet 5: Teaming
    ws_team = wb.create_sheet("Teaming")
    ws_team.append(["Partner", "UEI", "Kind", "Role", "Workshare %", "SB Category", "Status", "Exclusion"])
    for cell in ws_team[1]:
        cell.font = bold
    for t in teaming_rows:
        ws_team.append([
            _csv_safe(t["partner_name"]),
            _csv_safe(t["partner_uei"]),
            _csv_safe(t["kind"]),
            _csv_safe(t["role"]),
            float(_dec(t["workshare_pct"])),
            _csv_safe(t["sb_category"]),
            _csv_safe(t["status"]),
            "EXCLUDED" if t.get("exclusion_flag") else "Clear",
        ])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ------------------------------------------------------------------ WEB ROUTES: Rates & LCATs
@router.get("/pricing/rates", response_class=HTMLResponse)
def rates_page(request: Request, u=Depends(user), msg: str = ""):
    _require_rates_read(u)
    org_id = _web_org_id(u)
    rates = [dict(r) for r in q("SELECT * FROM price_rates WHERE org_id=? ORDER BY id DESC", (org_id,))]
    for r in rates:
        sample = compute_loaded_rate(
            Decimal("50.00"),
            _dec(r["fringe_pct"]),
            _dec(r["overhead_pct"]),
            _dec(r["ga_pct"]),
            _dec(r["fee_pct"]),
            _dec(r["escalation_pct"]),
            0,
        )
        r["wrap_multiplier"] = str(sample["wrap_multiplier"])
    return render(
        request,
        "pricing_rates.html",
        u,
        rates=rates,
        can_write=_can_edit_rates(u),
        can_approve=_can_approve_price(u),
        pools=POOLS,
        msg=msg,
    )


@router.post("/pricing/rates")
def rates_create(
    u=Depends(user),
    name: str = Form(...),
    pool: str = Form("onsite"),
    fringe_pct: str = Form("30.00"),
    overhead_pct: str = Form("20.00"),
    offsite_overhead_pct: str = Form(""),
    ga_pct: str = Form("10.00"),
    fee_pct: str = Form("8.00"),
    escalation_pct: str = Form("3.00"),
    effective_from: str = Form(""),
):
    _require_rates_write(u)
    org_id = _web_org_id(u)
    pools_map = {"onsite": _fmt2(_dec(overhead_pct))}
    if offsite_overhead_pct.strip():
        pools_map["offsite"] = _fmt2(_dec(offsite_overhead_pct))
    ts = now()
    rid = ex(
        """INSERT INTO price_rates(org_id, name, pool, fringe_pct, overhead_pct, overhead_pools_json,
           ga_pct, fee_pct, escalation_pct, effective_from, created_by, created_ts, updated_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            _s(name, 120),
            pool if pool in POOLS else "onsite",
            _fmt2(_dec(fringe_pct)),
            _fmt2(_dec(overhead_pct)),
            json.dumps(pools_map),
            _fmt2(_dec(ga_pct)),
            _fmt2(_dec(fee_pct)),
            _fmt2(_dec(escalation_pct)),
            _s(effective_from, 32),
            u["username"],
            ts,
            ts,
        ),
    )
    audit(u, f"price_rate #{rid} created ({_s(name, 80)})")
    return go("/pricing/rates", "Rate set saved.")


@router.post("/pricing/rates/{rid:int}/approve")
def rates_approve(rid: int, u=Depends(user), password: str = Form("")):
    if not _can_approve_price(u):
        raise HTTPException(403, "Executive role required to approve rate sets.")
    org_id = _web_org_id(u)
    rs = q("SELECT * FROM price_rates WHERE id=? AND org_id=?", (rid, org_id), one=True)
    if not rs:
        raise HTTPException(404, "Rate set not found")
    if rs["created_by"] and rs["created_by"] == u["username"]:
        raise HTTPException(403, "Separation of duties: the rate creator cannot approve their own rate set.")
    if not password:
        raise HTTPException(400, "Password re-authentication required for e-signature.")
    from . import approvals
    sig, err = approvals.sign(u, password, "price_rate", rid, "Approved", f"Approved rate set {rs['name']}", force=True)
    if err:
        raise HTTPException(400, err)
    ex(
        "UPDATE price_rates SET approved_by=?, esign_id=?, updated_ts=? WHERE id=? AND org_id=?",
        (u["username"], sig["id"], now(), rid, org_id),
    )
    audit(u, f"price_rate #{rid} approved (esign #{sig['id']})")
    return go("/pricing/rates", "Rate set approved and e-signed.")


@router.get("/pricing/lcats", response_class=HTMLResponse)
def lcats_page(request: Request, u=Depends(user), msg: str = ""):
    _require_rates_read(u)
    org_id = _web_org_id(u)
    rates = q("SELECT * FROM price_rates WHERE org_id=? ORDER BY id DESC LIMIT 1", (org_id,), one=True)
    lcats = [dict(r) for r in q("SELECT * FROM price_lcats WHERE org_id=? ORDER BY lower(name) ASC", (org_id,))]
    for lc in lcats:
        try:
            bench = json.loads(lc.get("calc_benchmark") or "{}")
        except Exception:
            bench = {}
        lc["bench"] = bench
        if rates:
            hi = compute_loaded_rate(
                _dec(lc["direct_rate_high"]),
                _dec(rates["fringe_pct"]),
                _dec(rates["overhead_pct"]),
                _dec(rates["ga_pct"]),
                _dec(rates["fee_pct"]),
            )["loaded_rate"]
            lc["loaded_high"] = _fmt2(hi)
            lc["above_p75"] = is_above_p75(hi, bench)
        else:
            lc["loaded_high"] = _fmt2(_dec(lc["direct_rate_high"]))
            lc["above_p75"] = is_above_p75(_dec(lc["direct_rate_high"]), bench)
    return render(
        request,
        "pricing_lcats.html",
        u,
        lcats=lcats,
        educations=EDUCATIONS,
        can_write=_can_edit_rates(u),
        feeds_on=feeds_enabled(),
        msg=msg,
    )


@router.post("/pricing/lcats")
def lcats_create(
    u=Depends(user),
    name: str = Form(...),
    description: str = Form(""),
    min_years: int = Form(0),
    education: str = Form("Bachelors"),
    direct_rate_low: str = Form("0"),
    direct_rate_high: str = Form("0"),
):
    _require_rates_write(u)
    org_id = _web_org_id(u)
    ts = now()
    lid = ex(
        """INSERT INTO price_lcats(org_id, name, description, min_years, education, direct_rate_low, direct_rate_high, created_ts, updated_ts)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            _s(name, 140),
            _s(description, 1000),
            max(0, int(min_years)),
            education if education in EDUCATIONS else "Bachelors",
            _fmt2(_dec(direct_rate_low)),
            _fmt2(_dec(direct_rate_high)),
            ts,
            ts,
        ),
    )
    audit(u, f"price_lcat #{lid} created ({_s(name, 80)})")
    return go("/pricing/lcats", "Labor category added.")


@router.post("/pricing/lcats/{lid:int}/benchmark")
def lcats_benchmark(
    lid: int,
    u=Depends(user),
    mode: str = Form("manual"),
    rates_csv: str = Form(""),
    query: str = Form(""),
):
    _require_rates_write(u)
    org_id = _web_org_id(u)
    lc = q("SELECT * FROM price_lcats WHERE id=? AND org_id=?", (lid, org_id), one=True)
    if not lc:
        raise HTTPException(404, "LCAT not found")
    q_text = _s(query, 140) or lc["name"]
    if mode == "calc":
        stats = fetch_calc_benchmark(q_text, education=lc["education"], min_years=lc["min_years"])
    else:
        tokens = [t.strip() for t in re.split(r"[\s,;]+", rates_csv or "") if t.strip()]
        if not tokens:
            raise HTTPException(400, "Provide one or more ceiling rates to compute a benchmark.")
        stats = compute_benchmark_stats(tokens, query=q_text, source="manual")
    ts = now()
    ex(
        "UPDATE price_lcats SET calc_benchmark=?, benchmark_ts=?, updated_ts=? WHERE id=? AND org_id=?",
        (json.dumps(stats), ts, ts, lid, org_id),
    )
    audit(u, f"price_lcat #{lid} benchmark updated ({stats['source']}, n={stats['count']})")
    med_s = stats["median"]
    p75_s = stats["p75"]
    return go("/pricing/lcats", f"Benchmark updated (median ${med_s}, P75 ${p75_s}).")


# ------------------------------------------------------------------ WEB ROUTES: Proposal Pricing & BOE
@router.get("/proposals/{oid:int}/price", response_class=HTMLResponse)
def proposal_price_page(request: Request, oid: int, u=Depends(user), msg: str = ""):
    _require_totals_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    include_rates = _can_view_rates(u)
    model = _ensure_model(org_id, oid, actor=u["username"] if _can_edit_rates(u) else "")
    summary = build_price_summary(org_id, oid, model, include_rates=include_rates)
    rate_sets = [dict(r) for r in q("SELECT id, name, fringe_pct, overhead_pct, ga_pct, fee_pct, escalation_pct FROM price_rates WHERE org_id=? ORDER BY id DESC", (org_id,))] if include_rates else []
    lcats = [dict(r) for r in q("SELECT id, name, direct_rate_low, direct_rate_high FROM price_lcats WHERE org_id=? ORDER BY lower(name) ASC", (org_id,))] if include_rates else []
    teaming_rows, teaming_summary = list_teaming_enriched(org_id, opp_id=oid)
    return render(
        request,
        "proposal_price.html",
        u,
        o=o,
        active_sub="price",
        summary=summary,
        rate_sets=rate_sets,
        lcats=lcats,
        contract_types=CONTRACT_TYPES,
        boe_methods=BOE_METHODS,
        odc_kinds=ODC_KINDS,
        pools=POOLS,
        include_rates=include_rates,
        can_write=_can_edit_rates(u),
        can_approve=_can_approve_price(u),
        teaming_rows=teaming_rows,
        teaming_summary=teaming_summary,
        msg=msg,
    )


@router.post("/proposals/{oid:int}/price/model")
def proposal_price_model_save(
    oid: int,
    u=Depends(user),
    name: str = Form("Base Price Model"),
    contract_type: str = Form("T&M"),
    rate_set_id: str = Form(""),
    option_years: int = Form(2),
):
    _require_rates_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    model = _ensure_model(org_id, oid, actor=u["username"])
    rs_id = int(rate_set_id) if rate_set_id.strip().isdigit() else None
    if rs_id is not None:
        rs = q("SELECT id FROM price_rates WHERE id=? AND org_id=?", (rs_id, org_id), one=True)
        if not rs:
            raise HTTPException(404, "Rate set not found")
    oy = max(0, min(9, int(option_years)))
    periods = [{"key": "Base", "label": "Base Year", "months": 12, "option_index": 0}]
    for i in range(1, oy + 1):
        periods.append({"key": f"OY{i}", "label": f"Option Year {i}", "months": 12, "option_index": i})
    ex(
        """UPDATE price_models SET name=?, contract_type=?, rate_set_id=?, periods=?, priced_by=?, updated_ts=?
           WHERE id=? AND org_id=?""",
        (
            _s(name, 120) or "Base Price Model",
            contract_type if contract_type in CONTRACT_TYPES else "T&M",
            rs_id,
            json.dumps(periods),
            u["username"],
            now(),
            model["id"],
            org_id,
        ),
    )
    updated = dict(q("SELECT * FROM price_models WHERE id=?", (model["id"],), one=True))
    _recalculate_model_labor(org_id, updated)
    _act(oid, u["username"], "pricing", f"Updated price model ({updated['contract_type']}, {oy} option years)")
    audit(u, f"proposal #{oid} price model #{model['id']} updated")
    return go(f"/proposals/{oid}/price", "Price model updated.")


@router.post("/proposals/{oid:int}/price/labor")
def proposal_price_labor_add(
    oid: int,
    u=Depends(user),
    clin: str = Form("0001"),
    wbs: str = Form("1.0"),
    lcat_id: int = Form(...),
    pool: str = Form("onsite"),
    period: str = Form("Base"),
    hours: str = Form("0"),
    direct_rate: str = Form("0"),
    boe_method: str = Form("Engineering estimate"),
    boe_text: str = Form(""),
    source_ref: str = Form(""),
):
    _require_rates_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    model = _ensure_model(org_id, oid, actor=u["username"])
    lc = q("SELECT * FROM price_lcats WHERE id=? AND org_id=?", (lcat_id, org_id), one=True)
    if not lc:
        raise HTTPException(404, "LCAT not found")
    periods = parse_periods(model.get("periods"))
    opt_idx = period_option_index(periods, period)
    hrs = _dec(hours)
    direct = _dec(direct_rate) if direct_rate.strip() else _dec(lc["direct_rate_low"])
    rs = q("SELECT * FROM price_rates WHERE id=? AND org_id=?", (model["rate_set_id"], org_id), one=True) if model.get("rate_set_id") else None
    if rs:
        loaded = compute_loaded_rate(
            direct,
            _dec(rs["fringe_pct"]),
            get_pool_overhead(dict(rs), pool),
            _dec(rs["ga_pct"]),
            _dec(rs["fee_pct"]),
            _dec(rs["escalation_pct"]),
            opt_idx,
        )["loaded_rate"]
    else:
        loaded = _money(direct)
    ext = _money(hrs * loaded)
    ex(
        """INSERT INTO price_labor(org_id, model_id, clin, wbs, lcat_id, pool, period, hours, direct_rate,
           loaded_rate, extended_total, boe_text, boe_method, source_ref, created_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            model["id"],
            _s(clin, 32) or "0001",
            _s(wbs, 32) or "1.0",
            lcat_id,
            pool if pool in POOLS else "onsite",
            _s(period, 24) or "Base",
            _fmt2(hrs),
            _fmt2(direct),
            _fmt2(loaded),
            _fmt2(ext),
            _s(boe_text, 2000),
            boe_method if boe_method in BOE_METHODS else "Engineering estimate",
            _s(source_ref, 200),
            now(),
        ),
    )
    ex("UPDATE price_models SET priced_by=?, updated_ts=? WHERE id=? AND org_id=?", (u["username"], now(), model["id"], org_id))
    audit(u, f"proposal #{oid} labor line added ({lc['name']}, {period}, {_fmt2(hrs)} hrs)")
    return go(f"/proposals/{oid}/price", "Labor line added.")


@router.post("/proposals/{oid:int}/price/labor/{lid:int}/delete")
def proposal_price_labor_delete(oid: int, lid: int, u=Depends(user)):
    _require_rates_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    ex("DELETE FROM price_labor WHERE id=? AND org_id=?", (lid, org_id))
    audit(u, f"proposal #{oid} labor line #{lid} removed")
    return go(f"/proposals/{oid}/price", "Labor line removed.")


@router.post("/proposals/{oid:int}/price/odc")
def proposal_price_odc_add(
    oid: int,
    u=Depends(user),
    clin: str = Form("0002"),
    kind: str = Form("Other"),
    description: str = Form(""),
    period: str = Form("Base"),
    amount: str = Form("0"),
    boe_text: str = Form(""),
    source_ref: str = Form(""),
):
    _require_rates_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    model = _ensure_model(org_id, oid, actor=u["username"])
    amt = _money(_dec(amount))
    amt_s = _fmt2(amt)
    ex(
        """INSERT INTO price_odcs(org_id, model_id, clin, kind, description, period, amount, boe_text, source_ref, created_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            model["id"],
            _s(clin, 32) or "0002",
            kind if kind in ODC_KINDS else "Other",
            _s(description, 240),
            _s(period, 24) or "Base",
            amt_s,
            _s(boe_text, 2000),
            _s(source_ref, 200),
            now(),
        ),
    )
    ex("UPDATE price_models SET priced_by=?, updated_ts=? WHERE id=? AND org_id=?", (u["username"], now(), model["id"], org_id))
    audit(u, f"proposal #{oid} ODC line added ({kind}, {period}, ${amt_s})")
    return go(f"/proposals/{oid}/price", "ODC line added.")


@router.post("/proposals/{oid:int}/price/odc/{odc_id:int}/delete")
def proposal_price_odc_delete(oid: int, odc_id: int, u=Depends(user)):
    _require_rates_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    ex("DELETE FROM price_odcs WHERE id=? AND org_id=?", (odc_id, org_id))
    audit(u, f"proposal #{oid} ODC line #{odc_id} removed")
    return go(f"/proposals/{oid}/price", "ODC line removed.")


@router.post("/proposals/{oid:int}/price/approve")
def proposal_price_approve(oid: int, u=Depends(user), password: str = Form(""), comment: str = Form("")):
    """Executive final price approval with e-signature re-auth and strict separation from the pricer."""
    if not _can_approve_price(u):
        raise HTTPException(403, "Executive role required to approve final proposal pricing.")
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    model = _ensure_model(org_id, oid)
    if model.get("priced_by") and model["priced_by"] == u["username"]:
        raise HTTPException(403, "Separation of duties: the pricer cannot approve their own price model.")
    if not password:
        raise HTTPException(400, "Password re-authentication is required for Executive price sign-off.")
    from . import approvals
    sig, err = approvals.sign(
        u,
        password,
        "price_model",
        model["id"],
        "Approved",
        _s(comment, 400) or f"Final price approval for proposal #{oid}",
        force=True,
    )
    if err:
        raise HTTPException(400, err)
    ts = now()
    ex(
        "UPDATE price_models SET status='Approved', approved_by=?, approved_ts=?, esign_id=?, updated_ts=? WHERE id=? AND org_id=?",
        (u["username"], ts, sig["id"], ts, model["id"], org_id),
    )
    _act(oid, u["username"], "pricing", f"Final price approved (esign #{sig['id']})")
    audit(u, f"proposal #{oid} price model #{model['id']} approved (esign #{sig['id']})")
    return go(f"/proposals/{oid}/price", "Final price approved and e-signed.")


@router.get("/proposals/{oid:int}/price/export.xlsx")
def proposal_price_export_xlsx(oid: int, u=Depends(user)):
    _require_rates_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    model = _ensure_model(org_id, oid)
    summary = build_price_summary(org_id, oid, model, include_rates=True)
    teaming_rows, _ = list_teaming_enriched(org_id, opp_id=oid)
    data = build_price_xlsx(o, summary, teaming_rows)
    fname = f"price-volume-{oid}.xlsx"
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/proposals/{oid:int}/price/export.csv")
def proposal_price_export_csv(oid: int, u=Depends(user)):
    _require_rates_read(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    model = _ensure_model(org_id, oid)
    summary = build_price_summary(org_id, oid, model, include_rates=True)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["CLIN", "WBS", "LCAT", "Period", "Pool", "Hours", "Direct Rate", "Loaded Rate", "Extended Total"])
    for ln in summary["labor"]:
        w.writerow([
            _csv_safe(ln["clin"]),
            _csv_safe(ln["wbs"]),
            _csv_safe(ln["lcat_name"]),
            _csv_safe(ln["period"]),
            _csv_safe(ln["pool"]),
            _csv_safe(ln["hours"]),
            _csv_safe(ln.get("direct_rate", "")),
            _csv_safe(ln.get("loaded_rate", "")),
            _csv_safe(ln["extended_total"]),
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="price-labor-{oid}.csv"'},
    )


@router.get("/proposals/{oid:int}/price/boe.csv")
def proposal_price_boe_csv(oid: int, u=Depends(user)):
    """BOE report export — intentionally excludes all rate columns so rate tables never leak outside the price volume."""
    _require_totals_read(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    model = _ensure_model(org_id, oid)
    summary = build_price_summary(org_id, oid, model, include_rates=False)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["CLIN", "WBS", "LCAT", "Period", "Hours", "BOE Method", "Source Ref", "Basis of Estimate"])
    for ln in summary["labor"]:
        w.writerow([
            _csv_safe(ln["clin"]),
            _csv_safe(ln["wbs"]),
            _csv_safe(ln["lcat_name"]),
            _csv_safe(ln["period"]),
            _csv_safe(ln["hours"]),
            _csv_safe(ln["boe_method"]),
            _csv_safe(ln["source_ref"]),
            _csv_safe(ln["boe_text"]),
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="boe-report-{oid}.csv"'},
    )


# ------------------------------------------------------------------ WEB ROUTES: Teaming & NDAs
@router.get("/teaming", response_class=HTMLResponse)
def teaming_page(request: Request, u=Depends(user), opp_id: str = "", msg: str = ""):
    _require_teaming_read(u)
    org_id = _web_org_id(u)
    oid_filter = int(opp_id) if opp_id.strip().isdigit() else None
    rows, summary = list_teaming_enriched(org_id, opp_id=oid_filter)
    opps = [dict(r) for r in q("SELECT id, number, name FROM bd_opps ORDER BY id DESC LIMIT 100")]
    return render(
        request,
        "teaming.html",
        u,
        rows=rows,
        summary=summary,
        opps=opps,
        opp_filter=oid_filter,
        kinds=TEAMING_KINDS,
        roles=TEAMING_ROLES,
        statuses=TEAMING_STATUSES,
        exclusivities=EXCLUSIVITIES,
        sb_categories=SB_CATEGORIES,
        can_write=_can_teaming_write(u),
        msg=msg,
    )


@router.post("/teaming")
def teaming_create(
    u=Depends(user),
    partner_name: str = Form(...),
    partner_uei: str = Form(""),
    opp_id: str = Form(""),
    kind: str = Form("Teaming agreement"),
    role: str = Form("Sub"),
    workshare_pct: str = Form("0"),
    sb_category: str = Form(""),
    exclusivity: str = Form("Non-exclusive"),
    signed_date: str = Form(""),
    expires: str = Form(""),
    doc_ref: str = Form(""),
    status: str = Form("Active"),
    notes: str = Form(""),
):
    _require_teaming_write(u)
    org_id = _web_org_id(u)
    oid = int(opp_id) if opp_id.strip().isdigit() else None
    ws = max(Decimal("0"), min(_HUNDRED, _dec(workshare_pct)))
    doc_clean = _s(doc_ref, 300)
    doc_sha = hashlib.sha256(doc_clean.encode("utf-8")).hexdigest() if doc_clean else ""
    ts = now()
    tid = ex(
        """INSERT INTO teaming(org_id, partner_uei, partner_name, opp_id, kind, role, workshare_pct, sb_category,
           exclusivity, signed_date, expires, doc_ref, doc_sha256, status, notes, created_ts, updated_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            _s(partner_uei, 32).upper(),
            _s(partner_name, 160),
            oid,
            kind if kind in TEAMING_KINDS else "Teaming agreement",
            role if role in TEAMING_ROLES else "Sub",
            _fmt2(ws),
            sb_category if sb_category in SB_CATEGORIES else "",
            exclusivity if exclusivity in EXCLUSIVITIES else "Non-exclusive",
            _s(signed_date, 32),
            _s(expires, 32),
            doc_clean,
            doc_sha,
            status if status in TEAMING_STATUSES else "Active",
            _s(notes, 1000),
            ts,
            ts,
        ),
    )
    audit(u, f"teaming #{tid} created ({_s(partner_name, 80)}, {kind})")
    return go("/teaming", "Teaming record saved.")


@router.post("/teaming/{tid:int}/status")
def teaming_update_status(
    tid: int,
    u=Depends(user),
    status: str = Form("Active"),
    workshare_pct: str = Form(""),
):
    _require_teaming_write(u)
    org_id = _web_org_id(u)
    row = q("SELECT * FROM teaming WHERE id=? AND org_id=?", (tid, org_id), one=True)
    if not row:
        raise HTTPException(404, "Teaming record not found")
    new_status = status if status in TEAMING_STATUSES else row["status"]
    new_ws = _fmt2(max(Decimal("0"), min(_HUNDRED, _dec(workshare_pct)))) if workshare_pct.strip() else row["workshare_pct"]
    ex(
        "UPDATE teaming SET status=?, workshare_pct=?, updated_ts=? WHERE id=? AND org_id=?",
        (new_status, new_ws, now(), tid, org_id),
    )
    audit(u, f"teaming #{tid} updated (status={new_status}, workshare={new_ws}%)")
    return go("/teaming", "Teaming record updated.")


@router.get("/teaming/export.csv")
def teaming_export_csv(u=Depends(user)):
    _require_teaming_read(u)
    org_id = _web_org_id(u)
    rows, _ = list_teaming_enriched(org_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Partner", "UEI", "Opportunity", "Kind", "Role", "Workshare %", "SB Category", "Exclusivity", "Signed", "Expires", "Status", "Exclusion"])
    for r in rows:
        w.writerow([
            _csv_safe(r["partner_name"]),
            _csv_safe(r["partner_uei"]),
            _csv_safe(r.get("opp_number") or ""),
            _csv_safe(r["kind"]),
            _csv_safe(r["role"]),
            _csv_safe(r["workshare_pct"]),
            _csv_safe(r["sb_category"]),
            _csv_safe(r["exclusivity"]),
            _csv_safe(r["signed_date"]),
            _csv_safe(r["expires"]),
            _csv_safe(r["status"]),
            "EXCLUDED" if r.get("exclusion_flag") else "Clear",
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="teaming-agreements.csv"'},
    )


# ------------------------------------------------------------------ Pydantic models for /api/v1/
class RateSetIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    pool: str = "onsite"
    fringe_pct: str = "30.00"
    overhead_pct: str = "20.00"
    offsite_overhead_pct: str = ""
    ga_pct: str = "10.00"
    fee_pct: str = "8.00"
    escalation_pct: str = "3.00"
    effective_from: str = ""


class LcatIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=140)
    description: str = ""
    min_years: int = 0
    education: str = "Bachelors"
    direct_rate_low: str = "0.00"
    direct_rate_high: str = "0.00"


class LcatBenchmarkIn(BaseModel):
    mode: str = "manual"
    rates: list[str] = Field(default_factory=list)
    query: str = ""


class LaborLineIn(BaseModel):
    clin: str = "0001"
    wbs: str = "1.0"
    lcat_id: int
    pool: str = "onsite"
    period: str = "Base"
    hours: str = "0"
    direct_rate: str = "0"
    boe_method: str = "Engineering estimate"
    boe_text: str = ""
    source_ref: str = ""


class OdcLineIn(BaseModel):
    clin: str = "0002"
    kind: str = "Other"
    description: str = ""
    period: str = "Base"
    amount: str = "0"
    boe_text: str = ""
    source_ref: str = ""


class TeamingIn(BaseModel):
    partner_name: str = Field(..., min_length=1, max_length=160)
    partner_uei: str = ""
    opp_id: Optional[int] = None
    kind: str = "Teaming agreement"
    role: str = "Sub"
    workshare_pct: str = "0.00"
    sb_category: str = ""
    exclusivity: str = "Non-exclusive"
    signed_date: str = ""
    expires: str = ""
    doc_ref: str = ""
    status: str = "Active"
    notes: str = ""


# ------------------------------------------------------------------ /api/v1/ helpers & endpoints
def _api_org_id(tok: dict) -> int:
    oid = tok.get("org_id")
    if oid:
        return int(oid)
    return 1


def _api_has_scope(tok: dict, scope: str) -> bool:
    raw = tok.get("scopes") or tok.get("scope") or ""
    if isinstance(raw, (list, set, tuple)):
        sc = set(raw)
    else:
        sc = set(str(raw).replace(",", " ").split())
    return "*" in sc or scope in sc


@router.get("/api/v1/pricing/rates")
def api_list_rates(request: Request, limit: int = 100, page: int = 1):
    tok = tenancy.api_auth(request, "pricing:rates")
    org_id = _api_org_id(tok)
    lim = max(1, min(1000, int(limit)))
    pg = max(1, int(page))
    all_rows = [dict(r) for r in q("SELECT * FROM price_rates WHERE org_id=? ORDER BY id DESC", (org_id,))]
    total = len(all_rows)
    rows = all_rows[(pg - 1) * lim : (pg - 1) * lim + lim]
    return JSONResponse({"items": rows, "count": len(rows), "total": total}, headers={"X-Page-Limit": str(lim), "X-Total-Count": str(total)})


@router.post("/api/v1/pricing/rates", status_code=201)
def api_create_rate(request: Request, body: RateSetIn):
    tok = tenancy.api_auth(request, "pricing:write")
    org_id = _api_org_id(tok)
    pools_map = {"onsite": _fmt2(_dec(body.overhead_pct))}
    if body.offsite_overhead_pct.strip():
        pools_map["offsite"] = _fmt2(_dec(body.offsite_overhead_pct))
    ts = now()
    rid = ex(
        """INSERT INTO price_rates(org_id, name, pool, fringe_pct, overhead_pct, overhead_pools_json,
           ga_pct, fee_pct, escalation_pct, effective_from, created_by, created_ts, updated_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            _s(body.name, 120),
            body.pool if body.pool in POOLS else "onsite",
            _fmt2(_dec(body.fringe_pct)),
            _fmt2(_dec(body.overhead_pct)),
            json.dumps(pools_map),
            _fmt2(_dec(body.ga_pct)),
            _fmt2(_dec(body.fee_pct)),
            _fmt2(_dec(body.escalation_pct)),
            _s(body.effective_from, 32),
            f"token:{tok.get('id', 'api')}",
            ts,
            ts,
        ),
    )
    row = dict(q("SELECT * FROM price_rates WHERE id=?", (rid,), one=True))
    return JSONResponse(row, status_code=201)


@router.get("/api/v1/pricing/lcats")
def api_list_lcats(request: Request, limit: int = 100, page: int = 1):
    tok = tenancy.api_auth(request, "pricing:rates")
    org_id = _api_org_id(tok)
    lim = max(1, min(1000, int(limit)))
    pg = max(1, int(page))
    all_rows = [dict(r) for r in q("SELECT * FROM price_lcats WHERE org_id=? ORDER BY lower(name) ASC", (org_id,))]
    total = len(all_rows)
    rows = all_rows[(pg - 1) * lim : (pg - 1) * lim + lim]
    return JSONResponse({"items": rows, "count": len(rows), "total": total}, headers={"X-Page-Limit": str(lim), "X-Total-Count": str(total)})


@router.post("/api/v1/pricing/lcats", status_code=201)
def api_create_lcat(request: Request, body: LcatIn):
    tok = tenancy.api_auth(request, "pricing:write")
    org_id = _api_org_id(tok)
    ts = now()
    lid = ex(
        """INSERT INTO price_lcats(org_id, name, description, min_years, education, direct_rate_low, direct_rate_high, created_ts, updated_ts)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            _s(body.name, 140),
            _s(body.description, 1000),
            max(0, int(body.min_years)),
            body.education if body.education in EDUCATIONS else "Bachelors",
            _fmt2(_dec(body.direct_rate_low)),
            _fmt2(_dec(body.direct_rate_high)),
            ts,
            ts,
        ),
    )
    row = dict(q("SELECT * FROM price_lcats WHERE id=?", (lid,), one=True))
    return JSONResponse(row, status_code=201)


@router.post("/api/v1/pricing/lcats/{lid}/benchmark")
def api_benchmark_lcat(request: Request, lid: int, body: LcatBenchmarkIn):
    tok = tenancy.api_auth(request, "pricing:write")
    org_id = _api_org_id(tok)
    lc = q("SELECT * FROM price_lcats WHERE id=? AND org_id=?", (lid, org_id), one=True)
    if not lc:
        raise HTTPException(404, "LCAT not found")
    q_text = _s(body.query, 140) or lc["name"]
    if body.mode == "calc":
        stats = fetch_calc_benchmark(q_text, education=lc["education"], min_years=lc["min_years"])
    else:
        if not body.rates:
            raise HTTPException(400, "rates list required for manual benchmark")
        stats = compute_benchmark_stats(body.rates, query=q_text, source="manual")
    ts = now()
    ex(
        "UPDATE price_lcats SET calc_benchmark=?, benchmark_ts=?, updated_ts=? WHERE id=? AND org_id=?",
        (json.dumps(stats), ts, ts, lid, org_id),
    )
    return {"id": lid, "benchmark": stats, "benchmark_ts": ts}


@router.get("/api/v1/proposals/{oid}/price")
def api_get_proposal_price(request: Request, oid: int):
    tok = tenancy.api_auth(request, "pricing:read")
    org_id = _api_org_id(tok)
    _opp_or_404(oid)
    include_rates = _api_has_scope(tok, "pricing:rates")
    model = _ensure_model(org_id, oid)
    return build_price_summary(org_id, oid, model, include_rates=include_rates)


@router.post("/api/v1/proposals/{oid}/price/labor", status_code=201)
def api_add_labor(request: Request, oid: int, body: LaborLineIn):
    tok = tenancy.api_auth(request, "pricing:write")
    org_id = _api_org_id(tok)
    _opp_or_404(oid)
    lc = q("SELECT * FROM price_lcats WHERE id=? AND org_id=?", (body.lcat_id, org_id), one=True)
    if not lc:
        raise HTTPException(404, "LCAT not found")
    model = _ensure_model(org_id, oid)
    periods = parse_periods(model.get("periods"))
    opt_idx = period_option_index(periods, body.period)
    hrs = _dec(body.hours)
    direct = _dec(body.direct_rate)
    rs = q("SELECT * FROM price_rates WHERE id=? AND org_id=?", (model["rate_set_id"], org_id), one=True) if model.get("rate_set_id") else None
    if rs:
        loaded = compute_loaded_rate(
            direct,
            _dec(rs["fringe_pct"]),
            get_pool_overhead(dict(rs), body.pool),
            _dec(rs["ga_pct"]),
            _dec(rs["fee_pct"]),
            _dec(rs["escalation_pct"]),
            opt_idx,
        )["loaded_rate"]
    else:
        loaded = _money(direct)
    ext = _money(hrs * loaded)
    lid = ex(
        """INSERT INTO price_labor(org_id, model_id, clin, wbs, lcat_id, pool, period, hours, direct_rate,
           loaded_rate, extended_total, boe_text, boe_method, source_ref, created_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            model["id"],
            _s(body.clin, 32) or "0001",
            _s(body.wbs, 32) or "1.0",
            body.lcat_id,
            body.pool if body.pool in POOLS else "onsite",
            _s(body.period, 24) or "Base",
            _fmt2(hrs),
            _fmt2(direct),
            _fmt2(loaded),
            _fmt2(ext),
            _s(body.boe_text, 2000),
            body.boe_method if body.boe_method in BOE_METHODS else "Engineering estimate",
            _s(body.source_ref, 200),
            now(),
        ),
    )
    row = dict(q("SELECT * FROM price_labor WHERE id=?", (lid,), one=True))
    return JSONResponse(row, status_code=201)


@router.post("/api/v1/proposals/{oid}/price/odcs", status_code=201)
def api_add_odc(request: Request, oid: int, body: OdcLineIn):
    tok = tenancy.api_auth(request, "pricing:write")
    org_id = _api_org_id(tok)
    _opp_or_404(oid)
    model = _ensure_model(org_id, oid)
    amt = _money(_dec(body.amount))
    odc_id = ex(
        """INSERT INTO price_odcs(org_id, model_id, clin, kind, description, period, amount, boe_text, source_ref, created_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            model["id"],
            _s(body.clin, 32) or "0002",
            body.kind if body.kind in ODC_KINDS else "Other",
            _s(body.description, 240),
            _s(body.period, 24) or "Base",
            _fmt2(amt),
            _s(body.boe_text, 2000),
            _s(body.source_ref, 200),
            now(),
        ),
    )
    row = dict(q("SELECT * FROM price_odcs WHERE id=?", (odc_id,), one=True))
    return JSONResponse(row, status_code=201)


@router.get("/api/v1/teaming")
def api_list_teaming(request: Request, opp_id: Optional[int] = None, limit: int = 100, page: int = 1):
    tok = tenancy.api_auth(request, "pricing:read")
    org_id = _api_org_id(tok)
    rows, summary = list_teaming_enriched(org_id, opp_id=opp_id)
    lim = max(1, min(1000, int(limit)))
    pg = max(1, int(page))
    total = len(rows)
    win = rows[(pg - 1) * lim : (pg - 1) * lim + lim]
    return JSONResponse({"items": win, "count": len(win), "total": total, "summary": summary}, headers={"X-Page-Limit": str(lim), "X-Total-Count": str(total)})


@router.post("/api/v1/teaming", status_code=201)
def api_create_teaming(request: Request, body: TeamingIn):
    tok = tenancy.api_auth(request, "pricing:write")
    org_id = _api_org_id(tok)
    ws = max(Decimal("0"), min(_HUNDRED, _dec(body.workshare_pct)))
    doc_clean = _s(body.doc_ref, 300)
    doc_sha = hashlib.sha256(doc_clean.encode("utf-8")).hexdigest() if doc_clean else ""
    ts = now()
    tid = ex(
        """INSERT INTO teaming(org_id, partner_uei, partner_name, opp_id, kind, role, workshare_pct, sb_category,
           exclusivity, signed_date, expires, doc_ref, doc_sha256, status, notes, created_ts, updated_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id,
            _s(body.partner_uei, 32).upper(),
            _s(body.partner_name, 160),
            body.opp_id,
            body.kind if body.kind in TEAMING_KINDS else "Teaming agreement",
            body.role if body.role in TEAMING_ROLES else "Sub",
            _fmt2(ws),
            body.sb_category if body.sb_category in SB_CATEGORIES else "",
            body.exclusivity if body.exclusivity in EXCLUSIVITIES else "Non-exclusive",
            _s(body.signed_date, 32),
            _s(body.expires, 32),
            doc_clean,
            doc_sha,
            body.status if body.status in TEAMING_STATUSES else "Active",
            _s(body.notes, 1000),
            ts,
            ts,
        ),
    )
    rows, _ = list_teaming_enriched(org_id)
    created = next((r for r in rows if r["id"] == tid), None)
    return JSONResponse(created or {"id": tid}, status_code=201)


# ---------------- GSA Per Diem v2 Travel ODC Estimator (FAR 31.205-46, v0.74) ----------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirect blocked", headers, fp)


def _read_bounded(resp, limit: int = 2 * 1024 * 1024) -> bytes:
    chunks, total = [], 0
    while True:
        buf = resp.read(65536)
        if not buf:
            break
        total += len(buf)
        if total > limit:
            raise ValueError("GSA Per Diem response exceeded 2 MiB cap")
        chunks.append(buf)
    return b"".join(chunks)


def fetch_gsa_perdiem(zip_code: str, fiscal_year: int = 2026, live: bool = False) -> dict[str, Any]:
    """Offline-first GSA Per Diem v2 lookup (SQLite-cached, opt-in live sync to api.gsa.gov)."""
    z = re.sub(r"\D", "", str(zip_code or ""))[:5]
    if len(z) != 5:
        raise ValueError("ZIP code must be 5 digits")
    fy = max(2020, min(2035, int(fiscal_year or 2026)))

    cached = q("SELECT * FROM price_perdiem_cache WHERE zip_code=? AND fiscal_year=?", (z, fy), one=True)
    if cached and not live:
        row = dict(cached)
        row["lodging_by_month"] = json.loads(row.get("lodging_json") or "{}")
        row["cached"] = True
        return row

    if not live:
        # Standard CONUS fallback when offline and not yet cached
        std_months = {str(m): 110.0 for m in range(1, 13)}
        return {
            "zip_code": z,
            "fiscal_year": fy,
            "city": "Standard CONUS",
            "state": "US",
            "county": "Standard CONUS Rate (offline fallback; enable live sync for locality rate)",
            "meals": 68.0,
            "lodging_by_month": std_months,
            "fetched_ts": "",
            "source": "offline-fallback",
            "cached": False,
        }

    api_key = os.environ.get("MMIT_GSA_API_KEY", "").strip() or "DEMO_KEY"
    url = f"https://api.gsa.gov/travel/perdiem/v2/rates/zip/{z}/year/{fy}?api_key={urllib.parse.quote(api_key)}"
    req = urllib.request.Request(url, headers={"User-Agent": "MMIT-GovCon-Pricing/0.74", "Accept": "application/json"})
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(), _NoRedirect())
    with opener.open(req, timeout=12) as resp:
        data = json.loads(_read_bounded(resp).decode("utf-8"))

    rates = (data or {}).get("rates") or []
    if not rates or not (rates[0].get("rate") or []):
        raise ValueError(f"No GSA Per Diem rate returned for ZIP {z} FY{fy}")
    r0 = rates[0]
    ent = r0["rate"][0]
    months_list = ((ent.get("months") or {}).get("month") or [])
    lodging = {str(int(m["number"])): float(m["value"]) for m in months_list if "number" in m and "value" in m}
    meals = float(ent.get("meals") or 68.0)
    city = str(ent.get("city") or "Standard CONUS")[:120]
    state = str(r0.get("state") or "")[:16]
    county = str(ent.get("county") or "")[:240]
    ts = now()
    ex(
        """INSERT INTO price_perdiem_cache(zip_code, fiscal_year, city, state, county, meals, lodging_json, fetched_ts, source)
           VALUES(?,?,?,?,?,?,?,?,?)
           ON CONFLICT(zip_code, fiscal_year) DO UPDATE SET
             city=excluded.city, state=excluded.state, county=excluded.county,
             meals=excluded.meals, lodging_json=excluded.lodging_json,
             fetched_ts=excluded.fetched_ts, source=excluded.source""",
        (z, fy, city, state, county, meals, json.dumps(lodging, sort_keys=True), ts, "api.gsa.gov"),
    )
    return {
        "zip_code": z,
        "fiscal_year": fy,
        "city": city,
        "state": state,
        "county": county,
        "meals": meals,
        "lodging_by_month": lodging,
        "fetched_ts": ts,
        "source": "api.gsa.gov",
        "cached": False,
    }


def compute_travel_odc(
    rate: dict[str, Any],
    month: int = 1,
    nights: int = 3,
    travelers: int = 1,
    airfare_each: float = 450.0,
    rental_per_day: float = 75.0,
) -> dict[str, Any]:
    """Compute FAR 31.205-46 GSA travel ODC estimate with 75% first/last-day M&IE rule."""
    m = max(1, min(12, int(month or 1)))
    n = max(0, min(365, int(nights or 0)))
    t = max(1, min(500, int(travelers or 1)))
    air = max(0.0, float(airfare_each or 0.0))
    rent = max(0.0, float(rental_per_day or 0.0))

    lodging_map = rate.get("lodging_by_month") or {}
    lodging_rate = float(lodging_map.get(str(m), 110.0))
    meals_rate = float(rate.get("meals") or 68.0)

    # FAR 31.205-46 / FTR: first & last travel days are reimbursed at 75% M&IE
    if n == 0:
        mie_days = 0.75
        trip_days = 1
    else:
        mie_days = 1.5 + max(0, n - 1)  # 0.75 first + 0.75 last + full middle days
        trip_days = n + 1

    lodging_total = round(lodging_rate * n * t, 2)
    mie_total = round(meals_rate * mie_days * t, 2)
    airfare_total = round(air * t, 2)
    ground_total = round(rent * trip_days, 2)
    grand_total = round(lodging_total + mie_total + airfare_total + ground_total, 2)

    return {
        "month": m,
        "nights": n,
        "trip_days": trip_days,
        "travelers": t,
        "lodging_rate": round(lodging_rate, 2),
        "meals_rate": round(meals_rate, 2),
        "mie_effective_days": round(mie_days, 2),
        "lodging_total": lodging_total,
        "mie_total": mie_total,
        "airfare_total": airfare_total,
        "ground_total": ground_total,
        "total_odc": grand_total,
        "far_basis": "FAR 31.205-46 (GSA Per Diem + 75% first/last-day M&IE)",
    }


@router.get("/pricing/per-diem", response_class=HTMLResponse)
def pricing_perdiem_page(
    request: Request,
    u=Depends(user),
    zip: str = "20001",
    year: int = 2026,
    month: int = 1,
    nights: int = 3,
    travelers: int = 2,
    airfare: float = 450.0,
    rental: float = 75.0,
    refresh: int = 0,
):
    _require_rates_read(u)
    err = ""
    rate = None
    est = None
    try:
        rate = fetch_gsa_perdiem(zip, year, live=bool(refresh))
        est = compute_travel_odc(rate, month=month, nights=nights, travelers=travelers, airfare_each=airfare, rental_per_day=rental)
    except Exception as exc:
        err = str(exc)
    cached_rows = [dict(r) for r in q("SELECT zip_code, fiscal_year, city, state, meals, fetched_ts, source FROM price_perdiem_cache ORDER BY fiscal_year DESC, zip_code")]
    return render(
        request,
        "pricing_perdiem.html",
        u,
        zip_code=zip,
        year=year,
        month=month,
        nights=nights,
        travelers=travelers,
        airfare=airfare,
        rental=rental,
        rate=rate,
        est=est,
        cached_rows=cached_rows,
        err=err,
    )


@router.get("/api/v1/pricing/per-diem")
def api_get_perdiem(
    request: Request,
    zip: str = "20001",
    year: int = 2026,
    month: int = 1,
    nights: int = 3,
    travelers: int = 1,
    airfare: float = 450.0,
    rental: float = 75.0,
    refresh: int = 0,
):
    tenancy.api_auth(request, "pricing:read")
    try:
        rate = fetch_gsa_perdiem(zip, year, live=bool(refresh))
        est = compute_travel_odc(rate, month=month, nights=nights, travelers=travelers, airfare_each=airfare, rental_per_day=rental)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"GSA Per Diem lookup failed: {exc}")
    return JSONResponse({
        "zip_code": rate["zip_code"],
        "fiscal_year": rate["fiscal_year"],
        "city": rate["city"],
        "state": rate["state"],
        "county": rate["county"],
        "meals": rate["meals"],
        "lodging_by_month": rate["lodging_by_month"],
        "source": rate["source"],
        "cached": rate["cached"],
        "estimate": est,
    })


# ---------------------------------------------------------------------------
# v0.77: Live BLS CPI-U Escalation & US Federal Holidays Billable Calendar
# ---------------------------------------------------------------------------
BLS_API_HOST = "api.bls.gov"
NAGER_API_HOST = "date.nager.at"
_BLS_SERIES_RE = re.compile(r"^[A-Z0-9]{6,20}$")
_BLS_DEFAULT_SERIES = "CUUR0000SA0"


def _https_get_json_strict(host: str, path: str, allowed_hosts: tuple[str, ...], max_bytes: int = 2 * 1024 * 1024):
    if host not in allowed_hosts:
        raise ValueError(f"Host not allow-listed: {host}")
    conn = http.client.HTTPSConnection(host, timeout=15)
    try:
        conn.request("GET", path, headers={"User-Agent": "MMIT-Pricing/0.77", "Accept": "application/json"})
        resp = conn.getresponse()
        if resp.status in (301, 302, 303, 307, 308):
            raise RuntimeError(f"Upstream redirect blocked ({resp.status})")
        if resp.status != 200:
            raise RuntimeError(f"Upstream HTTP {resp.status}")
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise RuntimeError("Upstream response exceeded 2 MiB safety cap")
        return json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def fetch_bls_cpi(series_id: str = _BLS_DEFAULT_SERIES, live: bool = False) -> dict:
    sid = (series_id or _BLS_DEFAULT_SERIES).strip().upper()
    if not _BLS_SERIES_RE.match(sid):
        raise ValueError("Invalid BLS series ID (expected 6-20 uppercase alphanumeric characters, e.g. CUUR0000SA0)")
    cached = q("SELECT * FROM price_bls_cpi_cache WHERE series_id=?", (sid,), one=True)
    if cached and not live:
        try:
            obs = json.loads(cached["observations_json"] or "[]")
        except Exception:
            obs = []
        return {
            "series_id": cached["series_id"],
            "latest_year": int(cached["latest_year"]),
            "latest_period": cached["latest_period"] or "",
            "latest_value": float(cached["latest_value"] or 0.0),
            "prior_year_value": float(cached["prior_year_value"] or 0.0),
            "yoy_pct": float(cached["yoy_pct"] or 0.0),
            "observations": obs,
            "fetched_ts": cached["fetched_ts"] or "",
            "source": cached["source"] or "cache",
            "cached": True,
        }
    if not live and not cached:
        # Offline-first fallback when cache is empty and live refresh was not requested
        return {
            "series_id": sid,
            "latest_year": 2026,
            "latest_period": "M11",
            "latest_value": 336.040,
            "prior_year_value": 326.250,
            "yoy_pct": 3.00,
            "observations": [],
            "fetched_ts": "",
            "source": "offline-default",
            "cached": False,
        }
    payload = _https_get_json_strict(
        BLS_API_HOST,
        f"/publicAPI/v1/timeseries/data/{sid}?latest=true",
        allowed_hosts=(BLS_API_HOST,),
    )
    series_list = (payload.get("Results") or {}).get("series") or []
    data_rows = (series_list[0].get("data") or []) if series_list else []
    if not data_rows:
        raise RuntimeError(f"BLS API returned no observations for {sid}")
    obs = []
    for item in data_rows[:36]:
        try:
            obs.append({
                "year": int(item.get("year") or 0),
                "period": str(item.get("period") or ""),
                "period_name": str(item.get("periodName") or ""),
                "value": float(item.get("value") or 0.0),
            })
        except Exception:
            continue
    if not obs:
        raise RuntimeError(f"BLS API observations unreadable for {sid}")
    latest = obs[0]
    prior = next((o for o in obs[1:] if o["year"] == latest["year"] - 1 and o["period"] == latest["period"]), None)
    if prior is None and len(obs) > 1:
        prior = obs[-1]
    prior_val = float(prior["value"]) if prior and prior["value"] > 0 else float(latest["value"])
    yoy = round(((latest["value"] - prior_val) / prior_val) * 100.0, 2) if prior_val > 0 else 3.0
    ts = now()
    ex(
        """INSERT INTO price_bls_cpi_cache(series_id, latest_year, latest_period, latest_value, prior_year_value, yoy_pct, observations_json, fetched_ts, source)
           VALUES(?,?,?,?,?,?,?,?,?)
           ON CONFLICT(series_id) DO UPDATE SET
             latest_year=excluded.latest_year, latest_period=excluded.latest_period,
             latest_value=excluded.latest_value, prior_year_value=excluded.prior_year_value,
             yoy_pct=excluded.yoy_pct, observations_json=excluded.observations_json,
             fetched_ts=excluded.fetched_ts, source=excluded.source""",
        (sid, latest["year"], latest["period"], latest["value"], prior_val, yoy, json.dumps(obs[:24]), ts, "api.bls.gov"),
    )
    return {
        "series_id": sid,
        "latest_year": latest["year"],
        "latest_period": latest["period"],
        "latest_value": latest["value"],
        "prior_year_value": prior_val,
        "yoy_pct": yoy,
        "observations": obs[:24],
        "fetched_ts": ts,
        "source": "api.bls.gov",
        "cached": False,
    }


def _count_weekdays(year: int) -> int:
    d = dt.date(year, 1, 1)
    end = dt.date(year, 12, 31)
    n = 0
    while d <= end:
        if d.weekday() < 5:
            n += 1
        d += dt.timedelta(days=1)
    return n


def fetch_fed_holidays(year: int = 2026, live: bool = False) -> dict:
    yr = int(year)
    if yr < 2020 or yr > 2035:
        raise ValueError("Year must be between 2020 and 2035")
    cached = q("SELECT * FROM price_fed_holidays_cache WHERE year=?", (yr,), one=True)
    if cached and not live:
        try:
            hols = json.loads(cached["holidays_json"] or "[]")
        except Exception:
            hols = []
        return {
            "year": int(cached["year"]),
            "country": cached["country"] or "US",
            "federal_count": int(cached["federal_count"] or 0),
            "weekday_holidays": int(cached["weekday_holidays"] or 0),
            "holidays": hols,
            "fetched_ts": cached["fetched_ts"] or "",
            "source": cached["source"] or "cache",
            "cached": True,
        }
    if not live and not cached:
        return {
            "year": yr,
            "country": "US",
            "federal_count": 11,
            "weekday_holidays": 11,
            "holidays": [],
            "fetched_ts": "",
            "source": "offline-default",
            "cached": False,
        }
    raw_list = _https_get_json_strict(
        NAGER_API_HOST,
        f"/api/v3/PublicHolidays/{yr}/US",
        allowed_hosts=(NAGER_API_HOST,),
    )
    if not isinstance(raw_list, list):
        raise RuntimeError("Unexpected holiday payload from date.nager.at")
    fed = []
    seen_dates = set()
    weekday_hols = 0
    for h in raw_list:
        if not h.get("global"):
            continue
        ds = str(h.get("date") or "")[:10]
        if not ds or ds in seen_dates:
            continue
        seen_dates.add(ds)
        try:
            wd = dt.date.fromisoformat(ds).weekday()
        except Exception:
            wd = 0
        is_wkday = wd < 5
        if is_wkday:
            weekday_hols += 1
        fed.append({
            "date": ds,
            "name": str(h.get("name") or h.get("localName") or ""),
            "weekday": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][wd],
            "is_weekday": is_wkday,
        })
    ts = now()
    ex(
        """INSERT INTO price_fed_holidays_cache(year, country, federal_count, weekday_holidays, holidays_json, fetched_ts, source)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(year) DO UPDATE SET
             federal_count=excluded.federal_count, weekday_holidays=excluded.weekday_holidays,
             holidays_json=excluded.holidays_json, fetched_ts=excluded.fetched_ts, source=excluded.source""",
        (yr, "US", len(fed), weekday_hols, json.dumps(fed), ts, "date.nager.at"),
    )
    return {
        "year": yr,
        "country": "US",
        "federal_count": len(fed),
        "weekday_holidays": weekday_hols,
        "holidays": fed,
        "fetched_ts": ts,
        "source": "date.nager.at",
        "cached": False,
    }


def compute_escalation_and_calendar(
    cpi: dict,
    hol: dict,
    base_rate: float = 150.0,
    years: int = 5,
    custom_esc_pct: float | None = None,
    pto_days: int = 15,
    sick_days: int = 5,
) -> dict:
    yr = int(hol.get("year") or 2026)
    base = max(1.0, float(base_rate))
    horizon = max(1, min(int(years), 10))
    pto = max(0, min(int(pto_days), 60))
    sick = max(0, min(int(sick_days), 30))
    esc_pct = float(custom_esc_pct) if custom_esc_pct is not None else float(cpi.get("yoy_pct") or 3.0)
    esc_pct = max(-10.0, min(esc_pct, 25.0))

    weekdays = _count_weekdays(yr)
    gross_hours = weekdays * 8
    hol_days = int(hol.get("weekday_holidays") or 11)
    hol_hours = hol_days * 8
    pto_hours = pto * 8
    sick_hours = sick * 8
    net_billable_hours = max(800, gross_hours - hol_hours - pto_hours - sick_hours)
    utilization_pct = round((net_billable_hours / gross_hours) * 100.0, 2) if gross_hours else 0.0

    schedule = []
    cum_rev = 0.0
    for i in range(horizon):
        factor = (1.0 + esc_pct / 100.0) ** i
        hr_rate = round(base * factor, 2)
        ann_rev = round(hr_rate * net_billable_hours, 2)
        cum_rev = round(cum_rev + ann_rev, 2)
        schedule.append({
            "period_label": "Base Year" if i == 0 else f"Option Year {i}",
            "calendar_year": yr + i,
            "escalation_factor": round(factor, 4),
            "hourly_rate": hr_rate,
            "annual_fte_total": ann_rev,
        })
    return {
        "calendar_year": yr,
        "weekdays": weekdays,
        "gross_hours": gross_hours,
        "federal_holiday_days": hol_days,
        "federal_holiday_hours": hol_hours,
        "pto_days": pto,
        "pto_hours": pto_hours,
        "sick_days": sick,
        "sick_hours": sick_hours,
        "net_billable_hours": net_billable_hours,
        "productive_utilization_pct": utilization_pct,
        "escalation_pct_used": round(esc_pct, 2),
        "base_hourly_rate": round(base, 2),
        "horizon_years": horizon,
        "cumulative_fte_total": cum_rev,
        "schedule": schedule,
    }


@router.get("/pricing/escalation", response_class=HTMLResponse)
def pricing_escalation_page(
    request: Request,
    series: str = _BLS_DEFAULT_SERIES,
    year: int = 2026,
    base_rate: float = 150.0,
    years: int = 5,
    esc_override: str = "",
    pto_days: int = 15,
    sick_days: int = 5,
    refresh: int = 0,
    u=Depends(user),
):
    _require_rates_read(u)
    err = ""
    cpi = None
    hol = None
    calc = None
    custom_esc = None
    if esc_override.strip():
        try:
            custom_esc = float(esc_override.strip())
        except ValueError:
            err = "Escalation override must be a numeric percentage."
    try:
        cpi = fetch_bls_cpi(series, live=bool(refresh))
        hol = fetch_fed_holidays(year, live=bool(refresh))
        calc = compute_escalation_and_calendar(
            cpi, hol, base_rate=base_rate, years=years, custom_esc_pct=custom_esc, pto_days=pto_days, sick_days=sick_days
        )
    except Exception as exc:
        err = str(exc)
    return render(
        request,
        "pricing_escalation.html",
        u,
        series=series.upper(),
        year=year,
        base_rate=base_rate,
        years=years,
        esc_override=esc_override,
        pto_days=pto_days,
        sick_days=sick_days,
        cpi=cpi,
        hol=hol,
        calc=calc,
        err=err,
    )


@router.get("/api/v1/pricing/escalation")
def api_get_pricing_escalation(
    request: Request,
    series: str = _BLS_DEFAULT_SERIES,
    year: int = 2026,
    base_rate: float = 150.0,
    years: int = 5,
    esc_override: float | None = None,
    pto_days: int = 15,
    sick_days: int = 5,
    refresh: int = 0,
):
    tenancy.api_auth(request, "pricing:read")
    try:
        cpi = fetch_bls_cpi(series, live=bool(refresh))
        hol = fetch_fed_holidays(year, live=bool(refresh))
        calc = compute_escalation_and_calendar(
            cpi, hol, base_rate=base_rate, years=years, custom_esc_pct=esc_override, pto_days=pto_days, sick_days=sick_days
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"Escalation/holiday lookup failed: {exc}")
    return JSONResponse({
        "bls_cpi": {
            "series_id": cpi["series_id"],
            "latest_year": cpi["latest_year"],
            "latest_period": cpi["latest_period"],
            "latest_value": cpi["latest_value"],
            "prior_year_value": cpi["prior_year_value"],
            "yoy_pct": cpi["yoy_pct"],
            "source": cpi["source"],
            "cached": cpi["cached"],
        },
        "federal_holidays": {
            "year": hol["year"],
            "country": hol["country"],
            "federal_count": hol["federal_count"],
            "weekday_holidays": hol["weekday_holidays"],
            "source": hol["source"],
            "cached": hol["cached"],
            "holidays": hol["holidays"],
        },
        "calculation": calc,
    })


# ---------------------------------------------------------------------------
# v0.78: Live US Treasury Fiscal Data API — CAS 414 FCCM & Prompt Payment Act
# ---------------------------------------------------------------------------
TREASURY_API_HOST = "api.fiscaldata.treasury.gov"
TREASURY_API_PATH = "/services/api/fiscal_service/v2/accounting/od/avg_interest_rates?page[size]=20&sort=-record_date"


def fetch_treasury_rates(live: bool = False) -> dict:
    rows = [dict(r) for r in q("SELECT * FROM price_treasury_rates_cache ORDER BY record_date DESC, security_desc ASC LIMIT 20")]
    if rows and not live:
        latest_date = rows[0]["record_date"]
        latest_rows = [r for r in rows if r["record_date"] == latest_date]
        return {
            "record_date": latest_date,
            "rates": latest_rows,
            "source": latest_rows[0].get("source") or "cache",
            "cached": True,
        }
    if not live and not rows:
        return {
            "record_date": "2026-11-30",
            "rates": [
                {"record_date": "2026-11-30", "security_desc": "Treasury Notes", "avg_interest_rate_amt": 3.451, "source": "offline-default"},
                {"record_date": "2026-11-30", "security_desc": "Treasury Bills", "avg_interest_rate_amt": 4.101, "source": "offline-default"},
                {"record_date": "2026-11-30", "security_desc": "Treasury Bonds", "avg_interest_rate_amt": 3.495, "source": "offline-default"},
            ],
            "source": "offline-default",
            "cached": False,
        }
    conn = http.client.HTTPSConnection(TREASURY_API_HOST, timeout=15)
    try:
        conn.request("GET", TREASURY_API_PATH, headers={"User-Agent": "MMIT-Pricing/0.78", "Accept": "application/json"})
        resp = conn.getresponse()
        if resp.status in (301, 302, 303, 307, 308):
            raise RuntimeError(f"Upstream redirect blocked ({resp.status})")
        if resp.status != 200:
            raise RuntimeError(f"Treasury API HTTP {resp.status}")
        raw = resp.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise RuntimeError("Treasury response exceeded 2 MiB safety cap")
        payload = json.loads(raw.decode("utf-8"))
    finally:
        conn.close()
    items = payload.get("data") or []
    if not items:
        raise RuntimeError("Treasury Fiscal Data API returned no rate rows")
    ts = now()
    latest_date = str(items[0].get("record_date") or "")[:10]
    saved = []
    for it in items:
        rd = str(it.get("record_date") or "")[:10]
        sd = str(it.get("security_desc") or "").strip()[:120]
        if not rd or not sd:
            continue
        try:
            amt = float(it.get("avg_interest_rate_amt"))
        except Exception:
            continue
        ex(
            """INSERT INTO price_treasury_rates_cache(record_date, security_desc, avg_interest_rate_amt, fetched_ts, source)
               VALUES(?,?,?,?,?)
               ON CONFLICT(record_date, security_desc) DO UPDATE SET
                 avg_interest_rate_amt=excluded.avg_interest_rate_amt, fetched_ts=excluded.fetched_ts, source=excluded.source""",
            (rd, sd, amt, ts, "api.fiscaldata.treasury.gov"),
        )
        if rd == latest_date:
            saved.append({"record_date": rd, "security_desc": sd, "avg_interest_rate_amt": amt, "source": "api.fiscaldata.treasury.gov"})
    return {
        "record_date": latest_date,
        "rates": saved,
        "source": "api.fiscaldata.treasury.gov",
        "cached": False,
    }


def compute_cas414_and_prompt_pay(
    treasury: dict,
    security: str = "Treasury Notes",
    rate_override: float | None = None,
    facilities_nbv: float = 2500000.0,
    allocation_base: float = 10000000.0,
    contract_base: float = 1500000.0,
    invoice_amount: float = 250000.0,
    days_late: int = 15,
) -> dict:
    rates = treasury.get("rates") or []
    picked = next((r for r in rates if (r.get("security_desc") or "").lower() == (security or "").strip().lower()), None)
    if picked is None and rates:
        picked = rates[0]
    bench_rate = float(picked["avg_interest_rate_amt"]) if picked else 3.451
    bench_desc = (picked.get("security_desc") or "Treasury Notes") if picked else "Treasury Notes"
    used_rate = max(0.0, min(float(rate_override), 25.0)) if rate_override is not None else bench_rate

    nbv = max(0.0, float(facilities_nbv))
    pool_base = max(1.0, float(allocation_base))
    c_base = max(0.0, float(contract_base))
    inv = max(0.0, float(invoice_amount))
    late = max(0, min(int(days_late), 3650))

    # CAS 414 / FAR 31.205-10 Facilities Capital Cost of Money (FCCM)
    pool_fccm_dollars = round(nbv * (used_rate / 100.0), 2)
    fccm_factor_pct = round((pool_fccm_dollars / pool_base) * 100.0, 4)
    contract_fccm_dollars = round(c_base * (fccm_factor_pct / 100.0), 2)

    # Prompt Payment Act (FAR 32.907) daily accrual on overdue federal invoices
    daily_interest = round(inv * (used_rate / 100.0) / 365.0, 4)
    prompt_pay_penalty = round(daily_interest * late, 2)

    return {
        "benchmark_security": bench_desc,
        "benchmark_rate_pct": round(bench_rate, 3),
        "rate_used_pct": round(used_rate, 3),
        "facilities_nbv": round(nbv, 2),
        "allocation_base": round(pool_base, 2),
        "pool_fccm_dollars": pool_fccm_dollars,
        "fccm_factor_pct": fccm_factor_pct,
        "contract_base": round(c_base, 2),
        "contract_fccm_dollars": contract_fccm_dollars,
        "invoice_amount": round(inv, 2),
        "days_late": late,
        "prompt_pay_daily_interest": daily_interest,
        "prompt_pay_penalty_dollars": prompt_pay_penalty,
    }


@router.get("/pricing/treasury", response_class=HTMLResponse)
def pricing_treasury_page(
    request: Request,
    security: str = "Treasury Notes",
    rate_override: str = "",
    facilities_nbv: float = 2500000.0,
    allocation_base: float = 10000000.0,
    contract_base: float = 1500000.0,
    invoice_amount: float = 250000.0,
    days_late: int = 15,
    refresh: int = 0,
    u=Depends(user),
):
    _require_rates_read(u)
    err = ""
    override_val = None
    if rate_override.strip():
        try:
            override_val = float(rate_override.strip())
        except ValueError:
            err = "Rate override must be a numeric percentage."
    treasury = None
    calc = None
    try:
        treasury = fetch_treasury_rates(live=bool(refresh))
        calc = compute_cas414_and_prompt_pay(
            treasury,
            security=security,
            rate_override=override_val,
            facilities_nbv=facilities_nbv,
            allocation_base=allocation_base,
            contract_base=contract_base,
            invoice_amount=invoice_amount,
            days_late=days_late,
        )
    except Exception as exc:
        err = str(exc)
    return render(
        request,
        "pricing_treasury.html",
        u,
        security=security,
        rate_override=rate_override,
        facilities_nbv=facilities_nbv,
        allocation_base=allocation_base,
        contract_base=contract_base,
        invoice_amount=invoice_amount,
        days_late=days_late,
        treasury=treasury,
        calc=calc,
        err=err,
    )


@router.get("/api/v1/pricing/treasury")
def api_get_pricing_treasury(
    request: Request,
    security: str = "Treasury Notes",
    rate_override: float | None = None,
    facilities_nbv: float = 2500000.0,
    allocation_base: float = 10000000.0,
    contract_base: float = 1500000.0,
    invoice_amount: float = 250000.0,
    days_late: int = 15,
    refresh: int = 0,
):
    tenancy.api_auth(request, "pricing:read")
    try:
        treasury = fetch_treasury_rates(live=bool(refresh))
        calc = compute_cas414_and_prompt_pay(
            treasury,
            security=security,
            rate_override=rate_override,
            facilities_nbv=facilities_nbv,
            allocation_base=allocation_base,
            contract_base=contract_base,
            invoice_amount=invoice_amount,
            days_late=days_late,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"Treasury Fiscal Data lookup failed: {exc}")
    return JSONResponse({
        "record_date": treasury["record_date"],
        "source": treasury["source"],
        "cached": treasury["cached"],
        "rates": treasury["rates"],
        "calculation": calc,
    })


# ── Pillar 174: Pricing Model Indirect-Rate, BOE & Benchmark Freshness ──────
def audit_pricing_model_boe_freshness() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone, timedelta

    cutoff_90d = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%d")
    findings = []

    try:
        models = _q("SELECT id, name, rate_set_id, status FROM price_models")
    except Exception:
        models = []
    try:
        lcats = _q("SELECT id, name, direct_rate_low, direct_rate_high FROM price_lcats")
    except Exception:
        lcats = []
    try:
        teaming = _q("SELECT id, partner_name, partner_uei, workshare_pct FROM teaming")
    except Exception:
        teaming = []
    try:
        cpi = _q("SELECT series_id, fetched_ts FROM price_bls_cpi_cache")
    except Exception:
        cpi = []

    unbound_models = [m for m in models if not m.get("rate_set_id")]
    bad_lcats = []
    for lc in lcats:
        try:
            lo = float(lc.get("direct_rate_low") or 0)
            hi = float(lc.get("direct_rate_high") or 0)
            if hi <= 0 or lo > hi:
                bad_lcats.append(lc)
        except Exception:
            bad_lcats.append(lc)
    bad_teaming = []
    for t in teaming:
        try:
            ws = float(t.get("workshare_pct") or 0)
        except Exception:
            ws = -1.0
        if not str(t.get("partner_uei") or "").strip() or ws < 0 or ws > 100:
            bad_teaming.append(t)
    stale_cpi = [c for c in cpi if not str(c.get("fetched_ts") or "") or str(c.get("fetched_ts"))[:10] < cutoff_90d]

    if unbound_models:
        findings.append({
            "id": "PRC-001", "severity": "high",
            "title": f"{len(unbound_models)} pricing models are not bound to an approved indirect rate_set_id",
            "detail": f"Models: {', '.join(str(m.get('name') or m.get('id')) for m in unbound_models[:5])}",
            "recommendation": "Bind every cost model to an approved DCAA-compliant indirect rate set.",
        })
    if bad_lcats:
        findings.append({
            "id": "PRC-002", "severity": "high",
            "title": f"{len(bad_lcats)} LCAT definitions have inverted or non-positive direct rate bands",
            "detail": f"LCATs: {', '.join(str(l.get('name') or l.get('id')) for l in bad_lcats[:5])}",
            "recommendation": "Validate direct_rate_low <= direct_rate_high and positive hourly ceilings.",
        })
    if bad_teaming:
        findings.append({
            "id": "PRC-003", "severity": "medium",
            "title": f"{len(bad_teaming)} teaming agreements lack partner UEI or have invalid workshare_pct",
            "detail": f"Partners: {', '.join(str(t.get('partner_name') or t.get('id')) for t in bad_teaming[:5])}",
            "recommendation": "Record SAM.gov UEI and valid 0-100% workshare for Limitations on Subcontracting (FAR 52.219-14).",
        })
    if stale_cpi:
        findings.append({
            "id": "PRC-004", "severity": "low",
            "title": f"{len(stale_cpi)} BLS CPI escalation benchmark caches are older than 90 days",
            "detail": f"Series: {', '.join(str(c.get('series_id')) for c in stale_cpi[:5])}",
            "recommendation": "Refresh BLS CPI escalation tables quarterly before multi-year option pricing.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "pricing_model_boe_freshness",
        "title": "Pricing Model Indirect-Rate, BOE & Benchmark Freshness",
        "framework": "DCAA Cost/Pricing / FAR 15.404 / FAR 52.219-14",
        "score": score, "grade": grade,
        "summary": {
            "pricing_models": len(models),
            "unbound_models": len(unbound_models),
            "invalid_lcats": len(bad_lcats),
            "invalid_teaming_rows": len(bad_teaming),
            "stale_cpi_series": len(stale_cpi),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_pricing_model_boe_freshness_md(res: dict) -> str:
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
        lines.append("- None. Pricing models, LCAT bands, teaming UEIs, and CPI benchmarks are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/pricing-model-boe-freshness-audit")
def api_pricing_model_boe_freshness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_pricing_model_boe_freshness()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_pricing_model_boe_freshness_md(res), media_type="text/markdown")
    return JSONResponse(res)
