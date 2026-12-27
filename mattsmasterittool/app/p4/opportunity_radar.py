"""Opportunity Radar & Watchlist — Federal (SAM.gov / USAspending) and SLED RFI/RFP discovery.

Org-scoped, offline-first GovCon / Business opportunity discovery hub:
  - Saved NAICS, PSC, keyword, agency, set-aside, and state watchlists
  - Federal (SAM.gov Opportunities API JSON + USAspending incumbent/recompete lookup)
    and SLED (open-data JSON, CSV, RSS/Atom feeds + BYOK aggregator adapters for
    ContractAtlas, GovBidWire, GovTribe, HigherGov, and custom MCP connectors)
  - Deterministic deduplication across repeated ingests per organization
  - Automated deterministic fit scoring (0-100) and deadline alert buckets
    (overdue, due_7d, due_30d, future, unscheduled)
  - Human-in-UI bid/no-bid governance decisions with audit trail
  - 1-click "Promote to Capture" that idempotently creates/links:
      * bd_opps + bd_capture_plan (BD Capture)
      * bd_documents (RFP Shred)
      * matched lib_items (Proposal Library)
      * draft price_models (Pricing / BOE)
  - Formula-safe CSV and SHA-256 canonical JSON exports + full /api/v1/opportunity-radar
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Iterable, Optional, Sequence

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db
from ..db import now
from ..main import audit, render, require, user
from . import apiq
from . import tenancy as ten
from .apiq import ApiError

log = logging.getLogger("mmit.opportunity_radar")
router = APIRouter()

READ_ROLES = ("BD", "Executive", "Finance", "PM", "Proposal")
WRITE_ROLES = ("BD", "Executive", "Proposal")

VALID_JURISDICTIONS = ("federal", "local", "state")
VALID_WATCHLIST_JURISDICTIONS = ("all", "federal", "local", "state")
VALID_NOTICE_TYPES = ("Grant", "Other", "RFI", "RFP", "RFQ", "Sources Sought")
VALID_STATUSES = ("archived", "go", "new", "no_go", "promoted", "watching")
CREATABLE_STATUSES = ("new", "watching")
VALID_BID_DECISIONS = ("go", "no_go", "pending", "watch")
VALID_DEADLINE_BUCKETS = ("due_30d", "due_7d", "future", "overdue", "unscheduled")
VALID_SOURCE_KINDS = (
    "byok_aggregator",
    "federal_register",
    "grants_gov",
    "mcp_connector",
    "sam_gov",
    "sled_csv",
    "sled_open_data",
    "sled_rss",
    "usaspending",
)
VALID_PROVIDERS = (
    "ContractAtlas",
    "Custom",
    "Federal Register",
    "GovBidWire",
    "GovTribe",
    "Grants.gov",
    "HigherGov",
    "SAM.gov",
    "State/Local Open Data",
    "USAspending.gov",
)
_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

SCHEMA = """
CREATE TABLE IF NOT EXISTS opp_radar_watchlists(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    jurisdiction TEXT NOT NULL DEFAULT 'all',
    notice_types TEXT NOT NULL DEFAULT 'RFI,RFP,RFQ,Sources Sought',
    naics_codes TEXT NOT NULL DEFAULT '',
    psc_codes TEXT NOT NULL DEFAULT '',
    keywords TEXT NOT NULL DEFAULT '',
    states TEXT NOT NULL DEFAULT '',
    agencies TEXT NOT NULL DEFAULT '',
    set_asides TEXT NOT NULL DEFAULT '',
    min_value REAL NOT NULL DEFAULT 0,
    max_value REAL NOT NULL DEFAULT 0,
    min_fit_score INTEGER NOT NULL DEFAULT 50,
    active INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_opp_radar_wl_org ON opp_radar_watchlists(org_id, active);

CREATE TABLE IF NOT EXISTS opp_radar_sources(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'sam_gov',
    provider TEXT NOT NULL DEFAULT 'SAM.gov',
    jurisdiction TEXT NOT NULL DEFAULT 'federal',
    endpoint_url TEXT NOT NULL DEFAULT '',
    api_key_hint TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_sync_at TEXT NOT NULL DEFAULT '',
    last_status TEXT NOT NULL DEFAULT 'never',
    last_error TEXT NOT NULL DEFAULT '',
    items_ingested INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_opp_radar_src_org ON opp_radar_sources(org_id, enabled);

CREATE TABLE IF NOT EXISTS opp_radar_items(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    dedup_key TEXT NOT NULL,
    source_id INTEGER,
    source_kind TEXT NOT NULL DEFAULT 'sam_gov',
    provider TEXT NOT NULL DEFAULT 'SAM.gov',
    external_id TEXT NOT NULL DEFAULT '',
    solicitation_no TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    jurisdiction TEXT NOT NULL DEFAULT 'federal',
    notice_type TEXT NOT NULL DEFAULT 'RFP',
    agency TEXT NOT NULL DEFAULT '',
    sub_agency TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT '',
    naics TEXT NOT NULL DEFAULT '',
    psc TEXT NOT NULL DEFAULT '',
    set_aside TEXT NOT NULL DEFAULT '',
    est_value REAL NOT NULL DEFAULT 0,
    posted_date TEXT NOT NULL DEFAULT '',
    response_due TEXT NOT NULL DEFAULT '',
    qa_due TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}',
    raw_sha256 TEXT NOT NULL DEFAULT '',
    fit_score INTEGER NOT NULL DEFAULT 0,
    fit_breakdown TEXT NOT NULL DEFAULT '{}',
    matched_watchlists TEXT NOT NULL DEFAULT '[]',
    bid_decision TEXT NOT NULL DEFAULT 'pending',
    bid_rationale TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    incumbent_vendor TEXT NOT NULL DEFAULT '',
    incumbent_award_id TEXT NOT NULL DEFAULT '',
    incumbent_obligated REAL NOT NULL DEFAULT 0,
    incumbent_pop_end TEXT NOT NULL DEFAULT '',
    recompete_flag INTEGER NOT NULL DEFAULT 0,
    promoted_opp_id INTEGER,
    promoted_doc_id INTEGER,
    promoted_price_model_id INTEGER,
    promoted_lib_matches TEXT NOT NULL DEFAULT '[]',
    promoted_by TEXT NOT NULL DEFAULT '',
    promoted_at TEXT NOT NULL DEFAULT '',
    idem_key TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(org_id, dedup_key)
);
CREATE INDEX IF NOT EXISTS ix_opp_radar_items_org ON opp_radar_items(org_id, status, fit_score DESC);
CREATE INDEX IF NOT EXISTS ix_opp_radar_items_due ON opp_radar_items(org_id, response_due);
CREATE INDEX IF NOT EXISTS ix_opp_radar_items_idem ON opp_radar_items(org_id, idem_key);

CREATE TABLE IF NOT EXISTS opp_radar_events(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    item_id INTEGER,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_opp_radar_events_org ON opp_radar_events(org_id, id DESC);
"""

COLS_OPPORTUNITY_RADAR = [
    ("id", "Opportunity radar item identifier", "int"),
    ("org_id", "Organization identifier", "int"),
    ("dedup_key", "Deterministic deduplication key", "text"),
    ("source_kind", "Ingestion source kind", "text"),
    ("provider", "Source provider name", "text"),
    ("external_id", "Source external notice identifier", "text"),
    ("solicitation_no", "Solicitation or RFP/RFI number", "text"),
    ("title", "Opportunity title", "text"),
    ("jurisdiction", "Jurisdiction (federal, state, local)", "text"),
    ("notice_type", "Notice type (RFI, RFP, RFQ, Sources Sought, Grant, Other)", "text"),
    ("agency", "Issuing agency or municipality", "text"),
    ("state", "Two-letter state code", "text"),
    ("naics", "NAICS code", "text"),
    ("psc", "PSC code", "text"),
    ("set_aside", "Set-aside designation", "text"),
    ("est_value", "Estimated contract value in USD", "num"),
    ("posted_date", "Posted date (YYYY-MM-DD)", "text"),
    ("response_due", "Response due date (YYYY-MM-DD)", "text"),
    ("deadline_bucket", "Deadline alert bucket (overdue, due_7d, due_30d, future, unscheduled)", "text"),
    ("days_until_due", "Days until response due date", "int"),
    ("fit_score", "Automated deterministic fit score (0-100)", "int"),
    ("fit_tier", "Fit tier (Strong Fit, Review, Low Fit)", "text"),
    ("matched_watchlists", "Names of matched watchlists", "text"),
    ("bid_decision", "Human bid/no-bid decision (pending, go, no_go, watch)", "text"),
    ("status", "Workflow status (new, watching, go, no_go, promoted, archived)", "text"),
    ("incumbent_vendor", "USAspending incumbent vendor if linked", "text"),
    ("incumbent_award_id", "USAspending incumbent award ID", "text"),
    ("recompete_flag", "Whether opportunity is flagged as an active recompete", "bool"),
    ("promoted_opp_id", "Promoted BD opportunity ID in bd_opps", "int"),
    ("promoted_doc_id", "Seeded RFP Shred document ID", "int"),
    ("promoted_price_model_id", "Seeded Pricing/BOE model ID", "int"),
    ("url", "Source opportunity URL", "text"),
    ("first_seen", "First seen UTC timestamp", "text"),
    ("last_seen", "Last seen UTC timestamp", "text"),
]
KEEP_OPPORTUNITY_RADAR = {c[0] for c in COLS_OPPORTUNITY_RADAR}

COLS_OPPORTUNITY_WATCHLISTS = [
    ("id", "Watchlist identifier", "int"),
    ("org_id", "Organization identifier", "int"),
    ("name", "Watchlist name", "text"),
    ("jurisdiction", "Target jurisdiction (all, federal, state, local)", "text"),
    ("notice_types", "Comma-separated notice types", "text"),
    ("naics_codes", "Comma-separated NAICS codes", "text"),
    ("psc_codes", "Comma-separated PSC codes", "text"),
    ("keywords", "Comma-separated keywords", "text"),
    ("states", "Comma-separated two-letter state codes", "text"),
    ("agencies", "Comma-separated agencies", "text"),
    ("set_asides", "Comma-separated set-asides", "text"),
    ("min_value", "Minimum estimated value", "num"),
    ("max_value", "Maximum estimated value", "num"),
    ("min_fit_score", "Minimum fit score threshold", "int"),
    ("active", "Whether watchlist is active", "bool"),
    ("created_by", "Creator username", "text"),
    ("created_at", "Creation UTC timestamp", "text"),
]
KEEP_OPPORTUNITY_WATCHLISTS = {c[0] for c in COLS_OPPORTUNITY_WATCHLISTS}


# ---------------------------------------------------------------- Pydantic Models

class OpportunityRadarIngestIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID")
    source_kind: str = Field(default="sam_gov", description="Source kind (sam_gov, sled_open_data, sled_rss, sled_csv, byok_aggregator, mcp_connector)")
    provider: str = Field(default="SAM.gov", description="Provider label")
    external_id: str = Field(default="", max_length=160)
    solicitation_no: str = Field(default="", max_length=160)
    title: str = Field(..., min_length=2, max_length=300)
    jurisdiction: str = Field(default="federal", description="federal, state, or local")
    notice_type: str = Field(default="RFP", description="RFI, RFP, RFQ, Sources Sought, Grant, or Other")
    agency: str = Field(default="", max_length=240)
    sub_agency: str = Field(default="", max_length=240)
    state: str = Field(default="", max_length=16)
    naics: str = Field(default="", max_length=40)
    psc: str = Field(default="", max_length=40)
    set_aside: str = Field(default="", max_length=120)
    est_value: float = Field(default=0.0, ge=0.0)
    posted_date: str = Field(default="", max_length=32)
    response_due: str = Field(default="", max_length=32)
    qa_due: str = Field(default="", max_length=32)
    url: str = Field(default="", max_length=500)
    summary: str = Field(default="", max_length=8000)
    incumbent_vendor: str = Field(default="", max_length=200)
    incumbent_award_id: str = Field(default="", max_length=120)
    incumbent_obligated: float = Field(default=0.0, ge=0.0)
    incumbent_pop_end: str = Field(default="", max_length=32)
    status: str = Field(default="new", description="Initial status (new or watching)")
    bid_decision: str = Field(default="", description="Human-in-UI only; rejected via API")


class OpportunityWatchlistIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID")
    name: str = Field(..., min_length=2, max_length=160)
    jurisdiction: str = Field(default="all", description="all, federal, state, or local")
    notice_types: str = Field(default="RFI,RFP,RFQ,Sources Sought", max_length=200)
    naics_codes: str = Field(default="", max_length=300)
    psc_codes: str = Field(default="", max_length=300)
    keywords: str = Field(default="", max_length=500)
    states: str = Field(default="", max_length=160)
    agencies: str = Field(default="", max_length=300)
    set_asides: str = Field(default="", max_length=240)
    min_value: float = Field(default=0.0, ge=0.0)
    max_value: float = Field(default=0.0, ge=0.0)
    min_fit_score: int = Field(default=50, ge=0, le=100)


class OpportunityPromoteIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID")
    owner: str = Field(default="", max_length=120, description="Capture owner username")


# ---------------------------------------------------------------- DB Helpers

def _ensure_schema() -> None:
    with db.conn() as c:
        c.executescript(SCHEMA)


def _q_all(sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
    with db.conn() as c:
        rows = c.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]


def _q_one(sql: str, params: Sequence[Any] = ()) -> Optional[dict[str, Any]]:
    with db.conn() as c:
        row = c.execute(sql, tuple(params)).fetchone()
        return dict(row) if row else None


def _log_event(org_id: int, item_id: Optional[int], event_type: str, actor: str, detail: str = "") -> None:
    with db.conn() as c:
        c.execute(
            "INSERT INTO opp_radar_events(org_id, item_id, event_type, actor, detail, created_at) VALUES(?,?,?,?,?,?)",
            (int(org_id), item_id, event_type[:64], (actor or "system")[:120], detail[:500], now()),
        )


def _csv_cell(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _DANGEROUS_CSV_PREFIXES:
        return "'" + s
    return s


def _norm_date(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    m = re.match(r"^(\d{4}-\d{2}-\d{2})", s)
    if m:
        return m.group(1)
    for fmt in ("%m/%d/%Y", "%Y/%m/%d", "%b %d, %Y", "%B %d, %Y", "%a, %d %b %Y"):
        try:
            return dt.datetime.strptime(s[:25].strip(), fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return ""


def _norm_notice_type(raw: str) -> str:
    s = (raw or "").strip().lower()
    if not s:
        return "RFP"
    if "sources sought" in s or "presolicitation" in s or "special notice" in s:
        return "Sources Sought"
    if "rfi" in s or "request for information" in s:
        return "RFI"
    if "rfq" in s or "quote" in s:
        return "RFQ"
    if "grant" in s or "nofo" in s:
        return "Grant"
    if "rfp" in s or "solicitation" in s or "combined" in s or "proposal" in s or "bid" in s:
        return "RFP"
    for v in VALID_NOTICE_TYPES:
        if s == v.lower():
            return v
    return "Other"


def _norm_jurisdiction(raw: str) -> str:
    s = (raw or "").strip().lower()
    if s in VALID_JURISDICTIONS:
        return s
    if s in ("fed", "us", "usa", "sam", "sam.gov"):
        return "federal"
    if s in ("city", "county", "municipal", "municipality", "school", "k12"):
        return "local"
    if s in ("sled", "statewide"):
        return "state"
    return "federal"


def _norm_tokens(csv_text: str) -> list[str]:
    return [t.strip() for t in re.split(r"[,;\n]+", csv_text or "") if t.strip()]


def _safe_float(val: Any) -> float:
    if val is None or val == "":
        return 0.0
    if isinstance(val, (int, float)):
        return max(0.0, float(val))
    cleaned = re.sub(r"[^0-9.\-]", "", str(val))
    try:
        return max(0.0, float(cleaned))
    except ValueError:
        return 0.0


def _compute_dedup_key(jurisdiction: str, solicitation_no: str, external_id: str, title: str) -> str:
    jur = _norm_jurisdiction(jurisdiction)
    anchor = (solicitation_no or "").strip().upper() or (external_id or "").strip().upper()
    if not anchor:
        anchor = re.sub(r"\s+", " ", (title or "").strip().lower())[:120]
    raw = f"{jur}|{anchor}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def compute_deadline_info(response_due: str, today_utc: Optional[dt.date] = None) -> tuple[str, Optional[int]]:
    d_str = _norm_date(response_due)
    if not d_str:
        return "unscheduled", None
    try:
        due_d = dt.date.fromisoformat(d_str)
    except ValueError:
        return "unscheduled", None
    ref = today_utc or dt.datetime.now(dt.timezone.utc).date()
    days = (due_d - ref).days
    if days < 0:
        return "overdue", days
    if days <= 7:
        return "due_7d", days
    if days <= 30:
        return "due_30d", days
    return "future", days


def compute_recompete_flag(pop_end: str, today_utc: Optional[dt.date] = None) -> int:
    d_str = _norm_date(pop_end)
    if not d_str:
        return 0
    try:
        end_d = dt.date.fromisoformat(d_str)
    except ValueError:
        return 0
    ref = today_utc or dt.datetime.now(dt.timezone.utc).date()
    return 1 if (end_d - ref).days <= 365 else 0


# ---------------------------------------------------------------- Fit Scoring Engine

def evaluate_fit_score(
    item: dict[str, Any],
    watchlists: Sequence[dict[str, Any]],
    today_utc: Optional[dt.date] = None,
) -> tuple[int, list[str], dict[str, Any]]:
    """Deterministic 0..100 fit score against active org watchlists."""
    bucket, days = compute_deadline_info(str(item.get("response_due") or ""), today_utc=today_utc)
    haystack = " ".join(
        [
            str(item.get("title") or ""),
            str(item.get("summary") or ""),
            str(item.get("agency") or ""),
            str(item.get("sub_agency") or ""),
            str(item.get("set_aside") or ""),
        ]
    ).lower()
    item_jur = _norm_jurisdiction(str(item.get("jurisdiction") or "federal"))
    item_type = _norm_notice_type(str(item.get("notice_type") or "RFP"))
    item_naics = str(item.get("naics") or "").strip().lower()
    item_psc = str(item.get("psc") or "").strip().lower()
    item_state = str(item.get("state") or "").strip().upper()
    item_agency = str(item.get("agency") or "").strip().lower()
    item_set_aside = str(item.get("set_aside") or "").strip().lower()
    item_val = _safe_float(item.get("est_value"))

    active_wls = [w for w in watchlists if int(w.get("active", 1)) == 1]
    if not active_wls:
        base = 40
        if bucket == "overdue":
            base = max(0, base - 15)
        elif bucket in ("due_7d", "due_30d", "future"):
            base += 10
        return base, [], {"base": 40, "deadline_adj": base - 40, "reason": "No active watchlists; baseline score"}

    best_score = 0
    best_breakdown: dict[str, Any] = {}
    matched_names: list[str] = []

    for wl in sorted(active_wls, key=lambda r: (str(r.get("name") or "").lower(), int(r.get("id") or 0))):
        wl_jur = str(wl.get("jurisdiction") or "all").strip().lower()
        if wl_jur != "all" and wl_jur != item_jur:
            continue

        score = 20
        parts: dict[str, Any] = {"watchlist": wl.get("name", ""), "base": 20}

        # Notice type filter/bonus
        wl_types = {t.lower() for t in _norm_tokens(str(wl.get("notice_types") or ""))}
        if wl_types:
            if item_type.lower() in wl_types:
                score += 5
                parts["notice_type"] = 5
            else:
                continue

        # NAICS match (+25)
        wl_naics = [n.lower() for n in _norm_tokens(str(wl.get("naics_codes") or ""))]
        if wl_naics and item_naics:
            if any(item_naics.startswith(code) or code.startswith(item_naics) for code in wl_naics):
                score += 25
                parts["naics"] = 25

        # Keywords match (+20)
        wl_kws = [k.lower() for k in _norm_tokens(str(wl.get("keywords") or ""))]
        if wl_kws:
            hits = [k for k in wl_kws if k in haystack]
            if hits:
                kw_pts = min(20, 10 + 5 * (len(hits) - 1))
                score += kw_pts
                parts["keywords"] = kw_pts
                parts["keyword_hits"] = hits[:6]

        # State / Agency match (+15)
        wl_states = {s.upper() for s in _norm_tokens(str(wl.get("states") or ""))}
        wl_agencies = [a.lower() for a in _norm_tokens(str(wl.get("agencies") or ""))]
        geo_pts = 0
        if wl_states and item_state and item_state in wl_states:
            geo_pts += 10
        if wl_agencies and item_agency and any(a in item_agency for a in wl_agencies):
            geo_pts += 10
        if geo_pts:
            geo_pts = min(15, geo_pts)
            score += geo_pts
            parts["geo_agency"] = geo_pts

        # PSC / Set-Aside match (+10)
        wl_psc = [p.lower() for p in _norm_tokens(str(wl.get("psc_codes") or ""))]
        wl_sa = [s.lower() for s in _norm_tokens(str(wl.get("set_asides") or ""))]
        spec_pts = 0
        if wl_psc and item_psc and any(item_psc.startswith(p) for p in wl_psc):
            spec_pts += 5
        if wl_sa and item_set_aside and any(s in item_set_aside for s in wl_sa):
            spec_pts += 5
        if spec_pts:
            score += spec_pts
            parts["psc_set_aside"] = spec_pts

        # Value range + active deadline (+10 / -15 if overdue)
        min_v = _safe_float(wl.get("min_value"))
        max_v = _safe_float(wl.get("max_value"))
        if item_val > 0 and (min_v <= 0 or item_val >= min_v) and (max_v <= 0 or item_val <= max_v):
            score += 5
            parts["value_fit"] = 5
        if bucket == "overdue":
            score = max(0, score - 15)
            parts["deadline_adj"] = -15
        elif bucket in ("due_7d", "due_30d", "future"):
            score += 5
            parts["deadline_adj"] = 5

        score = max(0, min(100, int(score)))
        min_fit = int(wl.get("min_fit_score") or 50)
        if score >= min_fit:
            matched_names.append(str(wl.get("name") or f"Watchlist #{wl.get('id')}"))
        if score > best_score:
            best_score = score
            best_breakdown = parts

    if best_score == 0:
        best_score = 15 if bucket != "overdue" else 5
        best_breakdown = {"base": best_score, "reason": "No watchlist criteria matched"}

    return best_score, matched_names, best_breakdown


def _fit_tier(score: int) -> str:
    if score >= 75:
        return "Strong Fit"
    if score >= 50:
        return "Review"
    return "Low Fit"


def _decorate_item(row: dict[str, Any], today_utc: Optional[dt.date] = None) -> dict[str, Any]:
    out = dict(row)
    bucket, days = compute_deadline_info(str(out.get("response_due") or ""), today_utc=today_utc)
    out["deadline_bucket"] = bucket
    out["days_until_due"] = days
    out["fit_score"] = int(out.get("fit_score") or 0)
    out["fit_tier"] = _fit_tier(out["fit_score"])
    out["recompete_flag"] = bool(int(out.get("recompete_flag") or 0))
    for jcol, default in (("matched_watchlists", []), ("fit_breakdown", {}), ("promoted_lib_matches", [])):
        raw = out.get(jcol)
        if isinstance(raw, str):
            try:
                out[jcol] = json.loads(raw)
            except Exception:
                out[jcol] = default
    return out


# ---------------------------------------------------------------- Parsers (SAM.gov / SLED JSON / CSV / RSS)

def parse_sam_gov_payload(payload: Any) -> list[dict[str, Any]]:
    """Normalize SAM.gov Opportunities API v2 JSON into radar item dicts."""
    if isinstance(payload, str):
        payload = json.loads(payload)
    if isinstance(payload, dict):
        rows = payload.get("opportunitiesData") or payload.get("opportunities") or payload.get("items") or [payload]
    elif isinstance(payload, list):
        rows = payload
    else:
        return []
    out: list[dict[str, Any]] = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        title = str(r.get("title") or r.get("name") or "").strip()
        if not title:
            continue
        pop = r.get("placeOfPerformance") or {}
        st = ""
        if isinstance(pop, dict):
            st_obj = pop.get("state") or {}
            if isinstance(st_obj, dict):
                st = str(st_obj.get("code") or st_obj.get("name") or "")[:16]
            elif isinstance(st_obj, str):
                st = st_obj[:16]
        award = r.get("award") or {}
        est_val = _safe_float(r.get("est_value") or r.get("estimatedValue") or (award.get("amount") if isinstance(award, dict) else 0))
        out.append({
            "source_kind": "sam_gov",
            "provider": "SAM.gov",
            "external_id": str(r.get("noticeId") or r.get("id") or "")[:160],
            "solicitation_no": str(r.get("solicitationNumber") or r.get("solicitation_no") or "")[:160],
            "title": title[:300],
            "jurisdiction": "federal",
            "notice_type": _norm_notice_type(str(r.get("type") or r.get("baseType") or r.get("notice_type") or "RFP")),
            "agency": str(r.get("fullParentPathName") or r.get("department") or r.get("agency") or "")[:240],
            "sub_agency": str(r.get("subTier") or r.get("office") or r.get("sub_agency") or "")[:240],
            "state": st.upper()[:16],
            "naics": str(r.get("naicsCode") or r.get("naics") or "")[:40],
            "psc": str(r.get("classificationCode") or r.get("psc") or "")[:40],
            "set_aside": str(r.get("typeOfSetAsideDescription") or r.get("typeOfSetAside") or r.get("set_aside") or "")[:120],
            "est_value": est_val,
            "posted_date": _norm_date(str(r.get("postedDate") or r.get("posted_date") or "")),
            "response_due": _norm_date(str(r.get("responseDeadLine") or r.get("response_due") or r.get("dueDate") or "")),
            "qa_due": _norm_date(str(r.get("qa_due") or "")),
            "url": str(r.get("uiLink") or r.get("url") or "")[:500],
            "summary": str(r.get("description") or r.get("summary") or "")[:8000],
            "raw_json": json.dumps(r, sort_keys=True),
        })
    return out


def parse_sled_json_payload(payload: Any, provider: str = "State/Local Open Data", source_kind: str = "sled_open_data") -> list[dict[str, Any]]:
    """Normalize SLED open-data or BYOK aggregator JSON (ContractAtlas, HigherGov, GovTribe, GovBidWire)."""
    if isinstance(payload, str):
        payload = json.loads(payload)
    if isinstance(payload, dict):
        rows = payload.get("items") or payload.get("opportunities") or payload.get("results") or payload.get("data") or [payload]
    elif isinstance(payload, list):
        rows = payload
    else:
        return []
    out: list[dict[str, Any]] = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        title = str(r.get("title") or r.get("name") or r.get("solicitation_title") or "").strip()
        if not title:
            continue
        jur = _norm_jurisdiction(str(r.get("jurisdiction") or r.get("level") or "state"))
        out.append({
            "source_kind": source_kind if source_kind in VALID_SOURCE_KINDS else "sled_open_data",
            "provider": provider or str(r.get("provider") or "State/Local Open Data"),
            "external_id": str(r.get("external_id") or r.get("id") or r.get("bid_id") or "")[:160],
            "solicitation_no": str(r.get("solicitation_no") or r.get("solicitation_number") or r.get("rfp_number") or r.get("bid_number") or "")[:160],
            "title": title[:300],
            "jurisdiction": jur,
            "notice_type": _norm_notice_type(str(r.get("notice_type") or r.get("type") or r.get("category") or "RFP")),
            "agency": str(r.get("agency") or r.get("issuer") or r.get("entity") or r.get("buyer") or "")[:240],
            "sub_agency": str(r.get("sub_agency") or r.get("department") or "")[:240],
            "state": str(r.get("state") or r.get("state_code") or "").upper()[:16],
            "naics": str(r.get("naics") or r.get("naics_code") or "")[:40],
            "psc": str(r.get("psc") or r.get("nigp") or "")[:40],
            "set_aside": str(r.get("set_aside") or r.get("program") or "")[:120],
            "est_value": _safe_float(r.get("est_value") or r.get("estimated_value") or r.get("value")),
            "posted_date": _norm_date(str(r.get("posted_date") or r.get("published") or "")),
            "response_due": _norm_date(str(r.get("response_due") or r.get("due_date") or r.get("closing_date") or "")),
            "qa_due": _norm_date(str(r.get("qa_due") or r.get("questions_due") or "")),
            "url": str(r.get("url") or r.get("link") or "")[:500],
            "summary": str(r.get("summary") or r.get("description") or "")[:8000],
            "incumbent_vendor": str(r.get("incumbent_vendor") or "")[:200],
            "incumbent_award_id": str(r.get("incumbent_award_id") or "")[:120],
            "incumbent_obligated": _safe_float(r.get("incumbent_obligated")),
            "incumbent_pop_end": _norm_date(str(r.get("incumbent_pop_end") or "")),
            "raw_json": json.dumps(r, sort_keys=True),
        })
    return out


def parse_csv_payload(csv_text: str, default_jurisdiction: str = "state", provider: str = "State/Local Open Data") -> list[dict[str, Any]]:
    """Parse CSV rows from Federal or SLED portals into radar items."""
    reader = csv.DictReader(io.StringIO(csv_text or ""))
    out: list[dict[str, Any]] = []
    for raw_row in reader:
        r = {str(k or "").strip().lower(): (v or "").strip() for k, v in raw_row.items() if k is not None}
        title = r.get("title") or r.get("name") or r.get("solicitation_title") or ""
        if not title:
            continue
        out.append({
            "source_kind": "sled_csv",
            "provider": provider or "State/Local Open Data",
            "external_id": (r.get("external_id") or r.get("id") or r.get("notice_id") or "")[:160],
            "solicitation_no": (r.get("solicitation_no") or r.get("solicitation_number") or r.get("rfp_id") or r.get("bid_number") or "")[:160],
            "title": title[:300],
            "jurisdiction": _norm_jurisdiction(r.get("jurisdiction") or r.get("level") or default_jurisdiction),
            "notice_type": _norm_notice_type(r.get("notice_type") or r.get("type") or "RFP"),
            "agency": (r.get("agency") or r.get("buyer") or r.get("entity") or "")[:240],
            "sub_agency": (r.get("sub_agency") or r.get("department") or "")[:240],
            "state": (r.get("state") or r.get("state_code") or "").upper()[:16],
            "naics": (r.get("naics") or r.get("naics_code") or "")[:40],
            "psc": (r.get("psc") or r.get("nigp") or "")[:40],
            "set_aside": (r.get("set_aside") or "")[:120],
            "est_value": _safe_float(r.get("est_value") or r.get("value") or r.get("estimated_value")),
            "posted_date": _norm_date(r.get("posted_date") or r.get("published") or ""),
            "response_due": _norm_date(r.get("response_due") or r.get("due_date") or r.get("closing_date") or ""),
            "qa_due": _norm_date(r.get("qa_due") or ""),
            "url": (r.get("url") or r.get("link") or "")[:500],
            "summary": (r.get("summary") or r.get("description") or "")[:8000],
            "raw_json": json.dumps(r, sort_keys=True),
        })
    return out


def parse_rss_payload(xml_text: str, default_jurisdiction: str = "state", provider: str = "State/Local Open Data") -> list[dict[str, Any]]:
    """Parse RSS 2.0 or Atom XML procurement feed (stdlib ElementTree, no external deps)."""
    if not (xml_text or "").strip():
        return []
    # Reject DOCTYPE / entity expansion attempts for XXE safety
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        raise ValueError("XML feeds containing DOCTYPE or ENTITY declarations are rejected")
    from ..safe_xml import safe_fromstring
    root = safe_fromstring(xml_text.strip())
    out: list[dict[str, Any]] = []

    def _txt(el: ET.Element, *tags: str) -> str:
        for t in tags:
            child = el.find(t)
            if child is not None and child.text:
                return child.text.strip()
            for c in el:
                if c.tag.endswith("}" + t) and c.text:
                    return c.text.strip()
        return ""

    items = root.findall(".//item")
    if not items:
        items = [el for el in root.iter() if el.tag.endswith("}entry") or el.tag == "entry"]

    for el in items:
        title = _txt(el, "title")
        if not title:
            continue
        link = _txt(el, "link")
        if not link:
            for c in el:
                if c.tag.endswith("}link") or c.tag == "link":
                    href = c.attrib.get("href", "").strip()
                    if href:
                        link = href
                        break
        guid = _txt(el, "guid", "id") or link
        desc = _txt(el, "description", "summary", "content")
        pub = _txt(el, "pubDate", "published", "updated")
        # Extract solicitation number or state hints if embedded
        sol_match = re.search(r"\b(?:RFP|RFI|RFQ|IFB|SOL)[-\s#]*([A-Z0-9\-]{3,24})\b", title, re.I)
        sol_no = sol_match.group(0).strip() if sol_match else ""
        out.append({
            "source_kind": "sled_rss",
            "provider": provider or "State/Local Open Data",
            "external_id": guid[:160],
            "solicitation_no": sol_no[:160],
            "title": title[:300],
            "jurisdiction": _norm_jurisdiction(default_jurisdiction),
            "notice_type": _norm_notice_type(title),
            "agency": _txt(el, "author", "category")[:240],
            "sub_agency": "",
            "state": "",
            "naics": "",
            "psc": "",
            "set_aside": "",
            "est_value": 0.0,
            "posted_date": _norm_date(pub),
            "response_due": "",
            "qa_due": "",
            "url": link[:500],
            "summary": desc[:8000],
            "raw_json": json.dumps({"title": title, "link": link, "guid": guid, "pub": pub}, sort_keys=True),
        })
    return out


# ---------------------------------------------------------------- Core Business Logic

def list_watchlists(org_id: int) -> list[dict[str, Any]]:
    _ensure_schema()
    rows = _q_all(
        "SELECT * FROM opp_radar_watchlists WHERE org_id=? ORDER BY LOWER(name) ASC, id ASC",
        (int(org_id),),
    )
    for r in rows:
        r["active"] = bool(int(r.get("active") or 0))
    return rows


def create_watchlist(
    org_id: int,
    *,
    name: str,
    jurisdiction: str = "all",
    notice_types: str = "RFI,RFP,RFQ,Sources Sought",
    naics_codes: str = "",
    psc_codes: str = "",
    keywords: str = "",
    states: str = "",
    agencies: str = "",
    set_asides: str = "",
    min_value: float = 0.0,
    max_value: float = 0.0,
    min_fit_score: int = 50,
    actor: str = "system",
) -> dict[str, Any]:
    _ensure_schema()
    nm = (name or "").strip()
    if len(nm) < 2:
        raise ValueError("Watchlist name must be at least 2 characters")
    jur = (jurisdiction or "all").strip().lower()
    if jur not in VALID_WATCHLIST_JURISDICTIONS:
        raise ValueError(f"jurisdiction must be one of {', '.join(VALID_WATCHLIST_JURISDICTIONS)}")
    ts = now()
    with db.conn() as c:
        cur = c.execute(
            """INSERT INTO opp_radar_watchlists(
                org_id, name, jurisdiction, notice_types, naics_codes, psc_codes,
                keywords, states, agencies, set_asides, min_value, max_value,
                min_fit_score, active, created_by, created_at, updated_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)""",
            (
                int(org_id),
                nm[:160],
                jur,
                (notice_types or "RFI,RFP,RFQ,Sources Sought")[:200],
                (naics_codes or "")[:300],
                (psc_codes or "")[:300],
                (keywords or "")[:500],
                ",".join(s.upper() for s in _norm_tokens(states))[:160],
                (agencies or "")[:300],
                (set_asides or "")[:240],
                _safe_float(min_value),
                _safe_float(max_value),
                max(0, min(100, int(min_fit_score))),
                (actor or "system")[:120],
                ts,
                ts,
            ),
        )
        wid = int(cur.lastrowid)
    rescore_org_items(int(org_id))
    _log_event(int(org_id), None, "watchlist_created", actor, f"Watchlist '{nm}' created")
    row = _q_one("SELECT * FROM opp_radar_watchlists WHERE id=?", (wid,))
    assert row is not None
    row["active"] = bool(int(row.get("active") or 0))
    return row


def delete_watchlist(org_id: int, wid: int, actor: str = "system") -> bool:
    _ensure_schema()
    existing = _q_one("SELECT id, name FROM opp_radar_watchlists WHERE id=? AND org_id=?", (int(wid), int(org_id)))
    if not existing:
        return False
    with db.conn() as c:
        c.execute("DELETE FROM opp_radar_watchlists WHERE id=? AND org_id=?", (int(wid), int(org_id)))
    rescore_org_items(int(org_id))
    _log_event(int(org_id), None, "watchlist_deleted", actor, f"Watchlist '{existing['name']}' removed")
    return True


def list_sources(org_id: int) -> list[dict[str, Any]]:
    _ensure_schema()
    rows = _q_all(
        "SELECT * FROM opp_radar_sources WHERE org_id=? ORDER BY LOWER(provider) ASC, LOWER(name) ASC",
        (int(org_id),),
    )
    for r in rows:
        r["enabled"] = bool(int(r.get("enabled") or 0))
    return rows


def create_source(
    org_id: int,
    *,
    name: str,
    source_kind: str = "sam_gov",
    provider: str = "SAM.gov",
    jurisdiction: str = "federal",
    endpoint_url: str = "",
    api_key_hint: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    _ensure_schema()
    nm = (name or "").strip()
    if len(nm) < 2:
        raise ValueError("Source name must be at least 2 characters")
    sk = (source_kind or "sam_gov").strip().lower()
    if sk not in VALID_SOURCE_KINDS:
        raise ValueError(f"source_kind must be one of {', '.join(VALID_SOURCE_KINDS)}")
    jur = _norm_jurisdiction(jurisdiction)
    url = (endpoint_url or "").strip()[:500]
    if url and not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("endpoint_url must start with https:// or http://")
    # Never store full raw API keys in DB — mask to last 4 chars or env ref
    hint = (api_key_hint or "").strip()
    if hint and not hint.startswith("env:") and len(hint) > 6:
        hint = "****" + hint[-4:]
    ts = now()
    with db.conn() as c:
        cur = c.execute(
            """INSERT INTO opp_radar_sources(
                org_id, name, source_kind, provider, jurisdiction, endpoint_url,
                api_key_hint, enabled, last_sync_at, last_status, last_error,
                items_ingested, created_by, created_at
            ) VALUES(?,?,?,?,?,?,?,1,'','configured','',0,?,?)""",
            (int(org_id), nm[:160], sk, (provider or "Custom")[:120], jur, url, hint[:64], (actor or "system")[:120], ts),
        )
        sid = int(cur.lastrowid)
    _log_event(int(org_id), None, "source_created", actor, f"Configured source '{nm}' ({provider})")
    row = _q_one("SELECT * FROM opp_radar_sources WHERE id=?", (sid,))
    assert row is not None
    row["enabled"] = bool(int(row.get("enabled") or 0))
    return row


def ingest_opportunity_item(
    org_id: int,
    item: dict[str, Any],
    *,
    source_id: Optional[int] = None,
    actor: str = "system",
    idem_key: str = "",
) -> tuple[dict[str, Any], bool]:
    """Ingest or deduplicate-update a single opportunity item. Returns (item_dict, replayed_or_deduped)."""
    _ensure_schema()
    org_i = int(org_id)
    if idem_key:
        existing_idem = _q_one(
            "SELECT * FROM opp_radar_items WHERE org_id=? AND idem_key=?",
            (org_i, idem_key[:128]),
        )
        if existing_idem:
            return _decorate_item(existing_idem), True

    title = str(item.get("title") or "").strip()
    if len(title) < 2:
        raise ValueError("Opportunity title must be at least 2 characters")
    jur = _norm_jurisdiction(str(item.get("jurisdiction") or "federal"))
    ntype = _norm_notice_type(str(item.get("notice_type") or "RFP"))
    sk = str(item.get("source_kind") or "sam_gov").strip().lower()
    if sk not in VALID_SOURCE_KINDS:
        sk = "sled_open_data" if jur != "federal" else "sam_gov"
    provider = str(item.get("provider") or ("SAM.gov" if jur == "federal" else "State/Local Open Data"))[:120]
    ext_id = str(item.get("external_id") or "").strip()[:160]
    sol_no = str(item.get("solicitation_no") or "").strip()[:160]
    status = str(item.get("status") or "new").strip().lower()
    if status not in CREATABLE_STATUSES:
        status = "new"

    dedup_key = _compute_dedup_key(jur, sol_no, ext_id, title)
    raw_json = item.get("raw_json") if isinstance(item.get("raw_json"), str) else json.dumps(item, sort_keys=True)
    raw_sha256 = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

    wls = list_watchlists(org_i)
    candidate = {
        "title": title,
        "summary": str(item.get("summary") or "")[:8000],
        "agency": str(item.get("agency") or "")[:240],
        "sub_agency": str(item.get("sub_agency") or "")[:240],
        "jurisdiction": jur,
        "notice_type": ntype,
        "state": str(item.get("state") or "").upper()[:16],
        "naics": str(item.get("naics") or "").strip()[:40],
        "psc": str(item.get("psc") or "").strip()[:40],
        "set_aside": str(item.get("set_aside") or "").strip()[:120],
        "est_value": _safe_float(item.get("est_value")),
        "response_due": _norm_date(str(item.get("response_due") or "")),
    }
    fit_score, matched_wls, breakdown = evaluate_fit_score(candidate, wls)
    pop_end = _norm_date(str(item.get("incumbent_pop_end") or ""))
    recompete = compute_recompete_flag(pop_end)
    ts = now()

    existing = _q_one(
        "SELECT * FROM opp_radar_items WHERE org_id=? AND dedup_key=?",
        (org_i, dedup_key),
    )
    if existing:
        with db.conn() as c:
            c.execute(
                """UPDATE opp_radar_items SET
                    title=?, agency=COALESCE(NULLIF(?,''), agency),
                    sub_agency=COALESCE(NULLIF(?,''), sub_agency),
                    state=COALESCE(NULLIF(?,''), state),
                    naics=COALESCE(NULLIF(?,''), naics),
                    psc=COALESCE(NULLIF(?,''), psc),
                    set_aside=COALESCE(NULLIF(?,''), set_aside),
                    est_value=CASE WHEN ? > 0 THEN ? ELSE est_value END,
                    response_due=COALESCE(NULLIF(?,''), response_due),
                    qa_due=COALESCE(NULLIF(?,''), qa_due),
                    url=COALESCE(NULLIF(?,''), url),
                    summary=COALESCE(NULLIF(?,''), summary),
                    raw_json=?, raw_sha256=?,
                    fit_score=?, fit_breakdown=?, matched_watchlists=?,
                    incumbent_vendor=COALESCE(NULLIF(?,''), incumbent_vendor),
                    incumbent_award_id=COALESCE(NULLIF(?,''), incumbent_award_id),
                    incumbent_obligated=CASE WHEN ? > 0 THEN ? ELSE incumbent_obligated END,
                    incumbent_pop_end=COALESCE(NULLIF(?,''), incumbent_pop_end),
                    recompete_flag=CASE WHEN ? = 1 THEN 1 ELSE recompete_flag END,
                    last_seen=?
                WHERE id=? AND org_id=?""",
                (
                    title[:300],
                    candidate["agency"],
                    candidate["sub_agency"],
                    candidate["state"],
                    candidate["naics"],
                    candidate["psc"],
                    candidate["set_aside"],
                    candidate["est_value"],
                    candidate["est_value"],
                    candidate["response_due"],
                    _norm_date(str(item.get("qa_due") or "")),
                    str(item.get("url") or "")[:500],
                    candidate["summary"],
                    raw_json,
                    raw_sha256,
                    fit_score,
                    json.dumps(breakdown, sort_keys=True),
                    json.dumps(matched_wls),
                    str(item.get("incumbent_vendor") or "")[:200],
                    str(item.get("incumbent_award_id") or "")[:120],
                    _safe_float(item.get("incumbent_obligated")),
                    _safe_float(item.get("incumbent_obligated")),
                    pop_end,
                    recompete,
                    ts,
                    int(existing["id"]),
                    org_i,
                ),
            )
        refreshed = _q_one("SELECT * FROM opp_radar_items WHERE id=?", (int(existing["id"]),))
        assert refreshed is not None
        return _decorate_item(refreshed), True

    with db.conn() as c:
        cur = c.execute(
            """INSERT INTO opp_radar_items(
                org_id, dedup_key, source_id, source_kind, provider, external_id,
                solicitation_no, title, jurisdiction, notice_type, agency, sub_agency,
                state, naics, psc, set_aside, est_value, posted_date, response_due,
                qa_due, url, summary, raw_json, raw_sha256, fit_score, fit_breakdown,
                matched_watchlists, bid_decision, status, incumbent_vendor,
                incumbent_award_id, incumbent_obligated, incumbent_pop_end,
                recompete_flag, idem_key, first_seen, last_seen
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?,?,?,?,?,?)""",
            (
                org_i,
                dedup_key,
                source_id,
                sk,
                provider,
                ext_id,
                sol_no,
                title[:300],
                jur,
                ntype,
                candidate["agency"],
                candidate["sub_agency"],
                candidate["state"],
                candidate["naics"],
                candidate["psc"],
                candidate["set_aside"],
                candidate["est_value"],
                _norm_date(str(item.get("posted_date") or "")),
                candidate["response_due"],
                _norm_date(str(item.get("qa_due") or "")),
                str(item.get("url") or "")[:500],
                candidate["summary"],
                raw_json,
                raw_sha256,
                fit_score,
                json.dumps(breakdown, sort_keys=True),
                json.dumps(matched_wls),
                status,
                str(item.get("incumbent_vendor") or "")[:200],
                str(item.get("incumbent_award_id") or "")[:120],
                _safe_float(item.get("incumbent_obligated")),
                pop_end,
                recompete,
                idem_key[:128],
                ts,
                ts,
            ),
        )
        new_id = int(cur.lastrowid)
        if source_id is not None:
            c.execute(
                "UPDATE opp_radar_sources SET last_sync_at=?, last_status='ok', items_ingested=items_ingested+1 WHERE id=? AND org_id=?",
                (ts, int(source_id), org_i),
            )
    _log_event(org_i, new_id, "ingested", actor, f"Ingested {jur}/{ntype} '{title[:80]}' (fit={fit_score})")
    created = _q_one("SELECT * FROM opp_radar_items WHERE id=?", (new_id,))
    assert created is not None
    return _decorate_item(created), False


def ingest_opportunity_batch(
    org_id: int,
    items: Sequence[dict[str, Any]],
    *,
    source_id: Optional[int] = None,
    actor: str = "system",
) -> dict[str, Any]:
    """Batch-ingest normalized opportunity dicts (shared hook for UI, API, and BYO MCP connectors)."""
    created_n = 0
    deduped_n = 0
    results: list[dict[str, Any]] = []
    for raw in items:
        rec, replayed = ingest_opportunity_item(org_id, raw, source_id=source_id, actor=actor)
        results.append(rec)
        if replayed:
            deduped_n += 1
        else:
            created_n += 1
    return {
        "ingested": created_n,
        "deduped": deduped_n,
        "total": len(results),
        "items": results,
    }


def rescore_org_items(org_id: int) -> int:
    _ensure_schema()
    org_i = int(org_id)
    wls = list_watchlists(org_i)
    rows = _q_all("SELECT * FROM opp_radar_items WHERE org_id=?", (org_i,))
    updated = 0
    with db.conn() as c:
        for r in rows:
            score, matched, breakdown = evaluate_fit_score(r, wls)
            c.execute(
                "UPDATE opp_radar_items SET fit_score=?, fit_breakdown=?, matched_watchlists=? WHERE id=? AND org_id=?",
                (score, json.dumps(breakdown, sort_keys=True), json.dumps(matched), int(r["id"]), org_i),
            )
            updated += 1
    return updated


def record_bid_decision(
    org_id: int,
    item_id: int,
    *,
    decision: str,
    rationale: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Human-in-UI bid/no-bid governance decision."""
    _ensure_schema()
    org_i = int(org_id)
    dec = (decision or "").strip().lower()
    if dec not in VALID_BID_DECISIONS:
        raise ValueError(f"decision must be one of {', '.join(VALID_BID_DECISIONS)}")
    existing = _q_one("SELECT * FROM opp_radar_items WHERE id=? AND org_id=?", (int(item_id), org_i))
    if not existing:
        raise LookupError("Opportunity item not found")
    new_status = existing["status"]
    if existing["status"] != "promoted":
        if dec == "go":
            new_status = "go"
        elif dec == "no_go":
            new_status = "no_go"
        elif dec == "watch":
            new_status = "watching"
    ts = now()
    with db.conn() as c:
        c.execute(
            """UPDATE opp_radar_items
               SET bid_decision=?, bid_rationale=?, decided_by=?, decided_at=?, status=?
               WHERE id=? AND org_id=?""",
            (dec, (rationale or "")[:1000], (actor or "system")[:120], ts, new_status, int(item_id), org_i),
        )
    _log_event(org_i, int(item_id), f"bid_{dec}", actor, (rationale or f"Marked {dec}")[:300])
    audit({"username": actor}, f"opp_radar.bid_decision item={item_id} decision={dec}")
    row = _q_one("SELECT * FROM opp_radar_items WHERE id=?", (int(item_id),))
    assert row is not None
    return _decorate_item(row)


def attach_incumbent_data(
    org_id: int,
    item_id: int,
    *,
    incumbent_vendor: str,
    incumbent_award_id: str = "",
    incumbent_obligated: float = 0.0,
    incumbent_pop_end: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Attach USAspending.gov incumbent & recompete intelligence to an opportunity."""
    _ensure_schema()
    org_i = int(org_id)
    existing = _q_one("SELECT * FROM opp_radar_items WHERE id=? AND org_id=?", (int(item_id), org_i))
    if not existing:
        raise LookupError("Opportunity item not found")
    pop_end = _norm_date(incumbent_pop_end)
    recompete = compute_recompete_flag(pop_end) or (1 if incumbent_vendor.strip() else 0)
    with db.conn() as c:
        c.execute(
            """UPDATE opp_radar_items
               SET incumbent_vendor=?, incumbent_award_id=?, incumbent_obligated=?,
                   incumbent_pop_end=?, recompete_flag=?, last_seen=?
               WHERE id=? AND org_id=?""",
            (
                (incumbent_vendor or "").strip()[:200],
                (incumbent_award_id or "").strip()[:120],
                _safe_float(incumbent_obligated),
                pop_end,
                recompete,
                now(),
                int(item_id),
                org_i,
            ),
        )
    _log_event(
        org_i,
        int(item_id),
        "incumbent_linked",
        actor,
        f"USAspending incumbent '{incumbent_vendor[:80]}' (award={incumbent_award_id[:40]}, pop_end={pop_end})",
    )
    row = _q_one("SELECT * FROM opp_radar_items WHERE id=?", (int(item_id),))
    assert row is not None
    return _decorate_item(row)



def _https_only_open(req, timeout: float = 15.0):
    """Open a urllib Request only when its URL uses the https scheme.

    The scheme is checked immediately before the connection is opened, so file:/, ftp:/, http:/ or custom-scheme
    URLs are refused with ValueError. Only an HTTPS-capable opener is built."""
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    if urllib.parse.urlparse(url).scheme != "https":
        raise ValueError("source_url_not_https")
    return urllib.request.build_opener(urllib.request.HTTPSHandler()).open(req, timeout=timeout)


GRANTS_GOV_SEARCH2_URL = "https://api.grants.gov/v1/api/search2"


def parse_grants_gov_payload(payload: Any) -> list[dict[str, Any]]:
    """Parse a Grants.gov search2 JSON response (data.oppHits or oppHits) into normalized radar items."""
    obj = json.loads(payload) if isinstance(payload, str) else payload
    if not isinstance(obj, dict):
        return []
    data = obj.get("data") if isinstance(obj.get("data"), dict) else obj
    hits = data.get("oppHits") if isinstance(data, dict) else []
    if not isinstance(hits, list):
        return []
    out: list[dict[str, Any]] = []
    for h in hits:
        if not isinstance(h, dict):
            continue
        title = str(h.get("title") or "").strip()
        if not title:
            continue
        opp_id = str(h.get("id") or "").strip()
        number = str(h.get("number") or opp_id).strip()
        agency = str(h.get("agencyName") or h.get("agencyCode") or h.get("agency") or "").strip()
        status = str(h.get("oppStatus") or "").strip()
        alns = h.get("alnist") or []
        aln_str = ", ".join(str(x) for x in alns[:5]) if isinstance(alns, list) else str(alns or "")
        summary_parts = []
        if status:
            summary_parts.append(f"Status: {status}")
        if aln_str:
            summary_parts.append(f"ALN/CFDA: {aln_str}")
        if h.get("docType"):
            summary_parts.append(f"Type: {h['docType']}")
        out.append({
            "source_kind": "grants_gov",
            "provider": "Grants.gov",
            "external_id": opp_id,
            "solicitation_no": number,
            "title": title,
            "jurisdiction": "federal",
            "notice_type": "Grant",
            "agency": agency,
            "state": "",
            "naics": "",
            "psc": "",
            "set_aside": "",
            "est_value": 0.0,
            "posted_date": _norm_date(str(h.get("openDate") or "")),
            "response_due": _norm_date(str(h.get("closeDate") or "")),
            "url": f"https://www.grants.gov/search-results-detail/{opp_id}" if opp_id else "",
            "summary": " | ".join(summary_parts),
        })
    return out


def sync_grants_gov_live(
    org_id: int,
    *,
    keyword: str = "cybersecurity",
    opp_statuses: str = "posted",
    rows: int = 25,
    timeout: float = 15.0,
    actor: str = "system",
    fetch=None,
) -> dict[str, Any]:
    """Opt-in live query against the keyless public Grants.gov search2 API and idempotent ingest."""
    _ensure_schema()
    kw = (keyword or "").strip()[:120]
    st = (opp_statuses or "posted").strip()[:40]
    lim = max(1, min(int(rows or 25), 100))
    req_body = {"keyword": kw, "oppStatuses": st, "rows": lim}
    if fetch is not None:
        raw_payload = fetch(req_body)
    else:
        req = urllib.request.Request(
            GRANTS_GOV_SEARCH2_URL,
            data=json.dumps(req_body).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "MMIT-Opportunity-Radar/0.68"},
            method="POST",
        )
        with _https_only_open(req, timeout) as resp:
            raw_payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    parsed = parse_grants_gov_payload(raw_payload)
    res = ingest_opportunity_batch(int(org_id), parsed, actor=actor) if parsed else {"ingested": 0, "deduped": 0, "items": []}
    hit_count = 0
    if isinstance(raw_payload, dict):
        d = raw_payload.get("data") if isinstance(raw_payload.get("data"), dict) else raw_payload
        hit_count = int(d.get("hitCount") or len(parsed))
    return {
        "keyword": kw,
        "opp_statuses": st,
        "hit_count": hit_count,
        "fetched": len(parsed),
        "ingested": res["ingested"],
        "deduped": res["deduped"],
    }



FEDERAL_REGISTER_URL = "https://www.federalregister.gov/api/v1/documents.json"


def parse_federal_register_payload(payload: Any) -> list[dict[str, Any]]:
    """Parse a Federal Register API documents.json response into normalized regulatory alert items."""
    obj = json.loads(payload) if isinstance(payload, str) else payload
    if not isinstance(obj, dict):
        return []
    results = obj.get("results") or []
    if not isinstance(results, list):
        return []
    out: list[dict[str, Any]] = []
    for d in results:
        if not isinstance(d, dict):
            continue
        title = str(d.get("title") or "").strip()
        if not title:
            continue
        doc_no = str(d.get("document_number") or "").strip()
        agencies = [str(a.get("name") or a.get("raw_name") or "") for a in (d.get("agencies") or []) if isinstance(a, dict)]
        agency = ", ".join(x for x in agencies if x)[:160]
        doc_type = str(d.get("type") or "Rule").strip()
        abstract = str(d.get("abstract") or "").strip()
        summary = f"[{doc_type}] {abstract}" if abstract else f"Federal Register {doc_type} ({doc_no})"
        out.append({
            "source_kind": "federal_register",
            "provider": "Federal Register",
            "external_id": doc_no,
            "solicitation_no": doc_no,
            "title": title,
            "jurisdiction": "federal",
            "notice_type": "Other",
            "agency": agency,
            "state": "",
            "naics": "",
            "psc": "",
            "set_aside": "",
            "est_value": 0.0,
            "posted_date": _norm_date(str(d.get("publication_date") or "")),
            "response_due": _norm_date(str(d.get("comments_close_on") or "")),
            "url": str(d.get("html_url") or ""),
            "summary": summary[:600],
        })
    return out


def sync_federal_register_live(
    org_id: int,
    *,
    term: str = "CMMC OR DFARS cybersecurity",
    per_page: int = 10,
    timeout: float = 15.0,
    actor: str = "system",
    fetch=None,
) -> dict[str, Any]:
    """Opt-in live query against the keyless Federal Register API for FAR/DFARS/CMMC/NIST rule alerts."""
    _ensure_schema()
    q_term = (term or "CMMC OR DFARS cybersecurity").strip()[:160]
    lim = max(1, min(int(per_page or 10), 50))
    params = urllib.parse.urlencode({"conditions[term]": q_term, "per_page": str(lim)})
    if fetch is not None:
        raw_payload = fetch({"term": q_term, "per_page": lim})
    else:
        req = urllib.request.Request(
            f"{FEDERAL_REGISTER_URL}?{params}",
            headers={"Accept": "application/json", "User-Agent": "MMIT-Opportunity-Radar/0.69"},
            method="GET",
        )
        with _https_only_open(req, timeout) as resp:
            raw_payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    parsed = parse_federal_register_payload(raw_payload)
    res = ingest_opportunity_batch(int(org_id), parsed, actor=actor) if parsed else {"ingested": 0, "deduped": 0, "items": []}
    total_count = int(raw_payload.get("count") or len(parsed)) if isinstance(raw_payload, dict) else len(parsed)
    return {
        "term": q_term,
        "total_count": total_count,
        "fetched": len(parsed),
        "ingested": res["ingested"],
        "deduped": res["deduped"],
    }


def lookup_usaspending_live(keyword: str, naics: str = "", timeout: float = 8.0) -> list[dict[str, Any]]:
    """Opt-in live query against the keyless public USAspending.gov spending_by_award API."""
    filters: dict[str, Any] = {"award_type_codes": ["A", "B", "C", "D"]}
    if keyword.strip():
        filters["keywords"] = [keyword.strip()[:120]]
    if naics.strip():
        filters["naics_codes"] = {"require": [naics.strip()[:6]]}
    body = json.dumps({
        "fields": ["Award ID", "Recipient Name", "Award Amount", "End Date", "Awarding Agency"],
        "filters": filters,
        "limit": 5,
        "page": 1,
        "sort": "Award Amount",
        "order": "desc",
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://api.usaspending.gov/api/v2/search/spending_by_award/",
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "MMIT-Opportunity-Radar/0.63"},
        method="POST",
    )
    with _https_only_open(req, timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    out: list[dict[str, Any]] = []
    for r in data.get("results") or []:
        out.append({
            "incumbent_award_id": str(r.get("Award ID") or ""),
            "incumbent_vendor": str(r.get("Recipient Name") or ""),
            "incumbent_obligated": _safe_float(r.get("Award Amount")),
            "incumbent_pop_end": _norm_date(str(r.get("End Date") or "")),
            "agency": str(r.get("Awarding Agency") or ""),
        })
    return out


# ---------------------------------------------------------------- 1-Click Promote to Capture (E-03 / E-04 / E-05)

def promote_to_capture(
    org_id: int,
    item_id: int,
    *,
    actor: str = "system",
    owner: str = "",
) -> dict[str, Any]:
    """Idempotently promote a radar opportunity into BD Capture + RFP Shred + Proposal Library + E-05 Pricing."""
    _ensure_schema()
    org_i = int(org_id)
    item = _q_one("SELECT * FROM opp_radar_items WHERE id=? AND org_id=?", (int(item_id), org_i))
    if not item:
        raise LookupError("Opportunity item not found")

    # Idempotent guard: return existing promotion if already linked to a live bd_opps row
    if item.get("promoted_opp_id"):
        existing_opp = _q_one("SELECT id, number, name FROM bd_opps WHERE id=?", (int(item["promoted_opp_id"]),))
        if existing_opp:
            dec = _decorate_item(item)
            return {
                "already_promoted": True,
                "item": dec,
                "opp_id": int(existing_opp["id"]),
                "opp_number": existing_opp["number"],
                "doc_id": item.get("promoted_doc_id"),
                "price_model_id": item.get("promoted_price_model_id"),
                "library_matches": dec.get("promoted_lib_matches") or [],
                "links": _promotion_links(int(existing_opp["id"])),
            }

    ts = now()
    capture_owner = (owner or actor or "system")[:120]
    yr = dt.datetime.now(dt.timezone.utc).year
    opp_num = f"OPP-{yr}-R{int(item_id):04d}"

    with db.conn() as c:
        # Ensure unique opportunity number even across re-seeds
        if c.execute("SELECT 1 FROM bd_opps WHERE number=?", (opp_num,)).fetchone():
            opp_num = f"OPP-{yr}-R{int(item_id)}-{int(dt.datetime.now(dt.timezone.utc).timestamp()) % 10000}"

        p_win = max(15, min(90, int(item.get("fit_score") or 50)))
        scope_lines = [
            f"Source: {item['provider']} ({item['jurisdiction'].upper()} {item['notice_type']})",
            f"NAICS: {item['naics'] or 'N/A'} | PSC: {item['psc'] or 'N/A'} | Set-Aside: {item['set_aside'] or 'Open'}",
        ]
        if item.get("incumbent_vendor"):
            scope_lines.append(
                f"Incumbent: {item['incumbent_vendor']} (Award {item['incumbent_award_id'] or 'N/A'}, PoP end {item['incumbent_pop_end'] or 'N/A'})"
            )
        if item.get("summary"):
            scope_lines.append("")
            scope_lines.append(str(item["summary"])[:4000])
        scope_text = "\n".join(scope_lines)

        # 1. Create bd_opps (Proposals & Capture Pipeline)
        cur = c.execute(
            """INSERT INTO bd_opps(
                org_id, number, name, customer_name, opp_type, stage, solicitation_no,
                est_value, p_win, owner, due_ts, qa_deadline, scope_summary, created, created_by
            ) VALUES(?,?,?,?,?,'Qualified',?,?,?,?,?,?,?,?,?)""",
            (
                org_i,
                opp_num,
                str(item["title"])[:200],
                str(item["agency"] or item["state"] or "Public Sector")[:200],
                str(item["notice_type"] or "RFP")[:40],
                str(item["solicitation_no"] or item["external_id"] or "")[:120],
                _safe_float(item.get("est_value")),
                p_win,
                capture_owner,
                str(item.get("response_due") or ""),
                str(item.get("qa_due") or ""),
                scope_text,
                ts,
                (actor or "system")[:120],
            ),
        )
        opp_id = int(cur.lastrowid)

        # 2. Seed bd_capture_plan (Capture Plan)
        competitors = []
        if item.get("incumbent_vendor"):
            competitors.append({"name": item["incumbent_vendor"], "role": "Incumbent", "award_id": item.get("incumbent_award_id") or ""})
        c.execute(
            """INSERT OR REPLACE INTO bd_capture_plan(
                opp_id, customer_priorities, win_themes, discriminators, competitors,
                teaming, risks, actions, updated_by, ts
            ) VALUES(?,?,?,?,?,'[]',?,'[]',?,?)""",
            (
                opp_id,
                f"Agency: {item['agency'] or 'TBD'} | Jurisdiction: {item['jurisdiction']} {item['state']}".strip(),
                f"Automated Opportunity Radar fit score {item['fit_score']}/100 ({_fit_tier(int(item['fit_score'] or 0))})",
                f"NAICS {item['naics'] or 'N/A'} | Set-Aside: {item['set_aside'] or 'Full & Open'}",
                json.dumps(competitors),
                f"Response due {item['response_due'] or 'TBD'}",
                (actor or "system")[:120],
                ts,
            ),
        )

        # 3. Seed RFP Shred (bd_documents) ready for shredding
        doc_id: Optional[int] = None
        if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='bd_documents'").fetchone():
            doc_body = f"Solicitation: {item['solicitation_no'] or item['external_id'] or opp_num}\nTitle: {item['title']}\n{scope_text}"
            doc_sha = hashlib.sha256(doc_body.encode("utf-8")).hexdigest()
            doc_filename = re.sub(r"[^A-Za-z0-9._\-]+", "_", (item["solicitation_no"] or opp_num))[:64] + ".txt"
            dcur = c.execute(
                """INSERT INTO bd_documents(
                    org_id, opp_id, kind, version, filename, sha256, uploaded_by, ts, extracted_text, ocr_used
                ) VALUES(?,?,?,'1.0',?,?,?,?,?,0)""",
                (
                    org_i,
                    opp_id,
                    str(item["notice_type"] or "RFP")[:32],
                    doc_filename,
                    doc_sha,
                    (actor or "system")[:120],
                    ts,
                    doc_body,
                ),
            )
            doc_id = int(dcur.lastrowid)

        # 4. Match Proposal Library items (lib_items)
        lib_matches: list[dict[str, Any]] = []
        if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='lib_items'").fetchone():
            terms = [t.lower() for t in re.findall(r"[A-Za-z0-9]{4,}", f"{item['title']} {item['naics']} {item['agency']}")][:8]
            lib_rows = c.execute(
                "SELECT id, title, kind FROM lib_items WHERE org_id=? ORDER BY id DESC LIMIT 100",
                (org_i,),
            ).fetchall()
            for lr in lib_rows:
                lt = str(lr["title"] or "").lower()
                if not terms or any(t in lt for t in terms):
                    lib_matches.append({"id": int(lr["id"]), "title": str(lr["title"]), "kind": str(lr["kind"] or "")})
                if len(lib_matches) >= 5:
                    break

        # 5. Seed Pricing / BOE draft model (price_models)
        price_model_id: Optional[int] = None
        if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='price_models'").fetchone():
            pcur = c.execute(
                """INSERT INTO price_models(
                    org_id, opp_id, name, contract_type, periods, status, version,
                    priced_by, created_ts, updated_ts
                ) VALUES(?,?,?,?,'["Base Year"]','Draft',1,?,?,?)""",
                (
                    org_i,
                    opp_id,
                    f"{str(item['title'])[:60]} — Base BOE",
                    "FFP" if _safe_float(item.get("est_value")) > 0 else "T&M",
                    capture_owner,
                    ts,
                    ts,
                ),
            )
            price_model_id = int(pcur.lastrowid)

        # 6. Mark radar item promoted
        c.execute(
            """UPDATE opp_radar_items
               SET status='promoted', promoted_opp_id=?, promoted_doc_id=?,
                   promoted_price_model_id=?, promoted_lib_matches=?,
                   promoted_by=?, promoted_at=?
               WHERE id=? AND org_id=?""",
            (
                opp_id,
                doc_id,
                price_model_id,
                json.dumps(lib_matches),
                (actor or "system")[:120],
                ts,
                int(item_id),
                org_i,
            ),
        )

    _log_event(
        org_i,
        int(item_id),
        "promoted_to_capture",
        actor,
        f"Promoted to {opp_num} (opp_id={opp_id}, doc_id={doc_id}, price_model_id={price_model_id}, lib_matches={len(lib_matches)})",
    )
    audit({"username": actor}, f"opp_radar.promote item={item_id} opp_id={opp_id} number={opp_num}")
    refreshed = _q_one("SELECT * FROM opp_radar_items WHERE id=?", (int(item_id),))
    assert refreshed is not None
    return {
        "already_promoted": False,
        "item": _decorate_item(refreshed),
        "opp_id": opp_id,
        "opp_number": opp_num,
        "doc_id": doc_id,
        "price_model_id": price_model_id,
        "library_matches": lib_matches,
        "links": _promotion_links(opp_id),
    }


def _promotion_links(opp_id: int) -> dict[str, str]:
    return {
        "proposal": f"/proposals/{opp_id}",
        "capture": f"/proposals/{opp_id}/capture",
        "rfp_shred": f"/proposals/{opp_id}/shred",
        "proposal_library": "/library",
        "pricing_boe": f"/proposals/{opp_id}/price",
    }


# ---------------------------------------------------------------- Query / Summary / Exports

def list_radar_items(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    jurisdiction: str = "",
    notice_type: str = "",
    status: str = "",
    deadline_bucket: str = "",
    min_fit: int = 0,
    q_text: str = "",
    today_utc: Optional[dt.date] = None,
) -> dict[str, Any]:
    _ensure_schema()
    org_ids = [int(target_org)] if target_org is not None else sorted(int(o) for o in allowed_orgs)
    if not org_ids:
        return {"records": [], "summary": _empty_summary()}
    raw_rows = _q_all(
        "SELECT * FROM opp_radar_items WHERE org_id IN (SELECT value FROM json_each(?)) ORDER BY fit_score DESC, response_due ASC, id DESC",
        (json.dumps(org_ids),),
    )
    all_dec = [_decorate_item(r, today_utc=today_utc) for r in raw_rows]

    # Summary over all org items (before filter narrowing)
    summary = {
        "total": len(all_dec),
        "federal": sum(1 for r in all_dec if r["jurisdiction"] == "federal"),
        "state": sum(1 for r in all_dec if r["jurisdiction"] == "state"),
        "local": sum(1 for r in all_dec if r["jurisdiction"] == "local"),
        "rfi_count": sum(1 for r in all_dec if r["notice_type"] in ("RFI", "Sources Sought")),
        "rfp_count": sum(1 for r in all_dec if r["notice_type"] in ("RFP", "RFQ")),
        "strong_fit": sum(1 for r in all_dec if r["fit_score"] >= 75),
        "due_7d": sum(1 for r in all_dec if r["deadline_bucket"] == "due_7d"),
        "due_30d": sum(1 for r in all_dec if r["deadline_bucket"] == "due_30d"),
        "overdue": sum(1 for r in all_dec if r["deadline_bucket"] == "overdue"),
        "recompetes": sum(1 for r in all_dec if r["recompete_flag"]),
        "promoted": sum(1 for r in all_dec if r["status"] == "promoted"),
        "total_pipeline_value": round(sum(_safe_float(r.get("est_value")) for r in all_dec), 2),
    }

    ql = (q_text or "").strip().lower()
    filtered: list[dict[str, Any]] = []
    for r in all_dec:
        if jurisdiction and r["jurisdiction"] != jurisdiction:
            continue
        if notice_type and r["notice_type"].lower() != notice_type.lower():
            continue
        if status and r["status"] != status:
            continue
        if deadline_bucket and r["deadline_bucket"] != deadline_bucket:
            continue
        if min_fit and r["fit_score"] < min_fit:
            continue
        if ql:
            blob = " ".join(
                str(r.get(k) or "")
                for k in ("title", "solicitation_no", "agency", "state", "naics", "psc", "set_aside", "incumbent_vendor", "summary")
            ).lower()
            if ql not in blob:
                continue
        filtered.append(r)

    return {"records": filtered, "summary": summary}


def _empty_summary() -> dict[str, Any]:
    return {
        "total": 0, "federal": 0, "state": 0, "local": 0,
        "rfi_count": 0, "rfp_count": 0, "strong_fit": 0,
        "due_7d": 0, "due_30d": 0, "overdue": 0,
        "recompetes": 0, "promoted": 0, "total_pipeline_value": 0.0,
    }


def export_csv_bytes(records: Sequence[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    cols = [
        "id", "jurisdiction", "notice_type", "solicitation_no", "title", "agency",
        "state", "naics", "psc", "set_aside", "est_value", "posted_date",
        "response_due", "deadline_bucket", "fit_score", "fit_tier", "bid_decision",
        "status", "incumbent_vendor", "incumbent_award_id", "recompete_flag",
        "promoted_opp_id", "provider", "url",
    ]
    w = csv.writer(buf)
    w.writerow(cols)
    for r in records:
        w.writerow([_csv_cell(r.get(c, "")) for c in cols])
    return buf.getvalue().encode("utf-8")


def export_json_bundle(org_id: int, records: Sequence[dict[str, Any]], summary: dict[str, Any]) -> dict[str, Any]:
    body = {
        "schema": "mmit.opportunity_radar.v1",
        "org_id": int(org_id),
        "generated_at": now(),
        "summary": summary,
        "items": list(records),
    }
    canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["sha256"] = hashlib.sha256(canon).hexdigest()
    return body


# ---------------------------------------------------------------- Web Auth Helper

def _resolve_web_org(u: dict[str, Any], req_oid: Optional[int]) -> tuple[int, list[dict[str, Any]]]:
    orgs = _q_all("SELECT id, name FROM orgs ORDER BY LOWER(name) ASC, id ASC")
    if not orgs:
        orgs = [{"id": 1, "name": "Default"}]
    if str(u.get("role") or "") == "admin":
        allowed = {int(o["id"]) for o in orgs}
    else:
        u_org = int(u.get("org_id") or 1)
        allowed = {u_org}
        orgs = [o for o in orgs if int(o["id"]) in allowed] or [{"id": u_org, "name": f"Org {u_org}"}]
    active = req_oid if (req_oid is not None and req_oid in allowed) else int(orgs[0]["id"])
    return active, orgs


# ---------------------------------------------------------------- Web UI Routes

@router.get("/business/opportunity-radar", response_class=HTMLResponse)
def ui_opportunity_radar(
    request: Request,
    org_id: str = "",
    jurisdiction: str = "",
    notice_type: str = "",
    status: str = "",
    deadline_bucket: str = "",
    min_fit: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    _ensure_schema()
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, org_choices = _resolve_web_org(u, req_oid)

    jur_clean = jurisdiction.strip().lower() if jurisdiction.strip().lower() in VALID_JURISDICTIONS else ""
    nt_clean = notice_type.strip() if notice_type.strip() in VALID_NOTICE_TYPES else ""
    st_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    db_clean = deadline_bucket.strip().lower() if deadline_bucket.strip().lower() in VALID_DEADLINE_BUCKETS else ""
    mf_clean = int(min_fit) if str(min_fit or "").isdigit() else 0
    q_clean = q.strip()[:120]

    data = list_radar_items(
        {active_org},
        target_org=active_org,
        jurisdiction=jur_clean,
        notice_type=nt_clean,
        status=st_clean,
        deadline_bucket=db_clean,
        min_fit=mf_clean,
        q_text=q_clean,
    )
    watchlists = list_watchlists(active_org)
    sources = list_sources(active_org)
    can_write = (str(u.get("role") or "") == "admin") or bool(set(u.get("roles") or []) & set(WRITE_ROLES)) or (str(u.get("role") or "") in WRITE_ROLES)

    return render(
        request,
        "opportunity_radar.html",
        u=u,
        active_org=active_org,
        org_choices=org_choices,
        records=data["records"],
        summary=data["summary"],
        watchlists=watchlists,
        sources=sources,
        jurisdictions=VALID_JURISDICTIONS,
        watchlist_jurisdictions=VALID_WATCHLIST_JURISDICTIONS,
        notice_types=VALID_NOTICE_TYPES,
        statuses=VALID_STATUSES,
        deadline_buckets=VALID_DEADLINE_BUCKETS,
        source_kinds=VALID_SOURCE_KINDS,
        providers=VALID_PROVIDERS,
        jurisdiction=jur_clean,
        notice_type=nt_clean,
        status=st_clean,
        deadline_bucket=db_clean,
        min_fit=mf_clean,
        q=q_clean,
        can_write=can_write,
        msg=msg,
        err=err,
    )


@router.post("/business/opportunity-radar/watchlists/create")
def ui_create_watchlist(
    request: Request,
    org_id: int = Form(1),
    name: str = Form(...),
    jurisdiction: str = Form("all"),
    notice_types: str = Form("RFI,RFP,RFQ,Sources Sought"),
    naics_codes: str = Form(""),
    psc_codes: str = Form(""),
    keywords: str = Form(""),
    states: str = Form(""),
    agencies: str = Form(""),
    set_asides: str = Form(""),
    min_value: str = Form("0"),
    max_value: str = Form("0"),
    min_fit_score: int = Form(50),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    try:
        wl = create_watchlist(
            active_org,
            name=name,
            jurisdiction=jurisdiction,
            notice_types=notice_types,
            naics_codes=naics_codes,
            psc_codes=psc_codes,
            keywords=keywords,
            states=states,
            agencies=agencies,
            set_asides=set_asides,
            min_value=_safe_float(min_value),
            max_value=_safe_float(max_value),
            min_fit_score=min_fit_score,
            actor=str(u.get("username") or "admin"),
        )
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg=" + urllib.parse.quote_plus(f"Watchlist '{wl['name']}' saved and feed rescored"),
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err=" + urllib.parse.quote_plus(str(exc)),
            status_code=303,
        )


@router.post("/business/opportunity-radar/watchlists/{wid}/delete")
def ui_delete_watchlist(
    request: Request,
    wid: int,
    org_id: int = Form(1),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    delete_watchlist(active_org, wid, actor=str(u.get("username") or "admin"))
    return RedirectResponse(
        f"/business/opportunity-radar?org_id={active_org}&msg=Watchlist+removed",
        status_code=303,
    )


@router.post("/business/opportunity-radar/sources/create")
def ui_create_source(
    request: Request,
    org_id: int = Form(1),
    name: str = Form(...),
    source_kind: str = Form("sam_gov"),
    provider: str = Form("SAM.gov"),
    jurisdiction: str = Form("federal"),
    endpoint_url: str = Form(""),
    api_key_hint: str = Form(""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    try:
        src = create_source(
            active_org,
            name=name,
            source_kind=source_kind,
            provider=provider,
            jurisdiction=jurisdiction,
            endpoint_url=endpoint_url,
            api_key_hint=api_key_hint,
            actor=str(u.get("username") or "admin"),
        )
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg=" + urllib.parse.quote_plus(f"Source '{src['name']}' configured"),
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err=" + urllib.parse.quote_plus(str(exc)),
            status_code=303,
        )


@router.post("/business/opportunity-radar/ingest")
def ui_ingest_opportunities(
    request: Request,
    org_id: int = Form(1),
    payload_format: str = Form("manual"),
    provider: str = Form("SAM.gov"),
    jurisdiction: str = Form("federal"),
    notice_type: str = Form("RFP"),
    title: str = Form(""),
    solicitation_no: str = Form(""),
    agency: str = Form(""),
    state: str = Form(""),
    naics: str = Form(""),
    psc: str = Form(""),
    set_aside: str = Form(""),
    est_value: str = Form("0"),
    response_due: str = Form(""),
    url: str = Form(""),
    summary: str = Form(""),
    raw_payload: str = Form(""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    actor = str(u.get("username") or "admin")
    fmt = (payload_format or "manual").strip().lower()
    try:
        if fmt == "sam_json":
            items = parse_sam_gov_payload(raw_payload)
        elif fmt == "grants_gov":
            items = parse_grants_gov_payload(raw_payload)
        elif fmt == "sled_json":
            items = parse_sled_json_payload(raw_payload, provider=provider or "State/Local Open Data")
        elif fmt == "csv":
            items = parse_csv_payload(raw_payload, default_jurisdiction=jurisdiction, provider=provider or "State/Local Open Data")
        elif fmt == "rss":
            items = parse_rss_payload(raw_payload, default_jurisdiction=jurisdiction, provider=provider or "State/Local Open Data")
        else:
            items = [{
                "source_kind": "sam_gov" if jurisdiction == "federal" else "sled_open_data",
                "provider": provider or ("SAM.gov" if jurisdiction == "federal" else "State/Local Open Data"),
                "solicitation_no": solicitation_no,
                "title": title,
                "jurisdiction": jurisdiction,
                "notice_type": notice_type,
                "agency": agency,
                "state": state,
                "naics": naics,
                "psc": psc,
                "set_aside": set_aside,
                "est_value": _safe_float(est_value),
                "response_due": response_due,
                "url": url,
                "summary": summary,
            }]
        if not items:
            raise ValueError("No valid opportunity rows found in payload")
        res = ingest_opportunity_batch(active_org, items, actor=actor)
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg="
            + urllib.parse.quote_plus(f"Ingested {res['ingested']} new ({res['deduped']} deduplicated)"),
            status_code=303,
        )
    except Exception as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err=" + urllib.parse.quote_plus(str(exc)[:200]),
            status_code=303,
        )


@router.post("/business/opportunity-radar/{item_id}/decide")
def ui_decide_bid(
    request: Request,
    item_id: int,
    org_id: int = Form(1),
    decision: str = Form(...),
    rationale: str = Form(""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    try:
        rec = record_bid_decision(
            active_org,
            item_id,
            decision=decision,
            rationale=rationale,
            actor=str(u.get("username") or "admin"),
        )
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg="
            + urllib.parse.quote_plus(f"Decision '{rec['bid_decision']}' recorded for {rec['title'][:50]}"),
            status_code=303,
        )
    except (ValueError, LookupError) as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err=" + urllib.parse.quote_plus(str(exc)),
            status_code=303,
        )


@router.post("/business/opportunity-radar/{item_id}/incumbent")
def ui_attach_incumbent(
    request: Request,
    item_id: int,
    org_id: int = Form(1),
    incumbent_vendor: str = Form(...),
    incumbent_award_id: str = Form(""),
    incumbent_obligated: str = Form("0"),
    incumbent_pop_end: str = Form(""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    try:
        attach_incumbent_data(
            active_org,
            item_id,
            incumbent_vendor=incumbent_vendor,
            incumbent_award_id=incumbent_award_id,
            incumbent_obligated=_safe_float(incumbent_obligated),
            incumbent_pop_end=incumbent_pop_end,
            actor=str(u.get("username") or "admin"),
        )
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg=USAspending+incumbent+attached",
            status_code=303,
        )
    except (ValueError, LookupError) as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err=" + urllib.parse.quote_plus(str(exc)),
            status_code=303,
        )


@router.post("/business/opportunity-radar/{item_id}/promote")
def ui_promote_to_capture(
    request: Request,
    item_id: int,
    org_id: int = Form(1),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    try:
        res = promote_to_capture(active_org, item_id, actor=str(u.get("username") or "admin"))
        msg = f"Promoted to capture {res['opp_number']} (RFP Shred + Proposal Library + Pricing/BOE ready)"
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg=" + urllib.parse.quote_plus(msg),
            status_code=303,
        )
    except LookupError as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err=" + urllib.parse.quote_plus(str(exc)),
            status_code=303,
        )


@router.get("/business/opportunity-radar/export.csv")
def ui_export_csv(
    request: Request,
    org_id: str = "",
    jurisdiction: str = "",
    notice_type: str = "",
    status: str = "",
    deadline_bucket: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    data = list_radar_items(
        {active_org},
        target_org=active_org,
        jurisdiction=jurisdiction.strip().lower() if jurisdiction.strip().lower() in VALID_JURISDICTIONS else "",
        notice_type=notice_type.strip() if notice_type.strip() in VALID_NOTICE_TYPES else "",
        status=status.strip().lower() if status.strip().lower() in VALID_STATUSES else "",
        deadline_bucket=deadline_bucket.strip().lower() if deadline_bucket.strip().lower() in VALID_DEADLINE_BUCKETS else "",
        q_text=q.strip()[:120],
    )
    return Response(
        content=export_csv_bytes(data["records"]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="opportunity-radar-org-{active_org}.csv"'},
    )


@router.get("/business/opportunity-radar/export.json")
def ui_export_json(
    request: Request,
    org_id: str = "",
    jurisdiction: str = "",
    notice_type: str = "",
    status: str = "",
    deadline_bucket: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    data = list_radar_items(
        {active_org},
        target_org=active_org,
        jurisdiction=jurisdiction.strip().lower() if jurisdiction.strip().lower() in VALID_JURISDICTIONS else "",
        notice_type=notice_type.strip() if notice_type.strip() in VALID_NOTICE_TYPES else "",
        status=status.strip().lower() if status.strip().lower() in VALID_STATUSES else "",
        deadline_bucket=deadline_bucket.strip().lower() if deadline_bucket.strip().lower() in VALID_DEADLINE_BUCKETS else "",
        q_text=q.strip()[:120],
    )
    bundle = export_json_bundle(active_org, data["records"], data["summary"])
    return Response(
        content=json.dumps(bundle, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="opportunity-radar-org-{active_org}.json"'},
    )


# ---------------------------------------------------------------- REST API v1

def _api_target_org(tok: dict[str, Any], allowed: set[int], req_org: Optional[int]) -> int:
    if req_org is None:
        tok_org = tok.get("org_id")
        return int(tok_org) if (tok_org is not None and int(tok_org) in allowed) else min(allowed)
    target_org = int(req_org)
    if target_org not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")
    return target_org


def _api_actor(tok: dict[str, Any]) -> str:
    actor = str(tok.get("created_by") or "").strip()
    if not actor and tok.get("client_id"):
        cli = _q_one("SELECT created_by, name FROM api_clients WHERE client_id=?", (str(tok["client_id"]),))
        if cli:
            actor = str(cli.get("created_by") or cli.get("name") or "").strip()
    return actor or str(tok.get("name") or tok.get("client_id") or "api")


@router.get("/api/v1/opportunity-radar")
def api_list_opportunity_radar(
    request: Request,
    org_id: Optional[int] = None,
    jurisdiction: str = "",
    notice_type: str = "",
    status: str = "",
    deadline_bucket: str = "",
    min_fit: int = 0,
    q: str = "",
):
    tok = apiq.authenticate(request, "proposals:read")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    data = list_radar_items(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        jurisdiction=jurisdiction.strip().lower() if jurisdiction.strip().lower() in VALID_JURISDICTIONS else "",
        notice_type=notice_type.strip() if notice_type.strip() in VALID_NOTICE_TYPES else "",
        status=status.strip().lower() if status.strip().lower() in VALID_STATUSES else "",
        deadline_bucket=deadline_bucket.strip().lower() if deadline_bucket.strip().lower() in VALID_DEADLINE_BUCKETS else "",
        min_fit=max(0, int(min_fit or 0)),
        q_text=q.strip()[:120],
    )
    resp = apiq.listing_py(
        request,
        tok,
        "opportunity_radar",
        data["records"],
        COLS_OPPORTUNITY_RADAR,
        KEEP_OPPORTUNITY_RADAR,
    )
    payload = json.loads(resp.body)
    payload["summary"] = data["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/opportunity-radar")
def api_ingest_opportunity_radar(
    request: Request,
    body: OpportunityRadarIngestIn,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "proposals:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")

    if body.bid_decision and body.bid_decision.strip().lower() in ("go", "no_go"):
        raise ApiError(
            403,
            "human_approval_required",
            "Bid/no-bid governance decisions (go/no_go) must be recorded by a human reviewer in the web UI.",
        )
    if body.status and body.status.strip().lower() not in CREATABLE_STATUSES:
        raise ApiError(
            403,
            "human_approval_required",
            "Only initial radar statuses (new, watching) may be set via API; bid/no-bid decisions remain human-in-UI.",
        )

    target_org = _api_target_org(tok, allowed, body.org_id if body.org_id is not None else org_id)
    idem_key = (request.headers.get("idempotency-key") or "").strip()
    actor = _api_actor(tok)

    try:
        rec, replayed = ingest_opportunity_item(
            target_org,
            body.model_dump(),
            actor=actor,
            idem_key=idem_key,
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))

    apiq.log_read(tok, "opportunity-radar", 1)
    hdrs: dict[str, str] = {"Location": f"/api/v1/opportunity-radar?org_id={target_org}"}
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
        hdrs["Idempotency-Replayed"] = "true"
    return JSONResponse({"item": rec, "replayed": replayed}, status_code=200 if replayed else 201, headers=hdrs)


@router.get("/api/v1/opportunity-radar/watchlists")
def api_list_watchlists(request: Request, org_id: Optional[int] = None):
    tok = apiq.authenticate(request, "proposals:read")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    target_org = _api_target_org(tok, allowed, org_id)
    rows = list_watchlists(target_org)
    return apiq.listing_py(
        request,
        tok,
        "opportunity_radar_watchlists",
        rows,
        COLS_OPPORTUNITY_WATCHLISTS,
        KEEP_OPPORTUNITY_WATCHLISTS,
    )


@router.post("/api/v1/opportunity-radar/watchlists")
def api_create_watchlist(request: Request, body: OpportunityWatchlistIn, org_id: Optional[int] = None):
    tok = apiq.authenticate(request, "proposals:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    target_org = _api_target_org(tok, allowed, body.org_id if body.org_id is not None else org_id)
    try:
        wl = create_watchlist(
            target_org,
            name=body.name,
            jurisdiction=body.jurisdiction,
            notice_types=body.notice_types,
            naics_codes=body.naics_codes,
            psc_codes=body.psc_codes,
            keywords=body.keywords,
            states=body.states,
            agencies=body.agencies,
            set_asides=body.set_asides,
            min_value=body.min_value,
            max_value=body.max_value,
            min_fit_score=body.min_fit_score,
            actor=_api_actor(tok),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))
    apiq.log_read(tok, "opportunity-radar/watchlists", 1)
    return JSONResponse(
        {"item": wl},
        status_code=201,
        headers={"Location": f"/api/v1/opportunity-radar/watchlists?org_id={target_org}"},
    )


@router.post("/api/v1/opportunity-radar/{item_id}/promote")
def api_promote_opportunity(
    request: Request,
    item_id: int,
    body: Optional[OpportunityPromoteIn] = None,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "proposals:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    req_org = (body.org_id if body and body.org_id is not None else org_id)
    target_org = _api_target_org(tok, allowed, req_org)
    try:
        res = promote_to_capture(
            target_org,
            item_id,
            actor=_api_actor(tok),
            owner=(body.owner if body else ""),
        )
    except LookupError as exc:
        raise ApiError(404, "not_found", str(exc))
    apiq.log_read(tok, "opportunity-radar/promote", 1)
    return JSONResponse(res, status_code=200 if res["already_promoted"] else 201)


class GrantsGovSyncIn(BaseModel):
    org_id: Optional[int] = None
    keyword: str = Field(default="cybersecurity", max_length=120)
    opp_statuses: str = Field(default="posted", max_length=40)
    rows: int = Field(default=25, ge=1, le=100)


@router.post("/business/opportunity-radar/sync-grants-gov")
def ui_sync_grants_gov(
    org_id: Optional[int] = Form(None),
    keyword: str = Form("cybersecurity"),
    opp_statuses: str = Form("posted"),
    rows: int = Form(25),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    actor = str(u.get("username") or "admin")
    try:
        res = sync_grants_gov_live(
            active_org,
            keyword=keyword,
            opp_statuses=opp_statuses,
            rows=rows,
            actor=actor,
        )
        audit(actor, "opp_radar_grants_sync", f"org={active_org} kw={res['keyword']} fetched={res['fetched']} new={res['ingested']}")
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg="
            + urllib.parse.quote_plus(f"Grants.gov sync ({res['keyword']}): {res['ingested']} new, {res['deduped']} deduped ({res['hit_count']} total matches)"),
            status_code=303,
        )
    except Exception as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err="
            + urllib.parse.quote_plus(f"Grants.gov sync failed: {str(exc)[:140]}"),
            status_code=303,
        )


@router.post("/api/v1/opportunity-radar/sync-grants-gov")
def api_sync_grants_gov(
    request: Request,
    body: Optional[GrantsGovSyncIn] = None,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "proposals:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    b = body or GrantsGovSyncIn()
    target_org = _api_target_org(tok, allowed, b.org_id if b.org_id is not None else org_id)
    try:
        res = sync_grants_gov_live(
            target_org,
            keyword=b.keyword,
            opp_statuses=b.opp_statuses,
            rows=b.rows,
            actor=_api_actor(tok),
        )
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Grants.gov sync failed: {str(exc)[:160]}")
    apiq.log_read(tok, "opportunity-radar/sync-grants-gov", res["fetched"])
    return JSONResponse(res, status_code=200)


class FederalRegisterSyncIn(BaseModel):
    org_id: Optional[int] = None
    term: str = Field(default="CMMC OR DFARS cybersecurity", max_length=160)
    per_page: int = Field(default=10, ge=1, le=50)


@router.post("/business/opportunity-radar/sync-federal-register")
def ui_sync_federal_register(
    org_id: Optional[int] = Form(None),
    term: str = Form("CMMC OR DFARS cybersecurity"),
    per_page: int = Form(10),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    actor = str(u.get("username") or "admin")
    try:
        res = sync_federal_register_live(active_org, term=term, per_page=per_page, actor=actor)
        audit(actor, "opp_radar_fedreg_sync", f"org={active_org} term={res['term'][:60]} fetched={res['fetched']} new={res['ingested']}")
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg="
            + urllib.parse.quote_plus(f"Federal Register sync: {res['ingested']} new, {res['deduped']} deduped ({res['total_count']} total rules)"),
            status_code=303,
        )
    except Exception as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err="
            + urllib.parse.quote_plus(f"Federal Register sync failed: {str(exc)[:140]}"),
            status_code=303,
        )


@router.post("/api/v1/opportunity-radar/sync-federal-register")
def api_sync_federal_register(
    request: Request,
    body: Optional[FederalRegisterSyncIn] = None,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "proposals:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    b = body or FederalRegisterSyncIn()
    target_org = _api_target_org(tok, allowed, b.org_id if b.org_id is not None else org_id)
    try:
        res = sync_federal_register_live(target_org, term=b.term, per_page=b.per_page, actor=_api_actor(tok))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Federal Register sync failed: {str(exc)[:160]}")
    apiq.log_read(tok, "opportunity-radar/sync-federal-register", res["fetched"])
    return JSONResponse(res, status_code=200)


USASPENDING_AWARD_URL = "https://api.usaspending.gov/api/v2/search/spending_by_award/"
GSA_CALC_URL = "https://api.gsa.gov/acquisition/calc/v3/api/ceilingrates/"


class UsaSpendingSyncIn(BaseModel):
    keyword: str = "cybersecurity"
    limit: int = 10
    org_id: Optional[int] = None


class GsaCalcSyncIn(BaseModel):
    keyword: str = "cybersecurity"
    limit: int = 25
    org_id: Optional[int] = None


def _ensure_calc_table() -> None:
    from .. import db as _db
    with _db.conn() as _c:
        _c.execute(
        """CREATE TABLE IF NOT EXISTS govcon_calc_rates (
          id                   INTEGER PRIMARY KEY AUTOINCREMENT,
          org_id               INTEGER NOT NULL DEFAULT 1,
          keyword              TEXT NOT NULL DEFAULT '',
          labor_category       TEXT NOT NULL DEFAULT '',
          vendor_name          TEXT NOT NULL DEFAULT '',
          current_price        REAL NOT NULL DEFAULT 0,
          education_level      TEXT NOT NULL DEFAULT '',
          min_years_experience INTEGER NOT NULL DEFAULT 0,
          sin                  TEXT NOT NULL DEFAULT '',
          contract_number      TEXT NOT NULL DEFAULT '',
          fetched_at           TEXT NOT NULL DEFAULT '',
          UNIQUE(org_id, contract_number, labor_category)
        )"""
    )


def sync_usaspending_live(
    org_id: int,
    *,
    keyword: str = "cybersecurity",
    limit: int = 10,
    actor: str = "system",
    fetcher=None,
) -> dict[str, Any]:
    """Opt-in live sync from official USAspending.gov v2 Award Search API (zero API key)."""
    import httpx

    kw = (keyword or "cybersecurity").strip()[:120]
    lim = max(1, min(25, int(limit or 10)))
    from datetime import datetime as _dt, timezone as _tz
    year = _dt.now(_tz.utc).year
    payload_req = {
        "fields": [
            "Award ID",
            "Recipient Name",
            "Award Amount",
            "Awarding Agency",
            "Start Date",
            "End Date",
            "Description",
        ],
        "filters": {
            "award_type_codes": ["A", "B", "C", "D"],
            "keywords": [kw],
            "time_period": [{"start_date": f"{year - 1}-01-01", "end_date": f"{year}-12-31"}],
        },
        "limit": lim,
        "page": 1,
    }
    if fetcher is not None:
        data = fetcher(USASPENDING_AWARD_URL, payload_req)
    else:
        with httpx.Client(timeout=20.0, follow_redirects=False) as cli:
            r = cli.post(
                USASPENDING_AWARD_URL,
                json=payload_req,
                headers={"Accept": "application/json", "User-Agent": "MMIT-GovCon-Radar/0.71"},
            )
            r.raise_for_status()
            data = r.json()
    rows = data.get("results") if isinstance(data, dict) else []
    if not isinstance(rows, list):
        rows = []

    norm: list[dict[str, Any]] = []
    for row in rows[:lim]:
        if not isinstance(row, dict):
            continue
        awd_id = str(row.get("Award ID") or row.get("generated_internal_id") or "").strip()
        if not awd_id:
            continue
        recip = str(row.get("Recipient Name") or "").strip()
        agency = str(row.get("Awarding Agency") or "").strip()
        desc = str(row.get("Description") or "").strip()
        end_dt = str(row.get("End Date") or "").strip()
        amt = row.get("Award Amount")
        try:
            amt_val = float(amt) if amt is not None else 0.0
        except (TypeError, ValueError):
            amt_val = 0.0
        gen_id = str(row.get("generated_internal_id") or "").strip()
        awd_url = f"https://www.usaspending.gov/award/{urllib.parse.quote(gen_id)}" if gen_id else "https://www.usaspending.gov/search"
        norm.append(
            {
                "external_id": f"usaspending:{awd_id}",
                "title": f"[{awd_id}] {desc[:120] if desc else agency or 'Federal Contract Award'}",
                "agency": agency,
                "solicitation_number": awd_id,
                "naics_code": "",
                "set_aside": "",
                "vehicle": "USAspending Award / Recompete Intel",
                "estimated_value_usd": amt_val,
                "due_date": end_dt[:10] if end_dt else "",
                "source_url": awd_url,
                "incumbent_name": recip,
                "summary": f"Incumbent: {recip or 'Unknown'} | Obligated: ${amt_val:,.0f} | PoP End: {end_dt[:10] or 'N/A'} | {desc[:280]}",
            }
        )

    for it in norm:
        it["source_kind"] = "usaspending"
        it["source_name"] = f"USAspending.gov ({kw})"
    res = ingest_opportunity_batch(int(org_id), norm, actor=actor) if norm else {"ingested": 0, "deduped": 0, "items": []}
    res["keyword"] = kw
    res["fetched"] = len(norm)
    return res


def sync_gsa_calc_live(
    org_id: int,
    *,
    keyword: str = "cybersecurity",
    limit: int = 25,
    actor: str = "system",
    fetcher=None,
) -> dict[str, Any]:
    """Opt-in live sync from official GSA CALC+ v3 Ceiling Labor Rates API (zero API key)."""
    import httpx

    _ensure_calc_table()
    kw = (keyword or "cybersecurity").strip()[:120]
    lim = max(1, min(50, int(limit or 25)))
    if fetcher is not None:
        data = fetcher(GSA_CALC_URL, {"keyword": kw, "page_size": lim})
    else:
        with httpx.Client(timeout=20.0, follow_redirects=False) as cli:
            r = cli.get(
                GSA_CALC_URL,
                params={"keyword": kw, "page_size": lim},
                headers={"Accept": "application/json", "User-Agent": "MMIT-GovCon-Radar/0.71"},
            )
            r.raise_for_status()
            data = r.json()

    hits_raw = (data.get("hits") or {}).get("hits", []) if isinstance(data, dict) else []
    from datetime import datetime as _dt, timezone as _tz
    ts = _dt.now(_tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    saved = 0
    for h in hits_raw[:lim]:
        src = h.get("_source", h) if isinstance(h, dict) else {}
        if not isinstance(src, dict):
            continue
        lcat = str(src.get("labor_category") or "").strip()[:160]
        if not lcat:
            continue
        vendor = str(src.get("vendor_name") or "").strip()[:160]
        try:
            price = float(src.get("current_price") or 0.0)
        except (TypeError, ValueError):
            price = 0.0
        if price <= 0:
            continue
        edu = str(src.get("education_level") or "").strip()[:60]
        try:
            yrs = int(src.get("min_years_experience") or 0)
        except (TypeError, ValueError):
            yrs = 0
        sin = str(src.get("sin") or "").strip()[:40]
        piid = str(src.get("idv_piid") or f"CALC-{saved}").strip()[:60]
        from .. import db as _db
        with _db.conn() as _c:
            _c.execute(
                """INSERT INTO govcon_calc_rates
               (org_id, keyword, labor_category, vendor_name, current_price, education_level, min_years_experience, sin, contract_number, fetched_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(org_id, contract_number, labor_category) DO UPDATE SET
                 keyword=excluded.keyword, vendor_name=excluded.vendor_name,
                 current_price=excluded.current_price, education_level=excluded.education_level,
                 min_years_experience=excluded.min_years_experience, sin=excluded.sin,
                 fetched_at=excluded.fetched_at""",
            (org_id, kw.lower(), lcat, vendor, round(price, 2), edu, yrs, sin, piid, ts),
        )
        saved += 1

    summary = summarize_calc_rates(org_id, kw)
    return {"ok": True, "keyword": kw, "fetched": len(hits_raw[:lim]), "saved": saved, "summary": summary}


def summarize_calc_rates(org_id: int, keyword: str = "") -> dict[str, Any]:
    _ensure_calc_table()
    if keyword:
        rows = db.q(
            "SELECT current_price FROM govcon_calc_rates WHERE org_id=? AND LOWER(keyword) LIKE ? AND current_price > 0 ORDER BY current_price",
            (org_id, f"%{keyword.strip().lower()}%"),
        )
    else:
        rows = db.q(
            "SELECT current_price FROM govcon_calc_rates WHERE org_id=? AND current_price > 0 ORDER BY current_price",
            (org_id,),
        )
    prices = [float(r["current_price"]) for r in rows]
    if not prices:
        return {"count": 0, "min_rate": 0.0, "median_rate": 0.0, "p75_rate": 0.0, "max_rate": 0.0}
    n = len(prices)
    med = prices[n // 2] if n % 2 else (prices[n // 2 - 1] + prices[n // 2]) / 2.0
    p75 = prices[min(n - 1, int(n * 0.75))]
    return {
        "count": n,
        "min_rate": round(prices[0], 2),
        "median_rate": round(med, 2),
        "p75_rate": round(p75, 2),
        "max_rate": round(prices[-1], 2),
    }


@router.post("/business/opportunity-radar/sync-usaspending")
def ui_sync_usaspending(
    org_id: Optional[int] = Form(None),
    keyword: str = Form("cybersecurity"),
    limit: int = Form(10),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    actor = str(u.get("username") or "admin")
    try:
        res = sync_usaspending_live(active_org, keyword=keyword, limit=limit, actor=actor)
        audit(actor, "opp_radar_usaspending_sync", f"org={active_org} kw={res['keyword'][:60]} fetched={res['fetched']} new={res['ingested']}")
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg="
            + urllib.parse.quote_plus(f"USAspending.gov sync: {res['ingested']} new, {res['deduped']} deduped ({res['fetched']} awards)"),
            status_code=303,
        )
    except Exception as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err="
            + urllib.parse.quote_plus(f"USAspending.gov sync failed: {str(exc)[:140]}"),
            status_code=303,
        )


@router.post("/api/v1/opportunity-radar/sync-usaspending")
def api_sync_usaspending(
    request: Request,
    body: Optional[UsaSpendingSyncIn] = None,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "proposals:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    b = body or UsaSpendingSyncIn()
    target_org = _api_target_org(tok, allowed, b.org_id if b.org_id is not None else org_id)
    try:
        res = sync_usaspending_live(target_org, keyword=b.keyword, limit=b.limit, actor=_api_actor(tok))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"USAspending.gov sync failed: {str(exc)[:160]}")
    apiq.log_read(tok, "opportunity-radar/sync-usaspending", res["fetched"])
    return JSONResponse(res, status_code=200)


@router.post("/business/opportunity-radar/sync-gsa-calc")
def ui_sync_gsa_calc(
    org_id: Optional[int] = Form(None),
    keyword: str = Form("cybersecurity"),
    limit: int = Form(25),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    active_org, _ = _resolve_web_org(u, org_id)
    actor = str(u.get("username") or "admin")
    try:
        res = sync_gsa_calc_live(active_org, keyword=keyword, limit=limit, actor=actor)
        sm = res["summary"]
        audit(actor, "opp_radar_gsa_calc_sync", f"org={active_org} kw={res['keyword'][:60]} saved={res['saved']} median={sm['median_rate']}")
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&msg="
            + urllib.parse.quote_plus(f"GSA CALC+ synced {res['saved']} ceiling rates (median ${sm['median_rate']:.2f}/hr, range ${sm['min_rate']:.2f}-${sm['max_rate']:.2f}/hr)"),
            status_code=303,
        )
    except Exception as exc:
        return RedirectResponse(
            f"/business/opportunity-radar?org_id={active_org}&err="
            + urllib.parse.quote_plus(f"GSA CALC+ sync failed: {str(exc)[:140]}"),
            status_code=303,
        )


@router.post("/api/v1/opportunity-radar/sync-gsa-calc")
def api_sync_gsa_calc(
    request: Request,
    body: Optional[GsaCalcSyncIn] = None,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "proposals:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    b = body or GsaCalcSyncIn()
    target_org = _api_target_org(tok, allowed, b.org_id if b.org_id is not None else org_id)
    try:
        res = sync_gsa_calc_live(target_org, keyword=b.keyword, limit=b.limit, actor=_api_actor(tok))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"GSA CALC+ sync failed: {str(exc)[:160]}")
    apiq.log_read(tok, "opportunity-radar/sync-gsa-calc", res["saved"])
    return JSONResponse(res, status_code=200)


@router.get("/api/v1/opportunity-radar/gsa-calc")
def api_list_gsa_calc(request: Request, keyword: str = "", org_id: Optional[int] = None):
    tok = apiq.authenticate(request, "proposals:read")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    _ensure_calc_table()
    rows = db.q("SELECT * FROM govcon_calc_rates ORDER BY current_price ASC")
    kw = (keyword or "").strip().lower()
    out = []
    for r in rows:
        oid = int(r.get("org_id") or 0)
        if org_id is not None:
            if oid != int(org_id) or oid not in allowed:
                continue
        elif oid not in allowed:
            continue
        if kw and kw not in str(r.get("keyword") or "").lower() and kw not in str(r.get("labor_category") or "").lower():
            continue
        out.append(dict(r))
    col_names = ["org_id", "keyword", "labor_category", "vendor_name", "current_price", "education_level", "min_years_experience", "sin", "contract_number", "fetched_at"]
    col_specs = [(c, c, "int" if c in ("org_id", "min_years_experience") else "text") for c in col_names]
    items = [{k: r.get(k) for k in col_names} for r in out]
    return apiq.listing_py(request, tok, "govcon_calc_rates", items, col_specs, set(col_names))


# ── Pillar 173: Opportunity Radar Source TLS & Watchlist Hygiene ──────────────
def audit_opportunity_radar_feed() -> dict:
    from ..db import q as _q

    findings = []
    try:
        sources = _q("SELECT id, name, provider, endpoint_url FROM opp_radar_sources")
    except Exception:
        sources = []
    try:
        watchlists = _q("SELECT id, name, naics_codes, keywords FROM opp_radar_watchlists")
    except Exception:
        watchlists = []
    try:
        calc_rates = _q("SELECT id, labor_category, current_price FROM govcon_calc_rates")
    except Exception:
        calc_rates = []

    insecure_sources = [
        s for s in sources
        if str(s.get("endpoint_url") or "").strip().lower().startswith("http://")
    ]
    unscoped_watchlists = [
        w for w in watchlists
        if not str(w.get("naics_codes") or "").strip() and not str(w.get("keywords") or "").strip()
    ]
    bad_calc = [c for c in calc_rates if float(c.get("current_price") or 0) <= 0]

    if insecure_sources:
        findings.append({
            "id": "ORAD-001", "severity": "high",
            "title": f"{len(insecure_sources)} Opportunity Radar feed sources use unencrypted HTTP endpoints",
            "detail": f"Sources: {', '.join(str(s.get('name') or s.get('id')) for s in insecure_sources[:5])}",
            "recommendation": "Enforce HTTPS/TLS 1.2+ on all external solicitation feed endpoints.",
        })
    if unscoped_watchlists:
        findings.append({
            "id": "ORAD-002", "severity": "medium",
            "title": f"{len(unscoped_watchlists)} Opportunity Radar watchlists have neither NAICS codes nor keywords",
            "detail": f"Watchlists: {', '.join(str(w.get('name') or w.get('id')) for w in unscoped_watchlists[:5])}",
            "recommendation": "Scope watchlists with NAICS/PSC codes or targeted keywords to prevent alert fatigue.",
        })
    if bad_calc:
        findings.append({
            "id": "ORAD-003", "severity": "low",
            "title": f"{len(bad_calc)} cached GSA CALC labor rate benchmarks have non-positive price",
            "detail": f"IDs: {', '.join(str(c.get('id')) for c in bad_calc[:5])}",
            "recommendation": "Purge or refresh zero-price CALC benchmark rows before price-to-win modeling.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "opportunity_radar_feed",
        "title": "Opportunity Radar Source TLS & Watchlist Hygiene",
        "framework": "NIST SC-8 / GovCon Acquisition Intelligence",
        "score": score, "grade": grade,
        "summary": {
            "sources_total": len(sources),
            "insecure_http_sources": len(insecure_sources),
            "unscoped_watchlists": len(unscoped_watchlists),
            "invalid_calc_rates": len(bad_calc),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_opportunity_radar_feed_md(res: dict) -> str:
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
        lines.append("- None. Opportunity Radar sources, watchlists, and CALC benchmarks are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/opportunity-radar-feed-audit")
def api_opportunity_radar_feed_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_opportunity_radar_feed()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_opportunity_radar_feed_md(res), media_type="text/markdown")
    return JSONResponse(res)
