"""Market and competitor intelligence (USAspending.gov & SAM.gov award, entity, and recompete radar).

Offline-first and opt-in:
* Works 100% offline with USAspending / SAM.gov JSON and CSV imports through one unified parser.
* Recompete radar tracks expiring awards across 6 / 12 / 18 / 24 month horizons and links directly into
  Capture (bd_opps) via "Create Watch opportunity" (pre-filling incumbent UEI, award, and value).
* Optional user-initiated live fetches from the public USAspending.gov API (no key needed) and
  SAM.gov Contract Awards / Entity / Exclusions APIs (when a SAM.gov key is configured, sharing
  Capture's daily request budget and caching entity/exclusion lookups for 7 days).
* Never auto-fetches in the background; enforces strict SSRF / scheme / host allowlist guards on
  outbound URLs; never sends internal/customer data to external APIs.
"""
import csv
import datetime as dt
import hashlib
import http.client
import ssl
import io
import ipaddress
import json
import logging
import os
import re
import time
import urllib.parse
from typing import Any, Optional

import httpx
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import csvsafe
from ..db import conn, ex, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import entroles as R
from . import tenancy as ten

log = logging.getLogger("mmit.intel")
router = APIRouter()

ten.SCOPES.update({
    "intel:read": "Market intelligence: awards, recompete radar, entities, and watchlists",
    "intel:write": "Market intelligence: import awards and manage watchlists",
})

USASPENDING_DEFAULT_BASE = "https://api.usaspending.gov"
SAM_DEFAULT_BASE = "https://api.sam.gov"
ENTITY_CACHE_DAYS = 7
MAX_HTTP_BYTES = 5 * 1024 * 1024
HTTP_TIMEOUT_S = 15.0
WATCH_KINDS = ("competitor", "partner", "agency")
ALLOWED_SOURCES = ("usaspending", "sam_ca", "import")
ALLOWED_PROD_HOSTS = frozenset({"api.usaspending.gov", "api.sam.gov"})
TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

# Optional transport hook for deterministic unit tests (never used in production)
_HTTP_TRANSPORT: Optional[httpx.BaseTransport] = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS intel_awards(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT 'import',
    award_id TEXT NOT NULL,
    piid TEXT DEFAULT '',
    parent_idv TEXT DEFAULT '',
    agency_code TEXT DEFAULT '',
    agency_path TEXT DEFAULT '',
    recipient_uei TEXT DEFAULT '',
    recipient_name TEXT DEFAULT '',
    naics TEXT DEFAULT '',
    psc TEXT DEFAULT '',
    set_aside TEXT DEFAULT '',
    obligated REAL DEFAULT 0,
    potential_value REAL DEFAULT 0,
    start_date TEXT DEFAULT '',
    current_end TEXT DEFAULT '',
    potential_end TEXT DEFAULT '',
    description TEXT DEFAULT '',
    fetched_ts TEXT DEFAULT '',
    as_of_date TEXT DEFAULT '',
    sha256 TEXT DEFAULT '',
    UNIQUE(org_id, source, award_id)
);
CREATE INDEX IF NOT EXISTS idx_intel_awards_org_end ON intel_awards(org_id, potential_end);
CREATE INDEX IF NOT EXISTS idx_intel_awards_org_uei ON intel_awards(org_id, recipient_uei);
CREATE INDEX IF NOT EXISTS idx_intel_awards_org_agency ON intel_awards(org_id, agency_code);

CREATE TABLE IF NOT EXISTS intel_entities(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    uei TEXT NOT NULL,
    legal_name TEXT DEFAULT '',
    cage TEXT DEFAULT '',
    registration_status TEXT DEFAULT 'Unknown',
    expiration TEXT DEFAULT '',
    sb_types TEXT DEFAULT '[]',
    naics TEXT DEFAULT '[]',
    exclusion_flag INTEGER NOT NULL DEFAULT 0,
    exclusion_detail TEXT DEFAULT '',
    exclusion_checked_ts TEXT DEFAULT '',
    source TEXT DEFAULT 'import',
    fetched_ts TEXT DEFAULT '',
    UNIQUE(org_id, uei)
);
CREATE INDEX IF NOT EXISTS idx_intel_entities_org_uei ON intel_entities(org_id, uei);

CREATE TABLE IF NOT EXISTS intel_watch(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    kind TEXT NOT NULL,
    ref TEXT NOT NULL,
    label TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    owner TEXT DEFAULT '',
    created_ts TEXT DEFAULT '',
    UNIQUE(org_id, kind, ref)
);
CREATE INDEX IF NOT EXISTS idx_intel_watch_org ON intel_watch(org_id, kind);

CREATE TABLE IF NOT EXISTS intel_feed_runs(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    records_count INTEGER DEFAULT 0,
    error_msg TEXT DEFAULT '',
    sha256 TEXT DEFAULT '',
    as_of_date TEXT DEFAULT '',
    actor TEXT DEFAULT '',
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intel_sec_edgar_cache(
    ticker TEXT PRIMARY KEY,
    cik TEXT NOT NULL DEFAULT '',
    company_name TEXT NOT NULL DEFAULT '',
    sic_description TEXT NOT NULL DEFAULT '',
    state_of_inc TEXT NOT NULL DEFAULT '',
    fiscal_year_end TEXT NOT NULL DEFAULT '',
    recent_filings_json TEXT NOT NULL DEFAULT '[]',
    fetched_ts TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'data.sec.gov'
);
CREATE TABLE IF NOT EXISTS intel_toptier_agencies_cache(
    toptier_code TEXT PRIMARY KEY,
    abbreviation TEXT NOT NULL DEFAULT '',
    agency_name TEXT NOT NULL DEFAULT '',
    budget_authority_amount REAL NOT NULL DEFAULT 0,
    outlay_amount REAL NOT NULL DEFAULT 0,
    percentage_of_total_budget REAL NOT NULL DEFAULT 0,
    congressional_justification_url TEXT NOT NULL DEFAULT '',
    fetched_ts TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'api.usaspending.gov'
);
CREATE TABLE IF NOT EXISTS intel_fx_rates_cache(
    record_date TEXT NOT NULL,
    country_currency_desc TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    currency TEXT NOT NULL DEFAULT '',
    exchange_rate REAL NOT NULL DEFAULT 1.0,
    fetched_ts TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'api.fiscaldata.treasury.gov',
    PRIMARY KEY(record_date, country_currency_desc)
);

CREATE INDEX IF NOT EXISTS idx_intel_runs_org ON intel_feed_runs(org_id, source, id);
"""


def migrate():
    """Add bd_opps.incumbent_award_id cleanly if not already present."""
    with conn() as c:
        try:
            cols = {r[1] for r in c.execute("PRAGMA table_info(bd_opps)").fetchall()}
            if cols and "incumbent_award_id" not in cols:
                c.execute("ALTER TABLE bd_opps ADD COLUMN incumbent_award_id INTEGER")
        except Exception:
            log.debug("intel migrate skipped bd_opps alteration", exc_info=True)


# ---------------------------------------------------------------- API column definitions
COLS_AWARDS = [
    ("id", "Award record ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("source", "Data source (usaspending, sam_ca, import)"),
    ("award_id", "Award identifier"),
    ("piid", "Procurement Instrument Identifier (PIID)"),
    ("parent_idv", "Parent IDV"),
    ("agency_code", "Awarding agency code"),
    ("agency_path", "Awarding agency hierarchy"),
    ("recipient_uei", "Incumbent UEI"),
    ("recipient_name", "Incumbent legal name"),
    ("naics", "NAICS code"),
    ("psc", "Product/Service Code (PSC)"),
    ("set_aside", "Set-aside type"),
    ("obligated", "Obligated dollars", "num"),
    ("potential_value", "Potential ceiling value", "num"),
    ("start_date", "Period of performance start", "date"),
    ("current_end", "Current period end", "date"),
    ("potential_end", "Potential period end", "date"),
    ("months_left", "Months until potential end", "num"),
    ("urgency", "Recompete window tier"),
    ("as_of_date", "Data as-of date", "date"),
    ("fetched_ts", "Fetched timestamp", "datetime"),
]

COLS_ENTITY = [
    ("uei", "Unique Entity Identifier (UEI)"),
    ("org_id", "Organization ID", "int"),
    ("legal_name", "Legal business name"),
    ("cage", "CAGE code"),
    ("registration_status", "SAM registration status"),
    ("expiration", "Registration expiration date", "date"),
    ("exclusion_flag", "Active exclusion flag (advisory)", "bool"),
    ("exclusion_detail", "Exclusion summary"),
    ("exclusion_checked_ts", "Exclusion check timestamp", "datetime"),
    ("source", "Entity data source"),
    ("fetched_ts", "Fetched timestamp", "datetime"),
]

COLS_WATCH = [
    ("id", "Watchlist entry ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("kind", "Watch kind (competitor, partner, agency)"),
    ("ref", "Reference key (UEI, agency code, or award ID)"),
    ("label", "Display label"),
    ("notes", "Capture notes"),
    ("owner", "Owner username"),
    ("created_ts", "Created timestamp", "datetime"),
]

COLS_IMPORT_RESULT = [
    ("imported", "Awards imported or updated", "int"),
    ("bad_rows", "Skipped invalid rows", "int"),
    ("source", "Import source tag"),
    ("sha256", "SHA-256 of payload"),
    ("as_of_date", "As-of date", "date"),
]


# ---------------------------------------------------------------- helpers
def _s(v: Any, maxlen: int = 0) -> str:
    txt = ("" if v is None else str(v)).strip()
    return txt[:maxlen] if maxlen and len(txt) > maxlen else txt


def _money_val(v: Any) -> float:
    if v is None or v == "":
        return 0.0
    if isinstance(v, (int, float)):
        return float(v)
    cleaned = str(v).replace("$", "").replace(",", "").strip()
    if not cleaned:
        return 0.0
    try:
        return float(cleaned)
    except ValueError:
        return 0.0


def _fmt_money(v: Any) -> str:
    n = _money_val(v)
    if n >= 1_000_000_000:
        return "$" + f"{n / 1_000_000_000:,.2f}B"
    if n >= 1_000_000:
        return "$" + f"{n / 1_000_000:,.2f}M"
    return "$" + f"{n:,.0f}"


def _parse_date(v: Any) -> str:
    s = _s(v)
    if not s:
        return ""
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        try:
            return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3))).isoformat()
        except ValueError:
            return ""
    m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})", s)
    if m:
        try:
            return dt.date(int(m.group(3)), int(m.group(1)), int(m.group(2))).isoformat()
        except ValueError:
            return ""
    return ""


def _agency_code_from_path(agency_code: str, agency_path: str) -> str:
    c = re.sub(r"[^A-Za-z0-9_-]", "", _s(agency_code).upper())[:24]
    if c:
        return c
    p = _s(agency_path)
    if not p:
        return "UNKNOWN"
    words = [w for w in re.split(r"[^A-Za-z0-9]+", p.upper()) if w and w not in ("OF", "THE", "AND", "FOR", "DEPARTMENT")]
    if not words:
        return "UNKNOWN"
    if len(words) == 1:
        return words[0][:16]
    return "".join(w[0] for w in words[:6])[:16]


def _months_until(date_str: str, ref_date: Optional[dt.date] = None) -> Optional[float]:
    if not date_str:
        return None
    try:
        target = dt.date.fromisoformat(date_str[:10])
    except ValueError:
        return None
    today = ref_date or dt.date.today()
    return round((target - today).days / 30.4375, 1)


def _urgency_for(months_left: Optional[float]) -> str:
    if months_left is None:
        return "Unknown"
    if months_left < 0:
        return "Expired"
    if months_left <= 6:
        return "Imminent (<=6m)"
    if months_left <= 12:
        return "Active Capture (6-12m)"
    if months_left <= 18:
        return "Shape (12-18m)"
    if months_left <= 24:
        return "Watch (18-24m)"
    return "Long-Term (>24m)"


def _fiscal_year(date_str: str) -> Optional[int]:
    if not date_str:
        return None
    try:
        d = dt.date.fromisoformat(date_str[:10])
    except ValueError:
        return None
    return d.year + (1 if d.month >= 10 else 0)


def _web_org_id(u: dict) -> int:
    try:
        return int(u.get("org_id") or 1)
    except (TypeError, ValueError):
        return 1


def _allowed_set(tok: dict) -> set[int]:
    allowed = tok.get("allowed") or ten.allowed_orgs(tok)
    return {int(x) for x in allowed}


def _sam_available() -> tuple[bool, int]:
    try:
        from . import bdcapture
        has_key = bool(bdcapture.api_key())
        left = bdcapture.budget_left() if has_key else 0
        return has_key, left
    except Exception:
        return False, 0


# ---------------------------------------------------------------- RBAC
def _gate_read(u: dict, allow_contracts: bool = False):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Market intelligence is internal-only and unavailable to customer accounts.")
    roles = ("BD", "Executive", "Proposal", "Contracts") if allow_contracts else ("BD", "Executive", "Proposal")
    if not R.has_role(u, *roles):
        raise HTTPException(403, "Market intelligence requires BD, Executive, or Proposal access.")


def _gate_write(u: dict, allow_contracts: bool = False):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Market intelligence is internal-only and unavailable to customer accounts.")
    roles = ("BD", "Executive", "Contracts") if allow_contracts else ("BD", "Executive")
    if not R.has_role(u, *roles):
        raise HTTPException(403, "This action requires BD or Executive permissions.")


def _can_write(u: dict, allow_contracts: bool = False) -> bool:
    if not u or R.is_customer(u) or not R.staff(u):
        return False
    roles = ("BD", "Executive", "Contracts") if allow_contracts else ("BD", "Executive")
    return R.has_role(u, *roles)


# ---------------------------------------------------------------- SSRF / outbound guard
def _usaspending_base() -> str:
    return (os.environ.get("MMIT_USASPENDING_BASE") or USASPENDING_DEFAULT_BASE).strip().rstrip("/")


def _sam_base() -> str:
    return (os.environ.get("MMIT_SAM_BASE") or SAM_DEFAULT_BASE).strip().rstrip("/")


def validate_outbound_url(url: str, expected_base: str) -> str:
    """Strict SSRF / scheme / host allowlist guard.

    Production only allows https://api.usaspending.gov and https://api.sam.gov.
    When an explicit test base override (MMIT_USASPENDING_BASE / MMIT_SAM_BASE) is set,
    only exact host match on RFC 5737 documentation nets or loopback is allowed.
    Private RFC 1918 and link-local / cloud metadata IPs are always blocked.
    """
    parsed = urllib.parse.urlparse(url)
    exp = urllib.parse.urlparse(expected_base)
    host = (parsed.hostname or "").lower()
    exp_host = (exp.hostname or "").lower()
    if not host or host != exp_host:
        raise ValueError(f"Outbound host {host!r} is not on the allowlist")
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"Disallowed URL scheme: {parsed.scheme!r}")

    if host in ALLOWED_PROD_HOSTS:
        if parsed.scheme != "https":
            raise ValueError("Production API calls must use HTTPS")
        return url

    try:
        ip = ipaddress.ip_address(host)
        if any(ip in net for net in TEST_NETS) or ip.is_loopback:
            return url
        raise ValueError(f"Blocked non-public / private IP destination: {host}")
    except ValueError as e:
        if "Blocked" in str(e):
            raise
        if host == "localhost":
            return url
        raise ValueError(f"Disallowed outbound host: {host}")


def _http_request(
    method: str,
    url: str,
    expected_base: str,
    *,
    json_body: Optional[dict] = None,
    params: Optional[dict] = None,
    headers: Optional[dict] = None,
) -> tuple[int, bytes]:
    """Bounded, redirect-disabled, SSRF-checked HTTP call with 1 retry on 429/5xx."""
    safe_url = validate_outbound_url(url, expected_base)
    req_headers = {"User-Agent": "MMIT-MarketIntel/0.51", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    client_kw: dict[str, Any] = {"timeout": HTTP_TIMEOUT_S, "follow_redirects": False}
    if _HTTP_TRANSPORT is not None:
        client_kw["transport"] = _HTTP_TRANSPORT

    last_err: Optional[Exception] = None
    for attempt in range(2):
        try:
            with httpx.Client(**client_kw) as client:
                resp = client.request(method, safe_url, json=json_body, params=params, headers=req_headers)
                raw = resp.content[:MAX_HTTP_BYTES]
                if resp.status_code in (429, 500, 502, 503, 504) and attempt == 0:
                    time.sleep(0.2)
                    continue
                return resp.status_code, raw
        except httpx.HTTPError as exc:
            last_err = exc
            if attempt == 0:
                time.sleep(0.2)
                continue
            raise RuntimeError(f"HTTP transport error: {type(exc).__name__}") from exc
    raise RuntimeError(f"HTTP request failed: {last_err}")


# ---------------------------------------------------------------- unified parsers (JSON + CSV)
AWARD_ALIASES = {
    "awardid": "award_id",
    "award_id": "award_id",
    "generated_internal_id": "award_id",
    "generatedinternalid": "award_id",
    "award_id_piid": "piid",
    "piid": "piid",
    "parent_award_id": "parent_idv",
    "parent_idv": "parent_idv",
    "parentidv": "parent_idv",
    "agency_code": "agency_code",
    "awarding_agency_code": "agency_code",
    "awardingagencycode": "agency_code",
    "agency_path": "agency_path",
    "awarding_agency": "awarding_agency",
    "awardingagency": "awarding_agency",
    "awarding_agency_name": "awarding_agency",
    "awarding_sub_agency": "awarding_sub_agency",
    "awardingsubagency": "awarding_sub_agency",
    "awarding_sub_agency_name": "awarding_sub_agency",
    "recipient_uei": "recipient_uei",
    "recipientuei": "recipient_uei",
    "ueisam": "recipient_uei",
    "recipient_name": "recipient_name",
    "recipientname": "recipient_name",
    "vendor_name": "recipient_name",
    "naics": "naics",
    "naics_code": "naics",
    "naicscode": "naics",
    "psc": "psc",
    "psc_code": "psc",
    "psccode": "psc",
    "product_or_service_code": "psc",
    "set_aside": "set_aside",
    "setaside": "set_aside",
    "type_of_set_aside": "set_aside",
    "typeofsetaside": "set_aside",
    "obligated": "obligated",
    "award_amount": "obligated",
    "awardamount": "obligated",
    "total_obligated_amount": "obligated",
    "potential_value": "potential_value",
    "potentialvalue": "potential_value",
    "potential_total_value_of_award": "potential_value",
    "base_and_all_options_value": "potential_value",
    "start": "start_date",
    "start_date": "start_date",
    "startdate": "start_date",
    "period_of_performance_start_date": "start_date",
    "current_end": "current_end",
    "currentend": "current_end",
    "end_date": "current_end",
    "enddate": "current_end",
    "period_of_performance_current_end_date": "current_end",
    "potential_end": "potential_end",
    "potentialend": "potential_end",
    "period_of_performance_potential_end_date": "potential_end",
    "description": "description",
    "award_description": "description",
    "as_of_date": "as_of_date",
}


def _canon_key(k: str) -> str:
    norm = re.sub(r"[^a-z0-9]+", "_", str(k).strip().lower()).strip("_")
    return AWARD_ALIASES.get(norm, AWARD_ALIASES.get(norm.replace("_", ""), norm))


def normalize_award(rec: dict, source: str = "import", as_of_date: str = "") -> dict:
    """Normalize one award from USAspending API, SAM Contract Awards, or CSV/JSON import."""
    r = {_canon_key(k): v for k, v in (rec or {}).items()}
    piid = _s(r.get("piid"), 80)
    aid = _s(r.get("award_id") or piid, 120)
    if not aid:
        raise ValueError("Award row missing award_id / piid")
    if not piid:
        piid = aid[:80]

    agency_path = _s(r.get("agency_path"), 300)
    if not agency_path:
        parts = [p for p in (_s(r.get("awarding_agency")), _s(r.get("awarding_sub_agency"))) if p]
        agency_path = " > ".join(parts)[:300]
    agency_code = _agency_code_from_path(_s(r.get("agency_code")), agency_path)

    obligated = _money_val(r.get("obligated"))
    potential = _money_val(r.get("potential_value"))
    if potential <= 0 and obligated > 0:
        potential = obligated

    start_date = _parse_date(r.get("start_date"))
    current_end = _parse_date(r.get("current_end"))
    potential_end = _parse_date(r.get("potential_end")) or current_end
    if not current_end and potential_end:
        current_end = potential_end

    uei = re.sub(r"[^A-Za-z0-9]", "", _s(r.get("recipient_uei")).upper())[:20]
    naics = re.sub(r"[^0-9]", "", _s(r.get("naics")))[:10]
    psc = re.sub(r"[^A-Za-z0-9]", "", _s(r.get("psc")).upper())[:12]

    src = source if source in ALLOWED_SOURCES else "import"
    as_of = _parse_date(r.get("as_of_date")) or as_of_date or dt.date.today().isoformat()

    return {
        "source": src,
        "award_id": aid,
        "piid": piid,
        "parent_idv": _s(r.get("parent_idv"), 80),
        "agency_code": agency_code,
        "agency_path": agency_path or agency_code,
        "recipient_uei": uei,
        "recipient_name": _s(r.get("recipient_name"), 200),
        "naics": naics,
        "psc": psc,
        "set_aside": _s(r.get("set_aside"), 80),
        "obligated": obligated,
        "potential_value": potential,
        "start_date": start_date,
        "current_end": current_end,
        "potential_end": potential_end,
        "description": _s(r.get("description"), 1000),
        "as_of_date": as_of,
    }


def parse_awards_payload(raw: bytes | str, source: str = "import", as_of_date: str = "") -> tuple[list[dict], list[tuple[int, str]], str]:
    """Parse JSON or CSV bytes/str into (normalized awards, bad rows, sha256)."""
    if isinstance(raw, str):
        raw_bytes = raw.encode("utf-8")
        text = raw
    else:
        raw_bytes = raw
        text = raw.decode("utf-8-sig", errors="replace")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    stripped = text.strip()
    if not stripped:
        return [], [(1, "empty payload")], digest

    rows: list[dict] = []
    if stripped[0] in ("{", "["):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON payload: {e}") from e
        if isinstance(obj, list):
            rows = [x for x in obj if isinstance(x, dict)]
        elif isinstance(obj, dict):
            for key in ("results", "awards", "awardData", "data", "items"):
                if isinstance(obj.get(key), list):
                    rows = [x for x in obj[key] if isinstance(x, dict)]
                    break
            else:
                if "award_id" in obj or "Award ID" in obj or "piid" in obj:
                    rows = [obj]
    else:
        reader = csv.DictReader(io.StringIO(stripped))
        rows = [dict(row) for row in reader]

    out: list[dict] = []
    bad: list[tuple[int, str]] = []
    for idx, rec in enumerate(rows, start=1):
        try:
            out.append(normalize_award(rec, source=source, as_of_date=as_of_date))
        except ValueError as e:
            bad.append((idx, str(e)))
    return out, bad, digest


def upsert_awards(org_id: int, awards: list[dict], *, sha256: str = "", actor: str = "", source: str = "import") -> int:
    """Upsert normalized awards into intel_awards and seed basic intel_entities stubs."""
    ts = now()
    as_of = dt.date.today().isoformat()
    count = 0
    with conn() as c:
        for a in awards:
            src = a.get("source") or source
            c.execute(
                """INSERT INTO intel_awards(
                    org_id, source, award_id, piid, parent_idv, agency_code, agency_path,
                    recipient_uei, recipient_name, naics, psc, set_aside,
                    obligated, potential_value, start_date, current_end, potential_end,
                    description, fetched_ts, as_of_date, sha256
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(org_id, source, award_id) DO UPDATE SET
                    piid=excluded.piid,
                    parent_idv=excluded.parent_idv,
                    agency_code=excluded.agency_code,
                    agency_path=excluded.agency_path,
                    recipient_uei=excluded.recipient_uei,
                    recipient_name=excluded.recipient_name,
                    naics=excluded.naics,
                    psc=excluded.psc,
                    set_aside=excluded.set_aside,
                    obligated=excluded.obligated,
                    potential_value=excluded.potential_value,
                    start_date=excluded.start_date,
                    current_end=excluded.current_end,
                    potential_end=excluded.potential_end,
                    description=excluded.description,
                    fetched_ts=excluded.fetched_ts,
                    as_of_date=excluded.as_of_date,
                    sha256=excluded.sha256""",
                (
                    org_id, src, a["award_id"], a["piid"], a["parent_idv"],
                    a["agency_code"], a["agency_path"], a["recipient_uei"], a["recipient_name"],
                    a["naics"], a["psc"], a["set_aside"],
                    a["obligated"], a["potential_value"],
                    a["start_date"], a["current_end"], a["potential_end"],
                    a["description"], ts, a.get("as_of_date") or as_of, sha256,
                ),
            )
            count += 1
            if a.get("recipient_uei"):
                c.execute(
                    """INSERT OR IGNORE INTO intel_entities(
                        org_id, uei, legal_name, registration_status, naics, source, fetched_ts
                    ) VALUES(?,?,?, 'Unverified (from award)', ?, ?, ?)""",
                    (
                        org_id,
                        a["recipient_uei"],
                        a.get("recipient_name") or a["recipient_uei"],
                        json.dumps([a["naics"]] if a.get("naics") else []),
                        src,
                        ts,
                    ),
                )
        c.execute(
            """INSERT INTO intel_feed_runs(org_id, source, status, records_count, error_msg, sha256, as_of_date, actor, ts)
               VALUES(?, ?, 'ok', ?, '', ?, ?, ?, ?)""",
            (org_id, source, count, sha256, as_of, actor, ts),
        )
    return count


def record_feed_error(org_id: int, source: str, error_msg: str, actor: str = ""):
    ex(
        """INSERT INTO intel_feed_runs(org_id, source, status, records_count, error_msg, sha256, as_of_date, actor, ts)
           VALUES(?, ?, 'error', 0, ?, '', ?, ?, ?)""",
        (org_id, source, _s(error_msg, 500), dt.date.today().isoformat(), actor, now()),
    )


def last_feed_status(org_id: int, source: Optional[str] = None) -> Optional[dict]:
    if source:
        return q(
            "SELECT * FROM intel_feed_runs WHERE org_id=? AND source=? ORDER BY id DESC LIMIT 1",
            (org_id, source),
            one=True,
        )
    return q("SELECT * FROM intel_feed_runs WHERE org_id=? ORDER BY id DESC LIMIT 1", (org_id,), one=True)


# ---------------------------------------------------------------- live API clients (user-initiated only)
def fetch_usaspending_awards(
    org_id: int,
    *,
    naics: str = "",
    agency: str = "",
    keyword: str = "",
    limit: int = 25,
    actor: str = "",
) -> dict:
    """User-initiated live fetch from USAspending.gov spending_by_award API (no API key needed)."""
    base = _usaspending_base()
    url = f"{base}/api/v2/search/spending_by_award/"
    limit = max(1, min(int(limit or 25), 100))

    filters: dict[str, Any] = {
        "award_type_codes": ["A", "B", "C", "D"],
        "time_period": [
            {
                "start_date": (dt.date.today() - dt.timedelta(days=365 * 5)).isoformat(),
                "end_date": (dt.date.today() + dt.timedelta(days=365 * 3)).isoformat(),
            }
        ],
    }
    naics_clean = re.sub(r"[^0-9]", "", _s(naics))
    if naics_clean:
        filters["naics_codes"] = [naics_clean]
    if _s(agency):
        filters["agencies"] = [{"type": "awarding", "tier": "toptier", "name": _s(agency, 120)}]
    if _s(keyword):
        filters["keywords"] = [_s(keyword, 120)]

    payload = {
        "fields": [
            "Award ID",
            "Recipient Name",
            "Recipient UEI",
            "Start Date",
            "End Date",
            "Award Amount",
            "Awarding Agency",
            "Awarding Sub Agency",
            "NAICS Code",
            "PSC Code",
            "Description",
            "generated_internal_id",
        ],
        "filters": filters,
        "page": 1,
        "limit": limit,
        "sort": "Award Amount",
        "order": "desc",
    }

    try:
        status_code, raw = _http_request("POST", url, base, json_body=payload)
    except Exception as exc:
        record_feed_error(org_id, "usaspending", str(exc), actor=actor)
        return {"ok": False, "imported": 0, "error": str(exc)}

    if status_code >= 400:
        msg = f"USAspending returned HTTP {status_code}"
        record_feed_error(org_id, "usaspending", msg, actor=actor)
        return {"ok": False, "imported": 0, "error": msg}

    try:
        awards, bad, digest = parse_awards_payload(raw, source="usaspending")
    except ValueError as exc:
        record_feed_error(org_id, "usaspending", str(exc), actor=actor)
        return {"ok": False, "imported": 0, "error": str(exc)}

    if not awards:
        ex(
            """INSERT INTO intel_feed_runs(org_id, source, status, records_count, error_msg, sha256, as_of_date, actor, ts)
               VALUES(?, 'usaspending', 'ok', 0, '', ?, ?, ?, ?)""",
            (org_id, digest, dt.date.today().isoformat(), actor, now()),
        )
        return {"ok": True, "imported": 0, "bad_rows": len(bad), "sha256": digest}

    imported = upsert_awards(org_id, awards, sha256=digest, actor=actor, source="usaspending")
    return {"ok": True, "imported": imported, "bad_rows": len(bad), "sha256": digest}


def _is_within_cache(ts_str: str, days: int = ENTITY_CACHE_DAYS) -> bool:
    if not ts_str:
        return False
    try:
        parsed = dt.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(dt.timezone.utc).replace(tzinfo=None)
        return (dt.datetime.utcnow() - parsed) < dt.timedelta(days=days)
    except ValueError:
        return False


def lookup_sam_entity_and_exclusions(org_id: int, uei: str, *, force: bool = False, actor: str = "") -> dict:
    """On-demand SAM.gov Entity + Exclusion lookup with 7-day cache and shared daily budget."""
    uei_clean = re.sub(r"[^A-Za-z0-9]", "", _s(uei).upper())[:20]
    if not uei_clean:
        raise ValueError("Invalid UEI")

    existing = q("SELECT * FROM intel_entities WHERE org_id=? AND uei=?", (org_id, uei_clean), one=True)
    if (
        existing
        and not force
        and existing.get("source") == "sam_entity"
        and _is_within_cache(existing.get("exclusion_checked_ts") or existing.get("fetched_ts") or "")
    ):
        return {"ok": True, "cached": True, "entity": existing}

    from . import bdcapture
    key = bdcapture.api_key()
    if not key:
        return {"ok": False, "cached": False, "error": "SAM.gov API key not configured"}

    base = _sam_base()
    if not bdcapture.budget_take():
        msg = "SAM.gov daily request budget spent"
        record_feed_error(org_id, "sam_entity", msg, actor=actor)
        return {"ok": False, "cached": False, "error": msg}

    ent_url = f"{base}/entity-information/v3/entities"
    try:
        st_ent, raw_ent = _http_request("GET", ent_url, base, params={"ueiSAM": uei_clean, "api_key": key})
    except Exception as exc:
        record_feed_error(org_id, "sam_entity", str(exc), actor=actor)
        return {"ok": False, "cached": False, "error": str(exc)}

    if st_ent >= 400:
        msg = f"SAM.gov Entity API returned HTTP {st_ent}"
        record_feed_error(org_id, "sam_entity", msg, actor=actor)
        return {"ok": False, "cached": False, "error": msg}

    try:
        ent_json = json.loads(raw_ent.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        msg = "SAM.gov Entity API returned invalid JSON"
        record_feed_error(org_id, "sam_entity", msg, actor=actor)
        return {"ok": False, "cached": False, "error": msg}

    ent_list = ent_json.get("entityData") or ent_json.get("entities") or []
    rec = ent_list[0] if isinstance(ent_list, list) and ent_list else {}
    reg = rec.get("entityRegistration") if isinstance(rec, dict) else {}
    core = rec.get("coreData") if isinstance(rec, dict) else {}
    assertions = rec.get("assertions") if isinstance(rec, dict) else {}
    if not isinstance(reg, dict):
        reg = {}
    if not isinstance(core, dict):
        core = {}
    if not isinstance(assertions, dict):
        assertions = {}

    legal_name = _s(reg.get("legalBusinessName") or rec.get("legal_name") or (existing or {}).get("legal_name") or uei_clean, 200)
    cage = _s(reg.get("cageCode") or rec.get("cage") or (existing or {}).get("cage"), 16)
    reg_status = _s(reg.get("registrationStatus") or rec.get("registration_status") or "Active", 40)
    expiration = _parse_date(reg.get("registrationExpirationDate") or rec.get("expiration"))

    bt_info = core.get("businessTypes") if isinstance(core.get("businessTypes"), dict) else {}
    sb_raw = bt_info.get("sbaBusinessTypeList") or bt_info.get("businessTypeList") or rec.get("sb_types") or []
    sb_types = []
    for item in sb_raw:
        if isinstance(item, dict):
            lbl = _s(item.get("sbaBusinessTypeDesc") or item.get("businessTypeDesc") or item.get("businessTypeCode"))
            if lbl:
                sb_types.append(lbl)
        elif isinstance(item, str) and item.strip():
            sb_types.append(item.strip())

    goods = assertions.get("goodsAndServices") if isinstance(assertions.get("goodsAndServices"), dict) else {}
    naics_raw = goods.get("naicsList") or rec.get("naics") or []
    naics_list = []
    for item in naics_raw:
        if isinstance(item, dict) and item.get("naicsCode"):
            naics_list.append(_s(item["naicsCode"], 10))
        elif isinstance(item, str) and item.strip():
            naics_list.append(_s(item, 10))

    excl_flag = 0
    excl_detail = ""
    excl_checked_ts = now()
    if bdcapture.budget_take():
        excl_url = f"{base}/entity-information/v4/exclusions"
        try:
            st_ex, raw_ex = _http_request("GET", excl_url, base, params={"ueiSAM": uei_clean, "api_key": key})
            if st_ex < 400:
                ex_json = json.loads(raw_ex.decode("utf-8", errors="replace"))
                ex_rows = ex_json.get("results") or ex_json.get("excludedEntity") or ex_json.get("exclusions") or []
                if isinstance(ex_rows, list) and len(ex_rows) > 0:
                    excl_flag = 1
                    first = ex_rows[0] if isinstance(ex_rows[0], dict) else {}
                    excl_detail = _s(
                        first.get("exclusionType")
                        or first.get("classificationType")
                        or first.get("excludingAgencyName")
                        or "Active exclusion record found on SAM.gov",
                        300,
                    )
        except Exception as exc:
            log.warning("SAM exclusions check failed for %s: %s", uei_clean, exc)

    ts = now()
    with conn() as c:
        c.execute(
            """INSERT INTO intel_entities(
                org_id, uei, legal_name, cage, registration_status, expiration,
                sb_types, naics, exclusion_flag, exclusion_detail, exclusion_checked_ts,
                source, fetched_ts
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,'sam_entity',?)
            ON CONFLICT(org_id, uei) DO UPDATE SET
                legal_name=excluded.legal_name,
                cage=excluded.cage,
                registration_status=excluded.registration_status,
                expiration=excluded.expiration,
                sb_types=excluded.sb_types,
                naics=excluded.naics,
                exclusion_flag=excluded.exclusion_flag,
                exclusion_detail=excluded.exclusion_detail,
                exclusion_checked_ts=excluded.exclusion_checked_ts,
                source='sam_entity',
                fetched_ts=excluded.fetched_ts""",
            (
                org_id, uei_clean, legal_name, cage, reg_status, expiration,
                json.dumps(sorted(set(sb_types))), json.dumps(sorted(set(naics_list))),
                excl_flag, excl_detail, excl_checked_ts, ts,
            ),
        )
        c.execute(
            """INSERT INTO intel_feed_runs(org_id, source, status, records_count, error_msg, sha256, as_of_date, actor, ts)
               VALUES(?, 'sam_entity', 'ok', 1, '', ?, ?, ?, ?)""",
            (org_id, hashlib.sha256(raw_ent).hexdigest(), dt.date.today().isoformat(), actor, ts),
        )

    updated = q("SELECT * FROM intel_entities WHERE org_id=? AND uei=?", (org_id, uei_clean), one=True)
    return {"ok": True, "cached": False, "entity": updated}


# ---------------------------------------------------------------- query helpers
def list_awards(
    allowed_orgs: set[int],
    *,
    naics: str = "",
    psc: str = "",
    agency_code: str = "",
    recipient_uei: str = "",
    source: str = "",
    search: str = "",
    recompetes_only: bool = False,
    horizon_months: int = 24,
    min_months: float = 0.0,
    ref_date: Optional[dt.date] = None,
) -> list[dict]:
    if not allowed_orgs:
        return []
    rows = []
    excluded_ueis: set[tuple[int, str]] = set()
    naics_f = _s(naics)
    psc_f = _s(psc).upper()
    ac_f = _s(agency_code).upper()
    uei_f = _s(recipient_uei).upper()
    src_f = _s(source) if _s(source) in ALLOWED_SOURCES else ""
    search_f = _s(search).lower()

    for oid in sorted(allowed_orgs):
        org_rows = q(
            "SELECT * FROM intel_awards WHERE org_id=? ORDER BY CASE WHEN potential_end='' THEN 1 ELSE 0 END, potential_end ASC, id ASC",
            (int(oid),),
        )
        for r in org_rows:
            if naics_f and not str(r.get("naics") or "").startswith(naics_f):
                continue
            if psc_f and not str(r.get("psc") or "").upper().startswith(psc_f):
                continue
            if ac_f and str(r.get("agency_code") or "").upper() != ac_f and ac_f not in str(r.get("agency_path") or "").upper():
                continue
            if uei_f and str(r.get("recipient_uei") or "").upper() != uei_f:
                continue
            if src_f and r.get("source") != src_f:
                continue
            if search_f:
                hay = " ".join(str(r.get(k) or "") for k in ("award_id", "piid", "recipient_name", "description", "agency_path")).lower()
                if search_f not in hay:
                    continue
            rows.append(r)
        for er in q("SELECT org_id, uei FROM intel_entities WHERE org_id=? AND exclusion_flag=1", (int(oid),)):
            excluded_ueis.add((er["org_id"], er["uei"]))
    rows.sort(key=lambda r: (1 if not r.get("potential_end") else 0, r.get("potential_end") or "", int(r.get("id") or 0)))

    out = []
    for r in rows:
        item = dict(r)
        m_left = _months_until(item.get("potential_end") or item.get("current_end") or "", ref_date=ref_date)
        item["months_left"] = m_left
        item["urgency"] = _urgency_for(m_left)
        item["recipient_excluded"] = (item["org_id"], item.get("recipient_uei") or "") in excluded_ueis
        if recompetes_only:
            if m_left is None or m_left < min_months or m_left > float(horizon_months):
                continue
        out.append(item)
    return out


def create_watch_opportunity(award_id_pk: int, u: dict) -> int:
    """Create a bd_opps row at stage Watch pre-filled from an intel_awards row."""
    org_id = _web_org_id(u)
    aw = q("SELECT * FROM intel_awards WHERE id=? AND org_id=?", (award_id_pk, org_id), one=True)
    if not aw:
        raise HTTPException(404, "Award not found")

    existing = q("SELECT id FROM bd_opps WHERE incumbent_award_id=?", (award_id_pk,), one=True)
    if existing:
        return int(existing["id"])

    num = f"RC-{aw['id']:04d}"
    title = f"Recompete: {aw.get('piid') or aw['award_id']} ({aw.get('agency_code') or 'Agency'})"
    if aw.get("description"):
        title = f"Recompete: {aw['description'][:90]}"
    val = float(aw.get("potential_value") or aw.get("obligated") or 0)
    who = u.get("username") or "system"
    ts = now()

    with conn() as c:
        cur = c.execute(
            """INSERT INTO bd_opps(
                number, name, customer_name, stage, est_value, p_win, owner, created,
                source, source_id, naics, psc, set_aside_code, agency_path,
                est_value_low, est_value_high, incumbent_name, incumbent_uei, incumbent_award_id
            ) VALUES(?,?,?,'Watch',?,20,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                num, title[:200], aw.get("agency_path") or aw.get("agency_code") or "",
                val, who, ts, "intel_recompete", f"award:{aw['id']}",
                aw.get("naics") or "", aw.get("psc") or "", aw.get("set_aside") or "",
                aw.get("agency_path") or "",
                val, val, aw.get("recipient_name") or "", aw.get("recipient_uei") or "", aw["id"],
            ),
        )
        oid = int(cur.lastrowid)
        try:
            c.execute(
                "INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES(?,?,?,?,?)",
                (oid, ts, who, "recompete", f"Created Watch opportunity from award {aw['award_id']} (incumbent {aw.get('recipient_name') or '-'})"),
            )
        except Exception:
            log.debug("bd_activity insert skipped", exc_info=True)
    audit(u, f"recompete watch opportunity #{oid} created from award #{aw['id']}")
    return oid


def incumbent_panel_for_opp(opp: dict) -> Optional[dict]:
    """Return a section dict for bdcapture's /proposals/{id}/capture tab when incumbent data exists."""
    if not opp:
        return None
    aw = None
    if opp.get("incumbent_award_id"):
        aw = q("SELECT * FROM intel_awards WHERE id=?", (opp["incumbent_award_id"],), one=True)
    uei = (aw or {}).get("recipient_uei") or opp.get("incumbent_uei") or ""
    ent = q("SELECT * FROM intel_entities WHERE uei=? ORDER BY id DESC LIMIT 1", (uei,), one=True) if uei else None
    if not aw and not ent and not uei:
        return None

    rows = []
    if aw:
        m_left = _months_until(aw.get("potential_end") or aw.get("current_end") or "")
        opts_left = "Yes (potential end > current end)" if (aw.get("potential_end") and aw.get("current_end") and aw["potential_end"] > aw["current_end"]) else "None / final period"
        rows.extend([
            ["Award / PIID", f"{aw.get('piid') or aw['award_id']} ({aw.get('source')}, as of {aw.get('as_of_date') or '-'})"],
            ["Incumbent", f"{aw.get('recipient_name') or '-'} ({uei or '-'})"],
            ["Obligated / Potential", f"{_fmt_money(aw.get('obligated'))} / {_fmt_money(aw.get('potential_value'))}"],
            ["Current / Potential End", f"{aw.get('current_end') or '-'} / {aw.get('potential_end') or '-'} ({m_left if m_left is not None else '-'} mo left)"],
            ["Options Remaining", opts_left],
        ])
    else:
        rows.append(["Incumbent", f"{opp.get('incumbent_name') or '-'} ({uei or '-'})"])

    if ent:
        excl = "ACTIVE EXCLUSION (Advisory — verify on SAM.gov)" if ent.get("exclusion_flag") else "No active exclusion on file"
        rows.append(["SAM Registration / Exclusion", f"{ent.get('registration_status') or 'Unknown'} | {excl} (checked {ent.get('exclusion_checked_ts') or 'never'})"])

    note = f"View full incumbent profile at /intel/entity/{uei}" if uei else "Linked from Market Intelligence."
    return {"h": "Incumbent intelligence", "note": note, "table": {"cols": ["Metric", "Detail"], "rows": rows}}


# ---------------------------------------------------------------- Web UI routes
@router.get("/intel")
def intel_root_redirect(u=Depends(user)):
    _gate_read(u, allow_contracts=True)
    return RedirectResponse("/intel/recompetes", status_code=303)


@router.get("/intel/recompetes", response_class=HTMLResponse)
def intel_recompetes_page(
    request: Request,
    u=Depends(user),
    naics: str = "",
    psc: str = "",
    agency: str = "",
    source: str = "",
    search: str = "",
    horizon: int = 24,
    show_all: int = 0,
):
    _gate_read(u, allow_contracts=True)
    org_id = _web_org_id(u)
    horizon = max(1, min(int(horizon or 24), 120))
    awards = list_awards(
        {org_id},
        naics=naics,
        psc=psc,
        agency_code=agency,
        source=source,
        search=search,
        recompetes_only=not bool(show_all),
        horizon_months=horizon,
    )
    all_count = q("SELECT COUNT(*) n FROM intel_awards WHERE org_id=?", (org_id,), one=True)["n"]
    imminent_count = sum(1 for a in awards if a["months_left"] is not None and 0 <= a["months_left"] <= 6)
    active_count = sum(1 for a in awards if a["months_left"] is not None and 6 < a["months_left"] <= 12)
    total_ceiling = sum(float(a.get("potential_value") or 0) for a in awards)

    watchlist = q("SELECT * FROM intel_watch WHERE org_id=? ORDER BY kind, ref", (org_id,))
    last_run = last_feed_status(org_id)
    stale_banner = last_run if (last_run and last_run.get("status") == "error") else None
    sam_ok, sam_left = _sam_available()

    return render(
        request,
        "intel_recompetes.html",
        u,
        title="Market Intelligence — Recompete Radar",
        awards=awards,
        all_count=all_count,
        imminent_count=imminent_count,
        active_count=active_count,
        total_ceiling=_fmt_money(total_ceiling),
        watchlist=watchlist,
        watch_kinds=WATCH_KINDS,
        last_run=last_run,
        stale_banner=stale_banner,
        sam_ok=sam_ok,
        sam_left=sam_left,
        can_write=_can_write(u),
        filters={
            "naics": naics,
            "psc": psc,
            "agency": agency,
            "source": source,
            "search": search,
            "horizon": horizon,
            "show_all": show_all,
        },
        fmt_money=_fmt_money,
    )


@router.get("/intel/recompetes/export.csv")
def intel_recompetes_export_csv(
    u=Depends(user),
    naics: str = "",
    psc: str = "",
    agency: str = "",
    source: str = "",
    search: str = "",
    horizon: int = 24,
    show_all: int = 0,
):
    _gate_read(u, allow_contracts=True)
    org_id = _web_org_id(u)
    awards = list_awards(
        {org_id},
        naics=naics,
        psc=psc,
        agency_code=agency,
        source=source,
        search=search,
        recompetes_only=not bool(show_all),
        horizon_months=max(1, min(int(horizon or 24), 120)),
    )
    buf = io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow([
        "Award ID", "PIID", "Agency Code", "Agency", "Incumbent Name", "Incumbent UEI",
        "NAICS", "PSC", "Set-Aside", "Obligated", "Potential Value",
        "Start Date", "Current End", "Potential End", "Months Left", "Urgency", "Source", "As Of",
    ])
    for a in awards:
        w.writerow([
            a["award_id"], a["piid"], a["agency_code"], a["agency_path"],
            a["recipient_name"], a["recipient_uei"], a["naics"], a["psc"], a["set_aside"],
            a["obligated"], a["potential_value"], a["start_date"], a["current_end"],
            a["potential_end"], a["months_left"] if a["months_left"] is not None else "",
            a["urgency"], a["source"], a["as_of_date"],
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="recompete-radar.csv"'},
    )


@router.post("/intel/import")
async def intel_import_awards(
    u=Depends(user),
    source: str = Form("import"),
    file: UploadFile = File(...),
):
    _gate_write(u)
    org_id = _web_org_id(u)
    raw = await file.read(MAX_HTTP_BYTES + 1)
    if len(raw) > MAX_HTTP_BYTES:
        raise HTTPException(413, "Import file exceeds 5 MiB limit")
    try:
        awards, bad, digest = parse_awards_payload(raw, source=source)
    except ValueError as exc:
        record_feed_error(org_id, source, str(exc), actor=u.get("username") or "")
        return go("/intel/recompetes", f"Import failed: {exc}")
    if not awards:
        return go("/intel/recompetes", f"No valid award rows found ({len(bad)} skipped)")
    n = upsert_awards(org_id, awards, sha256=digest, actor=u.get("username") or "", source=source)
    audit(u, f"intel import: {n} awards ({source}, sha256={digest[:12]})")
    return go("/intel/recompetes", f"Imported {n} awards ({len(bad)} skipped)")


@router.post("/intel/fetch/usaspending")
def intel_fetch_usaspending_route(
    u=Depends(user),
    naics: str = Form(""),
    agency: str = Form(""),
    keyword: str = Form(""),
    limit: int = Form(25),
):
    _gate_write(u)
    org_id = _web_org_id(u)
    res = fetch_usaspending_awards(org_id, naics=naics, agency=agency, keyword=keyword, limit=limit, actor=u.get("username") or "")
    if not res.get("ok"):
        return go("/intel/recompetes", f"USAspending fetch failed (prior data kept): {res.get('error')}")
    audit(u, f"usaspending live fetch: {res['imported']} awards")
    return go("/intel/recompetes", f"Fetched {res['imported']} awards from USAspending.gov")


@router.post("/intel/awards/{aid:int}/create-watch")
def intel_create_watch_route(aid: int, u=Depends(user)):
    _gate_write(u)
    oid = create_watch_opportunity(aid, u)
    return RedirectResponse(f"/proposals/{oid}/capture?msg=Watch+opportunity+created", status_code=303)


@router.post("/intel/watch")
def intel_watch_add(
    u=Depends(user),
    kind: str = Form(...),
    ref: str = Form(...),
    label: str = Form(""),
    notes: str = Form(""),
):
    _gate_write(u)
    org_id = _web_org_id(u)
    k = kind.strip().lower()
    if k not in WATCH_KINDS:
        raise HTTPException(400, "Watch kind must be competitor, partner, or agency")
    r_val = _s(ref, 80)
    if not r_val:
        raise HTTPException(400, "Reference value is required")
    ex(
        """INSERT INTO intel_watch(org_id, kind, ref, label, notes, owner, created_ts)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(org_id, kind, ref) DO UPDATE SET label=excluded.label, notes=excluded.notes, owner=excluded.owner""",
        (org_id, k, r_val, _s(label, 160), _s(notes, 500), u.get("username") or "", now()),
    )
    audit(u, f"intel watch added: {k} {r_val}")
    return go("/intel/recompetes", f"Added {k} {r_val} to watchlist")


@router.post("/intel/watch/{wid:int}/delete")
def intel_watch_delete(wid: int, u=Depends(user)):
    _gate_write(u)
    org_id = _web_org_id(u)
    ex("DELETE FROM intel_watch WHERE id=? AND org_id=?", (wid, org_id))
    audit(u, f"intel watch #{wid} removed")
    return go("/intel/recompetes", "Removed watchlist entry")


@router.get("/intel/agency/{code}", response_class=HTMLResponse)
def intel_agency_page(request: Request, code: str, u=Depends(user)):
    _gate_read(u, allow_contracts=True)
    org_id = _web_org_id(u)
    code_clean = _s(code, 40).upper()
    awards = list_awards({org_id}, agency_code=code_clean, recompetes_only=False)

    cur_fy = dt.date.today().year + (1 if dt.date.today().month >= 10 else 0)
    fy_window = list(range(cur_fy - 4, cur_fy + 1))
    by_naics: dict[str, dict[str, Any]] = {}
    by_psc: dict[str, float] = {}
    by_recipient: dict[str, dict[str, Any]] = {}
    by_set_aside: dict[str, float] = {}

    for a in awards:
        fy = _fiscal_year(a.get("start_date") or a.get("current_end") or "")
        amt = float(a.get("obligated") or 0)
        n_code = a.get("naics") or "Unspecified"
        entry = by_naics.setdefault(n_code, {"naics": n_code, "total": 0.0, "count": 0, "by_fy": {y: 0.0 for y in fy_window}})
        entry["total"] += amt
        entry["count"] += 1
        if fy in entry["by_fy"]:
            entry["by_fy"][fy] += amt

        p_code = a.get("psc") or "Unspecified"
        by_psc[p_code] = by_psc.get(p_code, 0.0) + amt

        rec_key = a.get("recipient_uei") or a.get("recipient_name") or "Unknown"
        rentry = by_recipient.setdefault(rec_key, {"uei": a.get("recipient_uei") or "", "name": a.get("recipient_name") or rec_key, "total": 0.0, "count": 0})
        rentry["total"] += amt
        rentry["count"] += 1

        sa = a.get("set_aside") or "Full & Open / Unspecified"
        by_set_aside[sa] = by_set_aside.get(sa, 0.0) + amt

    naics_rows = sorted(by_naics.values(), key=lambda x: -x["total"])[:15]
    psc_rows = sorted(by_psc.items(), key=lambda x: -x[1])[:12]
    top_recipients = sorted(by_recipient.values(), key=lambda x: -x["total"])[:12]
    set_aside_rows = sorted(by_set_aside.items(), key=lambda x: -x[1])

    like = f"%{code_clean}%"
    pipeline = q(
        "SELECT id, number, name, stage, est_value, p_win, owner FROM bd_opps WHERE UPPER(COALESCE(agency_path,'')) LIKE ? OR UPPER(COALESCE(customer_name,'')) LIKE ? ORDER BY id DESC LIMIT 20",
        (like, like),
    )
    contracts = q(
        "SELECT id, name, kind, start, end_date, value, status FROM fin_customer_contracts WHERE UPPER(COALESCE(name,'')) LIKE ? OR UPPER(COALESCE(notes,'')) LIKE ? ORDER BY id DESC LIMIT 20",
        (like, like),
    )
    contacts = q(
        """SELECT cc.name, cc.title, cc.email, cc.phone, o.name AS org_name
           FROM customer_contacts cc LEFT JOIN orgs o ON o.id=cc.org_id
           WHERE UPPER(COALESCE(o.name,'')) LIKE ? OR UPPER(COALESCE(cc.notes,'')) LIKE ?
           ORDER BY cc.name LIMIT 20""",
        (like, like),
    )
    agency_label = awards[0]["agency_path"] if awards else code_clean

    return render(
        request,
        "intel_agency.html",
        u,
        title=f"Agency Intelligence — {code_clean}",
        code=code_clean,
        agency_label=agency_label,
        awards=awards,
        fy_window=fy_window,
        naics_rows=naics_rows,
        psc_rows=psc_rows,
        top_recipients=top_recipients,
        set_aside_rows=set_aside_rows,
        pipeline=pipeline,
        contracts=contracts,
        contacts=contacts,
        can_write=_can_write(u),
        fmt_money=_fmt_money,
    )


@router.get("/intel/entity/{uei}", response_class=HTMLResponse)
def intel_entity_page(request: Request, uei: str, u=Depends(user)):
    _gate_read(u, allow_contracts=True)
    org_id = _web_org_id(u)
    uei_clean = re.sub(r"[^A-Za-z0-9]", "", _s(uei).upper())[:20]
    if not uei_clean:
        raise HTTPException(400, "Invalid UEI")

    ent = q("SELECT * FROM intel_entities WHERE org_id=? AND uei=?", (org_id, uei_clean), one=True)
    awards = list_awards({org_id}, recipient_uei=uei_clean, recompetes_only=False)

    sb_types: list[str] = []
    naics_list: list[str] = []
    if ent:
        try:
            sb_types = json.loads(ent.get("sb_types") or "[]")
        except ValueError:
            sb_types = []
        try:
            naics_list = json.loads(ent.get("naics") or "[]")
        except ValueError:
            naics_list = []

    teaming: list[dict] = []
    try:
        teaming = q(
            """SELECT s.id, s.contract_id, s.sub_name, s.value, s.sb_type, s.status, c.name AS contract_name
               FROM k_subs s LEFT JOIN fin_customer_contracts c ON c.id=s.contract_id
               WHERE UPPER(COALESCE(s.sub_uei,''))=? ORDER BY s.id DESC""",
            (uei_clean,),
        )
    except Exception:
        teaming = []

    total_obligated = sum(float(a.get("obligated") or 0) for a in awards)
    total_potential = sum(float(a.get("potential_value") or 0) for a in awards)
    agencies = sorted({a["agency_code"] for a in awards if a.get("agency_code")})
    sam_ok, sam_left = _sam_available()

    return render(
        request,
        "intel_entity.html",
        u,
        title=f"Entity Profile — {uei_clean}",
        uei=uei_clean,
        ent=ent,
        sb_types=sb_types,
        naics_list=naics_list,
        awards=awards,
        teaming=teaming,
        agencies=agencies,
        total_obligated=_fmt_money(total_obligated),
        total_potential=_fmt_money(total_potential),
        sam_ok=sam_ok,
        sam_left=sam_left,
        can_check=_can_write(u, allow_contracts=True),
        fmt_money=_fmt_money,
    )


@router.post("/intel/entity/{uei}/check-sam")
def intel_entity_check_sam_route(uei: str, u=Depends(user), force: int = Form(0)):
    _gate_write(u, allow_contracts=True)
    org_id = _web_org_id(u)
    uei_clean = re.sub(r"[^A-Za-z0-9]", "", _s(uei).upper())[:20]
    res = lookup_sam_entity_and_exclusions(org_id, uei_clean, force=bool(force), actor=u.get("username") or "")
    if not res.get("ok"):
        return go(f"/intel/entity/{uei_clean}", f"SAM.gov check unavailable: {res.get('error')}")
    note = "Entity profile served from 7-day cache" if res.get("cached") else "Updated entity and exclusion status from SAM.gov"
    audit(u, f"intel entity check {uei_clean}: {note}")
    return go(f"/intel/entity/{uei_clean}", note)


# ---------------------------------------------------------------- REST API v1
class IntelAwardItemIn(BaseModel):
    award_id: str = Field(..., min_length=1, max_length=120, description="Unique award identifier")
    piid: Optional[str] = Field("", max_length=80, description="Procurement Instrument Identifier")
    parent_idv: Optional[str] = Field("", max_length=80, description="Parent IDV")
    agency_code: Optional[str] = Field("", max_length=24, description="Awarding agency code")
    agency_path: Optional[str] = Field("", max_length=300, description="Awarding agency hierarchy")
    recipient_uei: Optional[str] = Field("", max_length=20, description="Recipient UEI")
    recipient_name: Optional[str] = Field("", max_length=200, description="Recipient legal name")
    naics: Optional[str] = Field("", max_length=10, description="NAICS code")
    psc: Optional[str] = Field("", max_length=12, description="Product/Service Code")
    set_aside: Optional[str] = Field("", max_length=80, description="Set-aside type")
    obligated: Optional[float] = Field(0.0, ge=0, description="Obligated amount")
    potential_value: Optional[float] = Field(0.0, ge=0, description="Potential ceiling value")
    start_date: Optional[str] = Field("", description="Start date (YYYY-MM-DD)")
    current_end: Optional[str] = Field("", description="Current end date (YYYY-MM-DD)")
    potential_end: Optional[str] = Field("", description="Potential end date (YYYY-MM-DD)")
    description: Optional[str] = Field("", max_length=1000, description="Award description")


class IntelAwardsImportIn(BaseModel):
    source: str = Field("import", description="Source label: import, usaspending, or sam_ca")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")
    awards: list[IntelAwardItemIn] = Field(..., min_length=1, max_length=500, description="List of awards to upsert")


class IntelWatchIn(BaseModel):
    kind: str = Field(..., description="Watch kind: competitor, partner, or agency")
    ref: str = Field(..., min_length=1, max_length=80, description="Reference key (UEI, agency code, or award ID)")
    label: Optional[str] = Field("", max_length=160, description="Display label")
    notes: Optional[str] = Field("", max_length=500, description="Notes")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


@router.get("/api/v1/intel/awards")
def api_list_intel_awards(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "intel:read")
    allowed = _allowed_set(tok)
    p = request.query_params
    rows = list_awards(
        allowed,
        naics=p.get("naics") or "",
        psc=p.get("psc") or "",
        agency_code=p.get("agency_code") or "",
        recipient_uei=p.get("recipient_uei") or "",
        source=p.get("source") or "",
        recompetes_only=False,
    )
    return apiq.listing_py(request, tok, "Intel awards", rows, COLS_AWARDS, tuple(c[0] for c in COLS_AWARDS))


@router.get("/api/v1/intel/recompetes")
def api_list_intel_recompetes(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "intel:read")
    allowed = _allowed_set(tok)
    p = request.query_params
    try:
        horizon = max(1, min(int(p.get("horizon_months") or 24), 120))
    except ValueError:
        raise apiq.ApiError(400, "invalid_parameter", "horizon_months must be an integer")
    rows = list_awards(
        allowed,
        naics=p.get("naics") or "",
        psc=p.get("psc") or "",
        agency_code=p.get("agency_code") or "",
        recipient_uei=p.get("recipient_uei") or "",
        source=p.get("source") or "",
        recompetes_only=True,
        horizon_months=horizon,
    )
    return apiq.listing_py(request, tok, "Recompete radar", rows, COLS_AWARDS, tuple(c[0] for c in COLS_AWARDS))


@router.post("/api/v1/intel/awards/import")
async def api_import_intel_awards(request: Request, body: IntelAwardsImportIn):
    from . import apiq

    tok = ten.api_auth(request, "intel:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")

    payload = body.model_dump()

    def _run():
        raw_bytes = json.dumps(payload["awards"], sort_keys=True).encode("utf-8")
        awards, bad, digest = parse_awards_payload(raw_bytes, source=body.source)
        n = upsert_awards(int(target_org), awards, sha256=digest, actor=f"api:{tok['client_id']}", source=body.source)
        out = {
            "imported": n,
            "bad_rows": len(bad),
            "source": body.source if body.source in ALLOWED_SOURCES else "import",
            "sha256": digest,
            "as_of_date": dt.date.today().isoformat(),
        }
        return 201, out, {}

    return apiq.idempotent(request, tok, payload, _run)


@router.get("/api/v1/intel/entities/{uei}")
def api_get_intel_entity(request: Request, uei: str):
    from . import apiq

    tok = ten.api_auth(request, "intel:read")
    allowed = _allowed_set(tok)
    uei_clean = re.sub(r"[^A-Za-z0-9]", "", _s(uei).upper())[:20]
    if not uei_clean or not allowed:
        raise apiq.ApiError(404, "not_found", "Entity not found")
    ent = None
    for oid in sorted(allowed):
        cand = q("SELECT * FROM intel_entities WHERE org_id=? AND uei=? ORDER BY id DESC LIMIT 1", (int(oid), uei_clean), one=True)
        if cand:
            ent = cand
            break
    if not ent:
        raise apiq.ApiError(404, "not_found", "Entity not found")
    awards = list_awards({int(ent["org_id"])}, recipient_uei=uei_clean, recompetes_only=False)
    try:
        sb = json.loads(ent.get("sb_types") or "[]")
    except ValueError:
        sb = []
    try:
        naics = json.loads(ent.get("naics") or "[]")
    except ValueError:
        naics = []
    apiq.log_read(tok, f"intel entity {uei_clean}", len(awards))
    return {
        "uei": ent["uei"],
        "org_id": ent["org_id"],
        "legal_name": ent["legal_name"],
        "cage": ent["cage"],
        "registration_status": ent["registration_status"],
        "expiration": ent["expiration"],
        "sb_types": sb,
        "naics": naics,
        "exclusion_flag": bool(ent["exclusion_flag"]),
        "exclusion_detail": ent["exclusion_detail"],
        "exclusion_checked_ts": ent["exclusion_checked_ts"],
        "source": ent["source"],
        "fetched_ts": ent["fetched_ts"],
        "awards_count": len(awards),
        "total_obligated": sum(float(a.get("obligated") or 0) for a in awards),
        "total_potential": sum(float(a.get("potential_value") or 0) for a in awards),
    }


@router.get("/api/v1/intel/watch")
def api_list_intel_watch(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "intel:read")
    allowed = _allowed_set(tok)
    rows = []
    for oid in sorted(allowed):
        rows.extend(q("SELECT * FROM intel_watch WHERE org_id=? ORDER BY id ASC", (int(oid),)))
    rows.sort(key=lambda r: int(r.get("id") or 0))
    return apiq.listing_py(request, tok, "Intel watchlist", rows, COLS_WATCH, tuple(c[0] for c in COLS_WATCH))


@router.post("/api/v1/intel/watch")
async def api_create_intel_watch(request: Request, body: IntelWatchIn):
    from . import apiq

    tok = ten.api_auth(request, "intel:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    k = body.kind.strip().lower()
    if k not in WATCH_KINDS:
        raise apiq.ApiError(422, "invalid_watch_kind", "kind must be competitor, partner, or agency")

    payload = body.model_dump()

    def _run():
        ts = now()
        r_val = _s(body.ref, 80)
        ex(
            """INSERT INTO intel_watch(org_id, kind, ref, label, notes, owner, created_ts)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(org_id, kind, ref) DO UPDATE SET label=excluded.label, notes=excluded.notes, owner=excluded.owner""",
            (int(target_org), k, r_val, _s(body.label, 160), _s(body.notes, 500), f"api:{tok['client_id']}", ts),
        )
        row = q("SELECT * FROM intel_watch WHERE org_id=? AND kind=? AND ref=?", (int(target_org), k, r_val), one=True)
        return 201, dict(row), {}

    return apiq.idempotent(request, tok, payload, _run)


# --- v0.80 Live SEC EDGAR (10-K/8-K), USAspending Toptier Agencies, & US Treasury FX Rates ---
_INTEL_MAX_BYTES = 4 * 1024 * 1024  # 4 MiB streaming cap
_INTEL_ALLOWED_HOSTS = frozenset({
    "www.sec.gov",
    "data.sec.gov",
    "api.usaspending.gov",
    "api.fiscaldata.treasury.gov",
})
_SEC_UA = "MMIT-Enterprise-Intel/0.80 (ops@mmit.local)"


def _pinned_https_get_json(host: str, path: str, timeout: int = 20, user_agent: str = _SEC_UA) -> Any:
    """Strict allow-listed HTTPS GET (no redirects, 4 MiB cap, zero Bandit B310)."""
    if host not in _INTEL_ALLOWED_HOSTS:
        raise ValueError(f"Host not allow-listed: {host}")
    if not path.startswith("/"):
        raise ValueError("Path must start with /")
    ctx = ssl.create_default_context()
    hc = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
    try:
        hc.request(
            "GET",
            path,
            headers={
                "Host": host,
                "User-Agent": user_agent,
                "Accept": "application/json",
            },
        )
        resp = hc.getresponse()
        if resp.status != 200:
            raise OSError(f"Upstream {host} returned HTTP {resp.status}")
        chunks = []
        total = 0
        while True:
            buf = resp.read(65536)
            if not buf:
                break
            total += len(buf)
            if total > _INTEL_MAX_BYTES:
                raise OSError(f"Upstream {host} exceeded {_INTEL_MAX_BYTES} byte cap")
            chunks.append(buf)
        return json.loads(b"".join(chunks).decode("utf-8"))
    finally:
        hc.close()


def sync_sec_edgar_company(ticker: str) -> dict:
    """Resolve ticker -> CIK via www.sec.gov and fetch recent 10-K/10-Q/8-K filings from data.sec.gov."""
    t = re.sub(r"[^A-Za-z0-9.\-]", "", str(ticker or "").strip().upper())[:10]
    if not t:
        raise ValueError("Ticker is required")
    tickers_map = _pinned_https_get_json("www.sec.gov", "/files/company_tickers.json")
    match = None
    for entry in (tickers_map.values() if isinstance(tickers_map, dict) else []):
        if str(entry.get("ticker") or "").upper() == t:
            match = entry
            break
    if not match:
        raise ValueError(f"Ticker not found in SEC EDGAR: {t}")
    cik10 = str(int(match["cik_str"])).zfill(10)
    sub = _pinned_https_get_json("data.sec.gov", f"/submissions/CIK{cik10}.json")
    recent = (sub.get("filings") or {}).get("recent") or {}
    forms = recent.get("form") or []
    dates = recent.get("filingDate") or []
    acc = recent.get("accessionNumber") or []
    docs = recent.get("primaryDocument") or []
    filings = []
    for i in range(min(len(forms), len(dates), 80)):
        if forms[i] in ("10-K", "10-Q", "8-K", "DEF 14A"):
            acc_no = str(acc[i]) if i < len(acc) else ""
            doc = str(docs[i]) if i < len(docs) else ""
            filings.append({
                "form": forms[i],
                "filing_date": dates[i],
                "accession_number": acc_no,
                "primary_document": doc,
                "edgar_url": f"https://www.sec.gov/Archives/edgar/data/{int(cik10)}/{acc_no.replace('-', '')}/{doc}" if acc_no and doc else "",
            })
            if len(filings) >= 10:
                break
    ts = now()
    row = {
        "ticker": t,
        "cik": cik10,
        "company_name": str(sub.get("name") or match.get("title") or t)[:200],
        "sic_description": str(sub.get("sicDescription") or "")[:200],
        "state_of_inc": str(sub.get("stateOfIncorporation") or "")[:32],
        "fiscal_year_end": str(sub.get("fiscalYearEnd") or "")[:16],
        "recent_filings": filings,
        "fetched_ts": ts,
        "source": "data.sec.gov",
    }
    ex(
        """INSERT INTO intel_sec_edgar_cache
           (ticker, cik, company_name, sic_description, state_of_inc, fiscal_year_end, recent_filings_json, fetched_ts, source)
           VALUES (?,?,?,?,?,?,?,?,?)
           ON CONFLICT(ticker) DO UPDATE SET
            cik=excluded.cik, company_name=excluded.company_name, sic_description=excluded.sic_description,
            state_of_inc=excluded.state_of_inc, fiscal_year_end=excluded.fiscal_year_end,
            recent_filings_json=excluded.recent_filings_json, fetched_ts=excluded.fetched_ts, source=excluded.source""",
        (t, cik10, row["company_name"], row["sic_description"], row["state_of_inc"], row["fiscal_year_end"], json.dumps(filings), ts, "data.sec.gov"),
    )
    return row


def get_sec_edgar_cached(ticker: str = "") -> dict:
    t = re.sub(r"[^A-Za-z0-9.\-]", "", str(ticker or "").strip().upper())[:10]
    if t:
        rows = q("SELECT * FROM intel_sec_edgar_cache WHERE ticker=?", (t,))
    else:
        rows = q("SELECT * FROM intel_sec_edgar_cache ORDER BY ticker LIMIT 50")
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["recent_filings"] = json.loads(d.pop("recent_filings_json", "[]") or "[]")
        except Exception:
            d["recent_filings"] = []
        out.append(d)
    return {"companies": out, "count": len(out), "source": "data.sec.gov", "cached": bool(out)}


def sync_toptier_agencies() -> dict:
    """Sync official federal agency budget authority & outlays from api.usaspending.gov."""
    data = _pinned_https_get_json("api.usaspending.gov", "/api/v2/references/toptier_agencies/")
    results = data.get("results") or []
    ts = now()
    count = 0
    with conn() as c:
        for ag in results:
            code = str(ag.get("toptier_code") or "").strip()[:16]
            if not code:
                continue
            c.execute(
                """INSERT INTO intel_toptier_agencies_cache
                   (toptier_code, abbreviation, agency_name, budget_authority_amount, outlay_amount,
                    percentage_of_total_budget, congressional_justification_url, fetched_ts, source)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(toptier_code) DO UPDATE SET
                    abbreviation=excluded.abbreviation, agency_name=excluded.agency_name,
                    budget_authority_amount=excluded.budget_authority_amount, outlay_amount=excluded.outlay_amount,
                    percentage_of_total_budget=excluded.percentage_of_total_budget,
                    congressional_justification_url=excluded.congressional_justification_url,
                    fetched_ts=excluded.fetched_ts, source=excluded.source""",
                (
                    code,
                    str(ag.get("abbreviation") or "")[:24],
                    str(ag.get("agency_name") or "")[:200],
                    float(ag.get("budget_authority_amount") or 0.0),
                    float(ag.get("outlay_amount") or 0.0),
                    float(ag.get("percentage_of_total_budget_authority") or 0.0),
                    str(ag.get("congressional_justification_url") or "")[:300],
                    ts,
                    "api.usaspending.gov",
                ),
            )
            count += 1
    return {"synced": count, "fetched_ts": ts, "source": "api.usaspending.gov"}


def get_toptier_agencies_cached(query: str = "", limit: int = 50) -> dict:
    sql = "SELECT * FROM intel_toptier_agencies_cache WHERE 1=1"
    args: list = []
    if query:
        like = f"%{query.strip().lower()}%"
        sql += " AND (lower(agency_name) LIKE ? OR lower(abbreviation) LIKE ? OR toptier_code LIKE ?)"
        args.extend([like, like, like])
    sql += " ORDER BY budget_authority_amount DESC LIMIT ?"
    args.append(max(1, min(int(limit), 200)))
    rows = [dict(r) for r in q(sql, tuple(args))]
    return {"agencies": rows, "count": len(rows), "source": "api.usaspending.gov", "cached": bool(rows)}


def sync_treasury_fx_rates(page_size: int = 50) -> dict:
    """Sync latest official US Treasury Fiscal Data FX rates of exchange for FMS/international pricing."""
    ps = max(5, min(int(page_size), 100))
    data = _pinned_https_get_json(
        "api.fiscaldata.treasury.gov",
        f"/services/api/fiscal_service/v1/accounting/od/rates_of_exchange?page[size]={ps}&sort=-record_date",
    )
    rows = data.get("data") or []
    ts = now()
    count = 0
    with conn() as c:
        for r in rows:
            rd = str(r.get("record_date") or "")[:10]
            desc = str(r.get("country_currency_desc") or "").strip()[:120]
            if not rd or not desc:
                continue
            try:
                rate = float(r.get("exchange_rate") or 0.0)
            except ValueError:
                continue
            if rate <= 0:
                continue
            c.execute(
                """INSERT INTO intel_fx_rates_cache
                   (record_date, country_currency_desc, country, currency, exchange_rate, fetched_ts, source)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(record_date, country_currency_desc) DO UPDATE SET
                    country=excluded.country, currency=excluded.currency,
                    exchange_rate=excluded.exchange_rate, fetched_ts=excluded.fetched_ts, source=excluded.source""",
                (rd, desc, str(r.get("country") or "")[:80], str(r.get("currency") or "")[:80], rate, ts, "api.fiscaldata.treasury.gov"),
            )
            count += 1
    return {"synced": count, "fetched_ts": ts, "source": "api.fiscaldata.treasury.gov"}


def get_treasury_fx_cached(country: str = "", currency: str = "", amount_usd: float = 0.0, limit: int = 50) -> dict:
    sql = "SELECT * FROM intel_fx_rates_cache WHERE 1=1"
    args: list = []
    if country:
        sql += " AND lower(country) LIKE ?"
        args.append(f"%{country.strip().lower()}%")
    if currency:
        sql += " AND lower(currency) LIKE ?"
        args.append(f"%{currency.strip().lower()}%")
    sql += " ORDER BY record_date DESC, country ASC LIMIT ?"
    args.append(max(1, min(int(limit), 200)))
    rows = []
    amt = max(0.0, float(amount_usd or 0.0))
    for r in q(sql, tuple(args)):
        d = dict(r)
        if amt > 0:
            d["converted_amount"] = round(amt * float(d["exchange_rate"]), 2)
        rows.append(d)
    return {
        "rates": rows,
        "count": len(rows),
        "amount_usd": amt,
        "source": "api.fiscaldata.treasury.gov",
        "cached": bool(rows),
    }


@router.get("/api/v1/intel/edgar")
def api_intel_edgar(request: Request):
    from . import apiq
    ten.api_auth(request, "intel:read")
    p = request.query_params
    ticker = str(p.get("ticker") or "").strip().upper()[:10]
    refresh = str(p.get("refresh") or "").strip() in ("1", "true", "yes")
    if refresh and ticker:
        try:
            sync_sec_edgar_company(ticker)
        except (OSError, ValueError) as exc:
            raise apiq.ApiError(502, "upstream_error", f"SEC EDGAR sync failed: {str(exc)[:140]}")
    return get_sec_edgar_cached(ticker)


@router.get("/api/v1/intel/agencies")
def api_intel_agencies(request: Request):
    from . import apiq
    ten.api_auth(request, "intel:read")
    p = request.query_params
    q_str = str(p.get("q") or "").strip()[:100]
    lim = int(p.get("limit")) if str(p.get("limit") or "").isdigit() else 50
    refresh = str(p.get("refresh") or "").strip() in ("1", "true", "yes")
    if refresh:
        try:
            sync_toptier_agencies()
        except (OSError, ValueError) as exc:
            raise apiq.ApiError(502, "upstream_error", f"USAspending agencies sync failed: {str(exc)[:140]}")
    return get_toptier_agencies_cached(q_str, lim)


@router.get("/api/v1/intel/fx-rates")
def api_intel_fx_rates(request: Request):
    from . import apiq
    ten.api_auth(request, "intel:read")
    p = request.query_params
    country = str(p.get("country") or "").strip()[:60]
    currency = str(p.get("currency") or "").strip()[:60]
    try:
        amt = float(p.get("amount_usd") or 0.0)
    except ValueError:
        amt = 0.0
    lim = int(p.get("limit")) if str(p.get("limit") or "").isdigit() else 50
    refresh = str(p.get("refresh") or "").strip() in ("1", "true", "yes")
    if refresh:
        try:
            sync_treasury_fx_rates()
        except (OSError, ValueError) as exc:
            raise apiq.ApiError(502, "upstream_error", f"Treasury FX sync failed: {str(exc)[:140]}")
    return get_treasury_fx_cached(country, currency, amt, lim)


# ── Pillar 168: SAM.gov Entity & Market Intelligence Feed Freshness ─────────
def audit_entity_intel_feed_freshness() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone, timedelta

    now_dt = datetime.now(timezone.utc)
    today = now_dt.strftime("%Y-%m-%d")
    cutoff_30d = (now_dt - timedelta(days=30)).strftime("%Y-%m-%d")
    findings = []

    try:
        entities = _q("SELECT id, uei, legal_name, registration_status, expiration FROM intel_entities")
    except Exception:
        entities = []
    try:
        runs = _q("SELECT id, source, status, sha256, ts FROM intel_feed_runs ORDER BY id DESC LIMIT 50")
    except Exception:
        runs = []
    try:
        fx = _q("SELECT currency, fetched_ts FROM intel_fx_rates_cache")
    except Exception:
        fx = []

    expired_entities = [
        e for e in entities
        if (str(e.get("expiration") or "") and str(e.get("expiration"))[:10] < today)
        or str(e.get("registration_status") or "").strip().lower() in ("expired", "inactive", "excluded")
    ]
    failed_runs = [r for r in runs if str(r.get("status") or "").strip().lower() in ("failed", "error")]
    unhashed_runs = [r for r in runs if not str(r.get("sha256") or "").strip()]
    stale_fx = [f for f in fx if not str(f.get("fetched_ts") or "") or str(f.get("fetched_ts"))[:10] < cutoff_30d]

    if expired_entities:
        findings.append({
            "id": "INTEL-001", "severity": "high",
            "title": f"{len(expired_entities)} tracked SAM.gov entities are expired, inactive, or excluded",
            "detail": f"UEIs: {', '.join(str(e.get('uei') or e.get('id')) for e in expired_entities[:5])}",
            "recommendation": "Verify vendor eligibility in SAM.gov before issuing awards or renewals per FAR 9.4.",
        })
    if failed_runs:
        findings.append({
            "id": "INTEL-002", "severity": "high",
            "title": f"{len(failed_runs)} recent market/entity intelligence feed ingest runs failed",
            "detail": f"Sources: {', '.join(sorted({str(r.get('source') or '') for r in failed_runs})[:5])}",
            "recommendation": "Check API keys/rate limits and re-run failed intelligence feeds.",
        })
    if unhashed_runs:
        findings.append({
            "id": "INTEL-003", "severity": "medium",
            "title": f"{len(unhashed_runs)} intelligence feed runs lack SHA-256 payload custody digests",
            "detail": f"Run IDs: {', '.join(str(r.get('id')) for r in unhashed_runs[:5])}",
            "recommendation": "Record SHA-256 hashes for all ingested external intelligence snapshots.",
        })
    if stale_fx:
        findings.append({
            "id": "INTEL-004", "severity": "low",
            "title": f"{len(stale_fx)} Treasury FX rate cache entries are older than 30 days",
            "detail": f"Currencies: {', '.join(sorted({str(f.get('currency') or '') for f in stale_fx})[:5])}",
            "recommendation": "Refresh Treasury Fiscal Data FX rates monthly for accurate international pricing.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "entity_intel_feed_freshness",
        "title": "SAM.gov Entity & Market Intelligence Feed Freshness",
        "framework": "FAR 9.4 / SAM.gov Responsibility / SCRM",
        "score": score, "grade": grade,
        "summary": {
            "entities_tracked": len(entities),
            "expired_or_excluded_entities": len(expired_entities),
            "failed_feed_runs": len(failed_runs),
            "unhashed_feed_runs": len(unhashed_runs),
            "stale_fx_rates": len(stale_fx),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_entity_intel_feed_md(res: dict) -> str:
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
        lines.append("- None. Entity responsibility and intelligence feeds are fresh.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/entity-intel-feed-freshness-audit")
def api_entity_intel_feed_freshness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_entity_intel_feed_freshness()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_entity_intel_feed_md(res), media_type="text/markdown")
    return JSONResponse(res)
