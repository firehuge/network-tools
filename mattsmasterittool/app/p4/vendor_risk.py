"""Third-Party Vendor Risk & TPRM Assessment Tracker (NIST SP 800-53 SR-6 / SA-9).

Org-scoped vendor security register tracking criticality tiers, SOC 2 / ISO 27001 /
FedRAMP / HECVAT / CMMC / HIPAA BAA attestation expiry alerts (expired, <= 30d,
<= 90d, missing attestation), data sensitivity classifications (PII, PHI, CUI, FTI),
1-click finding promotion into POA&M via the ConMon SLA engine, and idempotent
SHA-256 SR-6 / SA-9 evidence emission into Evidence Vault and Auto-Evidence.

Offline-first, strict CSP, WCAG 2.1 AA, strict org tenancy, formula-safe CSV and
canonical SHA-256 JSON exports, and versioned REST API v1.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional, Sequence

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from urllib.parse import quote
from pydantic import BaseModel, Field

from .. import db as _db
from ..db import now
from ..main import audit, render, user
from . import apiq, auto_evidence, conmon, tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = frozenset({"ISSO", "Auditor", "Server", "Network", "PM", "Contracts", "Finance"})
MANAGE_ROLES = frozenset({"ISSO", "Contracts", "PM"})

VALID_CATEGORIES = ("saas", "cloud", "msp", "hardware", "subcontractor", "other")
VALID_CRITICALITIES = ("critical", "high", "medium", "low")
VALID_SENSITIVITIES = ("PII", "PHI", "CUI", "FTI", "NONE")
REGULATED_SENSITIVITIES = frozenset({"PII", "PHI", "CUI", "FTI"})
HIGH_SENSITIVITIES = frozenset({"CUI", "FTI", "PHI"})
VALID_STATUSES = ("active", "under_review", "suspended", "offboarded")
VALID_ATTESTATION_TYPES = (
    "soc2_type2",
    "soc2_type1",
    "iso27001",
    "fedramp_low",
    "fedramp_mod",
    "fedramp_high",
    "hecvat",
    "cmmc",
    "hipaa_baa",
    "other",
)
VALID_DECISIONS = ("approved", "conditional", "rejected")
VALID_BUCKET_FILTERS = (
    "expired",
    "expiring_30d",
    "expiring_90d",
    "missing_attestation",
    "at_risk",
    "current",
)

ATTESTATION_LABELS = {
    "soc2_type2": "SOC 2 Type II",
    "soc2_type1": "SOC 2 Type I",
    "iso27001": "ISO/IEC 27001",
    "fedramp_low": "FedRAMP Low",
    "fedramp_mod": "FedRAMP Moderate",
    "fedramp_high": "FedRAMP High",
    "hecvat": "HECVAT",
    "cmmc": "CMMC",
    "hipaa_baa": "HIPAA BAA",
    "other": "Other Attestation",
}

CATEGORY_LABELS = {
    "saas": "SaaS",
    "cloud": "Cloud / IaaS",
    "msp": "Managed Service Provider",
    "hardware": "Hardware / OEM",
    "subcontractor": "Subcontractor",
    "other": "Other",
}

BUCKET_LABELS = {
    "expired": "Expired",
    "missing_attestation": "Missing Attestation",
    "expiring_30d": "Expiring <= 30d",
    "expiring_90d": "Expiring <= 90d",
    "current": "Current",
}

_BUCKET_RANK = {
    "expired": 0,
    "missing_attestation": 1,
    "expiring_30d": 2,
    "expiring_90d": 3,
    "current": 4,
}
_CRIT_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_ORG_TABLES = ("vendor_risk_profiles", "vendor_attestations", "vendor_risk_reviews")

SCHEMA = """
CREATE TABLE IF NOT EXISTS vendor_risk_profiles(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    vendor_name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'saas',
    criticality TEXT NOT NULL DEFAULT 'medium',
    data_sensitivity_csv TEXT NOT NULL DEFAULT 'NONE',
    owner_name TEXT NOT NULL DEFAULT '',
    owner_email TEXT NOT NULL DEFAULT '',
    contract_ref TEXT NOT NULL DEFAULT '',
    review_cadence_days INTEGER NOT NULL DEFAULT 365,
    last_reviewed_at TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT NOT NULL DEFAULT '',
    idem_key TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_vendor_risk_org ON vendor_risk_profiles(org_id, status, criticality);
CREATE INDEX IF NOT EXISTS ix_vendor_risk_idem ON vendor_risk_profiles(org_id, idem_key);

CREATE TABLE IF NOT EXISTS vendor_attestations(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    vendor_id INTEGER NOT NULL REFERENCES vendor_risk_profiles(id) ON DELETE CASCADE,
    attestation_type TEXT NOT NULL DEFAULT 'soc2_type2',
    issuer TEXT NOT NULL DEFAULT '',
    report_ref TEXT NOT NULL DEFAULT '',
    issued_date TEXT NOT NULL DEFAULT '',
    expires_date TEXT NOT NULL,
    scope_notes TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_vendor_attest_org ON vendor_attestations(org_id, vendor_id, expires_date);

CREATE TABLE IF NOT EXISTS vendor_risk_reviews(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    vendor_id INTEGER NOT NULL REFERENCES vendor_risk_profiles(id) ON DELETE CASCADE,
    reviewer TEXT NOT NULL DEFAULT 'system',
    decision TEXT NOT NULL DEFAULT 'approved',
    risk_score INTEGER NOT NULL DEFAULT 50,
    findings_summary TEXT NOT NULL DEFAULT '',
    evidence_artifact_id INTEGER,
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_vendor_reviews_org ON vendor_risk_reviews(org_id, vendor_id, id DESC);
"""

COLS_VENDOR_RISK = (
    ("source_key", "Deterministic TPRM finding key (tprm:<vendor_id>:<attestation_id_or_missing>)", "text"),
    ("vendor_id", "Vendor profile ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("vendor_name", "Vendor name", "text"),
    ("category", "Vendor category (saas, cloud, msp, hardware, subcontractor, other)", "text"),
    ("criticality", "Vendor criticality tier (critical, high, medium, low)", "text"),
    ("data_sensitivity_csv", "Comma-separated data sensitivity tags (PII, PHI, CUI, FTI, NONE)", "text"),
    ("owner_name", "Internal vendor owner name", "text"),
    ("owner_email", "Internal vendor owner email", "text"),
    ("contract_ref", "Contract or agreement reference", "text"),
    ("review_cadence_days", "Annual or periodic TPRM review cadence in days", "int"),
    ("last_reviewed_at", "Timestamp of most recent TPRM review", "text"),
    ("status", "Vendor lifecycle status (active, under_review, suspended, offboarded)", "text"),
    ("attestation_id", "Attestation ID when an attestation row exists", "int"),
    ("attestation_type", "Attestation type (soc2_type2, iso27001, fedramp_mod, hecvat, etc.)", "text"),
    ("attestation_label", "Human-readable attestation label", "text"),
    ("issuer", "Attestation auditor or issuing authority", "text"),
    ("report_ref", "Attestation report reference or certificate ID", "text"),
    ("issued_date", "Attestation issued date (YYYY-MM-DD)", "text"),
    ("expires_date", "Attestation expiration date (YYYY-MM-DD)", "text"),
    ("days_until_expiry", "Days remaining until attestation expiry (negative when expired)", "int"),
    ("bucket", "Risk bucket (expired, expiring_30d, expiring_90d, missing_attestation, current)", "text"),
    ("priority", "Priority label (P0-Expired, P0-Missing, P1-30d, P2-90d, P3-Current)", "text"),
    ("severity", "Computed risk severity (critical, high, medium, info)", "text"),
    ("poam_id", "Linked POA&M item ID if promoted", "int"),
    ("promoted", "Whether this finding has been promoted into POA&M", "bool"),
    ("latest_review_decision", "Decision from the latest TPRM review (approved, conditional, rejected)", "text"),
    ("latest_risk_score", "Risk score (0-100) from the latest TPRM review", "int"),
    ("latest_evidence_artifact_id", "Evidence Vault artifact ID for latest SR-6/SA-9 evidence", "int"),
    ("latest_evidence_sha256", "SHA-256 digest of latest SR-6/SA-9 evidence bundle", "text"),
)
KEEP_VENDOR_RISK = [c[0] for c in COLS_VENDOR_RISK]


class VendorAttestationIn(BaseModel):
    attestation_type: str = Field("soc2_type2", description="soc2_type2, soc2_type1, iso27001, fedramp_low, fedramp_mod, fedramp_high, hecvat, cmmc, hipaa_baa, or other")
    issuer: str = Field("", max_length=160)
    report_ref: str = Field("", max_length=160)
    issued_date: str = Field("", max_length=20, description="YYYY-MM-DD")
    expires_date: str = Field(..., max_length=20, description="YYYY-MM-DD")
    scope_notes: str = Field("", max_length=1000)


class VendorRiskCreateIn(BaseModel):
    vendor_name: str = Field(..., min_length=1, max_length=180)
    category: str = Field("saas", description="saas, cloud, msp, hardware, subcontractor, or other")
    criticality: str = Field("medium", description="critical, high, medium, or low")
    data_sensitivity_csv: str = Field("NONE", description="Comma-separated subset of PII,PHI,CUI,FTI,NONE")
    owner_name: str = Field("", max_length=120)
    owner_email: str = Field("", max_length=160)
    contract_ref: str = Field("", max_length=120)
    review_cadence_days: int = Field(365, ge=30, le=1825)
    status: str = Field("active", description="active, under_review, suspended, or offboarded")
    notes: str = Field("", max_length=1500)
    initial_attestation: Optional[VendorAttestationIn] = None


def migrate() -> None:
    for tbl in _ORG_TABLES:
        if tbl not in ten.ORG_TABLES:
            ten.ORG_TABLES.append(tbl)
    with _db.conn() as c:
        c.executescript(SCHEMA)
    ten._tables.clear()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def go(path: str, msg: str = "") -> RedirectResponse:
    url = f"{path}?msg={quote(msg)}" if msg else path
    return RedirectResponse(url, status_code=303)


# ------------------------------------------------------------------ Helpers

def _row_get(row: Any, key: str, idx: int = 0, default: Any = None) -> Any:
    if isinstance(row, dict):
        return row.get(key, default)
    try:
        return row[key]
    except Exception:
        try:
            return row[idx]
        except Exception:
            return default


def _safe_query(conn: sqlite3.Connection, sql: str, params: Sequence[Any] = ()) -> list[Any]:
    try:
        return list(conn.execute(sql, params).fetchall())
    except sqlite3.OperationalError:
        return []


def _parse_iso_date(val: str) -> Optional[date]:
    s = str(val or "").strip()
    if not s:
        return None
    s = s[:10]
    try:
        return date.fromisoformat(s)
    except ValueError:
        return None


def _normalize_sensitivity(val: str) -> str:
    raw = str(val or "").strip()
    if not raw:
        return "NONE"
    tokens = [t.strip().upper() for t in raw.replace(";", ",").replace(" ", ",").split(",") if t.strip()]
    valid = [t for t in tokens if t in VALID_SENSITIVITIES]
    reg = sorted({t for t in valid if t in REGULATED_SENSITIVITIES})
    if reg:
        return ",".join(reg)
    return "NONE"


def _sensitivity_set(csv_val: str) -> set[str]:
    norm = _normalize_sensitivity(csv_val)
    if norm == "NONE":
        return set()
    return {t for t in norm.split(",") if t in REGULATED_SENSITIVITIES}


def _csv_cell(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _DANGEROUS_CSV_PREFIXES:
        return "'" + s
    return s


def _canonical_sha256(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _user_groups(u: dict[str, Any]) -> set[str]:
    g = u.get("groups") or ()
    return {str(x) for x in g}


def _allowed_orgs(u: dict[str, Any], roles: frozenset[str]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    adm = {int(o) for o in (ten.admin_orgs(u) or ())}
    if adm:
        return adm
    if _user_groups(u) & roles:
        return {int(o) for o in (ten.view_orgs(u) or ())}
    return set()


def _active_org(u: dict[str, Any], roles: frozenset[str]) -> int:
    allowed = sorted(_allowed_orgs(u, roles))
    if not allowed:
        raise HTTPException(status_code=403, detail="Insufficient permissions for Vendor Risk & TPRM")
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


def _can_manage(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin") or ten.admin_orgs(u):
        return True
    return bool((_user_groups(u) & MANAGE_ROLES) and _allowed_orgs(u, MANAGE_ROLES))


def _record_audit(conn: sqlite3.Connection, org_id: int, actor: str, action: str, ts: str) -> None:
    try:
        conn.execute(
            "INSERT INTO audit(ts, who, action, org_id) VALUES(?,?,?,?)",
            (ts, str(actor or "system"), str(action)[:300], int(org_id)),
        )
    except sqlite3.OperationalError:
        try:
            conn.execute(
                "INSERT INTO audit(ts, who, action) VALUES(?,?,?)",
                (ts, str(actor or "system"), str(action)[:300]),
            )
        except sqlite3.OperationalError:
            return


# ------------------------------------------------------------------ CRUD

def create_vendor_profile(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    vendor_name: str,
    category: str = "saas",
    criticality: str = "medium",
    data_sensitivity_csv: str = "NONE",
    owner_name: str = "",
    owner_email: str = "",
    contract_ref: str = "",
    review_cadence_days: int = 365,
    status: str = "active",
    notes: str = "",
    actor: str = "system",
    idem_key: str = "",
    initial_attestation: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Create an org-scoped vendor risk profile (with optional initial attestation)."""
    _ensure_schema(conn)
    oid = int(org_id)
    ikey = str(idem_key or "").strip()[:120]
    if ikey:
        prev = _safe_query(
            conn,
            "SELECT * FROM vendor_risk_profiles WHERE org_id=? AND idem_key=? LIMIT 1",
            (oid, ikey),
        )
        if prev:
            rec = dict(prev[0])
            rec["idempotent_replay"] = True
            att_rows = _safe_query(
                conn,
                "SELECT * FROM vendor_attestations WHERE org_id=? AND vendor_id=? ORDER BY id ASC",
                (oid, int(rec["id"])),
            )
            rec["attestations"] = [dict(a) for a in att_rows]
            return rec

    vname = auto_evidence._scrub_str(str(vendor_name or "").strip(), max_len=180)
    if not vname:
        raise ValueError("vendor_name is required.")
    cat = str(category or "saas").strip().lower()
    if cat not in VALID_CATEGORIES:
        raise ValueError(f"category must be one of: {', '.join(VALID_CATEGORIES)}")
    crit = str(criticality or "medium").strip().lower()
    if crit not in VALID_CRITICALITIES:
        raise ValueError(f"criticality must be one of: {', '.join(VALID_CRITICALITIES)}")
    st = str(status or "active").strip().lower()
    if st not in VALID_STATUSES:
        raise ValueError(f"status must be one of: {', '.join(VALID_STATUSES)}")
    try:
        cadence = int(review_cadence_days)
    except (TypeError, ValueError) as exc:
        raise ValueError("review_cadence_days must be an integer.") from exc
    if cadence < 30 or cadence > 1825:
        raise ValueError("review_cadence_days must be between 30 and 1825.")

    sens = _normalize_sensitivity(data_sensitivity_csv)
    oname = auto_evidence._scrub_str(str(owner_name or "").strip(), max_len=120)
    oemail = auto_evidence._scrub_str(str(owner_email or "").strip(), max_len=160)
    cref = auto_evidence._scrub_str(str(contract_ref or "").strip(), max_len=120)
    clean_notes = auto_evidence._scrub_str(str(notes or "").strip(), max_len=1500)
    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip(), max_len=120) or "system"

    # Validate initial attestation before inserting vendor so creation is atomic.
    att_clean: Optional[dict[str, str]] = None
    if initial_attestation:
        att_clean = _validate_attestation_fields(initial_attestation)

    ts = now()
    cur = conn.execute(
        "INSERT INTO vendor_risk_profiles("
        "org_id, vendor_name, category, criticality, data_sensitivity_csv, "
        "owner_name, owner_email, contract_ref, review_cadence_days, last_reviewed_at, "
        "status, notes, idem_key, created_by, created_at, updated_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            oid, vname, cat, crit, sens,
            oname, oemail, cref, cadence, "",
            st, clean_notes, ikey, clean_actor, ts, ts,
        ),
    )
    vid = int(cur.lastrowid)
    attestations: list[dict[str, Any]] = []
    if att_clean:
        att_row = _insert_attestation(conn, oid, vid, att_clean, actor=clean_actor, ts=ts)
        attestations.append(att_row)

    _record_audit(conn, oid, clean_actor, f"Created vendor risk profile '{vname}' (tier={crit}, sensitivity={sens})", ts)
    row = conn.execute("SELECT * FROM vendor_risk_profiles WHERE id=?", (vid,)).fetchone()
    out = dict(row)
    out["attestations"] = attestations
    out["idempotent_replay"] = False
    return out


def _validate_attestation_fields(data: dict[str, Any]) -> dict[str, str]:
    atype = str(data.get("attestation_type") or "soc2_type2").strip().lower()
    if atype not in VALID_ATTESTATION_TYPES:
        raise ValueError(f"attestation_type must be one of: {', '.join(VALID_ATTESTATION_TYPES)}")
    exp_raw = str(data.get("expires_date") or "").strip()
    exp_dt = _parse_iso_date(exp_raw)
    if exp_dt is None:
        raise ValueError("expires_date must be a valid ISO date (YYYY-MM-DD).")
    iss_raw = str(data.get("issued_date") or "").strip()
    iss_iso = ""
    if iss_raw:
        iss_dt = _parse_iso_date(iss_raw)
        if iss_dt is None:
            raise ValueError("issued_date must be a valid ISO date (YYYY-MM-DD).")
        iss_iso = iss_dt.isoformat()
    return {
        "attestation_type": atype,
        "issuer": auto_evidence._scrub_str(str(data.get("issuer") or "").strip(), max_len=160),
        "report_ref": auto_evidence._scrub_str(str(data.get("report_ref") or "").strip(), max_len=160),
        "issued_date": iss_iso,
        "expires_date": exp_dt.isoformat(),
        "scope_notes": auto_evidence._scrub_str(str(data.get("scope_notes") or "").strip(), max_len=1000),
    }


def _insert_attestation(
    conn: sqlite3.Connection,
    org_id: int,
    vendor_id: int,
    clean: dict[str, str],
    *,
    actor: str,
    ts: str,
) -> dict[str, Any]:
    digest = _canonical_sha256({
        "org_id": int(org_id),
        "vendor_id": int(vendor_id),
        "attestation_type": clean["attestation_type"],
        "issuer": clean["issuer"],
        "report_ref": clean["report_ref"],
        "issued_date": clean["issued_date"],
        "expires_date": clean["expires_date"],
        "scope_notes": clean["scope_notes"],
    })
    cur = conn.execute(
        "INSERT INTO vendor_attestations("
        "org_id, vendor_id, attestation_type, issuer, report_ref, issued_date, "
        "expires_date, scope_notes, sha256, created_by, created_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (
            int(org_id),
            int(vendor_id),
            clean["attestation_type"],
            clean["issuer"],
            clean["report_ref"],
            clean["issued_date"],
            clean["expires_date"],
            clean["scope_notes"],
            digest,
            actor,
            ts,
        ),
    )
    aid = int(cur.lastrowid)
    row = conn.execute("SELECT * FROM vendor_attestations WHERE id=?", (aid,)).fetchone()
    return dict(row)


def add_vendor_attestation(
    conn: sqlite3.Connection,
    org_id: int,
    vendor_id: int,
    *,
    attestation_type: str = "soc2_type2",
    issuer: str = "",
    report_ref: str = "",
    issued_date: str = "",
    expires_date: str = "",
    scope_notes: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Attach a security attestation to an org-scoped vendor."""
    _ensure_schema(conn)
    oid = int(org_id)
    vid = int(vendor_id)
    vrow = conn.execute(
        "SELECT id, vendor_name FROM vendor_risk_profiles WHERE org_id=? AND id=?",
        (oid, vid),
    ).fetchone()
    if not vrow:
        raise ValueError("Vendor not found in organization scope.")
    clean = _validate_attestation_fields({
        "attestation_type": attestation_type,
        "issuer": issuer,
        "report_ref": report_ref,
        "issued_date": issued_date,
        "expires_date": expires_date,
        "scope_notes": scope_notes,
    })
    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip(), max_len=120) or "system"
    ts = now()
    att = _insert_attestation(conn, oid, vid, clean, actor=clean_actor, ts=ts)
    conn.execute("UPDATE vendor_risk_profiles SET updated_at=? WHERE org_id=? AND id=?", (ts, oid, vid))
    _record_audit(
        conn,
        oid,
        clean_actor,
        f"Recorded {clean['attestation_type']} attestation for vendor '{_row_get(vrow, 'vendor_name', 1, '')}' (expires {clean['expires_date']})",
        ts,
    )
    return att


# ------------------------------------------------------------------ Risk Classification Engine

def _classify_attestation(
    expires_date_str: str,
    *,
    criticality: str,
    sens_set: set[str],
    as_of_date: date,
) -> tuple[str, str, str, Optional[int]]:
    exp_dt = _parse_iso_date(expires_date_str)
    if exp_dt is None:
        sev = "critical" if (criticality in ("critical", "high") or bool(sens_set & HIGH_SENSITIVITIES)) else "high"
        return "expired", "P0-Expired", sev, None
    days_left = (exp_dt - as_of_date).days
    if days_left < 0:
        sev = "critical" if (criticality in ("critical", "high") or bool(sens_set & HIGH_SENSITIVITIES)) else "high"
        return "expired", "P0-Expired", sev, days_left
    if days_left <= 30:
        return "expiring_30d", "P1-30d", "high", days_left
    if days_left <= 90:
        return "expiring_90d", "P2-90d", "medium", days_left
    return "current", "P3-Current", "info", days_left


def _classify_missing(
    *,
    status: str,
    criticality: str,
    sens_set: set[str],
) -> tuple[str, str, str]:
    needs_attestation = (
        status in ("active", "under_review")
        and (criticality in ("critical", "high") or bool(sens_set & REGULATED_SENSITIVITIES))
    )
    if needs_attestation:
        sev = "critical" if (criticality == "critical" or bool(sens_set & HIGH_SENSITIVITIES)) else "high"
        return "missing_attestation", "P0-Missing", sev
    return "current", "P3-Current", "info"


def build_vendor_risk_register(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    as_of: Optional[datetime] = None,
    bucket: str = "",
    criticality: str = "",
    sensitivity: str = "",
    attestation_type: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    """Deterministically evaluate all org vendors and attestations for TPRM expiry & risk."""
    _ensure_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.date()

    vendors = [
        dict(r)
        for r in _safe_query(
            conn,
            "SELECT * FROM vendor_risk_profiles WHERE org_id=? ORDER BY vendor_name COLLATE NOCASE ASC, id ASC",
            (oid,),
        )
    ]
    att_rows = [
        dict(r)
        for r in _safe_query(
            conn,
            "SELECT * FROM vendor_attestations WHERE org_id=? ORDER BY expires_date ASC, id ASC",
            (oid,),
        )
    ]
    review_rows = [
        dict(r)
        for r in _safe_query(
            conn,
            "SELECT * FROM vendor_risk_reviews WHERE org_id=? ORDER BY id DESC",
            (oid,),
        )
    ]
    poam_rows = _safe_query(
        conn,
        "SELECT source_key, poam_id FROM conmon_poam_links WHERE org_id=? AND source_key LIKE 'tprm:%'",
        (oid,),
    )
    poam_map: dict[str, int] = {
        str(_row_get(r, "source_key", 0, "")): int(_row_get(r, "poam_id", 1, 0))
        for r in poam_rows
    }

    att_by_vendor: dict[int, list[dict[str, Any]]] = {}
    for a in att_rows:
        att_by_vendor.setdefault(int(a["vendor_id"]), []).append(a)

    latest_review_by_vendor: dict[int, dict[str, Any]] = {}
    for rv in review_rows:
        vid = int(rv["vendor_id"])
        if vid not in latest_review_by_vendor:
            latest_review_by_vendor[vid] = rv

    all_items: list[dict[str, Any]] = []
    for v in vendors:
        vid = int(v["id"])
        crit = str(v.get("criticality") or "medium").lower()
        st = str(v.get("status") or "active").lower()
        sens_csv = _normalize_sensitivity(str(v.get("data_sensitivity_csv") or "NONE"))
        sens_set = _sensitivity_set(sens_csv)
        lrev = latest_review_by_vendor.get(vid)
        v_atts = att_by_vendor.get(vid, [])

        base_fields = {
            "vendor_id": vid,
            "org_id": oid,
            "vendor_name": str(v.get("vendor_name") or ""),
            "category": str(v.get("category") or "saas"),
            "category_label": CATEGORY_LABELS.get(str(v.get("category") or "saas"), str(v.get("category") or "saas")),
            "criticality": crit,
            "data_sensitivity_csv": sens_csv,
            "owner_name": str(v.get("owner_name") or ""),
            "owner_email": str(v.get("owner_email") or ""),
            "contract_ref": str(v.get("contract_ref") or ""),
            "review_cadence_days": int(v.get("review_cadence_days") or 365),
            "last_reviewed_at": str(v.get("last_reviewed_at") or ""),
            "status": st,
            "latest_review_decision": str(lrev.get("decision") or "") if lrev else "",
            "latest_risk_score": int(lrev.get("risk_score")) if lrev and lrev.get("risk_score") is not None else None,
            "latest_evidence_artifact_id": int(lrev.get("evidence_artifact_id")) if lrev and lrev.get("evidence_artifact_id") else None,
            "latest_evidence_sha256": str(lrev.get("evidence_sha256") or "") if lrev else "",
        }

        if v_atts:
            for a in v_atts:
                aid = int(a["id"])
                atype = str(a.get("attestation_type") or "other")
                bkt, prio, sev, days_left = _classify_attestation(
                    str(a.get("expires_date") or ""),
                    criticality=crit,
                    sens_set=sens_set,
                    as_of_date=as_of_date,
                )
                skey = f"tprm:{vid}:{aid}"
                pid = poam_map.get(skey)
                all_items.append({
                    **base_fields,
                    "source_key": skey,
                    "attestation_id": aid,
                    "attestation_type": atype,
                    "attestation_label": ATTESTATION_LABELS.get(atype, atype),
                    "issuer": str(a.get("issuer") or ""),
                    "report_ref": str(a.get("report_ref") or ""),
                    "issued_date": str(a.get("issued_date") or ""),
                    "expires_date": str(a.get("expires_date") or ""),
                    "days_until_expiry": days_left,
                    "bucket": bkt,
                    "bucket_label": BUCKET_LABELS.get(bkt, bkt),
                    "priority": prio,
                    "severity": sev,
                    "poam_id": pid,
                    "promoted": pid is not None,
                })
        else:
            bkt, prio, sev = _classify_missing(status=st, criticality=crit, sens_set=sens_set)
            skey = f"tprm:{vid}:missing"
            pid = poam_map.get(skey)
            all_items.append({
                **base_fields,
                "source_key": skey,
                "attestation_id": None,
                "attestation_type": "",
                "attestation_label": "None on file",
                "issuer": "",
                "report_ref": "",
                "issued_date": "",
                "expires_date": "",
                "days_until_expiry": None,
                "bucket": bkt,
                "bucket_label": BUCKET_LABELS.get(bkt, bkt),
                "priority": prio,
                "severity": sev,
                "poam_id": pid,
                "promoted": pid is not None,
            })

    all_items.sort(
        key=lambda x: (
            _BUCKET_RANK.get(x["bucket"], 9),
            -999999 if x["days_until_expiry"] is None else int(x["days_until_expiry"]),
            _CRIT_RANK.get(x["criticality"], 9),
            x["vendor_name"].lower(),
            x["source_key"],
        )
    )

    # Summary computed across all org items before UI/API filters
    expired_count = sum(1 for i in all_items if i["bucket"] == "expired")
    exp30_count = sum(1 for i in all_items if i["bucket"] == "expiring_30d")
    exp90_count = sum(1 for i in all_items if i["bucket"] == "expiring_90d")
    missing_count = sum(1 for i in all_items if i["bucket"] == "missing_attestation")
    current_count = sum(1 for i in all_items if i["bucket"] == "current")
    at_risk_count = expired_count + exp30_count + exp90_count + missing_count
    promoted_count = sum(1 for i in all_items if i["promoted"])
    unpromoted_urgent_count = sum(
        1
        for i in all_items
        if i["bucket"] in ("expired", "expiring_30d", "missing_attestation") and not i["promoted"]
    )
    active_vendors = sum(1 for v in vendors if str(v.get("status") or "active") == "active")
    crit_high_vendors = sum(
        1
        for v in vendors
        if str(v.get("status") or "active") != "offboarded"
        and str(v.get("criticality") or "medium") in ("critical", "high")
    )
    evidence_count = sum(1 for rv in review_rows if rv.get("evidence_artifact_id"))

    # Apply filters
    b_f = str(bucket or "").strip().lower()
    c_f = str(criticality or "").strip().lower()
    s_f = str(sensitivity or "").strip().upper()
    a_f = str(attestation_type or "").strip().lower()
    q_f = str(q_text or "").strip().lower()

    filtered = list(all_items)
    if b_f == "at_risk":
        filtered = [i for i in filtered if i["bucket"] != "current"]
    elif b_f in VALID_BUCKET_FILTERS:
        filtered = [i for i in filtered if i["bucket"] == b_f]

    if c_f in VALID_CRITICALITIES:
        filtered = [i for i in filtered if i["criticality"] == c_f]

    if s_f in VALID_SENSITIVITIES:
        if s_f == "NONE":
            filtered = [i for i in filtered if i["data_sensitivity_csv"] == "NONE"]
        else:
            filtered = [i for i in filtered if s_f in _sensitivity_set(i["data_sensitivity_csv"])]

    if a_f in VALID_ATTESTATION_TYPES:
        filtered = [i for i in filtered if i["attestation_type"] == a_f]

    if q_f:
        filtered = [
            i
            for i in filtered
            if q_f in " ".join([
                i["vendor_name"],
                i["category"],
                i["owner_name"],
                i["owner_email"],
                i["contract_ref"],
                i["data_sensitivity_csv"],
                i["attestation_type"],
                i["attestation_label"],
                i["issuer"],
                i["report_ref"],
            ]).lower()
        ]

    # Attach vendor name to recent reviews for UI display
    vname_by_id = {int(v["id"]): str(v.get("vendor_name") or "") for v in vendors}
    recent_reviews: list[dict[str, Any]] = []
    for rv in review_rows[:25]:
        item = dict(rv)
        item["vendor_name"] = vname_by_id.get(int(rv["vendor_id"]), f"Vendor #{rv['vendor_id']}")
        recent_reviews.append(item)

    summary = {
        "org_id": oid,
        "as_of": as_of_date.isoformat(),
        "total_vendors": len(vendors),
        "active_vendors": active_vendors,
        "critical_high_vendors": crit_high_vendors,
        "total_attestations": len(att_rows),
        "total_items": len(all_items),
        "filtered_items": len(filtered),
        "expired_count": expired_count,
        "expiring_30d_count": exp30_count,
        "expiring_90d_count": exp90_count,
        "missing_attestation_count": missing_count,
        "current_count": current_count,
        "at_risk_count": at_risk_count,
        "promoted_poam_count": promoted_count,
        "unpromoted_urgent_count": unpromoted_urgent_count,
        "reviews_count": len(review_rows),
        "evidence_count": evidence_count,
    }

    return {
        "org_id": oid,
        "as_of": as_of_date.isoformat(),
        "summary": summary,
        "items": filtered,
        "all_items": all_items,
        "vendors": vendors,
        "recent_reviews": recent_reviews,
    }


def load_org_vendor_risk(
    org_id: int,
    *,
    as_of: Optional[datetime] = None,
    bucket: str = "",
    criticality: str = "",
    sensitivity: str = "",
    attestation_type: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    with _db.conn() as c:
        return build_vendor_risk_register(
            c,
            int(org_id),
            as_of=as_of,
            bucket=bucket,
            criticality=criticality,
            sensitivity=sensitivity,
            attestation_type=attestation_type,
            q_text=q_text,
        )


# ------------------------------------------------------------------ 1-Click POA&M Promotion

def promote_vendor_risk_to_poam(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    actor: str,
    source_keys: Optional[list[str]] = None,
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Idempotently promote at-risk TPRM findings into poam_items via ConMon SLA policy."""
    _ensure_schema(conn)
    conmon._ensure_action_loop_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.strftime("%Y-%m-%d")
    as_of_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    policy = conmon.get_conmon_sla_policy(conn, oid)
    data = build_vendor_risk_register(conn, oid, as_of=now_dt)
    candidates = data["all_items"]

    if source_keys is not None:
        wanted = {str(k).strip() for k in source_keys if str(k).strip()}
        candidates = [c for c in candidates if c["source_key"] in wanted and c["bucket"] != "current"]
    else:
        candidates = [
            c
            for c in candidates
            if c["bucket"] in ("expired", "expiring_30d", "missing_attestation")
        ]

    existing_rows = _safe_query(
        conn,
        "SELECT source_key FROM conmon_poam_links WHERE org_id=?",
        (oid,),
    )
    existing_keys = {str(_row_get(r, "source_key", 0, "")) for r in existing_rows}

    promoted_items: list[dict[str, Any]] = []
    skipped_existing = 0
    plan_id: Optional[int] = None
    next_seq = 0

    for cand in candidates:
        skey = cand["source_key"]
        if skey in existing_keys:
            skipped_existing += 1
            continue

        sev = cand["severity"] if cand["severity"] in ("critical", "high", "medium") else "high"
        sla_days = conmon._sla_days_for_severity(policy, sev)
        sla_due_date = (now_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")
        if cand["bucket"] in ("expiring_30d", "expiring_90d") and cand["expires_date"]:
            exp_dt = _parse_iso_date(cand["expires_date"])
            effective_due_date = min(exp_dt.isoformat(), sla_due_date) if exp_dt is not None else sla_due_date
        else:
            effective_due_date = sla_due_date

        if plan_id is None:
            plan_id = conmon._ensure_org_poam_plan(conn, oid, actor, as_of_date, as_of_iso)
            cnt_rows = _safe_query(conn, "SELECT COUNT(*) AS c FROM poam_items WHERE plan_id=?", (plan_id,))
            next_seq = int(_row_get(cnt_rows[0], "c", 0, 0)) if cnt_rows else 0

        next_seq += 1
        item_key = f"POAM-{plan_id}-{next_seq:04d}"
        if cand["bucket"] == "missing_attestation":
            title = (
                f"TPRM Missing Security Attestation ({cand['priority']}) for "
                f"{cand['vendor_name']} [{cand['criticality'].upper()}]"
            )[:240]
        else:
            title = (
                f"TPRM {cand['bucket_label']} {cand['attestation_label']} ({cand['priority']}) "
                f"for {cand['vendor_name']}"
            )[:240]

        detail = (
            f"Third-Party Vendor Risk | Vendor: {cand['vendor_name']} ({cand['category']}) | "
            f"Criticality: {cand['criticality']} | Sensitivity: {cand['data_sensitivity_csv']} | "
            f"Attestation: {cand['attestation_label']} | Expires: {cand['expires_date'] or 'none'} | "
            f"Bucket: {cand['bucket']} | Controls: NIST SR-6 / SA-9"
        )[:600]

        cur = conn.execute(
            "INSERT INTO poam_items("
            "plan_id, org_id, item_key, weakness, security_control, poc, resources, "
            "scheduled_completion, milestones, identified_by, risk_level, status, comments, "
            "asset_id, finding_id, created, updated, created_by"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                plan_id,
                oid,
                item_key,
                title,
                "SR-6 / SA-9",
                str(cand["owner_name"] or actor or "system"),
                "Third-Party Risk Management & Procurement",
                effective_due_date,
                f"Promoted from Vendor Risk Tracker {skey} (ConMon SLA={sla_days}d)",
                "Vendor Risk & TPRM Tracker",
                conmon._poam_risk_label(sev),
                "Ongoing",
                detail,
                None,
                None,
                as_of_iso,
                as_of_iso,
                str(actor or "system"),
            ),
        )
        poam_item_id = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO conmon_poam_links("
            "org_id, source_key, source_table, source_id, poam_id, severity, "
            "title, status, promoted_by, promoted_at"
            ") VALUES(?,?,?,?,?,?,?,'active',?,?)",
            (
                oid,
                skey,
                "tprm",
                str(cand["vendor_id"]),
                poam_item_id,
                sev,
                title,
                str(actor or "system"),
                as_of_iso,
            ),
        )
        existing_keys.add(skey)
        promoted_items.append({
            "source_key": skey,
            "vendor_id": cand["vendor_id"],
            "vendor_name": cand["vendor_name"],
            "bucket": cand["bucket"],
            "poam_item_id": poam_item_id,
            "item_key": item_key,
            "severity": sev,
            "sla_days": sla_days,
            "scheduled_completion": effective_due_date,
        })

    if promoted_items:
        _record_audit(
            conn,
            oid,
            actor,
            f"Promoted {len(promoted_items)} vendor risk finding(s) to POA&M via ConMon SLA",
            as_of_iso,
        )

    return {
        "org_id": oid,
        "promoted": len(promoted_items),
        "skipped_existing": skipped_existing,
        "items": promoted_items,
    }


# ------------------------------------------------------------------ TPRM Review & SR-6/SA-9 Evidence

def record_vendor_review(
    org_id: int,
    vendor_id: int,
    *,
    reviewer: str,
    decision: str,
    risk_score: int,
    findings_summary: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Record a TPRM review and emit canonical SHA-256 SR-6/SA-9 evidence into Evidence Vault."""
    oid = int(org_id)
    vid = int(vendor_id)
    dec = str(decision or "").strip().lower()
    if dec not in VALID_DECISIONS:
        raise ValueError(f"decision must be one of: {', '.join(VALID_DECISIONS)}")
    try:
        score = int(risk_score)
    except (TypeError, ValueError) as exc:
        raise ValueError("risk_score must be an integer between 0 and 100.") from exc
    if score < 0 or score > 100:
        raise ValueError("risk_score must be between 0 and 100.")

    clean_reviewer = auto_evidence._scrub_str(str(reviewer or actor or "system").strip(), max_len=120) or "system"
    clean_actor = auto_evidence._scrub_str(str(actor or clean_reviewer).strip(), max_len=120) or "system"
    clean_findings = auto_evidence._scrub_str(str(findings_summary or "").strip(), max_len=2000)

    with _db.conn() as c:
        _ensure_schema(c)
        vrow = c.execute(
            "SELECT * FROM vendor_risk_profiles WHERE org_id=? AND id=?",
            (oid, vid),
        ).fetchone()
        if not vrow:
            raise ValueError("Vendor not found in organization scope.")
        vdict = dict(vrow)
        att_rows = [
            dict(a)
            for a in _safe_query(
                c,
                "SELECT id, attestation_type, issuer, report_ref, issued_date, expires_date, sha256 "
                "FROM vendor_attestations WHERE org_id=? AND vendor_id=? ORDER BY expires_date ASC",
                (oid, vid),
            )
        ]
        ts = now()
        cur = c.execute(
            "INSERT INTO vendor_risk_reviews("
            "org_id, vendor_id, reviewer, decision, risk_score, findings_summary, "
            "evidence_artifact_id, evidence_sha256, created_at"
            ") VALUES(?,?,?,?,?,?,NULL,'',?)",
            (oid, vid, clean_reviewer, dec, score, clean_findings, ts),
        )
        rid = int(cur.lastrowid)
        c.execute(
            "UPDATE vendor_risk_profiles SET last_reviewed_at=?, updated_at=? WHERE org_id=? AND id=?",
            (ts, ts, oid, vid),
        )

    controls = ["SR-6", "SA-9"]
    payload = {
        "schema": "mmit.tprm_review.v1",
        "review_id": rid,
        "org_id": oid,
        "vendor_id": vid,
        "vendor_name": str(vdict.get("vendor_name") or ""),
        "category": str(vdict.get("category") or ""),
        "criticality": str(vdict.get("criticality") or ""),
        "data_sensitivity_csv": str(vdict.get("data_sensitivity_csv") or "NONE"),
        "contract_ref": str(vdict.get("contract_ref") or ""),
        "reviewer": clean_reviewer,
        "decision": dec,
        "risk_score": score,
        "findings_summary": clean_findings,
        "attestations": att_rows,
        "nist_controls": controls,
        "reviewed_at": ts,
    }
    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="vendor_risk_review",
        source_id=f"tprm-review-{rid}",
        title=f"TPRM Assessment Review: {vdict['vendor_name']} ({dec})"[:240],
        summary=(
            f"Vendor {vdict['vendor_name']} (tier={vdict['criticality']}, "
            f"sensitivity={vdict['data_sensitivity_csv']}) reviewed by {clean_reviewer}: "
            f"decision={dec}, risk_score={score}/100 (NIST SR-6, SA-9)."
        ),
        actor=clean_actor,
        controls=controls,
        payload=payload,
    )

    art_id = int(ev["evidence_artifact_id"]) if ev.get("evidence_artifact_id") else None
    ev_sha = str(ev.get("sha256") or "")
    with _db.conn() as c:
        c.execute(
            "UPDATE vendor_risk_reviews SET evidence_artifact_id=?, evidence_sha256=? WHERE org_id=? AND id=?",
            (art_id, ev_sha, oid, rid),
        )
        _record_audit(
            c,
            oid,
            clean_actor,
            f"Recorded TPRM review #{rid} for '{vdict['vendor_name']}' (decision={dec}, score={score}, SR-6/SA-9 artifact={art_id})",
            now(),
        )
        updated = c.execute("SELECT * FROM vendor_risk_reviews WHERE id=?", (rid,)).fetchone()

    out = dict(updated)
    out["vendor_name"] = str(vdict.get("vendor_name") or "")
    out["evidence_event"] = ev
    return out


def emit_vendor_snapshot_evidence(
    org_id: int,
    vendor_id: int,
    *,
    actor: str = "system",
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Emit an idempotent daily SHA-256 SR-6/SA-9 vendor dossier snapshot into Evidence Vault."""
    oid = int(org_id)
    vid = int(vendor_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.strftime("%Y-%m-%d")

    with _db.conn() as c:
        data = build_vendor_risk_register(c, oid, as_of=now_dt)
        vendor = next((v for v in data["vendors"] if int(v["id"]) == vid), None)
        if not vendor:
            raise ValueError("Vendor not found in organization scope.")
        v_items = [i for i in data["all_items"] if int(i["vendor_id"]) == vid]

    controls = ["SR-6", "SA-9"]
    payload = {
        "schema": "mmit.tprm_snapshot.v1",
        "org_id": oid,
        "vendor_id": vid,
        "as_of": as_of_date,
        "vendor": {
            "vendor_name": vendor["vendor_name"],
            "category": vendor["category"],
            "criticality": vendor["criticality"],
            "data_sensitivity_csv": vendor["data_sensitivity_csv"],
            "owner_name": vendor["owner_name"],
            "contract_ref": vendor["contract_ref"],
            "status": vendor["status"],
            "review_cadence_days": vendor["review_cadence_days"],
            "last_reviewed_at": vendor["last_reviewed_at"],
        },
        "findings": [
            {
                "source_key": i["source_key"],
                "attestation_type": i["attestation_type"],
                "expires_date": i["expires_date"],
                "days_until_expiry": i["days_until_expiry"],
                "bucket": i["bucket"],
                "priority": i["priority"],
                "severity": i["severity"],
                "poam_id": i["poam_id"],
            }
            for i in v_items
        ],
        "nist_controls": controls,
    }
    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="vendor_risk_review",
        source_id=f"tprm-vendor-{vid}-{as_of_date}",
        title=f"TPRM Vendor Snapshot: {vendor['vendor_name']} ({as_of_date})"[:240],
        summary=(
            f"SR-6/SA-9 vendor risk snapshot for {vendor['vendor_name']} "
            f"(tier={vendor['criticality']}, sensitivity={vendor['data_sensitivity_csv']}, "
            f"entries={len(v_items)})."
        ),
        actor=actor or "system",
        controls=controls,
        payload=payload,
    )
    return ev


# ------------------------------------------------------------------ Formula-Safe CSV & SHA-256 JSON Exports

def build_vendor_risk_csv(
    org_id: int,
    *,
    bucket: str = "",
    criticality: str = "",
    sensitivity: str = "",
    attestation_type: str = "",
    q_text: str = "",
) -> str:
    data = load_org_vendor_risk(
        org_id,
        bucket=bucket,
        criticality=criticality,
        sensitivity=sensitivity,
        attestation_type=attestation_type,
        q_text=q_text,
    )
    buf = io.StringIO()
    cols = [c[0] for c in COLS_VENDOR_RISK]
    writer = csv.writer(buf)
    writer.writerow(cols)
    for row in data["items"]:
        writer.writerow([_csv_cell(row.get(k)) for k in cols])
    return buf.getvalue()


def build_vendor_risk_json(
    org_id: int,
    *,
    bucket: str = "",
    criticality: str = "",
    sensitivity: str = "",
    attestation_type: str = "",
    q_text: str = "",
) -> str:
    data = load_org_vendor_risk(
        org_id,
        bucket=bucket,
        criticality=criticality,
        sensitivity=sensitivity,
        attestation_type=attestation_type,
        q_text=q_text,
    )
    payload = {
        "schema": "mmit.vendor_risk_register.v1",
        "nist_controls": ["SR-6", "SA-9"],
        "org_id": data["org_id"],
        "as_of": data["as_of"],
        "summary": data["summary"],
        "items": [{k: row.get(k) for k in KEEP_VENDOR_RISK} for row in data["items"]],
    }
    digest = _canonical_sha256(payload)
    envelope = {"sha256": digest, **payload}
    return json.dumps(envelope, indent=2, sort_keys=True)


# ------------------------------------------------------------------ UI Routes

@router.get("/compliance/vendor-risk", response_class=HTMLResponse)
def ui_vendor_risk(
    request: Request,
    bucket: str = "",
    criticality: str = "",
    sensitivity: str = "",
    attestation_type: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    b_clean = bucket.strip().lower() if bucket.strip().lower() in VALID_BUCKET_FILTERS else ""
    c_clean = criticality.strip().lower() if criticality.strip().lower() in VALID_CRITICALITIES else ""
    s_clean = sensitivity.strip().upper() if sensitivity.strip().upper() in VALID_SENSITIVITIES else ""
    a_clean = attestation_type.strip().lower() if attestation_type.strip().lower() in VALID_ATTESTATION_TYPES else ""
    q_clean = q.strip()[:120]

    data = load_org_vendor_risk(
        org_id,
        bucket=b_clean,
        criticality=c_clean,
        sensitivity=s_clean,
        attestation_type=a_clean,
        q_text=q_clean,
    )
    return render(
        request,
        "vendor_risk.html",
        u,
        org_id=org_id,
        summary=data["summary"],
        items=data["items"],
        vendors=data["vendors"],
        recent_reviews=data["recent_reviews"],
        can_manage=_can_manage(u),
        filter_bucket=b_clean,
        filter_criticality=c_clean,
        filter_sensitivity=s_clean,
        filter_attestation_type=a_clean,
        filter_q=q_clean,
        valid_categories=VALID_CATEGORIES,
        category_labels=CATEGORY_LABELS,
        valid_criticalities=VALID_CRITICALITIES,
        valid_sensitivities=VALID_SENSITIVITIES,
        valid_statuses=VALID_STATUSES,
        valid_attestation_types=VALID_ATTESTATION_TYPES,
        attestation_labels=ATTESTATION_LABELS,
        valid_decisions=VALID_DECISIONS,
    )


@router.post("/compliance/vendor-risk/vendors")
def ui_add_vendor(
    vendor_name: str = Form(""),
    category: str = Form("saas"),
    criticality: str = Form("medium"),
    data_sensitivity_csv: str = Form("NONE"),
    owner_name: str = Form(""),
    owner_email: str = Form(""),
    contract_ref: str = Form(""),
    review_cadence_days: int = Form(365),
    status: str = Form("active"),
    notes: str = Form(""),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    try:
        with _db.conn() as c:
            rec = create_vendor_profile(
                c,
                org_id,
                vendor_name=vendor_name,
                category=category,
                criticality=criticality,
                data_sensitivity_csv=data_sensitivity_csv,
                owner_name=owner_name,
                owner_email=owner_email,
                contract_ref=contract_ref,
                review_cadence_days=review_cadence_days,
                status=status,
                notes=notes,
                actor=actor,
            )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return go("/compliance/vendor-risk", f"Added vendor '{rec['vendor_name']}'")


@router.post("/compliance/vendor-risk/attestations")
def ui_add_attestation(
    vendor_id: int = Form(...),
    attestation_type: str = Form("soc2_type2"),
    issuer: str = Form(""),
    report_ref: str = Form(""),
    issued_date: str = Form(""),
    expires_date: str = Form(""),
    scope_notes: str = Form(""),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    try:
        with _db.conn() as c:
            att = add_vendor_attestation(
                c,
                org_id,
                vendor_id,
                attestation_type=attestation_type,
                issuer=issuer,
                report_ref=report_ref,
                issued_date=issued_date,
                expires_date=expires_date,
                scope_notes=scope_notes,
                actor=actor,
            )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    label = ATTESTATION_LABELS.get(att["attestation_type"], att["attestation_type"])
    return go("/compliance/vendor-risk", f"Recorded {label} attestation (expires {att['expires_date']})")


@router.post("/compliance/vendor-risk/review")
def ui_record_review(
    vendor_id: int = Form(...),
    decision: str = Form("approved"),
    risk_score: int = Form(50),
    findings_summary: str = Form(""),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    try:
        rev = record_vendor_review(
            org_id,
            vendor_id,
            reviewer=actor,
            decision=decision,
            risk_score=risk_score,
            findings_summary=findings_summary,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return go(
        "/compliance/vendor-risk",
        f"Recorded TPRM review for {rev['vendor_name']} and emitted SR-6/SA-9 evidence (#{rev['evidence_artifact_id']})",
    )


@router.post("/compliance/vendor-risk/{vid}/evidence")
def ui_emit_vendor_evidence(vid: int, u=Depends(user)):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    try:
        ev = emit_vendor_snapshot_evidence(org_id, vid, actor=actor)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    return go(
        "/compliance/vendor-risk",
        f"Emitted SHA-256 SR-6/SA-9 evidence artifact #{ev.get('evidence_artifact_id')}",
    )


@router.post("/compliance/vendor-risk/promote")
def ui_promote_poam(source_key: str = Form(""), u=Depends(user)):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    keys = [source_key.strip()] if source_key.strip() else None
    with _db.conn() as c:
        res = promote_vendor_risk_to_poam(c, org_id, actor=actor, source_keys=keys)
    return go(
        "/compliance/vendor-risk",
        f"Promoted {res['promoted']} vendor risk finding(s) to POA&M ({res['skipped_existing']} already linked)",
    )


@router.get("/compliance/vendor-risk/export.csv")
def ui_export_csv(
    bucket: str = "",
    criticality: str = "",
    sensitivity: str = "",
    attestation_type: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    csv_text = build_vendor_risk_csv(
        org_id,
        bucket=bucket.strip().lower(),
        criticality=criticality.strip().lower(),
        sensitivity=sensitivity.strip().upper(),
        attestation_type=attestation_type.strip().lower(),
        q_text=q.strip()[:120],
    )
    audit(u, f"Exported Vendor Risk & TPRM register CSV (org {org_id})")
    return Response(
        csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-vendor-risk-org{org_id}.csv"'},
    )


@router.get("/compliance/vendor-risk/export.json")
def ui_export_json(
    bucket: str = "",
    criticality: str = "",
    sensitivity: str = "",
    attestation_type: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    payload = build_vendor_risk_json(
        org_id,
        bucket=bucket.strip().lower(),
        criticality=criticality.strip().lower(),
        sensitivity=sensitivity.strip().upper(),
        attestation_type=attestation_type.strip().lower(),
        q_text=q.strip()[:120],
    )
    audit(u, f"Exported Vendor Risk & TPRM register JSON (org {org_id})")
    return Response(
        payload,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-vendor-risk-org{org_id}.json"'},
    )


# ------------------------------------------------------------------ Integrator REST API v1

@router.get("/api/v1/compliance/vendor-risk")
def api_list_vendor_risk(
    request: Request,
    bucket: Optional[str] = None,
    criticality: Optional[str] = None,
    sensitivity: Optional[str] = None,
    attestation_type: Optional[str] = None,
    org_id: Optional[int] = None,
    q: Optional[str] = None,
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    b_clean = (bucket or "").strip().lower()
    if b_clean and b_clean not in VALID_BUCKET_FILTERS:
        raise ApiError(400, "invalid_parameter", f"bucket must be one of: {', '.join(VALID_BUCKET_FILTERS)}")
    c_clean = (criticality or "").strip().lower()
    if c_clean and c_clean not in VALID_CRITICALITIES:
        raise ApiError(400, "invalid_parameter", f"criticality must be one of: {', '.join(VALID_CRITICALITIES)}")
    s_clean = (sensitivity or "").strip().upper()
    if s_clean and s_clean not in VALID_SENSITIVITIES:
        raise ApiError(400, "invalid_parameter", f"sensitivity must be one of: {', '.join(VALID_SENSITIVITIES)}")
    a_clean = (attestation_type or "").strip().lower()
    if a_clean and a_clean not in VALID_ATTESTATION_TYPES:
        raise ApiError(400, "invalid_parameter", f"attestation_type must be one of: {', '.join(VALID_ATTESTATION_TYPES)}")
    q_clean = (q or "").strip()[:120]

    res = load_org_vendor_risk(
        target_org,
        bucket=b_clean,
        criticality=c_clean,
        sensitivity=s_clean,
        attestation_type=a_clean,
        q_text=q_clean,
    )
    resp = apiq.listing_py(request, tok, "vendor_risk", res["items"], COLS_VENDOR_RISK, KEEP_VENDOR_RISK)
    payload = json.loads(resp.body)
    payload["summary"] = res["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)


@router.post("/api/v1/compliance/vendor-risk")
def api_create_vendor_risk(
    request: Request,
    body: VendorRiskCreateIn,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    idem_key = (request.headers.get("Idempotency-Key") or "").strip()[:120]
    actor = str(tok.get("name") or tok.get("user") or f"token:{tok.get('id', 'api')}")
    init_att = body.initial_attestation.model_dump() if body.initial_attestation else None

    try:
        with _db.conn() as c:
            rec = create_vendor_profile(
                c,
                target_org,
                vendor_name=body.vendor_name,
                category=body.category,
                criticality=body.criticality,
                data_sensitivity_csv=body.data_sensitivity_csv,
                owner_name=body.owner_name,
                owner_email=body.owner_email,
                contract_ref=body.contract_ref,
                review_cadence_days=body.review_cadence_days,
                status=body.status,
                notes=body.notes,
                actor=actor,
                idem_key=idem_key,
                initial_attestation=init_att,
            )
    except ValueError as exc:
        raise ApiError(422, "invalid_input", str(exc))

    replayed = bool(rec.get("idempotent_replay"))
    apiq.log_read(tok, "compliance/vendor-risk", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
    out = {
        "vendor": {k: v for k, v in rec.items() if k not in ("attestations", "idempotent_replay")},
        "attestations": rec.get("attestations", []),
        "idempotent_replay": replayed,
    }
    return JSONResponse(out, status_code=200 if replayed else 201, headers=hdrs)


migrate()


# ── Enterprise Third-Party Vendor Risk & Attestation Freshness Auditor (v7.0.0) ──

def audit_vendor_risk_attestation() -> dict:
    """Audit NIST SP 800-161 / SOC 2 CC9.2 third-party vendor SOC 2 / ISO / FedRAMP
    attestation expiration, critical-vendor coverage, digest integrity, and review cadence."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    today = now.strftime("%Y-%m-%d")
    try:
        vendors = [dict(r) for r in _db.q(
            "SELECT id, vendor_name, criticality, review_cadence_days, last_reviewed_at, status "
            "FROM vendor_risk_profiles ORDER BY id ASC"
        )]
    except Exception:
        vendors = []
    try:
        attests = [dict(r) for r in _db.q(
            "SELECT id, vendor_id, attestation_type, expires_date, sha256 FROM vendor_attestations ORDER BY id ASC"
        )]
    except Exception:
        attests = []

    findings = []
    attests_by_vid = {}
    for a in attests:
        vid = a.get("vendor_id")
        attests_by_vid.setdefault(vid, []).append(a)
        exp = (a.get("expires_date") or "").strip()[:10]
        sha = (a.get("sha256") or "").strip()
        if exp and exp < today:
            findings.append({
                "check_id": "VRISK-ATTESTATION-EXPIRED",
                "severity": "high",
                "control": "SOC 2 CC9.2 / NIST SP 800-161 SR-6",
                "target": f"vendor_attestation:{a.get('id')}",
                "detail": f"Vendor #{vid} {a.get('attestation_type')} attestation expired on {exp}.",
                "remediation": "Request updated SOC 2 Type II / ISO 27001 / FedRAMP bridge letter or renewed report.",
            })
        if not sha:
            findings.append({
                "check_id": "VRISK-UNHASHED-ATTESTATION",
                "severity": "medium",
                "control": "NIST AU-9 / SOC 2 CC9.2",
                "target": f"vendor_attestation:{a.get('id')}",
                "detail": f"Vendor #{vid} {a.get('attestation_type')} attestation lacks a recorded SHA-256 report digest.",
                "remediation": "Store the vendor report PDF in the Evidence Vault with computed SHA-256 hash.",
            })

    for v in vendors:
        if (v.get("status") or "active").strip().lower() != "active":
            continue
        vid = v.get("id")
        vname = (v.get("vendor_name") or f"vendor-{vid}").strip()
        crit = (v.get("criticality") or "medium").strip().lower()
        cadence = int(v.get("review_cadence_days") or 365)
        last_rev = (v.get("last_reviewed_at") or "").strip()

        if crit in ("critical", "high") and not attests_by_vid.get(vid):
            findings.append({
                "check_id": "VRISK-CRITICAL-NO-ATTEST",
                "severity": "critical",
                "control": "NIST SP 800-161 SR-3 / SOC 2 CC9.2",
                "target": f"vendor:{vname}",
                "detail": f"{crit.title()}-criticality vendor '{vname}' has zero recorded third-party security attestations.",
                "remediation": "Collect and verify SOC 2 Type II, ISO 27001, or FedRAMP authorization before renewal.",
            })

        overdue = False
        if not last_rev:
            overdue = True
        else:
            try:
                dt = datetime.fromisoformat(last_rev.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if (now - dt).days > cadence:
                    overdue = True
            except Exception:
                overdue = True
        if overdue:
            findings.append({
                "check_id": "VRISK-REVIEW-OVERDUE",
                "severity": "high",
                "control": "SOC 2 CC9.2 / NIST SR-6 / ISO 27001 A.5.22",
                "target": f"vendor:{vname}",
                "detail": f"Active vendor '{vname}' periodic risk review is missing or exceeds {cadence}-day cadence.",
                "remediation": "Complete annual third-party risk reassessment and record reviewer sign-off.",
            })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-161 SR-3/SR-6", "SOC 2 CC9.2", "ISO 27001 A.5.22", "FedRAMP SA-9"],
        "summary": {
            "vendors_total": len(vendors),
            "attestations_total": len(attests),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/vendor-risk-attestation-audit")
def api_v1_vendor_risk_attestation_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_vendor_risk_attestation()
    _apiq.log_read(tok, "vendor-risk-attestation-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# Third-Party Vendor Risk & Attestation Freshness Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- Vendors: {res['summary']['vendors_total']} | Attestations: {res['summary']['attestations_total']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
