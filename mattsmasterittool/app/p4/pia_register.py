"""Privacy Impact Assessment (PIA) & PII/CUI Data Inventory Register (NIST SP 800-53 PT-2 / RA-8).

Org-scoped privacy and regulated data-classification register featuring:
  - System / service inventory mapping regulated data classes (CUI, FTI, PCI, PHI, PII),
    lawful authority, collection purpose, data subjects, retention, disposal, encryption posture,
    and third-party sharing
  - Deterministic annual review expiry evaluation against today (UTC):
      overdue (< today), due_30d (0..30d), due_90d (31..90d), current (> 90d)
  - Automatic encryption gap detection (encryption_at_rest != 'yes' or encryption_in_transit != 'yes'
    on regulated data classes) visible in KPIs, exports, API summaries, and 1-click POA&M promotion
  - Strict separation of duties (no self-approval): submitter cannot approve their own PIA
    (rejected with HTTP 403 and logged to the audit log)
  - Human-in-UI final PIA decisions (approved / rejected / retired)
  - Automatic canonical SHA-256 NIST PT-2 / RA-8 decision evidence emitted into
    evidence_vault_artifacts, evidence_vault_links, and auto_evidence_events
  - Formula-safe CSV, SHA-256 JSON, and offline ReportLab PDF PIA report exports
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
from types import SimpleNamespace
from typing import Any, Iterable, Optional, Sequence

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db
from .. import exports_pdf
from .. import main as _main
from ..db import now
from ..main import audit, render, require, user
from . import apiq
from . import auto_evidence
from . import conmon
from . import tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("ISSO", "Auditor")
WRITE_ROLES = ("ISSO",)

VALID_DATA_CLASSES = ("CUI", "FTI", "PCI", "PHI", "PII")
VALID_ENCRYPTION_STATES = ("no", "partial", "yes")
VALID_RISK_LEVELS = ("critical", "high", "low", "medium")
VALID_STATUSES = ("approved", "draft", "in_review", "rejected", "retired")
CREATABLE_STATUSES = ("draft", "in_review")
DECIDABLE_DECISIONS = ("approved", "rejected", "retired")
VALID_REVIEW_BUCKETS = ("current", "due_30d", "due_90d", "overdue")
VALID_EVENT_TYPES = (
    "approved",
    "created",
    "evidence_emitted",
    "poam_linked",
    "rejected",
    "retired",
    "submitted",
)

NIST_CONTROLS = ("PT-2", "RA-8")
_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

SCHEMA = """
CREATE TABLE IF NOT EXISTS pia_records(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    pia_code TEXT NOT NULL DEFAULT '',
    system_name TEXT NOT NULL,
    data_owner TEXT NOT NULL DEFAULT '',
    data_classes TEXT NOT NULL,
    lawful_authority TEXT NOT NULL DEFAULT '',
    collection_purpose TEXT NOT NULL DEFAULT '',
    data_subjects TEXT NOT NULL DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 365,
    disposal_method TEXT NOT NULL DEFAULT '',
    encryption_at_rest TEXT NOT NULL DEFAULT 'yes',
    encryption_in_transit TEXT NOT NULL DEFAULT 'yes',
    third_party_sharing INTEGER NOT NULL DEFAULT 0,
    privacy_risk_level TEXT NOT NULL DEFAULT 'medium',
    mitigations TEXT NOT NULL DEFAULT '',
    next_review_due TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'in_review',
    submitted_by TEXT NOT NULL DEFAULT 'system',
    submitted_at TEXT NOT NULL,
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL DEFAULT '',
    decision_rationale TEXT NOT NULL DEFAULT '',
    linked_poam_id INTEGER,
    evidence_artifact_id INTEGER,
    report_sha256 TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    idem_key TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_pia_org ON pia_records(org_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_pia_org_status ON pia_records(org_id, status, next_review_due);
CREATE INDEX IF NOT EXISTS ix_pia_org_idem ON pia_records(org_id, idem_key);

CREATE TABLE IF NOT EXISTS pia_review_events(
    id INTEGER PRIMARY KEY,
    pia_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_pia_ev_pia ON pia_review_events(pia_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_pia_ev_org ON pia_review_events(org_id, pia_id);
"""


def migrate() -> None:
    with db.conn() as c:
        c.executescript(SCHEMA)


class SeparationOfDutiesError(PermissionError):
    """Raised when a PIA submitter attempts to self-approve their own PIA."""


class HumanApprovalRequiredError(PermissionError):
    """Raised when an API caller attempts a human-in-UI PIA approval/decision."""


# ---------------------------------------------------------------- API v1 Columns & Models

COLS_PIA_REGISTER = [
    ("id", "PIA record ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("pia_code", "Deterministic readable PIA code (e.g. PIA-0001)", "text"),
    ("system_name", "System or service name", "text"),
    ("data_owner", "Designated data owner or business steward", "text"),
    ("data_classes", "Comma-separated canonical regulated data classes (CUI, FTI, PCI, PHI, PII)", "text"),
    ("lawful_authority", "Statutory, regulatory, or contractual authority for collection (PT-2)", "text"),
    ("collection_purpose", "Documented purpose for collecting/processing regulated data", "text"),
    ("data_subjects", "Categories of individuals/subjects whose data is processed", "text"),
    ("retention_days", "Authorized retention period in calendar days", "int"),
    ("disposal_method", "Approved sanitization or disposal method at end of retention", "text"),
    ("encryption_at_rest", "Encryption at rest posture (yes, partial, no)", "text"),
    ("encryption_in_transit", "Encryption in transit posture (yes, partial, no)", "text"),
    ("encryption_gap", "True when regulated data lacks full encryption at rest or in transit", "bool"),
    ("third_party_sharing", "Whether regulated data is shared with third parties (0 or 1)", "int"),
    ("privacy_risk_level", "Assessed privacy risk level (critical, high, medium, low)", "text"),
    ("mitigations", "Privacy risk mitigations and safeguards", "text"),
    ("next_review_due", "Annual PIA review due date (YYYY-MM-DD UTC)", "text"),
    ("days_until_review", "Whole calendar days remaining until next_review_due (negative if overdue)", "int"),
    ("review_bucket", "Annual review expiry bucket (overdue, due_30d, due_90d, current)", "text"),
    ("status", "Workflow status (draft, in_review, approved, rejected, retired)", "text"),
    ("submitted_by", "Submitter username or API actor", "text"),
    ("submitted_at", "UTC submission timestamp", "text"),
    ("decided_by", "Human privacy reviewer username", "text"),
    ("decided_at", "UTC decision timestamp", "text"),
    ("decision_rationale", "Decision rationale recorded by reviewer", "text"),
    ("linked_poam_id", "Linked org-scoped POA&M item ID", "int"),
    ("evidence_artifact_id", "Linked Evidence Vault artifact ID (NIST PT-2 / RA-8)", "int"),
    ("report_sha256", "Deterministic SHA-256 digest of the sealed PT-2 / RA-8 decision payload", "text"),
    ("updated_at", "UTC last updated timestamp", "text"),
]
KEEP_PIA_REGISTER = {
    "id",
    "org_id",
    "pia_code",
    "system_name",
    "data_classes",
    "status",
    "review_bucket",
    "encryption_gap",
}


class PiaRecordCreateIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID within token scope")
    system_name: str = Field(default="", max_length=200, description="Name of the system, application, or service")
    data_owner: str = Field(default="", max_length=160, description="Designated data owner or steward")
    data_classes: Any = Field(default="", description="Regulated data classes as list or comma-separated string from CUI, FTI, PCI, PHI, PII")
    lawful_authority: str = Field(default="", max_length=500, description="Lawful authority or policy basis for collection (NIST PT-2)")
    collection_purpose: str = Field(default="", max_length=1000, description="Purpose for collecting and processing data")
    data_subjects: str = Field(default="", max_length=500, description="Data subject categories (e.g. employees, patients, customers)")
    retention_days: int = Field(default=365, description="Positive retention period in calendar days")
    disposal_method: str = Field(default="", max_length=300, description="Approved media sanitization or disposal method")
    encryption_at_rest: str = Field(default="yes", max_length=16, description="Encryption at rest: yes, partial, or no")
    encryption_in_transit: str = Field(default="yes", max_length=16, description="Encryption in transit: yes, partial, or no")
    third_party_sharing: bool = Field(default=False, description="True if regulated data is shared with third parties")
    privacy_risk_level: str = Field(default="medium", max_length=32, description="Privacy risk level: critical, high, medium, or low")
    mitigations: str = Field(default="", max_length=2000, description="Privacy safeguards and risk mitigations")
    next_review_due: str = Field(default="", max_length=32, description="Next annual review due date (YYYY-MM-DD UTC; defaults to +365 days)")
    status: Optional[str] = Field(default=None, max_length=32, description="Initial status: draft or in_review (approvals are human-in-UI only)")
    action: Optional[str] = Field(default=None, max_length=32, description="Must not request approve/reject/retire via API")


# ---------------------------------------------------------------- Helpers

def _q_one(sql: str, params: tuple[Any, ...] = ()) -> Optional[dict[str, Any]]:
    rows = ten.q_raw(sql, params)
    return rows[0] if rows else None


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    s = s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    if s and s[0] in _DANGEROUS_CSV_PREFIXES:
        return "'" + s
    return s


def _parse_iso_date(raw: str) -> Optional[dt.date]:
    s = str(raw or "").strip()
    if len(s) < 10:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def normalize_data_classes(raw: Any) -> list[str]:
    """Parse and canonicalize regulated data classes from list or comma-separated string."""
    tokens: list[str] = []
    if isinstance(raw, (list, tuple, set)):
        for item in raw:
            for part in str(item or "").split(","):
                p = part.strip().upper()
                if p:
                    tokens.append(p)
    else:
        for part in str(raw or "").split(","):
            p = part.strip().upper()
            if p:
                tokens.append(p)
    if not tokens:
        raise ValueError(
            f"At least one regulated data class is required ({', '.join(VALID_DATA_CLASSES)})"
        )
    invalid = sorted({t for t in tokens if t not in VALID_DATA_CLASSES})
    if invalid:
        raise ValueError(
            f"Invalid data class(es): {', '.join(invalid)}; expected subset of {', '.join(VALID_DATA_CLASSES)}"
        )
    return sorted(set(tokens))


def classify_review_due(
    next_review_due: str,
    *,
    as_of_date: Optional[dt.date] = None,
) -> tuple[str, Optional[int]]:
    """Deterministically classify a PIA's annual review due date against today (UTC).

    Buckets:
      - overdue: next_review_due < today (days_left < 0)
      - due_30d: 0 <= days_left <= 30
      - due_90d: 31 <= days_left <= 90
      - current: days_left > 90
    """
    today = as_of_date or dt.datetime.now(dt.timezone.utc).date()
    due = _parse_iso_date(next_review_due)
    if due is None:
        return "overdue", None
    days_left = (due - today).days
    if days_left < 0:
        return "overdue", days_left
    if days_left <= 30:
        return "due_30d", days_left
    if days_left <= 90:
        return "due_90d", days_left
    return "current", days_left


def has_encryption_gap(
    encryption_at_rest: str,
    encryption_in_transit: str,
    data_classes: str = "",
) -> bool:
    """Return True when regulated data classes lack full encryption at rest or in transit."""
    has_regulated = bool(str(data_classes or "").strip())
    if not has_regulated:
        return False
    at_rest = str(encryption_at_rest or "no").strip().lower()
    in_transit = str(encryption_in_transit or "no").strip().lower()
    return at_rest != "yes" or in_transit != "yes"


def _user_groups(u: dict[str, Any]) -> set[str]:
    raw = u.get("groups") or u.get("group_list") or ()
    if isinstance(raw, str):
        return {g.strip() for g in raw.split(",") if g.strip()}
    return {str(g).strip() for g in raw if str(g).strip()}


def _user_allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    adm = {int(o) for o in (ten.admin_orgs(u) or ())}
    if adm:
        return adm
    if _user_groups(u) & set(READ_ROLES):
        return {int(o) for o in (ten.view_orgs(u) or ())}
    return set()


def _can_write(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    if ten.admin_orgs(u):
        return True
    return bool(_user_groups(u) & set(WRITE_ROLES))


def _resolve_web_org(u: dict[str, Any], requested_org: Optional[int] = None) -> tuple[int, list[dict[str, Any]]]:
    allowed = sorted(_user_allowed_orgs(u))
    if not allowed:
        raise HTTPException(status_code=403, detail="Insufficient permissions for privacy assessments")
    if requested_org is not None:
        if int(requested_org) not in allowed:
            raise HTTPException(status_code=403, detail="Organization not within user scope")
        active = int(requested_org)
    else:
        cur_oid = u.get("current_org_id") or u.get("org_id")
        active = int(cur_oid) if (cur_oid is not None and int(cur_oid) in allowed) else allowed[0]
    allowed_set = set(allowed)
    orgs = [
        o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY LOWER(name), id")
        if int(o["id"]) in allowed_set
    ]
    if not orgs:
        orgs = [{"id": active, "name": f"Org {active}"}]
    return active, orgs


def _format_pia(row: dict[str, Any], *, as_of_date: Optional[dt.date] = None) -> dict[str, Any]:
    bucket, days_left = classify_review_due(str(row.get("next_review_due") or ""), as_of_date=as_of_date)
    dclasses = str(row.get("data_classes") or "")
    enc_rest = str(row.get("encryption_at_rest") or "no").strip().lower()
    enc_transit = str(row.get("encryption_in_transit") or "no").strip().lower()
    enc_gap = has_encryption_gap(enc_rest, enc_transit, dclasses)
    raw_status = str(row.get("status") or "in_review").strip().lower()
    return {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "pia_code": str(row.get("pia_code") or f"PIA-{int(row['id']):04d}"),
        "system_name": str(row.get("system_name") or ""),
        "data_owner": str(row.get("data_owner") or ""),
        "data_classes": dclasses,
        "data_classes_list": [c.strip() for c in dclasses.split(",") if c.strip()],
        "lawful_authority": str(row.get("lawful_authority") or ""),
        "collection_purpose": str(row.get("collection_purpose") or ""),
        "data_subjects": str(row.get("data_subjects") or ""),
        "retention_days": int(row.get("retention_days") or 0),
        "disposal_method": str(row.get("disposal_method") or ""),
        "encryption_at_rest": enc_rest,
        "encryption_in_transit": enc_transit,
        "encryption_gap": enc_gap,
        "third_party_sharing": int(row.get("third_party_sharing") or 0),
        "privacy_risk_level": str(row.get("privacy_risk_level") or "medium").lower(),
        "mitigations": str(row.get("mitigations") or ""),
        "next_review_due": str(row.get("next_review_due") or ""),
        "days_until_review": days_left,
        "review_bucket": bucket,
        "status": raw_status,
        "submitted_by": str(row.get("submitted_by") or ""),
        "submitted_at": str(row.get("submitted_at") or ""),
        "decided_by": str(row.get("decided_by") or ""),
        "decided_at": str(row.get("decided_at") or ""),
        "decision_rationale": str(row.get("decision_rationale") or ""),
        "linked_poam_id": int(row["linked_poam_id"]) if row.get("linked_poam_id") is not None else None,
        "evidence_artifact_id": int(row["evidence_artifact_id"]) if row.get("evidence_artifact_id") is not None else None,
        "report_sha256": str(row.get("report_sha256") or ""),
        "updated_at": str(row.get("updated_at") or ""),
    }


def _record_event(
    conn: Any,
    *,
    pia_id: int,
    org_id: int,
    event_type: str,
    actor: str,
    details: str,
    ts: str,
) -> None:
    et = event_type if event_type in VALID_EVENT_TYPES else "created"
    conn.execute(
        "INSERT INTO pia_review_events(pia_id, org_id, event_type, actor, details, created_at) "
        "VALUES(?,?,?,?,?,?)",
        (
            int(pia_id),
            int(org_id),
            et,
            auto_evidence._scrub_str(str(actor or "system"), max_len=120),
            auto_evidence._scrub_str(str(details or ""), max_len=1000),
            ts,
        ),
    )


# ---------------------------------------------------------------- Core Engine

def create_pia_record(
    org_id: int,
    *,
    system_name: str,
    data_classes: Any,
    data_owner: str = "",
    lawful_authority: str = "",
    collection_purpose: str = "",
    data_subjects: str = "",
    retention_days: int = 365,
    disposal_method: str = "",
    encryption_at_rest: str = "yes",
    encryption_in_transit: str = "yes",
    third_party_sharing: bool = False,
    privacy_risk_level: str = "medium",
    mitigations: str = "",
    next_review_due: str = "",
    status: str = "in_review",
    submitted_by: str = "system",
    idem_key: str = "",
) -> tuple[dict[str, Any], bool]:
    """Create an org-scoped PIA & regulated data inventory record."""
    migrate()
    oid = int(org_id)
    ik = str(idem_key or "").strip()[:120]
    if ik:
        existing = _q_one(
            "SELECT * FROM pia_records WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
            (oid, ik),
        )
        if existing:
            return _format_pia(existing), True

    clean_sys = auto_evidence._scrub_str(str(system_name or "").strip(), max_len=200)
    if not clean_sys:
        raise ValueError("System or service name is required")

    norm_classes = normalize_data_classes(data_classes)
    classes_csv = ",".join(norm_classes)

    try:
        ret_days = int(retention_days)
    except (TypeError, ValueError):
        raise ValueError("retention_days must be a positive integer")
    if ret_days <= 0:
        raise ValueError("retention_days must be a positive integer")

    enc_rest = str(encryption_at_rest or "yes").strip().lower()
    if enc_rest not in VALID_ENCRYPTION_STATES:
        raise ValueError(f"Invalid encryption_at_rest: {enc_rest!r}; expected yes, partial, or no")

    enc_transit = str(encryption_in_transit or "yes").strip().lower()
    if enc_transit not in VALID_ENCRYPTION_STATES:
        raise ValueError(f"Invalid encryption_in_transit: {enc_transit!r}; expected yes, partial, or no")

    risk = str(privacy_risk_level or "medium").strip().lower()
    if risk not in VALID_RISK_LEVELS:
        raise ValueError(f"Invalid privacy_risk_level: {risk!r}; expected one of {', '.join(VALID_RISK_LEVELS)}")

    st = str(status or "in_review").strip().lower()
    if st not in CREATABLE_STATUSES:
        raise ValueError(f"Initial status must be 'draft' or 'in_review' (got {st!r})")

    if str(next_review_due or "").strip():
        due_dt = _parse_iso_date(next_review_due)
        if due_dt is None:
            raise ValueError("next_review_due must be a valid ISO date (YYYY-MM-DD)")
        clean_due = due_dt.isoformat()
    else:
        clean_due = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=365)).isoformat()

    clean_owner = auto_evidence._scrub_str(str(data_owner or "").strip(), max_len=160)
    clean_auth = auto_evidence._scrub_str(str(lawful_authority or "").strip(), max_len=500)
    clean_purp = auto_evidence._scrub_str(str(collection_purpose or "").strip(), max_len=1000)
    clean_subj = auto_evidence._scrub_str(str(data_subjects or "").strip(), max_len=500)
    clean_disp = auto_evidence._scrub_str(str(disposal_method or "").strip(), max_len=300)
    clean_mit = auto_evidence._scrub_str(str(mitigations or "").strip(), max_len=2000)
    clean_actor = auto_evidence._scrub_str(str(submitted_by or "system").strip() or "system", max_len=120)
    sharing_int = 1 if bool(third_party_sharing) else 0

    ts = now()
    with db.conn() as c:
        cnt_row = c.execute("SELECT COUNT(*) AS c FROM pia_records WHERE org_id=?", (oid,)).fetchone()
        seq = int(cnt_row["c"] if cnt_row else 0) + 1
        code = f"PIA-{seq:04d}"
        cur = c.execute(
            "INSERT INTO pia_records("
            "org_id, pia_code, system_name, data_owner, data_classes, lawful_authority, "
            "collection_purpose, data_subjects, retention_days, disposal_method, "
            "encryption_at_rest, encryption_in_transit, third_party_sharing, "
            "privacy_risk_level, mitigations, next_review_due, status, "
            "submitted_by, submitted_at, decided_by, decided_at, decision_rationale, "
            "linked_poam_id, evidence_artifact_id, report_sha256, updated_at, idem_key"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                oid,
                code,
                clean_sys,
                clean_owner,
                classes_csv,
                clean_auth,
                clean_purp,
                clean_subj,
                ret_days,
                clean_disp,
                enc_rest,
                enc_transit,
                sharing_int,
                risk,
                clean_mit,
                clean_due,
                st,
                clean_actor,
                ts,
                "",
                "",
                "",
                None,
                None,
                "",
                ts,
                ik,
            ),
        )
        pid = int(cur.lastrowid)
        _record_event(
            c,
            pia_id=pid,
            org_id=oid,
            event_type="created",
            actor=clean_actor,
            details=(
                f"Created PIA {code} for {clean_sys} (classes={classes_csv}, "
                f"risk={risk}, next_review_due={clean_due})"
            ),
            ts=ts,
        )
        if st == "in_review":
            _record_event(
                c,
                pia_id=pid,
                org_id=oid,
                event_type="submitted",
                actor=clean_actor,
                details=f"Submitted {code} for independent privacy review",
                ts=ts,
            )

    row = _q_one("SELECT * FROM pia_records WHERE org_id=? AND id=?", (oid, pid))
    return _format_pia(row), False


def decide_pia_record(
    org_id: int,
    pia_id: int,
    *,
    decision: str,
    rationale: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Record a human-in-UI PIA decision with strict SoD and PT-2/RA-8 evidence emission."""
    migrate()
    oid = int(org_id)
    pid = int(pia_id)
    dec = str(decision or "").strip().lower()
    if dec not in DECIDABLE_DECISIONS:
        raise ValueError(f"Invalid decision: {dec!r}; expected one of {', '.join(DECIDABLE_DECISIONS)}")

    row = _q_one("SELECT * FROM pia_records WHERE org_id=? AND id=?", (oid, pid))
    if not row:
        raise ValueError(f"PIA record #{pid} not found in organization {oid}")

    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip() or "system", max_len=120)
    submitter = str(row.get("submitted_by") or "").strip()

    # Strict Separation of Duties: submitter CANNOT self-approve their own PIA.
    if dec == "approved" and submitter and clean_actor.lower() == submitter.lower():
        raise SeparationOfDutiesError(
            f"Separation of duties violation: submitter '{submitter}' cannot self-approve PIA {row['pia_code']}."
        )

    clean_rat = auto_evidence._scrub_str(str(rationale or "").strip(), max_len=1000)
    ts = now()

    art_id: Optional[int] = int(row["evidence_artifact_id"]) if row.get("evidence_artifact_id") is not None else None
    sha_hex: str = str(row.get("report_sha256") or "")
    ev_result: Optional[dict[str, Any]] = None

    if dec in ("approved", "rejected"):
        enc_gap = has_encryption_gap(
            str(row.get("encryption_at_rest") or ""),
            str(row.get("encryption_in_transit") or ""),
            str(row.get("data_classes") or ""),
        )
        decision_payload = {
            "schema": "mmit.pia_decision.v1",
            "pia_id": pid,
            "pia_code": str(row.get("pia_code") or f"PIA-{pid:04d}"),
            "org_id": oid,
            "system_name": str(row.get("system_name") or ""),
            "data_owner": str(row.get("data_owner") or ""),
            "data_classes": str(row.get("data_classes") or ""),
            "lawful_authority": str(row.get("lawful_authority") or ""),
            "collection_purpose": str(row.get("collection_purpose") or ""),
            "data_subjects": str(row.get("data_subjects") or ""),
            "retention_days": int(row.get("retention_days") or 0),
            "disposal_method": str(row.get("disposal_method") or ""),
            "encryption_at_rest": str(row.get("encryption_at_rest") or ""),
            "encryption_in_transit": str(row.get("encryption_in_transit") or ""),
            "encryption_gap": enc_gap,
            "third_party_sharing": int(row.get("third_party_sharing") or 0),
            "privacy_risk_level": str(row.get("privacy_risk_level") or "medium"),
            "mitigations": str(row.get("mitigations") or ""),
            "next_review_due": str(row.get("next_review_due") or ""),
            "submitted_by": submitter,
            "submitted_at": str(row.get("submitted_at") or ""),
            "decision": dec,
            "decided_by": clean_actor,
            "decided_at": ts,
            "decision_rationale": clean_rat,
            "separation_of_duties_verified": bool(dec != "approved" or (submitter.lower() != clean_actor.lower())),
            "nist_controls": list(NIST_CONTROLS),
        }

        ev_result = auto_evidence.emit_operational_evidence(
            org_id=oid,
            event_type="pia_assessment",
            source_id=f"pia-record-{pid}-{dec}",
            title=f"Privacy Impact Assessment ({dec.upper()}): {row['pia_code']} — {row['system_name']}"[:240],
            summary=(
                f"PIA {row['pia_code']} for {row['system_name']} (data_classes={row['data_classes']}, "
                f"risk={row['privacy_risk_level']}, next_review_due={row['next_review_due']}) marked "
                f"{dec} by {clean_actor}; controls: {', '.join(NIST_CONTROLS)}."
            ),
            actor=clean_actor,
            controls=list(NIST_CONTROLS),
            payload=decision_payload,
        )
        art_id = int(ev_result["evidence_artifact_id"]) if ev_result.get("evidence_artifact_id") else None
        sha_hex = str(ev_result.get("sha256") or "")

    with db.conn() as c:
        c.execute(
            "UPDATE pia_records SET status=?, decided_by=?, decided_at=?, decision_rationale=?, "
            "evidence_artifact_id=?, report_sha256=?, updated_at=? WHERE org_id=? AND id=?",
            (dec, clean_actor, ts, clean_rat, art_id, sha_hex, ts, oid, pid),
        )
        _record_event(
            c,
            pia_id=pid,
            org_id=oid,
            event_type=dec,
            actor=clean_actor,
            details=clean_rat or f"PIA marked {dec}",
            ts=ts,
        )
        if ev_result is not None:
            _record_event(
                c,
                pia_id=pid,
                org_id=oid,
                event_type="evidence_emitted",
                actor=clean_actor,
                details=f"Emitted NIST PT-2/RA-8 evidence artifact #{art_id} (sha256={sha_hex[:16]})",
                ts=ts,
            )

    updated = _q_one("SELECT * FROM pia_records WHERE org_id=? AND id=?", (oid, pid))
    res = _format_pia(updated)
    if ev_result is not None:
        res["evidence_event"] = ev_result
    return res


def promote_pia_to_poam(
    org_id: int,
    pia_id: int,
    *,
    actor: str = "system",
) -> tuple[dict[str, Any], bool]:
    """Idempotently promote an overdue or unencrypted PIA gap into org-scoped poam_items."""
    migrate()
    oid = int(org_id)
    pid = int(pia_id)
    row = _q_one("SELECT * FROM pia_records WHERE org_id=? AND id=?", (oid, pid))
    if not row:
        raise ValueError(f"PIA record #{pid} not found in organization {oid}")

    if row.get("linked_poam_id") is not None:
        existing_poam = _q_one(
            "SELECT id FROM poam_items WHERE id=? AND org_id=?",
            (int(row["linked_poam_id"]), oid),
        )
        if existing_poam:
            return _format_pia(row), True

    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip() or "system", max_len=120)
    now_dt = dt.datetime.now(dt.timezone.utc)
    as_of_date = now_dt.strftime("%Y-%m-%d")
    as_of_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    ts = now()

    formatted = _format_pia(row)
    gap_reasons: list[str] = []
    if formatted["encryption_gap"]:
        gap_reasons.append(
            f"encryption gap (at_rest={formatted['encryption_at_rest']}, in_transit={formatted['encryption_in_transit']})"
        )
    if formatted["review_bucket"] == "overdue":
        gap_reasons.append(f"annual review overdue (due {formatted['next_review_due']})")
    if not gap_reasons:
        gap_reasons.append(f"privacy risk posture ({formatted['privacy_risk_level']})")

    sev = formatted["privacy_risk_level"]
    if formatted["encryption_gap"] and sev in ("low", "medium"):
        sev = "high"

    weakness = (
        f"PIA {formatted['pia_code']} ({formatted['system_name']} — {formatted['data_classes']}): "
        f"{'; '.join(gap_reasons)}"
    )[:240]
    comments = (
        f"Promoted from Privacy Impact Assessment {formatted['pia_code']} | "
        f"Data classes: {formatted['data_classes']} | "
        f"Encryption at rest: {formatted['encryption_at_rest']}, in transit: {formatted['encryption_in_transit']} | "
        f"Next review due: {formatted['next_review_due']} ({formatted['review_bucket']}) | "
        f"Controls: NIST PT-2 / RA-8"
    )[:600]

    with db.conn() as c:
        conmon._ensure_action_loop_schema(c)
        plan_id = conmon._ensure_org_poam_plan(c, oid, clean_actor, as_of_date, as_of_iso)
        cnt_row = c.execute("SELECT COUNT(*) AS c FROM poam_items WHERE plan_id=?", (plan_id,)).fetchone()
        next_seq = int(cnt_row["c"] if cnt_row else 0) + 1
        item_key = f"POAM-{plan_id}-{next_seq:04d}"
        cur = c.execute(
            "INSERT INTO poam_items("
            "plan_id, org_id, item_key, weakness, security_control, poc, resources, "
            "scheduled_completion, milestones, identified_by, risk_level, status, comments, "
            "asset_id, finding_id, created, updated, created_by"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                plan_id,
                oid,
                item_key,
                weakness,
                "PT-2 / RA-8",
                str(row.get("data_owner") or row.get("submitted_by") or clean_actor),
                "Privacy Officer & System Owners",
                str(row.get("next_review_due") or as_of_date),
                f"Remediate privacy/encryption gap and complete PIA review for {formatted['pia_code']}",
                "Privacy Impact Assessment Register",
                conmon._poam_risk_label(sev if sev in ("critical", "high", "medium", "low") else "medium"),
                "Ongoing",
                comments,
                None,
                None,
                as_of_iso,
                as_of_iso,
                clean_actor,
            ),
        )
        poam_id = int(cur.lastrowid)
        c.execute(
            "UPDATE pia_records SET linked_poam_id=?, updated_at=? WHERE org_id=? AND id=?",
            (poam_id, ts, oid, pid),
        )
        _record_event(
            c,
            pia_id=pid,
            org_id=oid,
            event_type="poam_linked",
            actor=clean_actor,
            details=f"Promoted to POA&M item #{poam_id} ({item_key})",
            ts=ts,
        )

    updated = _q_one("SELECT * FROM pia_records WHERE org_id=? AND id=?", (oid, pid))
    return _format_pia(updated), False


def load_pia_for_orgs(
    pia_id: int,
    allowed_orgs: Iterable[int],
    *,
    as_of_date: Optional[dt.date] = None,
) -> Optional[dict[str, Any]]:
    migrate()
    allowed = {int(o) for o in allowed_orgs}
    row = _q_one("SELECT * FROM pia_records WHERE id=?", (int(pia_id),))
    if not row or int(row["org_id"]) not in allowed:
        return None
    rec = _format_pia(row, as_of_date=as_of_date)
    rec["events"] = ten.q_raw(
        "SELECT id, pia_id, org_id, event_type, actor, details, created_at "
        "FROM pia_review_events WHERE org_id=? AND pia_id=? ORDER BY id DESC",
        (int(row["org_id"]), int(pia_id)),
    )
    return rec


def _empty_summary() -> dict[str, Any]:
    return {
        "total": 0,
        "draft": 0,
        "in_review": 0,
        "pending_review": 0,
        "approved": 0,
        "rejected": 0,
        "retired": 0,
        "bucket_overdue": 0,
        "bucket_due_30d": 0,
        "bucket_due_90d": 0,
        "bucket_current": 0,
        "encryption_gaps": 0,
        "third_party_sharing": 0,
        "poam_linked": 0,
        "evidence_emitted": 0,
        "by_data_class": {dc: 0 for dc in VALID_DATA_CLASSES},
    }


def _compute_summary(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    s = _empty_summary()
    s["total"] = len(records)
    for r in records:
        st = r["status"]
        if st == "draft":
            s["draft"] += 1
            s["pending_review"] += 1
        elif st == "in_review":
            s["in_review"] += 1
            s["pending_review"] += 1
        elif st == "approved":
            s["approved"] += 1
        elif st == "rejected":
            s["rejected"] += 1
        elif st == "retired":
            s["retired"] += 1

        bkt = r["review_bucket"]
        if bkt == "overdue":
            s["bucket_overdue"] += 1
        elif bkt == "due_30d":
            s["bucket_due_30d"] += 1
        elif bkt == "due_90d":
            s["bucket_due_90d"] += 1
        elif bkt == "current":
            s["bucket_current"] += 1

        if r["encryption_gap"]:
            s["encryption_gaps"] += 1
        if r["third_party_sharing"]:
            s["third_party_sharing"] += 1
        if r["linked_poam_id"] is not None:
            s["poam_linked"] += 1
        if r["evidence_artifact_id"] is not None:
            s["evidence_emitted"] += 1

        for dc in r["data_classes_list"]:
            if dc in s["by_data_class"]:
                s["by_data_class"][dc] += 1
    return s


def list_org_pias(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    status: str = "",
    review_bucket: str = "",
    data_class: str = "",
    risk_level: str = "",
    encryption_gap_only: bool = False,
    q_text: str = "",
    as_of_date: Optional[dt.date] = None,
) -> dict[str, Any]:
    migrate()
    org_ids = sorted({int(o) for o in allowed_orgs})
    if target_org is not None:
        if int(target_org) not in org_ids:
            org_ids = []
        else:
            org_ids = [int(target_org)]

    if not org_ids:
        return {"records": [], "summary": _empty_summary()}

    rows: list[dict[str, Any]] = []
    for oid in org_ids:
        rows.extend(
            ten.q_raw("SELECT * FROM pia_records WHERE org_id=? ORDER BY id DESC", (oid,))
        )
    rows.sort(key=lambda r: int(r["id"]), reverse=True)

    all_formatted = [_format_pia(r, as_of_date=as_of_date) for r in rows]

    st_f = str(status or "").strip().lower()
    bkt_f = str(review_bucket or "").strip().lower()
    dc_f = str(data_class or "").strip().upper()
    risk_f = str(risk_level or "").strip().lower()
    q_f = str(q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for r in all_formatted:
        if st_f and r["status"] != st_f:
            continue
        if bkt_f and r["review_bucket"] != bkt_f:
            continue
        if dc_f and dc_f not in r["data_classes_list"]:
            continue
        if risk_f and r["privacy_risk_level"] != risk_f:
            continue
        if encryption_gap_only and not r["encryption_gap"]:
            continue
        if q_f:
            hay = " ".join([
                r["pia_code"],
                r["system_name"],
                r["data_owner"],
                r["data_classes"],
                r["lawful_authority"],
                r["collection_purpose"],
                r["data_subjects"],
                r["submitted_by"],
                r["decided_by"],
            ]).lower()
            if q_f not in hay:
                continue
        filtered.append(r)

    return {
        "records": filtered,
        "summary": _compute_summary(filtered),
    }


# ---------------------------------------------------------------- Exports

def build_csv_export(records: Sequence[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "pia_code",
        "org_id",
        "system_name",
        "data_owner",
        "data_classes",
        "lawful_authority",
        "collection_purpose",
        "data_subjects",
        "retention_days",
        "disposal_method",
        "encryption_at_rest",
        "encryption_in_transit",
        "encryption_gap",
        "third_party_sharing",
        "privacy_risk_level",
        "mitigations",
        "next_review_due",
        "review_bucket",
        "days_until_review",
        "status",
        "submitted_by",
        "submitted_at",
        "decided_by",
        "decided_at",
        "decision_rationale",
        "linked_poam_id",
        "evidence_artifact_id",
        "report_sha256",
    ])
    for r in records:
        writer.writerow([
            _csv_safe(r["pia_code"]),
            r["org_id"],
            _csv_safe(r["system_name"]),
            _csv_safe(r["data_owner"]),
            _csv_safe(r["data_classes"]),
            _csv_safe(r["lawful_authority"]),
            _csv_safe(r["collection_purpose"]),
            _csv_safe(r["data_subjects"]),
            r["retention_days"],
            _csv_safe(r["disposal_method"]),
            _csv_safe(r["encryption_at_rest"]),
            _csv_safe(r["encryption_in_transit"]),
            "yes" if r["encryption_gap"] else "no",
            "yes" if r["third_party_sharing"] else "no",
            _csv_safe(r["privacy_risk_level"]),
            _csv_safe(r["mitigations"]),
            _csv_safe(r["next_review_due"]),
            _csv_safe(r["review_bucket"]),
            "" if r["days_until_review"] is None else r["days_until_review"],
            _csv_safe(r["status"]),
            _csv_safe(r["submitted_by"]),
            _csv_safe(r["submitted_at"]),
            _csv_safe(r["decided_by"]),
            _csv_safe(r["decided_at"]),
            _csv_safe(r["decision_rationale"]),
            "" if r["linked_poam_id"] is None else r["linked_poam_id"],
            "" if r["evidence_artifact_id"] is None else r["evidence_artifact_id"],
            _csv_safe(r["report_sha256"]),
        ])
    return buf.getvalue()


def build_json_export(org_id: int, data: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "schema": "mmit.pia_register.v1",
        "org_id": int(org_id),
        "nist_controls": list(NIST_CONTROLS),
        "summary": data["summary"],
        "records": data["records"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def build_pia_report_pdf(rec: dict[str, Any], *, actor: str = "system") -> bytes:
    """Build an offline ReportLab PDF Privacy Impact Assessment Report (NIST PT-2 / RA-8)."""
    cols = [
        SimpleNamespace(key="field", label="Attribute", type="text", width=165),
        SimpleNamespace(key="value", label="Recorded Assessment", type="text", width=515),
    ]
    rows = [
        {"field": "PIA Code", "value": rec["pia_code"]},
        {"field": "System / Service Name", "value": rec["system_name"]},
        {"field": "Data Owner", "value": rec["data_owner"] or "-"},
        {"field": "Regulated Data Classes", "value": rec["data_classes"]},
        {"field": "Lawful Authority (PT-2)", "value": rec["lawful_authority"] or "-"},
        {"field": "Collection Purpose", "value": rec["collection_purpose"] or "-"},
        {"field": "Data Subjects", "value": rec["data_subjects"] or "-"},
        {"field": "Retention & Disposal", "value": f"{rec['retention_days']} days | Disposal: {rec['disposal_method'] or '-'}"},
        {
            "field": "Encryption Posture",
            "value": (
                f"At rest: {rec['encryption_at_rest']} | In transit: {rec['encryption_in_transit']} "
                f"({'ENCRYPTION GAP FLAGGED' if rec['encryption_gap'] else 'Full encryption verified'})"
            ),
        },
        {"field": "Third-Party Sharing", "value": "Yes" if rec["third_party_sharing"] else "No"},
        {"field": "Privacy Risk Level", "value": rec["privacy_risk_level"].upper()},
        {"field": "Mitigations & Safeguards", "value": rec["mitigations"] or "-"},
        {"field": "Annual Review Due (UTC)", "value": f"{rec['next_review_due']} ({rec['review_bucket']})"},
        {"field": "Workflow Status", "value": rec["status"]},
        {"field": "Submitted By / At", "value": f"{rec['submitted_by']} @ {rec['submitted_at']}"},
        {"field": "Decided By / At", "value": f"{rec['decided_by'] or '-'} @ {rec['decided_at'] or '-'}"},
        {"field": "Decision Rationale", "value": rec["decision_rationale"] or "-"},
        {"field": "Linked POA&M", "value": f"POA&M #{rec['linked_poam_id']}" if rec["linked_poam_id"] else "-"},
        {
            "field": "Evidence Vault Artifact",
            "value": (
                f"#{rec['evidence_artifact_id']} (NIST PT-2 / RA-8)"
                if rec["evidence_artifact_id"]
                else "Pending decision"
            ),
        },
    ]
    digest = str(rec.get("report_sha256") or "") or hashlib.sha256(
        json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    ts = now()
    filters_desc = [
        f"PIA {rec['pia_code']} — System: {rec['system_name']} | Status: {rec['status']}",
        f"Data Classes: {rec['data_classes']} | Risk: {rec['privacy_risk_level'].upper()} | Next Review: {rec['next_review_due']} ({rec['review_bucket']})",
        f"NIST Controls: {', '.join(NIST_CONTROLS)} | Evidence Artifact: {rec['evidence_artifact_id'] or 'pending'}",
        f"Submitted By: {rec['submitted_by']} | Decided By: {rec['decided_by'] or 'pending'}",
    ]
    meta = {
        "title": f"Privacy Impact Assessment Report (NIST PT-2 / RA-8) — {rec['pia_code']}",
        "key": f"pia-report-{rec['id']}",
        "version": getattr(_main, "VERSION", "0.62.0-beta.1"),
        "build": getattr(_main, "BUILD", "dev"),
        "user": actor,
        "generated_utc": ts,
        "generated_local": ts,
        "filters": filters_desc,
        "count": len(rows),
        "truncated": False,
        "marking": "",
        "digest": digest,
    }
    return exports_pdf.build(cols, rows, meta)


# ---------------------------------------------------------------- Web UI Routes

@router.get("/compliance/pia-register", response_class=HTMLResponse)
def ui_pia_register(
    request: Request,
    org_id: str = "",
    pia_id: str = "",
    status: str = "",
    review_bucket: str = "",
    data_class: str = "",
    risk_level: str = "",
    encryption_gap: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, org_choices = _resolve_web_org(u, req_oid)

    st_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    bkt_clean = review_bucket.strip().lower() if review_bucket.strip().lower() in VALID_REVIEW_BUCKETS else ""
    dc_clean = data_class.strip().upper() if data_class.strip().upper() in VALID_DATA_CLASSES else ""
    risk_clean = risk_level.strip().lower() if risk_level.strip().lower() in VALID_RISK_LEVELS else ""
    enc_gap_only = encryption_gap.strip().lower() in ("1", "true", "yes")
    q_clean = q.strip()[:120]

    data = list_org_pias(
        {active_org},
        target_org=active_org,
        status=st_clean,
        review_bucket=bkt_clean,
        data_class=dc_clean,
        risk_level=risk_clean,
        encryption_gap_only=enc_gap_only,
        q_text=q_clean,
    )

    selected_pia = None
    if str(pia_id or "").isdigit():
        selected_pia = load_pia_for_orgs(int(pia_id), {active_org})
    if selected_pia is None and data["records"]:
        selected_pia = load_pia_for_orgs(data["records"][0]["id"], {active_org})

    default_due = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=365)).isoformat()

    return render(
        request,
        "pia_register.html",
        u,
        active_org=active_org,
        org_choices=org_choices,
        can_write=_can_write(u),
        records=data["records"],
        summary=data["summary"],
        selected_pia=selected_pia,
        status=st_clean,
        review_bucket=bkt_clean,
        data_class=dc_clean,
        risk_level=risk_clean,
        encryption_gap="1" if enc_gap_only else "",
        q=q_clean,
        statuses=VALID_STATUSES,
        creatable_statuses=CREATABLE_STATUSES,
        review_buckets=VALID_REVIEW_BUCKETS,
        data_classes=VALID_DATA_CLASSES,
        risk_levels=VALID_RISK_LEVELS,
        encryption_states=VALID_ENCRYPTION_STATES,
        decisions=DECIDABLE_DECISIONS,
        default_due=default_due,
        msg=msg,
        err=err,
    )


@router.post("/compliance/pia-register/create")
async def ui_create_pia(
    request: Request,
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    form = await request.form()
    org_id_raw = str(form.get("org_id") or "")
    req_oid = int(org_id_raw) if org_id_raw.isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")

    selected_classes = [str(v) for v in form.getlist("data_classes") if str(v).strip()]
    ret_raw = str(form.get("retention_days") or "365").strip()
    try:
        ret_days = int(ret_raw)
    except ValueError:
        ret_days = -1

    sharing = str(form.get("third_party_sharing") or "").strip().lower() in ("1", "true", "yes", "on")

    try:
        rec, _ = create_pia_record(
            active_org,
            system_name=str(form.get("system_name") or ""),
            data_owner=str(form.get("data_owner") or ""),
            data_classes=selected_classes,
            lawful_authority=str(form.get("lawful_authority") or ""),
            collection_purpose=str(form.get("collection_purpose") or ""),
            data_subjects=str(form.get("data_subjects") or ""),
            retention_days=ret_days,
            disposal_method=str(form.get("disposal_method") or ""),
            encryption_at_rest=str(form.get("encryption_at_rest") or "yes"),
            encryption_in_transit=str(form.get("encryption_in_transit") or "yes"),
            third_party_sharing=sharing,
            privacy_risk_level=str(form.get("privacy_risk_level") or "medium"),
            mitigations=str(form.get("mitigations") or ""),
            next_review_due=str(form.get("next_review_due") or ""),
            status=str(form.get("status") or "in_review"),
            submitted_by=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    audit(
        u,
        "compliance.pia_register.create",
        target=f"pia={rec['pia_code']} id={rec['id']} org={active_org} classes={rec['data_classes']}",
    )
    return RedirectResponse(
        f"/compliance/pia-register?org_id={active_org}&pia_id={rec['id']}&msg=PIA+{rec['pia_code']}+recorded",
        status_code=303,
    )


@router.post("/compliance/pia-register/{pia_id}/decide")
def ui_decide_pia(
    pia_id: int,
    org_id: str = Form(default=""),
    decision: str = Form(default=""),
    decision_rationale: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")
    try:
        rec = decide_pia_record(
            active_org,
            pia_id,
            decision=decision,
            rationale=decision_rationale,
            actor=actor,
        )
    except SeparationOfDutiesError as exc:
        audit(
            u,
            "compliance.pia_register.sod_violation",
            target=f"pia_id={pia_id} actor={actor} org={active_org}",
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404 if "not found" in str(exc).lower() else 400, detail=str(exc))

    audit(
        u,
        "compliance.pia_register.decide",
        target=f"pia={rec['pia_code']} id={rec['id']} decision={rec['status']} artifact={rec['evidence_artifact_id']} org={active_org}",
    )
    return RedirectResponse(
        f"/compliance/pia-register?org_id={active_org}&pia_id={rec['id']}&msg=PIA+{rec['pia_code']}+marked+{rec['status']}",
        status_code=303,
    )


@router.post("/compliance/pia-register/{pia_id}/promote-poam")
def ui_promote_pia_poam(
    pia_id: int,
    org_id: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")
    try:
        rec, already = promote_pia_to_poam(active_org, pia_id, actor=actor)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    if not already:
        audit(
            u,
            "compliance.pia_register.promote_poam",
            target=f"pia={rec['pia_code']} poam_id={rec['linked_poam_id']} org={active_org}",
        )
    msg = (
        f"Already+linked+to+POA%26M+{rec['linked_poam_id']}"
        if already
        else f"Promoted+to+POA%26M+{rec['linked_poam_id']}"
    )
    return RedirectResponse(
        f"/compliance/pia-register?org_id={active_org}&pia_id={rec['id']}&msg={msg}",
        status_code=303,
    )


@router.get("/compliance/pia-register/export.csv")
def ui_export_csv(
    org_id: str = "",
    status: str = "",
    review_bucket: str = "",
    data_class: str = "",
    risk_level: str = "",
    encryption_gap: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    data = list_org_pias(
        {active_org},
        target_org=active_org,
        status=status.strip().lower() if status.strip().lower() in VALID_STATUSES else "",
        review_bucket=review_bucket.strip().lower() if review_bucket.strip().lower() in VALID_REVIEW_BUCKETS else "",
        data_class=data_class.strip().upper() if data_class.strip().upper() in VALID_DATA_CLASSES else "",
        risk_level=risk_level.strip().lower() if risk_level.strip().lower() in VALID_RISK_LEVELS else "",
        encryption_gap_only=encryption_gap.strip().lower() in ("1", "true", "yes"),
        q_text=q.strip()[:120],
    )
    csv_body = build_csv_export(data["records"])
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="pia-register-org-{active_org}.csv"'},
    )


@router.get("/compliance/pia-register/export.json")
def ui_export_json(
    org_id: str = "",
    status: str = "",
    review_bucket: str = "",
    data_class: str = "",
    risk_level: str = "",
    encryption_gap: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    data = list_org_pias(
        {active_org},
        target_org=active_org,
        status=status.strip().lower() if status.strip().lower() in VALID_STATUSES else "",
        review_bucket=review_bucket.strip().lower() if review_bucket.strip().lower() in VALID_REVIEW_BUCKETS else "",
        data_class=data_class.strip().upper() if data_class.strip().upper() in VALID_DATA_CLASSES else "",
        risk_level=risk_level.strip().lower() if risk_level.strip().lower() in VALID_RISK_LEVELS else "",
        encryption_gap_only=encryption_gap.strip().lower() in ("1", "true", "yes"),
        q_text=q.strip()[:120],
    )
    payload = build_json_export(active_org, data)
    return JSONResponse(
        payload,
        headers={"Content-Disposition": f'attachment; filename="pia-register-org-{active_org}.json"'},
    )


@router.get("/compliance/pia-register/{pia_id}/report.pdf")
def ui_report_pdf(
    pia_id: int,
    org_id: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    rec = load_pia_for_orgs(pia_id, {active_org})
    if not rec:
        raise HTTPException(status_code=404, detail="PIA record not found in organization")
    pdf_bytes = build_pia_report_pdf(rec, actor=str(u.get("username") or "user"))
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="pia-report-{rec["pia_code"]}.pdf"'
        },
    )


# ---------------------------------------------------------------- REST API v1

@router.get("/api/v1/compliance/pia-register")
def api_list_pia_register(
    request: Request,
    org_id: Optional[int] = None,
    status: str = "",
    review_bucket: str = "",
    data_class: str = "",
    risk_level: str = "",
    encryption_gap: str = "",
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    st_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    bkt_clean = review_bucket.strip().lower() if review_bucket.strip().lower() in VALID_REVIEW_BUCKETS else ""
    dc_clean = data_class.strip().upper() if data_class.strip().upper() in VALID_DATA_CLASSES else ""
    risk_clean = risk_level.strip().lower() if risk_level.strip().lower() in VALID_RISK_LEVELS else ""
    enc_gap_only = encryption_gap.strip().lower() in ("1", "true", "yes")

    data = list_org_pias(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        status=st_clean,
        review_bucket=bkt_clean,
        data_class=dc_clean,
        risk_level=risk_clean,
        encryption_gap_only=enc_gap_only,
        q_text=q.strip()[:120],
    )
    resp = apiq.listing_py(
        request,
        tok,
        "pia_register",
        data["records"],
        COLS_PIA_REGISTER,
        KEEP_PIA_REGISTER,
    )
    payload = json.loads(resp.body)
    payload["summary"] = data["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/compliance/pia-register")
def api_create_pia_record(
    request: Request,
    body: PiaRecordCreateIn,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")

    # Enforce human-in-UI approval guard on API mutations.
    if body.status and body.status.strip().lower() not in CREATABLE_STATUSES:
        raise ApiError(
            403,
            "human_approval_required",
            "Final PIA decisions (approve/reject/retire) must be completed by a human reviewer in the web UI.",
        )
    if body.action and body.action.strip().lower() in (
        "approve",
        "approved",
        "reject",
        "rejected",
        "retire",
        "retired",
        "decide",
    ):
        raise ApiError(
            403,
            "human_approval_required",
            "Final PIA decisions (approve/reject/retire) must be completed by a human reviewer in the web UI.",
        )

    req_org = body.org_id if body.org_id is not None else org_id
    if req_org is None:
        tok_org = tok.get("org_id")
        target_org = int(tok_org) if (tok_org is not None and int(tok_org) in allowed) else min(allowed)
    else:
        target_org = int(req_org)
        if target_org not in allowed:
            raise ApiError(403, "forbidden", "Organization not allowed for this token")

    idem_key = (request.headers.get("idempotency-key") or "").strip()
    actor = str(tok.get("created_by") or "").strip()
    if not actor and tok.get("client_id"):
        _cli = _q_one("SELECT created_by, name FROM api_clients WHERE client_id=?", (str(tok["client_id"]),))
        if _cli:
            actor = str(_cli.get("created_by") or _cli.get("name") or "").strip()
    if not actor:
        actor = str(tok.get("name") or tok.get("client_id") or "api")

    try:
        rec, replayed = create_pia_record(
            target_org,
            system_name=body.system_name,
            data_owner=body.data_owner,
            data_classes=body.data_classes,
            lawful_authority=body.lawful_authority,
            collection_purpose=body.collection_purpose,
            data_subjects=body.data_subjects,
            retention_days=body.retention_days,
            disposal_method=body.disposal_method,
            encryption_at_rest=body.encryption_at_rest,
            encryption_in_transit=body.encryption_in_transit,
            third_party_sharing=body.third_party_sharing,
            privacy_risk_level=body.privacy_risk_level,
            mitigations=body.mitigations,
            next_review_due=body.next_review_due,
            status=body.status or "in_review",
            submitted_by=actor,
            idem_key=idem_key,
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))

    apiq.log_read(tok, "compliance/pia-register", 1)
    hdrs: dict[str, str] = {
        "Location": f"/api/v1/compliance/pia-register?org_id={target_org}",
    }
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
        hdrs["Idempotency-Replayed"] = "true"
    return JSONResponse(
        {
            "item": rec,
            "replayed": replayed,
        },
        status_code=200 if replayed else 201,
        headers=hdrs,
    )


migrate()


def audit_pia_sorn_privacy() -> dict:
    """E-Gov Act Sec 208, GDPR Art. 35 & NIST Privacy Framework PIA / SORN Governance Auditor."""
    from datetime import date, datetime, timezone
    from ..db import q as _q

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    today = now_dt.date()

    try:
        rows = _q(
            "SELECT id, pia_code, system_name, encryption_at_rest, encryption_in_transit, "
            "privacy_risk_level, mitigations, next_review_due, status, submitted_by, decided_by FROM pia_records"
        )
    except Exception:
        rows = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append({"severity": severity, "control": control, "code": code, "resource": resource, "detail": detail, "remediation": remediation})

    for r in rows:
        rid = r.get("id")
        sys_name = str(r.get("system_name") or f"pia-{rid}")
        ear = str(r.get("encryption_at_rest") or "yes").strip().lower()
        eit = str(r.get("encryption_in_transit") or "yes").strip().lower()
        if ear in ("no", "false", "0", "none") or eit in ("no", "false", "0", "none"):
            _add("critical", "NIST SC-8 / SC-28 / GDPR Art. 32", "PIA_ENCRYPTION_MISSING", f"pia_record:{rid}:{sys_name}",
                 f"PIA '{sys_name}' lacks encryption (at_rest={ear}, in_transit={eit}).",
                 "Enforce FIPS 140-3 encryption at rest and TLS 1.2+/1.3 in transit for all PII systems.")
        due = str(r.get("next_review_due") or "").strip()[:10]
        if due:
            try:
                if today > date.fromisoformat(due):
                    _add("high", "E-Gov Act Sec 208 / NIST PT-2", "PIA_REVIEW_OVERDUE", f"pia_record:{rid}:{sys_name}",
                         f"PIA '{sys_name}' periodic privacy review expired on {due}.",
                         "Complete and re-attest the Privacy Impact Assessment review with the Privacy Officer.")
            except Exception:
                pass
        if str(r.get("privacy_risk_level") or "").strip().lower() in ("high", "critical") and not str(r.get("mitigations") or "").strip():
            _add("high", "GDPR Art. 35 / NIST Privacy", "PIA_HIGH_RISK_NO_MITIGATIONS", f"pia_record:{rid}:{sys_name}",
                 f"High-risk PIA '{sys_name}' has no documented privacy risk mitigations.",
                 "Document compensating technical and administrative mitigations before production collection.")
        sub = str(r.get("submitted_by") or "").strip().lower()
        dec = str(r.get("decided_by") or "").strip().lower()
        if sub and dec and sub == dec and sub != "system":
            _add("critical", "NIST AC-5 / Privacy SoD", "PIA_SOD_SELF_APPROVAL", f"pia_record:{rid}:{sys_name}",
                 f"PIA '{sys_name}' was self-approved by submitter '{sub}'.",
                 "Require an independent Senior Agency Official for Privacy (SAOP) / DPO sign-off.")

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    return {
        "audited_at": now_iso,
        "frameworks": ["E-Government Act Sec 208 (PIA)", "GDPR Article 35 DPIA", "NIST Privacy Framework / SP 800-53 PT"],
        "summary": {"score": score, "grade": grade, "pia_records_audited": len(rows), "findings_total": len(findings), "severity_counts": sev_counts},
        "findings": findings,
    }


def _pia_sorn_privacy_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Privacy Impact Assessment (PIA) & SORN Governance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** pia_records={s['pia_records_audited']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "", "| Severity | Control | Code | Resource | Detail |", "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | E-Gov Sec 208 / PT | CLEAN | pia_records | Zero unencrypted PII systems, overdue PIA reviews, or self-approved PIAs |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/pia-sorn-privacy-audit")
def api_pia_sorn_privacy_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        require(user(request), "Admin", "ISSO", "Auditor", "Server", "Network")
    report = audit_pia_sorn_privacy()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_pia_sorn_privacy_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
