"""Security Awareness & Role-Based Training Tracker (NIST SP 800-53 AT-2 / AT-3).

Org-scoped training compliance module tracking annual security awareness (AT-2)
and role-based privileged/specialized training (AT-3):
- Deterministic expiry classification against UTC today (overdue, due_30d,
  due_90d, current) with severity and priority escalation for AT-3 and
  privileged_admin roles.
- Bounded CSV roster import (5 MiB cap via app.security.read_upload_limited,
  HTTP 413 on oversize, HTTP 400 on malformed/empty input) with SHA-256
  provenance logged to training_import_runs.
- 1-click idempotent POA&M promotion via ConMon SLA policy and
  conmon_poam_links (source_key="training:<completion_id>").
- Canonical SHA-256 AT-2/AT-3 evidence snapshot emission into
  evidence_vault_artifacts, evidence_vault_links, and auto_evidence_events.
- Strict-CSP accessible UI (/compliance/security-training), formula-safe CSV,
  canonical SHA-256 JSON, offline ReportLab PDF exports, and org-scoped
  GET/POST /api/v1/compliance/security-training endpoints.

Zero licensed prose: only NIST SP 800-53 AT-2 / AT-3 identifiers and factual
training compliance records.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db as _db
from .. import security as sec
from ..db import now
from ..main import audit, render, user
from . import apiq, auto_evidence, conmon, tenancy
from .apiq import ApiError

router = APIRouter()

READ_ROLES = frozenset({"ISSO", "Auditor", "Server", "Network", "PM", "Contracts", "Finance"})
MANAGE_ROLES = frozenset({"ISSO", "Server", "Network", "PM"})

MAX_TRAINING_CSV_BYTES = 5 * 1024 * 1024  # 5 MiB bounded upload cap

VALID_CONTROLS = ("AT-2", "AT-3")
CONTROL_LABELS = {
    "AT-2": "AT-2 — Security Awareness Training",
    "AT-3": "AT-3 — Role-Based Security Training",
}

VALID_ROLE_SCOPES = (
    "all_personnel",
    "privileged_admin",
    "developer",
    "incident_responder",
    "security_analyst",
    "executive",
)
ROLE_SCOPE_LABELS = {
    "all_personnel": "All Personnel",
    "privileged_admin": "Privileged Admin",
    "developer": "Developer",
    "incident_responder": "Incident Responder",
    "security_analyst": "Security Analyst",
    "executive": "Executive",
}

VALID_ROLE_CATEGORIES = (
    "general",
    "privileged_admin",
    "developer",
    "incident_responder",
    "security_analyst",
    "executive",
)
ROLE_CATEGORY_LABELS = {
    "general": "General User",
    "privileged_admin": "Privileged Admin",
    "developer": "Developer",
    "incident_responder": "Incident Responder",
    "security_analyst": "Security Analyst",
    "executive": "Executive",
}

VALID_COURSE_STATUSES = ("active", "retired")
VALID_SOURCES = ("manual", "csv_import", "api")
VALID_BUCKETS = ("overdue", "due_30d", "due_90d", "current")
BUCKET_LABELS = {
    "overdue": "Overdue",
    "due_30d": "Due <= 30d",
    "due_90d": "Due <= 90d",
    "current": "Current",
}

_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_ORG_TABLES = ("training_courses", "training_completions", "training_import_runs")

SCHEMA = """
CREATE TABLE IF NOT EXISTS training_courses(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    course_code TEXT NOT NULL,
    title TEXT NOT NULL,
    control_id TEXT NOT NULL DEFAULT 'AT-2',
    role_scope TEXT NOT NULL DEFAULT 'all_personnel',
    renewal_days INTEGER NOT NULL DEFAULT 365,
    required INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_training_courses_org ON training_courses(org_id, status, control_id);
CREATE INDEX IF NOT EXISTS ix_training_courses_code ON training_courses(org_id, course_code);

CREATE TABLE IF NOT EXISTS training_completions(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    course_id INTEGER NOT NULL,
    learner_name TEXT NOT NULL,
    learner_email TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT '',
    role_category TEXT NOT NULL DEFAULT 'general',
    completed_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    score_pct INTEGER,
    certificate_ref TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'manual',
    idem_key TEXT NOT NULL DEFAULT '',
    recorded_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    FOREIGN KEY(course_id) REFERENCES training_courses(id)
);
CREATE INDEX IF NOT EXISTS ix_training_completions_org ON training_completions(org_id, expires_at, id DESC);
CREATE INDEX IF NOT EXISTS ix_training_completions_course ON training_completions(org_id, course_id);
CREATE INDEX IF NOT EXISTS ix_training_completions_idem ON training_completions(org_id, idem_key);

CREATE TABLE IF NOT EXISTS training_import_runs(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    rows_imported INTEGER NOT NULL DEFAULT 0,
    rows_skipped INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_training_import_runs_org ON training_import_runs(org_id, created_at DESC, id DESC);
"""

COLS_SECURITY_TRAINING = [
    ("id", "Training completion record ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("course_id", "Linked training course ID", "int"),
    ("course_code", "Training course code", "text"),
    ("course_title", "Training course title", "text"),
    ("control_id", "NIST SP 800-53 control ID (AT-2|AT-3)", "text"),
    ("role_scope", "Course target role scope", "text"),
    ("learner_name", "Learner display name", "text"),
    ("learner_email", "Learner email address", "text"),
    ("department", "Learner department or unit", "text"),
    ("role_category", "Learner role category (general|privileged_admin|developer|incident_responder|security_analyst|executive)", "text"),
    ("completed_at", "Completion date (YYYY-MM-DD)", "text"),
    ("expires_at", "Expiration date (YYYY-MM-DD)", "text"),
    ("days_until_expiry", "Signed days until expiration relative to UTC today", "int"),
    ("bucket", "Expiry classification bucket (overdue|due_30d|due_90d|current)", "text"),
    ("severity", "Risk severity (critical|high|medium|low|info)", "text"),
    ("priority", "Remediation priority (P0-Overdue|P1-30d|P2-90d|P3-Current)", "text"),
    ("score_pct", "Optional assessment score percentage (0-100)", "int"),
    ("certificate_ref", "Optional completion certificate reference", "text"),
    ("source", "Record source (manual|csv_import|api)", "text"),
    ("source_key", "Stable POA&M deduplication source key (training:<id>)", "text"),
    ("poam_id", "Linked POA&M item ID if promoted", "int"),
    ("recorded_by", "Actor who recorded the completion", "text"),
    ("created_at", "UTC timestamp when record was created", "text"),
]

KEEP_SECURITY_TRAINING = tuple(c[0] for c in COLS_SECURITY_TRAINING)


class TrainingCompletionCreateIn(BaseModel):
    """Input payload for POST /api/v1/compliance/security-training."""

    course_id: Optional[int] = Field(None, ge=1, description="Existing org-scoped training_courses.id")
    course_code: str = Field("", max_length=64, description="Course code (matches existing or auto-creates course)")
    course_title: str = Field("", max_length=160, description="Optional course title when auto-creating a course")
    control_id: str = Field("AT-2", max_length=16, description="NIST control ID (AT-2 or AT-3)")
    role_scope: str = Field("all_personnel", max_length=40, description="Course role scope when auto-creating")
    renewal_days: int = Field(365, ge=1, le=3650, description="Renewal cadence in days when auto-creating")
    learner_name: str = Field(..., min_length=1, max_length=160, description="Learner full name")
    learner_email: str = Field("", max_length=160, description="Learner email address")
    department: str = Field("", max_length=120, description="Learner department")
    role_category: str = Field("general", max_length=40, description="Learner role category")
    completed_at: str = Field(..., min_length=10, max_length=32, description="Completion date (YYYY-MM-DD)")
    expires_at: str = Field("", max_length=32, description="Optional expiration date (YYYY-MM-DD); defaults to completed_at + renewal_days")
    score_pct: Optional[int] = Field(None, ge=0, le=100, description="Optional assessment score (0-100)")
    certificate_ref: str = Field("", max_length=120, description="Optional certificate reference ID")
    org_id: Optional[int] = Field(None, ge=1, description="Optional target organization ID within token scope")


# ------------------------------------------------------------------ Helpers

def _register_org_tables() -> None:
    if hasattr(tenancy, "ORG_TABLES"):
        for tbl in _ORG_TABLES:
            if tbl not in tenancy.ORG_TABLES:
                tenancy.ORG_TABLES.append(tbl)


def _ensure_schema(conn: sqlite3.Connection) -> None:
    _register_org_tables()
    conn.executescript(SCHEMA)


def migrate() -> None:
    _register_org_tables()
    with _db.conn() as c:
        c.executescript(SCHEMA)


def _safe_query(conn: sqlite3.Connection, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        return []


def _row_get(row: Any, key: str, idx: int = 0, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        try:
            return row[idx]
        except (IndexError, TypeError):
            return default


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _DANGEROUS_CSV_PREFIXES:
        return "'" + s
    return s


def _user_groups(u: dict[str, Any]) -> set[str]:
    return {g.strip() for g in str(u.get("groups") or "").split(",") if g.strip()}


def _can_read(u: dict[str, Any]) -> bool:
    if not u:
        return False
    if u.get("platform_admin") or u.get("auditor"):
        return True
    return bool(_user_groups(u) & READ_ROLES)


def _can_manage(u: dict[str, Any]) -> bool:
    if not u:
        return False
    if u.get("platform_admin"):
        return True
    if u.get("auditor"):
        return False
    return bool(_user_groups(u) & MANAGE_ROLES)


def _require_read(u: dict[str, Any]) -> None:
    if not _can_read(u):
        raise HTTPException(status_code=403, detail="Insufficient role for Security Awareness & Role-Based Training Tracker")


def _require_manage(u: dict[str, Any]) -> None:
    if not _can_manage(u):
        raise HTTPException(status_code=403, detail="ISSO, Server, Network, PM, or admin role required")


def _active_org_id(u: dict[str, Any], requested_org_id: Optional[int] = None) -> int:
    if u.get("is_platform_admin") or u.get("platform_admin"):
        rows = tenancy.q_raw("SELECT id FROM orgs ORDER BY id")
        allowed = sorted({int(r["id"]) for r in rows} or {1})
    else:
        allowed = sorted({int(o) for o in (tenancy.admin_orgs(u) or ())} | {int(o) for o in (tenancy.view_orgs(u) or ())})
    if not allowed:
        raise HTTPException(status_code=403, detail="No organization scope available")
    if requested_org_id is not None:
        oid = int(requested_org_id)
        if oid not in allowed:
            raise HTTPException(status_code=403, detail="Organization outside user scope")
        return oid
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


def _parse_iso_date(raw: str, field_name: str = "date") -> date:
    s = str(raw or "").strip()
    if len(s) >= 10:
        s10 = s[:10]
        try:
            return date.fromisoformat(s10)
        except ValueError:
            pass
    raise ValueError(f"Invalid {field_name}; expected YYYY-MM-DD.")


def _normalize_control(raw: str) -> str:
    val = str(raw or "AT-2").strip().upper()
    if val not in VALID_CONTROLS:
        raise ValueError(f"Invalid control_id '{raw}'. Must be one of: {', '.join(VALID_CONTROLS)}.")
    return val


def _normalize_role_scope(raw: str) -> str:
    val = str(raw or "all_personnel").strip().lower()
    if val == "general":
        val = "all_personnel"
    if val not in VALID_ROLE_SCOPES:
        raise ValueError(f"Invalid role_scope '{raw}'. Must be one of: {', '.join(VALID_ROLE_SCOPES)}.")
    return val


def _normalize_role_category(raw: str) -> str:
    val = str(raw or "general").strip().lower()
    if val == "all_personnel":
        val = "general"
    if val not in VALID_ROLE_CATEGORIES:
        raise ValueError(f"Invalid role_category '{raw}'. Must be one of: {', '.join(VALID_ROLE_CATEGORIES)}.")
    return val


def _normalize_course_status(raw: str) -> str:
    val = str(raw or "active").strip().lower()
    if val not in VALID_COURSE_STATUSES:
        raise ValueError(f"Invalid status '{raw}'. Must be one of: {', '.join(VALID_COURSE_STATUSES)}.")
    return val


def _record_audit(conn: sqlite3.Connection, org_id: int, actor: str, detail: str, ts: str) -> None:
    try:
        conn.execute(
            "INSERT INTO audit(ts, actor, action, target, detail, org_id) VALUES(?,?,?,?,?,?)",
            (ts, str(actor or "system"), "security_training", f"org:{int(org_id)}", str(detail)[:400], int(org_id)),
        )
    except sqlite3.OperationalError:
        pass


# ------------------------------------------------------------------ Expiry Classification

def classify_expiry(
    expires_at: str,
    *,
    control_id: str = "AT-2",
    role_category: str = "general",
    as_of: Optional[date] = None,
) -> dict[str, Any]:
    """Deterministically classify a completion's expiry status relative to UTC today."""
    ref_date = as_of or datetime.now(timezone.utc).date()
    exp_date = _parse_iso_date(expires_at, "expires_at")
    days_left = (exp_date - ref_date).days
    ctrl = str(control_id or "AT-2").strip().upper()
    role_cat = str(role_category or "general").strip().lower()

    if days_left < 0:
        sev = "critical" if (ctrl == "AT-3" or role_cat == "privileged_admin") else "high"
        return {
            "days_until_expiry": days_left,
            "bucket": "overdue",
            "bucket_label": BUCKET_LABELS["overdue"],
            "severity": sev,
            "priority": "P0-Overdue",
        }
    if days_left <= 30:
        return {
            "days_until_expiry": days_left,
            "bucket": "due_30d",
            "bucket_label": BUCKET_LABELS["due_30d"],
            "severity": "medium",
            "priority": "P1-30d",
        }
    if days_left <= 90:
        return {
            "days_until_expiry": days_left,
            "bucket": "due_90d",
            "bucket_label": BUCKET_LABELS["due_90d"],
            "severity": "low",
            "priority": "P2-90d",
        }
    return {
        "days_until_expiry": days_left,
        "bucket": "current",
        "bucket_label": BUCKET_LABELS["current"],
        "severity": "info",
        "priority": "P3-Current",
    }


# ------------------------------------------------------------------ Course & Completion CRUD

def create_training_course(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    course_code: str,
    title: str,
    control_id: str = "AT-2",
    role_scope: str = "all_personnel",
    renewal_days: int = 365,
    required: int = 1,
    status: str = "active",
    notes: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Create an org-scoped training course."""
    _ensure_schema(conn)
    oid = int(org_id)
    code = str(course_code or "").strip().upper()[:64]
    clean_title = str(title or "").strip()[:160]
    if not code:
        raise ValueError("course_code is required.")
    if not clean_title:
        raise ValueError("title is required.")
    ctrl = _normalize_control(control_id)
    scope = _normalize_role_scope(role_scope)
    try:
        rdays = int(renewal_days)
    except (TypeError, ValueError):
        raise ValueError("renewal_days must be an integer >= 1.")
    if rdays < 1 or rdays > 3650:
        raise ValueError("renewal_days must be between 1 and 3650.")
    req_flag = 1 if int(required or 0) else 0
    st = _normalize_course_status(status)
    clean_notes = str(notes or "").strip()[:1000]
    clean_actor = str(actor or "system").strip()[:120] or "system"
    ts = now()

    existing = conn.execute(
        "SELECT id FROM training_courses WHERE org_id=? AND UPPER(course_code)=? LIMIT 1",
        (oid, code),
    ).fetchone()
    if existing:
        raise ValueError(f"Course code '{code}' already exists in this organization.")

    cur = conn.execute(
        "INSERT INTO training_courses("
        "org_id, course_code, title, control_id, role_scope, renewal_days, "
        "required, status, notes, created_by, created_at, updated_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (oid, code, clean_title, ctrl, scope, rdays, req_flag, st, clean_notes, clean_actor, ts, ts),
    )
    cid = int(cur.lastrowid)
    _record_audit(conn, oid, clean_actor, f"Created training course {code} ({ctrl}, renewal={rdays}d)", ts)
    row = conn.execute("SELECT * FROM training_courses WHERE id=?", (cid,)).fetchone()
    return dict(row)


def _get_or_create_course(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    course_id: Optional[int] = None,
    course_code: str = "",
    course_title: str = "",
    control_id: str = "AT-2",
    role_scope: str = "all_personnel",
    renewal_days: int = 365,
    actor: str = "system",
) -> dict[str, Any]:
    _ensure_schema(conn)
    oid = int(org_id)
    if course_id is not None:
        row = conn.execute(
            "SELECT * FROM training_courses WHERE org_id=? AND id=?",
            (oid, int(course_id)),
        ).fetchone()
        if not row:
            raise ValueError("Training course not found in organization scope.")
        return dict(row)

    code = str(course_code or "").strip().upper()[:64]
    if not code:
        raise ValueError("Provide either course_id or course_code.")
    row = conn.execute(
        "SELECT * FROM training_courses WHERE org_id=? AND UPPER(course_code)=? LIMIT 1",
        (oid, code),
    ).fetchone()
    if row:
        return dict(row)

    inferred_title = str(course_title or "").strip()[:160] or f"Security Training {code}"
    return create_training_course(
        conn,
        oid,
        course_code=code,
        title=inferred_title,
        control_id=control_id or "AT-2",
        role_scope=role_scope or "all_personnel",
        renewal_days=renewal_days or 365,
        required=1,
        status="active",
        actor=actor,
    )


def record_training_completion(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    course_id: Optional[int] = None,
    course_code: str = "",
    course_title: str = "",
    control_id: str = "AT-2",
    role_scope: str = "all_personnel",
    renewal_days: int = 365,
    learner_name: str,
    learner_email: str = "",
    department: str = "",
    role_category: str = "general",
    completed_at: str,
    expires_at: str = "",
    score_pct: Optional[int] = None,
    certificate_ref: str = "",
    source: str = "manual",
    actor: str = "system",
    idem_key: str = "",
) -> dict[str, Any]:
    """Record a single org-scoped training completion (with optional Idempotency-Key)."""
    _ensure_schema(conn)
    oid = int(org_id)
    ikey = str(idem_key or "").strip()[:120]

    if ikey:
        prev = conn.execute(
            "SELECT * FROM training_completions WHERE org_id=? AND idem_key=? LIMIT 1",
            (oid, ikey),
        ).fetchone()
        if prev:
            pdict = dict(prev)
            crow = conn.execute(
                "SELECT * FROM training_courses WHERE org_id=? AND id=?",
                (oid, int(pdict["course_id"])),
            ).fetchone()
            cdict = dict(crow) if crow else {}
            cls = classify_expiry(
                str(pdict["expires_at"]),
                control_id=str(cdict.get("control_id") or "AT-2"),
                role_category=str(pdict.get("role_category") or "general"),
            )
            return {
                "completion": {
                    **pdict,
                    "course_code": str(cdict.get("course_code") or ""),
                    "course_title": str(cdict.get("title") or ""),
                    "control_id": str(cdict.get("control_id") or "AT-2"),
                    "role_scope": str(cdict.get("role_scope") or "all_personnel"),
                    "source_key": f"training:{pdict['id']}",
                    "poam_id": None,
                    **cls,
                },
                "course": cdict,
                "idempotent_replay": True,
            }

    clean_name = str(learner_name or "").strip()[:160]
    if not clean_name:
        raise ValueError("learner_name is required.")
    clean_email = str(learner_email or "").strip()[:160]
    clean_dept = str(department or "").strip()[:120]
    _normalize_control(control_id)
    role_cat = _normalize_role_category(role_category)
    comp_date = _parse_iso_date(completed_at, "completed_at")

    src = str(source or "manual").strip().lower()
    if src not in VALID_SOURCES:
        raise ValueError(f"Invalid source '{source}'. Must be one of: {', '.join(VALID_SOURCES)}.")

    clean_score: Optional[int] = None
    if score_pct is not None and str(score_pct).strip() != "":
        try:
            sc_val = int(score_pct)
        except (TypeError, ValueError):
            raise ValueError("score_pct must be an integer between 0 and 100.")
        if sc_val < 0 or sc_val > 100:
            raise ValueError("score_pct must be between 0 and 100.")
        clean_score = sc_val

    clean_cert = str(certificate_ref or "").strip()[:120]
    clean_actor = str(actor or "system").strip()[:120] or "system"

    inferred_scope = role_scope if role_scope else ("all_personnel" if role_cat == "general" else role_cat)
    course = _get_or_create_course(
        conn,
        oid,
        course_id=course_id,
        course_code=course_code,
        course_title=course_title,
        control_id=control_id,
        role_scope=inferred_scope,
        renewal_days=renewal_days,
        actor=clean_actor,
    )

    if str(expires_at or "").strip():
        exp_date = _parse_iso_date(expires_at, "expires_at")
    else:
        exp_date = comp_date + timedelta(days=int(course.get("renewal_days") or 365))

    ts = now()
    cur = conn.execute(
        "INSERT INTO training_completions("
        "org_id, course_id, learner_name, learner_email, department, role_category, "
        "completed_at, expires_at, score_pct, certificate_ref, source, idem_key, recorded_by, created_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            oid,
            int(course["id"]),
            clean_name,
            clean_email,
            clean_dept,
            role_cat,
            comp_date.isoformat(),
            exp_date.isoformat(),
            clean_score,
            clean_cert,
            src,
            ikey,
            clean_actor,
            ts,
        ),
    )
    comp_id = int(cur.lastrowid)
    _record_audit(
        conn,
        oid,
        clean_actor,
        f"Recorded training completion #{comp_id} for {clean_name} ({course['course_code']}, expires={exp_date.isoformat()})",
        ts,
    )
    row = dict(conn.execute("SELECT * FROM training_completions WHERE id=?", (comp_id,)).fetchone())
    cls = classify_expiry(
        row["expires_at"],
        control_id=str(course.get("control_id") or "AT-2"),
        role_category=role_cat,
    )
    enriched = {
        **row,
        "course_code": str(course["course_code"]),
        "course_title": str(course["title"]),
        "control_id": str(course["control_id"]),
        "role_scope": str(course["role_scope"]),
        "source_key": f"training:{comp_id}",
        "poam_id": None,
        **cls,
    }
    return {"completion": enriched, "course": course, "idempotent_replay": False}


# ------------------------------------------------------------------ Bounded CSV Roster Import

def import_training_csv_bytes(
    conn: sqlite3.Connection,
    org_id: int,
    raw: bytes,
    *,
    filename: str = "roster.csv",
    actor: str = "system",
) -> dict[str, Any]:
    """Parse and import a bounded CSV training roster with SHA-256 provenance."""
    _ensure_schema(conn)
    if not isinstance(raw, (bytes, bytearray)):
        raise HTTPException(400, "CSV payload must be bytes.")
    if len(raw) > MAX_TRAINING_CSV_BYTES:
        raise HTTPException(413, f"CSV roster upload exceeds {MAX_TRAINING_CSV_BYTES} bytes limit.")
    if not raw.strip():
        raise HTTPException(400, "CSV roster upload is empty.")

    try:
        text = bytes(raw).decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(400, "CSV roster must be valid UTF-8 text.")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise HTTPException(400, "CSV roster is missing a header row.")

    norm_fields = {str(f or "").strip().lower() for f in reader.fieldnames if f is not None}
    required_cols = {"learner_name", "course_code", "completed_at"}
    missing = sorted(required_cols - norm_fields)
    if missing:
        raise HTTPException(400, f"CSV roster missing required column(s): {', '.join(missing)}.")

    oid = int(org_id)
    digest = hashlib.sha256(bytes(raw)).hexdigest()
    clean_filename = sec.safe_filename(filename, "roster.csv")
    clean_actor = str(actor or "system").strip()[:120] or "system"

    rows_imported = 0
    rows_skipped = 0
    errors: list[str] = []
    total_rows = 0

    for idx, raw_row in enumerate(reader, start=2):
        total_rows += 1
        row = {str(k or "").strip().lower(): str(v or "").strip() for k, v in (raw_row or {}).items() if k is not None}
        if not any(row.values()):
            rows_skipped += 1
            continue
        try:
            ctrl = row.get("control_id") or "AT-2"
            role_cat = row.get("role_category") or "general"
            role_scope = "all_personnel" if role_cat.lower() in ("", "general") else role_cat.lower()
            score_raw = row.get("score_pct", "")
            score_val = int(score_raw) if score_raw != "" else None
            record_training_completion(
                conn,
                oid,
                course_code=row.get("course_code", ""),
                course_title=row.get("course_title") or row.get("title") or "",
                control_id=ctrl,
                role_scope=role_scope,
                learner_name=row.get("learner_name", ""),
                learner_email=row.get("learner_email", ""),
                department=row.get("department", ""),
                role_category=role_cat,
                completed_at=row.get("completed_at", ""),
                expires_at=row.get("expires_at", ""),
                score_pct=score_val,
                certificate_ref=row.get("certificate_ref", ""),
                source="csv_import",
                actor=clean_actor,
            )
            rows_imported += 1
        except (ValueError, TypeError) as exc:
            rows_skipped += 1
            if len(errors) < 10:
                errors.append(f"Row {idx}: {exc}")

    if total_rows == 0 or (rows_imported == 0 and rows_skipped > 0):
        detail = errors[0] if errors else "CSV roster contained no valid rows."
        raise HTTPException(400, f"Malformed CSV roster: {detail}")

    ts = now()
    cur = conn.execute(
        "INSERT INTO training_import_runs("
        "org_id, filename, rows_imported, rows_skipped, sha256, actor, created_at"
        ") VALUES(?,?,?,?,?,?,?)",
        (oid, clean_filename, rows_imported, rows_skipped, digest, clean_actor, ts),
    )
    run_id = int(cur.lastrowid)
    _record_audit(
        conn,
        oid,
        clean_actor,
        f"Imported training CSV #{run_id} ({clean_filename}): imported={rows_imported}, skipped={rows_skipped}, sha256={digest[:16]}",
        ts,
    )
    return {
        "import_run_id": run_id,
        "filename": clean_filename,
        "rows_imported": rows_imported,
        "rows_skipped": rows_skipped,
        "sha256": digest,
        "errors": errors,
        "created_at": ts,
    }


# ------------------------------------------------------------------ Register & Summary Builder

def build_training_register(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    bucket: str = "",
    control_id: str = "",
    role_category: str = "",
    course_id: Optional[int] = None,
    q: str = "",
    as_of: Optional[date] = None,
) -> dict[str, Any]:
    """Build org-scoped training courses, classified completions, import runs, and KPIs."""
    _ensure_schema(conn)
    oid = int(org_id)
    ref_date = as_of or datetime.now(timezone.utc).date()

    course_rows = _safe_query(
        conn,
        "SELECT * FROM training_courses WHERE org_id=? ORDER BY status ASC, control_id ASC, course_code ASC, id ASC",
        (oid,),
    )
    courses = [dict(r) for r in course_rows]
    courses_by_id = {int(c["id"]): c for c in courses}

    poam_rows = _safe_query(
        conn,
        "SELECT source_key, poam_id FROM conmon_poam_links WHERE org_id=? AND source_key LIKE 'training:%'",
        (oid,),
    )
    poam_map = {str(_row_get(r, "source_key", 0, "")): int(_row_get(r, "poam_id", 1, 0)) for r in poam_rows}

    comp_rows = _safe_query(
        conn,
        "SELECT * FROM training_completions WHERE org_id=? ORDER BY expires_at ASC, id DESC",
        (oid,),
    )

    all_completions: list[dict[str, Any]] = []
    for r in comp_rows:
        d = dict(r)
        cinfo = courses_by_id.get(int(d["course_id"]), {})
        ctrl = str(cinfo.get("control_id") or "AT-2")
        role_cat = str(d.get("role_category") or "general")
        cls = classify_expiry(
            str(d.get("expires_at") or ""),
            control_id=ctrl,
            role_category=role_cat,
            as_of=ref_date,
        )
        skey = f"training:{d['id']}"
        all_completions.append({
            "id": int(d["id"]),
            "org_id": int(d["org_id"]),
            "course_id": int(d["course_id"]),
            "course_code": str(cinfo.get("course_code") or ""),
            "course_title": str(cinfo.get("title") or ""),
            "control_id": ctrl,
            "role_scope": str(cinfo.get("role_scope") or "all_personnel"),
            "learner_name": str(d.get("learner_name") or ""),
            "learner_email": str(d.get("learner_email") or ""),
            "department": str(d.get("department") or ""),
            "role_category": role_cat,
            "role_category_label": ROLE_CATEGORY_LABELS.get(role_cat, role_cat),
            "completed_at": str(d.get("completed_at") or ""),
            "expires_at": str(d.get("expires_at") or ""),
            "days_until_expiry": int(cls["days_until_expiry"]),
            "bucket": str(cls["bucket"]),
            "bucket_label": str(cls["bucket_label"]),
            "severity": str(cls["severity"]),
            "priority": str(cls["priority"]),
            "score_pct": d.get("score_pct"),
            "certificate_ref": str(d.get("certificate_ref") or ""),
            "source": str(d.get("source") or "manual"),
            "source_key": skey,
            "poam_id": poam_map.get(skey),
            "recorded_by": str(d.get("recorded_by") or "system"),
            "created_at": str(d.get("created_at") or ""),
        })

    # Order completions by urgency (overdue first, then soonest expiry)
    bucket_rank = {"overdue": 0, "due_30d": 1, "due_90d": 2, "current": 3}
    all_completions.sort(key=lambda x: (bucket_rank.get(x["bucket"], 9), x["days_until_expiry"], -x["id"]))

    import_rows = _safe_query(
        conn,
        "SELECT * FROM training_import_runs WHERE org_id=? ORDER BY id DESC LIMIT 25",
        (oid,),
    )
    import_runs = [dict(r) for r in import_rows]

    # Org-wide summary KPIs (unfiltered)
    active_courses = sum(1 for c in courses if str(c.get("status") or "active") == "active")
    total_comp = len(all_completions)
    overdue_cnt = sum(1 for x in all_completions if x["bucket"] == "overdue")
    due30_cnt = sum(1 for x in all_completions if x["bucket"] == "due_30d")
    due90_cnt = sum(1 for x in all_completions if x["bucket"] == "due_90d")
    current_cnt = sum(1 for x in all_completions if x["bucket"] == "current")
    at_risk_cnt = overdue_cnt + due30_cnt + due90_cnt
    current_pct = round((100.0 * current_cnt / total_comp), 1) if total_comp else 0.0
    at2_cnt = sum(1 for x in all_completions if x["control_id"] == "AT-2")
    at3_cnt = sum(1 for x in all_completions if x["control_id"] == "AT-3")
    at3_overdue_cnt = sum(1 for x in all_completions if x["control_id"] == "AT-3" and x["bucket"] == "overdue")
    promoted_cnt = sum(1 for x in all_completions if x["poam_id"] is not None)

    summary = {
        "active_courses": active_courses,
        "total_courses": len(courses),
        "completions_tracked": total_comp,
        "overdue_count": overdue_cnt,
        "due_30d_count": due30_cnt,
        "due_90d_count": due90_cnt,
        "current_count": current_cnt,
        "at_risk_count": at_risk_cnt,
        "current_pct": current_pct,
        "at2_count": at2_cnt,
        "at3_count": at3_cnt,
        "at3_overdue_count": at3_overdue_cnt,
        "promoted_poam_count": promoted_cnt,
        "import_runs_count": len(import_runs),
    }

    # Apply filters
    b_clean = str(bucket or "").strip().lower()
    ctrl_clean = str(control_id or "").strip().upper()
    role_clean = str(role_category or "").strip().lower()
    q_clean = str(q or "").strip().lower()

    filtered = list(all_completions)
    if b_clean == "at_risk":
        filtered = [x for x in filtered if x["bucket"] in ("overdue", "due_30d", "due_90d")]
    elif b_clean in VALID_BUCKETS:
        filtered = [x for x in filtered if x["bucket"] == b_clean]
    if ctrl_clean in VALID_CONTROLS:
        filtered = [x for x in filtered if x["control_id"] == ctrl_clean]
    if role_clean in VALID_ROLE_CATEGORIES:
        filtered = [x for x in filtered if x["role_category"] == role_clean]
    if course_id is not None:
        filtered = [x for x in filtered if int(x["course_id"]) == int(course_id)]
    if q_clean:
        filtered = [
            x for x in filtered
            if q_clean in " ".join([
                x["learner_name"],
                x["learner_email"],
                x["department"],
                x["course_code"],
                x["course_title"],
                x["control_id"],
                x["role_category"],
                x["certificate_ref"],
                x["bucket"],
            ]).lower()
        ]

    return {
        "org_id": oid,
        "as_of": ref_date.isoformat(),
        "summary": summary,
        "courses": courses,
        "completions": filtered,
        "all_completions": all_completions,
        "import_runs": import_runs,
    }


# ------------------------------------------------------------------ ConMon SLA POA&M Promotion

def promote_training_to_poam(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    actor: str,
    completion_id: Optional[int] = None,
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Idempotently promote overdue/at-risk training completions into poam_items."""
    _ensure_schema(conn)
    conmon._ensure_action_loop_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.strftime("%Y-%m-%d")
    as_of_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    policy = conmon.get_conmon_sla_policy(conn, oid)
    data = build_training_register(conn, oid, as_of=now_dt.date())

    if completion_id is not None:
        cid = int(completion_id)
        candidates = [
            x for x in data["all_completions"]
            if int(x["id"]) == cid and x["bucket"] in ("overdue", "due_30d", "due_90d")
        ]
        if not candidates:
            # Verify if completion exists at all
            exists = any(int(x["id"]) == cid for x in data["all_completions"])
            if not exists:
                raise ValueError("Training completion record not found in organization scope.")
            raise ValueError("Only overdue or at-risk training records can be promoted to POA&M.")
    else:
        candidates = [x for x in data["all_completions"] if x["bucket"] == "overdue"]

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

    for item in candidates:
        skey = item["source_key"]
        if skey in existing_keys:
            skipped_existing += 1
            continue

        sev = item["severity"] if item["severity"] in ("critical", "high", "medium", "low") else "high"
        sla_days = conmon._sla_days_for_severity(policy, sev if sev in ("critical", "high", "medium") else "medium")
        due_date = (now_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")

        if plan_id is None:
            plan_id = conmon._ensure_org_poam_plan(conn, oid, actor, as_of_date, as_of_iso)
            cnt_rows = _safe_query(conn, "SELECT COUNT(*) AS c FROM poam_items WHERE plan_id=?", (plan_id,))
            next_seq = int(_row_get(cnt_rows[0], "c", 0, 0)) if cnt_rows else 0

        next_seq += 1
        item_key = f"POAM-{plan_id}-{next_seq:04d}"
        title = (
            f"Training {item['bucket_label']} ({item['control_id']}): "
            f"{item['learner_name']} — {item['course_code']} (expired {item['expires_at']})"
        )[:240]
        detail = (
            f"Completion #{item['id']} | Learner: {item['learner_name']} ({item['learner_email'] or 'n/a'}) | "
            f"Role: {item['role_category']} | Course: {item['course_code']} — {item['course_title']} | "
            f"Control: NIST {item['control_id']} | Completed: {item['completed_at']} | "
            f"Expires: {item['expires_at']} ({item['days_until_expiry']}d) | Bucket: {item['bucket']}"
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
                item["control_id"],
                str(item["learner_name"] or actor or "system"),
                "Security Awareness & Role-Based Training",
                due_date,
                f"Promoted from Security Training Tracker {skey} (ConMon SLA={sla_days}d)",
                "Security Training Tracker (AT-2/AT-3)",
                conmon._poam_risk_label(sev if sev in ("critical", "high", "medium") else "medium"),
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
                "training_completions",
                str(item["id"]),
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
            "completion_id": item["id"],
            "poam_id": poam_item_id,
            "item_key": item_key,
            "control_id": item["control_id"],
            "severity": sev,
            "due_date": due_date,
        })

    if promoted_items:
        _record_audit(
            conn,
            oid,
            actor,
            f"Promoted {len(promoted_items)} training record(s) to POA&M (skipped={skipped_existing})",
            as_of_iso,
        )

    return {
        "promoted_count": len(promoted_items),
        "skipped_existing": skipped_existing,
        "promoted": promoted_items,
    }


# ------------------------------------------------------------------ AT-2 / AT-3 Evidence Vault Emission

def emit_training_evidence(
    org_id: int,
    *,
    actor: str = "system",
    as_of: Optional[date] = None,
) -> dict[str, Any]:
    """Emit a canonical SHA-256 AT-2/AT-3 training compliance snapshot to Evidence Vault."""
    oid = int(org_id)
    ref_date = as_of or datetime.now(timezone.utc).date()
    with _db.conn() as c:
        data = build_training_register(c, oid, as_of=ref_date)

    s = data["summary"]
    payload: dict[str, Any] = {
        "schema": "mmit.security_training.v1",
        "org_id": oid,
        "as_of": data["as_of"],
        "nist_controls": ["AT-2", "AT-3"],
        "summary": s,
        "courses": [
            {
                "id": c["id"],
                "course_code": c["course_code"],
                "title": c["title"],
                "control_id": c["control_id"],
                "role_scope": c["role_scope"],
                "renewal_days": c["renewal_days"],
                "required": c["required"],
                "status": c["status"],
            }
            for c in data["courses"]
        ],
        "completions": [
            {
                "id": x["id"],
                "course_code": x["course_code"],
                "control_id": x["control_id"],
                "learner_name": x["learner_name"],
                "role_category": x["role_category"],
                "completed_at": x["completed_at"],
                "expires_at": x["expires_at"],
                "days_until_expiry": x["days_until_expiry"],
                "bucket": x["bucket"],
                "severity": x["severity"],
                "priority": x["priority"],
                "poam_id": x["poam_id"],
            }
            for x in data["all_completions"]
        ],
        "import_runs": [
            {
                "id": r["id"],
                "filename": r["filename"],
                "rows_imported": r["rows_imported"],
                "rows_skipped": r["rows_skipped"],
                "sha256": r["sha256"],
                "created_at": r["created_at"],
            }
            for r in data["import_runs"]
        ],
    }

    state_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    source_id = f"training-snapshot-{oid}-{data['as_of']}-{state_hash[:12]}"

    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="security_training",
        source_id=source_id,
        title=f"Security Awareness & Role-Based Training Snapshot ({data['as_of']})"[:240],
        summary=(
            f"AT-2/AT-3 training compliance snapshot: {s['completions_tracked']} completions across "
            f"{s['active_courses']} active courses — {s['current_pct']}% current, "
            f"{s['overdue_count']} overdue, {s['due_30d_count']} due <=30d, {s['due_90d_count']} due <=90d."
        ),
        actor=str(actor or "system"),
        controls=["AT-2", "AT-3"],
        payload=payload,
    )
    return ev


# ------------------------------------------------------------------ Exports (CSV, JSON, ReportLab PDF)

def export_training_csv(data: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id",
        "course_code",
        "course_title",
        "control_id",
        "role_scope",
        "learner_name",
        "learner_email",
        "department",
        "role_category",
        "completed_at",
        "expires_at",
        "days_until_expiry",
        "bucket",
        "severity",
        "priority",
        "score_pct",
        "certificate_ref",
        "source",
        "poam_id",
        "recorded_by",
    ])
    for x in data["completions"]:
        writer.writerow([
            x["id"],
            _csv_safe(x["course_code"]),
            _csv_safe(x["course_title"]),
            _csv_safe(x["control_id"]),
            _csv_safe(x["role_scope"]),
            _csv_safe(x["learner_name"]),
            _csv_safe(x["learner_email"]),
            _csv_safe(x["department"]),
            _csv_safe(x["role_category"]),
            _csv_safe(x["completed_at"]),
            _csv_safe(x["expires_at"]),
            x["days_until_expiry"],
            _csv_safe(x["bucket"]),
            _csv_safe(x["severity"]),
            _csv_safe(x["priority"]),
            "" if x["score_pct"] is None else x["score_pct"],
            _csv_safe(x["certificate_ref"]),
            _csv_safe(x["source"]),
            "" if x["poam_id"] is None else x["poam_id"],
            _csv_safe(x["recorded_by"]),
        ])
    return buf.getvalue()


def export_training_json(data: dict[str, Any]) -> dict[str, Any]:
    body = {
        "schema": "mmit.security_training.export.v1",
        "org_id": data["org_id"],
        "as_of": data["as_of"],
        "nist_controls": ["AT-2", "AT-3"],
        "summary": data["summary"],
        "courses": data["courses"],
        "completions": data["completions"],
        "import_runs": data["import_runs"],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return {**body, "sha256": digest}


def build_training_pdf(data: dict[str, Any], *, actor: str = "system") -> bytes:
    """Build an offline ReportLab PDF AT-2/AT-3 Training Compliance Report."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    stamped = export_training_json(data)
    digest = stamped["sha256"]
    s = data["summary"]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title="Security Awareness & Role-Based Training Compliance Report (NIST AT-2 / AT-3)",
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=15, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=11, spaceBefore=10, spaceAfter=4)
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8, leading=10)

    story: list[Any] = [
        Paragraph("Security Awareness &amp; Role-Based Training Compliance Report", h1),
        Paragraph(
            f"NIST SP 800-53 AT-2 / AT-3 | Organization #{data['org_id']} | As of {data['as_of']} | "
            f"Generated by {actor}",
            small,
        ),
        Paragraph(f"Canonical SHA-256 Digest: {digest}", small),
        Spacer(1, 0.14 * inch),
        Paragraph("Executive Summary", h2),
    ]

    kpi_rows = [
        ["Metric", "Value", "Metric", "Value"],
        ["Active Courses", str(s["active_courses"]), "Completions Tracked", str(s["completions_tracked"])],
        ["Overdue", str(s["overdue_count"]), "Due <= 30 Days", str(s["due_30d_count"])],
        ["Due <= 90 Days", str(s["due_90d_count"]), "Current (%)", f"{s['current_count']} ({s['current_pct']}%)"],
        ["AT-2 Records", str(s["at2_count"]), "AT-3 Records (Overdue)", f"{s['at3_count']} ({s['at3_overdue_count']})"],
        ["Promoted to POA&M", str(s["promoted_poam_count"]), "CSV Import Runs", str(s["import_runs_count"])],
    ]
    kpi_tbl = Table(kpi_rows, colWidths=[1.85 * inch, 1.55 * inch, 1.95 * inch, 1.85 * inch])
    kpi_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.append(kpi_tbl)
    story.append(Spacer(1, 0.14 * inch))

    story.append(Paragraph("Training Completions Roster", h2))
    rows = [["Learner", "Course", "Ctrl", "Role", "Completed", "Expires", "Bucket", "Priority"]]
    for x in data["completions"][:80]:
        rows.append([
            str(x["learner_name"])[:24],
            str(x["course_code"])[:16],
            str(x["control_id"]),
            str(x["role_category"])[:16],
            str(x["completed_at"]),
            str(x["expires_at"]),
            str(x["bucket_label"]),
            str(x["priority"]),
        ])
    if len(rows) == 1:
        rows.append(["No training completions recorded.", "", "", "", "", "", "", ""])

    tbl = Table(
        rows,
        colWidths=[1.35 * inch, 0.95 * inch, 0.45 * inch, 1.0 * inch, 0.78 * inch, 0.78 * inch, 0.95 * inch, 0.94 * inch],
    )
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.append(tbl)
    doc.build(story)
    return buf.getvalue()


# ------------------------------------------------------------------ Web UI Routes

@router.get("/compliance/security-training", response_class=HTMLResponse)
def ui_security_training(
    request: Request,
    bucket: str = "",
    control_id: str = "",
    role_category: str = "",
    course_id: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    _require_read(u)
    org_id = _active_org_id(u)
    cid: Optional[int] = None
    if str(course_id or "").strip().isdigit():
        cid = int(course_id)
    with _db.conn() as c:
        data = build_training_register(
            c,
            org_id,
            bucket=bucket,
            control_id=control_id,
            role_category=role_category,
            course_id=cid,
            q=q,
        )
    can_manage = _can_manage(u)
    return render(
        request,
        "security_training.html",
        u,
        summary=data["summary"],
        courses=data["courses"],
        completions=data["completions"],
        import_runs=data["import_runs"],
        as_of=data["as_of"],
        can_manage=can_manage,
        valid_controls=VALID_CONTROLS,
        control_labels=CONTROL_LABELS,
        valid_role_scopes=VALID_ROLE_SCOPES,
        role_scope_labels=ROLE_SCOPE_LABELS,
        valid_role_categories=VALID_ROLE_CATEGORIES,
        role_category_labels=ROLE_CATEGORY_LABELS,
        valid_buckets=VALID_BUCKETS,
        bucket_labels=BUCKET_LABELS,
        filter_bucket=str(bucket or "").strip().lower(),
        filter_control_id=str(control_id or "").strip().upper(),
        filter_role_category=str(role_category or "").strip().lower(),
        filter_course_id=str(course_id or "").strip(),
        filter_q=str(q or "").strip(),
        msg=msg,
        err=err,
    )


@router.post("/compliance/security-training/courses")
def ui_create_training_course(
    course_code: str = Form(""),
    title: str = Form(""),
    control_id: str = Form("AT-2"),
    role_scope: str = Form("all_personnel"),
    renewal_days: int = Form(365),
    required: str = Form("1"),
    status: str = Form("active"),
    notes: str = Form(""),
    u=Depends(user),
):
    _require_manage(u)
    org_id = _active_org_id(u)
    actor = str(u.get("username") or "user")
    req_int = 1 if str(required or "").strip().lower() in ("1", "true", "yes", "on") else 0
    try:
        with _db.conn() as c:
            rec = create_training_course(
                c,
                org_id,
                course_code=course_code,
                title=title,
                control_id=control_id,
                role_scope=role_scope,
                renewal_days=renewal_days,
                required=req_int,
                status=status,
                notes=notes,
                actor=actor,
            )
        audit(u, "compliance.security_training.course_create", target=f"course={rec['id']} org={org_id}")
        return RedirectResponse(
            f"/compliance/security-training?msg={quote('Training course added: ' + str(rec['course_code']))}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/security-training?err={quote(str(exc))}",
            status_code=303,
        )


@router.post("/compliance/security-training/completions")
def ui_record_training_completion(
    course_id: str = Form(""),
    learner_name: str = Form(""),
    learner_email: str = Form(""),
    department: str = Form(""),
    role_category: str = Form("general"),
    completed_at: str = Form(""),
    expires_at: str = Form(""),
    score_pct: str = Form(""),
    certificate_ref: str = Form(""),
    u=Depends(user),
):
    _require_manage(u)
    org_id = _active_org_id(u)
    actor = str(u.get("username") or "user")
    try:
        if not str(course_id or "").strip().isdigit():
            raise ValueError("Select a training course.")
        sc_val = int(score_pct) if str(score_pct or "").strip() != "" else None
        with _db.conn() as c:
            res = record_training_completion(
                c,
                org_id,
                course_id=int(course_id),
                learner_name=learner_name,
                learner_email=learner_email,
                department=department,
                role_category=role_category,
                completed_at=completed_at,
                expires_at=expires_at,
                score_pct=sc_val,
                certificate_ref=certificate_ref,
                source="manual",
                actor=actor,
            )
        comp = res["completion"]
        audit(u, "compliance.security_training.completion_create", target=f"completion={comp['id']} org={org_id}")
        return RedirectResponse(
            f"/compliance/security-training?msg={quote('Training completion recorded for ' + str(comp['learner_name']))}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/security-training?err={quote(str(exc))}",
            status_code=303,
        )


@router.post("/compliance/security-training/import-csv")
async def ui_import_training_csv(
    file: UploadFile = File(...),
    u=Depends(user),
):
    _require_manage(u)
    org_id = _active_org_id(u)
    actor = str(u.get("username") or "user")
    raw = await sec.read_upload_limited(file, max_bytes=MAX_TRAINING_CSV_BYTES, allow_ext={".csv", ".txt"})
    with _db.conn() as c:
        res = import_training_csv_bytes(
            c,
            org_id,
            raw,
            filename=getattr(file, "filename", None) or "roster.csv",
            actor=actor,
        )
    audit(u, "compliance.security_training.import_csv", target=f"run={res['import_run_id']} rows={res['rows_imported']} org={org_id}")
    msg = (
        f"Imported {res['rows_imported']} training record(s) "
        f"(skipped {res['rows_skipped']}, SHA-256 {res['sha256'][:16]}...)."
    )
    return RedirectResponse(
        f"/compliance/security-training?msg={quote(msg)}",
        status_code=303,
    )


@router.post("/compliance/security-training/promote")
def ui_promote_training_poam(
    completion_id: str = Form(""),
    u=Depends(user),
):
    _require_manage(u)
    org_id = _active_org_id(u)
    actor = str(u.get("username") or "user")
    cid: Optional[int] = int(completion_id) if str(completion_id or "").strip().isdigit() else None
    try:
        with _db.conn() as c:
            res = promote_training_to_poam(c, org_id, actor=actor, completion_id=cid)
        audit(u, "compliance.security_training.promote_poam", target=f"promoted={res['promoted_count']} org={org_id}")
        msg = f"Promoted {res['promoted_count']} record(s) to POA&M ({res['skipped_existing']} already linked)."
        return RedirectResponse(
            f"/compliance/security-training?msg={quote(msg)}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/security-training?err={quote(str(exc))}",
            status_code=303,
        )


@router.post("/compliance/security-training/evidence")
def ui_emit_training_evidence(u=Depends(user)):
    _require_manage(u)
    org_id = _active_org_id(u)
    actor = str(u.get("username") or "user")
    ev = emit_training_evidence(org_id, actor=actor)
    audit(
        u,
        "compliance.security_training.emit_evidence",
        target=f"artifact={ev.get('evidence_artifact_id')} sha256={str(ev.get('sha256', ''))[:16]} org={org_id}",
    )
    msg = (
        f"Sealed AT-2/AT-3 training evidence artifact #{ev.get('evidence_artifact_id')} "
        f"(SHA-256 {str(ev.get('sha256', ''))[:16]}...)."
    )
    return RedirectResponse(
        f"/compliance/security-training?msg={quote(msg)}",
        status_code=303,
    )


@router.get("/compliance/security-training/export.csv")
def ui_export_training_csv(
    bucket: str = "",
    control_id: str = "",
    role_category: str = "",
    course_id: str = "",
    q: str = "",
    u=Depends(user),
):
    _require_read(u)
    org_id = _active_org_id(u)
    cid = int(course_id) if str(course_id or "").strip().isdigit() else None
    with _db.conn() as c:
        data = build_training_register(
            c,
            org_id,
            bucket=bucket,
            control_id=control_id,
            role_category=role_category,
            course_id=cid,
            q=q,
        )
    csv_text = export_training_csv(data)
    audit(u, "compliance.security_training.export", target=f"format=csv org={org_id}")
    return Response(
        csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="security-training.csv"'},
    )


@router.get("/compliance/security-training/export.json")
def ui_export_training_json(
    bucket: str = "",
    control_id: str = "",
    role_category: str = "",
    course_id: str = "",
    q: str = "",
    u=Depends(user),
):
    _require_read(u)
    org_id = _active_org_id(u)
    cid = int(course_id) if str(course_id or "").strip().isdigit() else None
    with _db.conn() as c:
        data = build_training_register(
            c,
            org_id,
            bucket=bucket,
            control_id=control_id,
            role_category=role_category,
            course_id=cid,
            q=q,
        )
    payload = export_training_json(data)
    audit(u, "compliance.security_training.export", target=f"format=json org={org_id}")
    return Response(
        json.dumps(payload, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="security-training.json"'},
    )


@router.get("/compliance/security-training/export.pdf")
def ui_export_training_pdf(
    bucket: str = "",
    control_id: str = "",
    role_category: str = "",
    course_id: str = "",
    q: str = "",
    u=Depends(user),
):
    _require_read(u)
    org_id = _active_org_id(u)
    cid = int(course_id) if str(course_id or "").strip().isdigit() else None
    with _db.conn() as c:
        data = build_training_register(
            c,
            org_id,
            bucket=bucket,
            control_id=control_id,
            role_category=role_category,
            course_id=cid,
            q=q,
        )
    pdf_bytes = build_training_pdf(data, actor=str(u.get("username") or "user"))
    audit(u, "compliance.security_training.export", target=f"format=pdf org={org_id}")
    return Response(
        pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="security-training-at2-at3-report.pdf"'},
    )


# ------------------------------------------------------------------ Integrator API v1

@router.get("/api/v1/compliance/security-training")
def api_list_security_training(
    request: Request,
    bucket: str = "",
    control_id: str = "",
    role_category: str = "",
    course_id: Optional[int] = None,
    org_id: Optional[int] = None,
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        org_ids = [int(org_id)]
    else:
        org_ids = sorted(allowed)

    rows: list[dict[str, Any]] = []
    agg = {
        "active_courses": 0,
        "total_courses": 0,
        "completions_tracked": 0,
        "overdue_count": 0,
        "due_30d_count": 0,
        "due_90d_count": 0,
        "current_count": 0,
        "at_risk_count": 0,
        "at2_count": 0,
        "at3_count": 0,
        "at3_overdue_count": 0,
        "promoted_poam_count": 0,
        "import_runs_count": 0,
    }
    with _db.conn() as c:
        for oid in org_ids:
            data = build_training_register(
                c,
                oid,
                bucket=bucket,
                control_id=control_id,
                role_category=role_category,
                course_id=course_id,
                q=q,
            )
            s = data["summary"]
            for k in agg:
                agg[k] += int(s.get(k, 0))
            for item in data["completions"]:
                rows.append({k: item.get(k) for k in KEEP_SECURITY_TRAINING})

    agg["current_pct"] = (
        round((100.0 * agg["current_count"] / agg["completions_tracked"]), 1)
        if agg["completions_tracked"]
        else 0.0
    )

    resp = apiq.listing_py(
        request,
        tok,
        "security_training",
        rows,
        COLS_SECURITY_TRAINING,
        KEEP_SECURITY_TRAINING,
    )
    payload = json.loads(resp.body)
    payload["summary"] = agg
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)


@router.post("/api/v1/compliance/security-training")
def api_create_security_training(
    request: Request,
    body: TrainingCompletionCreateIn,
):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if body.org_id is not None:
        if int(body.org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(body.org_id)
    else:
        target_org = min(allowed)

    idem_key = (request.headers.get("Idempotency-Key") or "").strip()[:120]
    actor = str(tok.get("name") or tok.get("user") or f"token:{tok.get('id', 'api')}")

    try:
        with _db.conn() as c:
            res = record_training_completion(
                c,
                target_org,
                course_id=body.course_id,
                course_code=body.course_code,
                course_title=body.course_title,
                control_id=body.control_id,
                role_scope=body.role_scope,
                renewal_days=body.renewal_days,
                learner_name=body.learner_name,
                learner_email=body.learner_email,
                department=body.department,
                role_category=body.role_category,
                completed_at=body.completed_at,
                expires_at=body.expires_at,
                score_pct=body.score_pct,
                certificate_ref=body.certificate_ref,
                source="api",
                actor=actor,
                idem_key=idem_key,
            )
    except ValueError as exc:
        raise ApiError(422, "invalid_input", str(exc))

    replayed = bool(res.get("idempotent_replay"))
    apiq.log_read(tok, "compliance/security-training", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
    return JSONResponse(res, status_code=200 if replayed else 201, headers=hdrs)


migrate()


def audit_security_awareness_training() -> dict:
    """NIST SP 800-53 AT-2 / AT-3 & FedRAMP Annual Security Awareness & Role-Based Training Auditor."""
    from datetime import date, datetime, timezone
    from ..db import q as _q

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    today = now_dt.date()

    try:
        courses = _q("SELECT id, course_code, title, required, status FROM training_courses WHERE LOWER(COALESCE(status,'active'))='active'")
    except Exception:
        courses = []
    try:
        comps = _q("SELECT id, course_id, learner_name, expires_at FROM training_completions")
    except Exception:
        comps = []

    comp_courses = {c.get("course_id") for c in comps}
    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append({"severity": severity, "control": control, "code": code, "resource": resource, "detail": detail, "remediation": remediation})

    for co in courses:
        if int(co.get("required") or 0) and co.get("id") not in comp_courses:
            _add("medium", "NIST AT-2 / AT-3", "TRAINING_COURSE_NO_COMPLETIONS", f"training_course:{co.get('id')}:{co.get('course_code')}",
                 f"Required security training course '{co.get('title')}' has zero recorded completions.",
                 "Assign required personnel to complete the course and upload completion certificates.")

    for cp in comps:
        exp = str(cp.get("expires_at") or "").strip()[:10]
        if exp:
            try:
                if today > date.fromisoformat(exp):
                    _add("high", "NIST AT-2 / FedRAMP Annual Training", "TRAINING_COMPLETION_EXPIRED", f"training_completion:{cp.get('id')}:{cp.get('learner_name')}",
                         f"Security training completion for '{cp.get('learner_name')}' (course #{cp.get('course_id')}) expired on {exp}.",
                         "Complete annual refresher training and suspend privileged access if overdue past grace period.")
            except Exception:
                pass

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    return {
        "audited_at": now_iso,
        "frameworks": ["NIST SP 800-53 AT-2 / AT-3", "FedRAMP Annual Role-Based Security Training", "HIPAA 164.308(a)(5) / PCI-DSS 12.6"],
        "summary": {"score": score, "grade": grade, "active_courses": len(courses), "completions_audited": len(comps), "findings_total": len(findings), "severity_counts": sev_counts},
        "findings": findings,
    }


def _security_training_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Security Awareness & Role-Based Training Compliance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** active_courses={s['active_courses']}, completions={s['completions_audited']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "", "| Severity | Control | Code | Resource | Detail |", "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | NIST AT-2 / AT-3 | CLEAN | security_training | Zero expired completions or uncovered required courses |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/security-training-audit")
def api_security_training_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require, user
    from . import apiq
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        require(user(request), "Admin", "ISSO", "Auditor", "Server", "Network")
    report = audit_security_awareness_training()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_security_training_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
