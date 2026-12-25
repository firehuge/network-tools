"""Configuration Baseline Drift & Golden-Image Attestation (NIST SP 800-53 CM-2 / CM-6).

Org-scoped Golden Baseline & Drift Register providing:
- Approved SHA-256 baseline pinning for servers, containers, network devices,
  and golden images (linking assets and cfg_versions snapshots).
- Deterministic automatic drift evaluation against both recorded host/FIM/manual
  checks and latest org-scoped cfg_versions snapshots, plus review cadence
  staleness detection (drifted / acknowledged / stale_attestation / aligned / unchecked).
- CSRF-protected drift acknowledgement with mandatory justification and audit trail.
- Idempotent 1-click ConMon SLA POA&M promotion via conmon_poam_links.
- Canonical SHA-256 NIST CM-2 / CM-6 evidence emission into evidence_vault_artifacts,
  evidence_vault_links, and auto_evidence_events (refreshing last_attested_at on
  aligned active baselines).
- Strict-CSP WCAG UI (/compliance/config-baselines), formula-safe CSV, SHA-256 JSON,
  offline ReportLab PDF report, and GET/POST /api/v1/compliance/config-baselines.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db as _db
from ..main import render, user
from . import apiq, auto_evidence, conmon, tenancy
from .apiq import ApiError

router = APIRouter()

READ_ROLES = frozenset({"ISSO", "Auditor", "Server", "Network", "PM", "Contracts", "Finance"})
MANAGE_ROLES = frozenset({"ISSO", "Server", "Network", "PM"})

VALID_TARGET_TYPES = ("server", "container", "network_device", "golden_image")
TARGET_TYPE_LABELS = {
    "server": "Server",
    "container": "Container",
    "network_device": "Network Device",
    "golden_image": "Golden Image",
}

VALID_BASELINE_STATUSES = ("active", "retired")
VALID_CHECK_SOURCES = ("cfg_versions", "host_fim", "manual", "api")
CHECK_SOURCE_LABELS = {
    "cfg_versions": "Network Config (cfg_versions)",
    "host_fim": "Host Telemetry / FIM",
    "manual": "Manual Attestation",
    "api": "Integrator API",
}

VALID_DRIFT_STATUSES = ("drifted", "acknowledged", "stale_attestation", "aligned", "unchecked")
DRIFT_STATUS_LABELS = {
    "drifted": "Drifted",
    "acknowledged": "Acknowledged",
    "stale_attestation": "Stale Attestation",
    "aligned": "Aligned",
    "unchecked": "Unchecked",
}

_DRIFT_ORDER = {
    "drifted": 0,
    "stale_attestation": 1,
    "unchecked": 2,
    "acknowledged": 3,
    "aligned": 4,
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_ORG_TABLES = ("config_baselines", "config_baseline_checks")

SCHEMA = """
CREATE TABLE IF NOT EXISTS config_baselines(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT 'server',
    asset_id INTEGER,
    cfg_source_id INTEGER,
    image_ref TEXT NOT NULL DEFAULT '',
    pinned_sha256 TEXT NOT NULL,
    baseline_version TEXT NOT NULL DEFAULT '1.0',
    owner_name TEXT NOT NULL DEFAULT '',
    review_cadence_days INTEGER NOT NULL DEFAULT 90,
    last_attested_at TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT 'system',
    idem_key TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_config_baselines_org ON config_baselines(org_id, status, id DESC);
CREATE INDEX IF NOT EXISTS ix_config_baselines_idem ON config_baselines(org_id, idem_key);
CREATE INDEX IF NOT EXISTS ix_config_baselines_asset ON config_baselines(org_id, asset_id);

CREATE TABLE IF NOT EXISTS config_baseline_checks(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    baseline_id INTEGER NOT NULL,
    observed_sha256 TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual',
    source_ref TEXT NOT NULL DEFAULT '',
    drift_status TEXT NOT NULL DEFAULT 'aligned',
    diff_summary TEXT NOT NULL DEFAULT '',
    ack_reason TEXT NOT NULL DEFAULT '',
    ack_by TEXT NOT NULL DEFAULT '',
    ack_at TEXT NOT NULL DEFAULT '',
    checked_by TEXT NOT NULL DEFAULT 'system',
    checked_at TEXT NOT NULL,
    FOREIGN KEY(baseline_id) REFERENCES config_baselines(id)
);
CREATE INDEX IF NOT EXISTS ix_config_baseline_checks_org ON config_baseline_checks(org_id, baseline_id, id DESC);
"""

COLS_CONFIG_BASELINES = [
    ("id", "Golden baseline ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("name", "Baseline name", "text"),
    ("target_type", "Target type (server|container|network_device|golden_image)", "text"),
    ("asset_id", "Optional linked assets.id", "int"),
    ("asset_name", "Optional linked asset display name", "text"),
    ("cfg_source_id", "Optional linked cfg_versions asset/version ID", "int"),
    ("image_ref", "Optional golden image, AMI, or OCI reference", "text"),
    ("pinned_sha256", "Approved 64-hex SHA-256 baseline digest", "text"),
    ("observed_sha256", "Latest observed 64-hex SHA-256 digest", "text"),
    ("observed_source", "Source of latest observed digest (cfg_versions|host_fim|manual|api)", "text"),
    ("observed_source_ref", "Reference for latest observed digest", "text"),
    ("baseline_version", "Baseline version label", "text"),
    ("owner_name", "Responsible system or baseline owner", "text"),
    ("review_cadence_days", "Attestation review cadence in days", "int"),
    ("last_attested_at", "Last attestation date or UTC timestamp", "text"),
    ("days_since_attested", "Days elapsed since last attestation", "int"),
    ("status", "Baseline lifecycle status (active|retired)", "text"),
    ("drift_status", "Evaluated drift state (drifted|acknowledged|stale_attestation|aligned|unchecked)", "text"),
    ("severity", "Risk severity (critical|high|medium|low|info)", "text"),
    ("priority", "Remediation priority (P0-Drifted|P1-Stale|P2-Acknowledged|P2-Unchecked|P3-Aligned)", "text"),
    ("latest_check_id", "Latest config_baseline_checks.id if recorded", "int"),
    ("latest_checked_at", "Timestamp of latest drift check or cfg_versions pull", "text"),
    ("ack_reason", "Drift acknowledgement justification if acknowledged", "text"),
    ("ack_by", "Actor who acknowledged drift", "text"),
    ("source_key", "Stable ConMon POA&M deduplication key", "text"),
    ("poam_id", "Linked POA&M item ID if promoted", "int"),
    ("approved_by", "Actor who pinned the golden baseline", "text"),
    ("created_at", "UTC timestamp when baseline was pinned", "text"),
    ("updated_at", "UTC timestamp when baseline was last updated", "text"),
]

KEEP_CONFIG_BASELINES = tuple(c[0] for c in COLS_CONFIG_BASELINES)


class ConfigBaselineCreateIn(BaseModel):
    """Input payload for POST /api/v1/compliance/config-baselines."""

    name: str = Field(..., min_length=1, max_length=160, description="Golden baseline name")
    target_type: str = Field("server", max_length=32, description="server|container|network_device|golden_image")
    asset_id: Optional[int] = Field(None, ge=1, description="Optional org-scoped assets.id")
    cfg_source_id: Optional[int] = Field(None, ge=1, description="Optional org-scoped cfg_versions asset_id or version id")
    image_ref: str = Field("", max_length=240, description="Optional golden image, AMI, or OCI reference")
    pinned_sha256: str = Field(..., min_length=64, max_length=64, description="Strict 64-hex SHA-256 baseline digest")
    baseline_version: str = Field("1.0", max_length=40, description="Baseline version label")
    owner_name: str = Field("", max_length=120, description="Baseline owner name")
    review_cadence_days: int = Field(90, ge=1, le=3650, description="Attestation review cadence in days")
    last_attested_at: str = Field("", max_length=40, description="Optional ISO date/timestamp (defaults to today UTC)")
    status: str = Field("active", max_length=20, description="active|retired")
    notes: str = Field("", max_length=1000, description="Optional factual baseline notes")
    observed_sha256: str = Field("", max_length=64, description="Optional initial observed 64-hex SHA-256 check")
    observed_source: str = Field("api", max_length=32, description="Source for optional initial check (cfg_versions|host_fim|manual|api)")
    observed_source_ref: str = Field("", max_length=240, description="Optional reference for initial check")
    diff_summary: str = Field("", max_length=500, description="Optional diff summary for initial check")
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
        raise HTTPException(status_code=403, detail="Insufficient role for Configuration Baseline Drift Register")


def _require_manage(u: dict[str, Any]) -> None:
    if not _can_manage(u):
        raise HTTPException(status_code=403, detail="ISSO, Server, Network, PM, or admin role required")


def _active_org_id(u: dict[str, Any], requested_org_id: Optional[int] = None) -> int:
    if u.get("is_platform_admin") or u.get("platform_admin"):
        rows = tenancy.q_raw("SELECT id FROM orgs ORDER BY id")
        allowed = sorted({int(r["id"]) for r in rows} or {1})
    else:
        allowed = sorted(
            {int(o) for o in (tenancy.admin_orgs(u) or ())}
            | {int(o) for o in (tenancy.view_orgs(u) or ())}
        )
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


def _normalize_sha256(raw: str, field_name: str = "sha256") -> str:
    val = str(raw or "").strip().lower()
    if not _SHA256_RE.match(val):
        raise ValueError(f"Invalid {field_name}; expected a strict 64-character hexadecimal SHA-256 digest.")
    return val


def _normalize_target_type(raw: str) -> str:
    val = str(raw or "server").strip().lower()
    if val not in VALID_TARGET_TYPES:
        raise ValueError(f"Invalid target_type '{raw}'. Must be one of: {', '.join(VALID_TARGET_TYPES)}.")
    return val


def _normalize_status(raw: str) -> str:
    val = str(raw or "active").strip().lower()
    if val not in VALID_BASELINE_STATUSES:
        raise ValueError(f"Invalid status '{raw}'. Must be one of: {', '.join(VALID_BASELINE_STATUSES)}.")
    return val


def _normalize_source(raw: str) -> str:
    val = str(raw or "manual").strip().lower()
    if val not in VALID_CHECK_SOURCES:
        raise ValueError(f"Invalid source '{raw}'. Must be one of: {', '.join(VALID_CHECK_SOURCES)}.")
    return val


def _parse_iso_date(raw: str, fallback: date) -> date:
    s = str(raw or "").strip()
    if len(s) >= 10:
        try:
            return date.fromisoformat(s[:10])
        except ValueError:
            pass
    return fallback


def _record_audit(conn: sqlite3.Connection, org_id: int, actor: str, detail: str, ts: str) -> None:
    try:
        conn.execute(
            "INSERT INTO audit(ts, actor, action, target, detail, org_id) VALUES(?,?,?,?,?,?)",
            (ts, str(actor or "system"), "config_baselines", f"org:{int(org_id)}", str(detail)[:400], int(org_id)),
        )
    except sqlite3.OperationalError:
        pass


def _latest_cfg_version_for_baseline(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    asset_id: Optional[int],
    cfg_source_id: Optional[int],
) -> Optional[dict[str, Any]]:
    """Fetch latest org-scoped cfg_versions snapshot linked by cfg_source_id or asset_id."""
    oid = int(org_id)
    row = None
    if cfg_source_id is not None:
        rows = _safe_query(
            conn,
            "SELECT cv.id, cv.asset_id, cv.ts, cv.sha, cv.body, cv.source, cv.note "
            "FROM cfg_versions cv "
            "JOIN assets a ON a.id = cv.asset_id "
            "WHERE a.org_id=? AND (cv.asset_id=? OR cv.id=?) "
            "ORDER BY cv.id DESC LIMIT 1",
            (oid, int(cfg_source_id), int(cfg_source_id)),
        )
        if rows:
            row = rows[0]
    if row is None and asset_id is not None:
        rows = _safe_query(
            conn,
            "SELECT cv.id, cv.asset_id, cv.ts, cv.sha, cv.body, cv.source, cv.note "
            "FROM cfg_versions cv "
            "JOIN assets a ON a.id = cv.asset_id "
            "WHERE a.org_id=? AND cv.asset_id=? "
            "ORDER BY cv.id DESC LIMIT 1",
            (oid, int(asset_id)),
        )
        if rows:
            row = rows[0]
    if row is None:
        return None

    raw_sha = str(_row_get(row, "sha", 3, "") or "").strip().lower()
    if not _SHA256_RE.match(raw_sha):
        body = _row_get(row, "body", 4, "") or ""
        if body:
            raw_sha = hashlib.sha256(str(body).encode("utf-8")).hexdigest()
        else:
            return None

    vid = int(_row_get(row, "id", 0, 0))
    return {
        "version_id": vid,
        "asset_id": int(_row_get(row, "asset_id", 1, 0)),
        "ts": str(_row_get(row, "ts", 2, "") or ""),
        "sha256": raw_sha,
        "source": "cfg_versions",
        "source_ref": f"cfg_versions:{vid}",
        "note": str(_row_get(row, "note", 6, "") or ""),
    }


# ------------------------------------------------------------------ Deterministic Drift Evaluation

def evaluate_baseline_drift(
    baseline: dict[str, Any],
    latest_check: Optional[dict[str, Any]] = None,
    latest_cfg_hash: Optional[Any] = None,
    *,
    as_of: Optional[date] = None,
) -> dict[str, Any]:
    """Deterministically evaluate a golden baseline against latest check and cfg_versions hash.

    Returns drift_status, severity, priority, observed_sha256, observed_source,
    observed_source_ref, days_since_attested, latest_checked_at, ack_reason, ack_by,
    and stable ConMon POA&M source_key.
    """
    ref_date = as_of or datetime.now(timezone.utc).date()
    pinned = str(baseline.get("pinned_sha256") or "").strip().lower()
    target_type = str(baseline.get("target_type") or "server").strip().lower()
    cadence = max(1, int(baseline.get("review_cadence_days") or 90))
    attested_raw = str(baseline.get("last_attested_at") or baseline.get("created_at") or "")
    attested_date = _parse_iso_date(attested_raw, ref_date)
    days_since_attested = (ref_date - attested_date).days
    is_stale = days_since_attested > cadence

    cfg_sha = ""
    cfg_ts = ""
    cfg_ref = ""
    cfg_vid: Optional[int] = None
    if isinstance(latest_cfg_hash, dict):
        cand = str(latest_cfg_hash.get("sha256") or "").strip().lower()
        if _SHA256_RE.match(cand):
            cfg_sha = cand
            cfg_ts = str(latest_cfg_hash.get("ts") or "")
            cfg_vid = latest_cfg_hash.get("version_id")
            cfg_ref = str(latest_cfg_hash.get("source_ref") or (f"cfg_versions:{cfg_vid}" if cfg_vid else "cfg_versions"))
    elif isinstance(latest_cfg_hash, str):
        cand = latest_cfg_hash.strip().lower()
        if _SHA256_RE.match(cand):
            cfg_sha = cand
            cfg_ref = "cfg_versions"

    chk_sha = ""
    chk_ts = ""
    chk_source = ""
    chk_ref = ""
    chk_id: Optional[int] = None
    chk_ack_reason = ""
    chk_ack_by = ""
    chk_is_ack = False
    if isinstance(latest_check, dict):
        cand = str(latest_check.get("observed_sha256") or "").strip().lower()
        if _SHA256_RE.match(cand):
            chk_sha = cand
            chk_ts = str(latest_check.get("checked_at") or "")
            chk_source = str(latest_check.get("source") or "manual")
            chk_ref = str(latest_check.get("source_ref") or "")
            chk_id = int(latest_check["id"]) if latest_check.get("id") is not None else None
            chk_ack_reason = str(latest_check.get("ack_reason") or "").strip()
            chk_ack_by = str(latest_check.get("ack_by") or "").strip()
            chk_is_ack = bool(
                str(latest_check.get("drift_status") or "").strip().lower() == "acknowledged"
                and chk_ack_reason
                and chk_ack_by
            )

    observed_sha = ""
    observed_source = ""
    observed_source_ref = ""
    latest_checked_at = ""
    ack_reason = ""
    ack_by = ""
    effective_ack = False

    if cfg_sha and chk_sha:
        # Prefer live cfg_versions drift unless the exact same cfg_sha was already acknowledged
        # or a newer manual/FIM check supersedes it.
        if cfg_sha != pinned:
            if chk_is_ack and chk_sha == cfg_sha:
                observed_sha = chk_sha
                observed_source = chk_source
                observed_source_ref = chk_ref or cfg_ref
                latest_checked_at = chk_ts or cfg_ts
                ack_reason = chk_ack_reason
                ack_by = chk_ack_by
                effective_ack = True
            elif chk_ts and cfg_ts and chk_ts >= cfg_ts and chk_sha != pinned:
                observed_sha = chk_sha
                observed_source = chk_source
                observed_source_ref = chk_ref
                latest_checked_at = chk_ts
                effective_ack = chk_is_ack
                if effective_ack:
                    ack_reason = chk_ack_reason
                    ack_by = chk_ack_by
            else:
                observed_sha = cfg_sha
                observed_source = "cfg_versions"
                observed_source_ref = cfg_ref
                latest_checked_at = cfg_ts or chk_ts
                effective_ack = False
        else:
            # cfg_versions matches pinned; check if latest recorded check shows drift
            if chk_sha != pinned:
                observed_sha = chk_sha
                observed_source = chk_source
                observed_source_ref = chk_ref
                latest_checked_at = chk_ts
                effective_ack = chk_is_ack
                if effective_ack:
                    ack_reason = chk_ack_reason
                    ack_by = chk_ack_by
            else:
                observed_sha = chk_sha
                observed_source = chk_source
                observed_source_ref = chk_ref or cfg_ref
                latest_checked_at = max(chk_ts, cfg_ts) if (chk_ts and cfg_ts) else (chk_ts or cfg_ts)
    elif chk_sha:
        observed_sha = chk_sha
        observed_source = chk_source
        observed_source_ref = chk_ref
        latest_checked_at = chk_ts
        effective_ack = chk_is_ack
        if effective_ack:
            ack_reason = chk_ack_reason
            ack_by = chk_ack_by
    elif cfg_sha:
        observed_sha = cfg_sha
        observed_source = "cfg_versions"
        observed_source_ref = cfg_ref
        latest_checked_at = cfg_ts

    if observed_sha and observed_sha != pinned:
        if effective_ack:
            drift_status = "acknowledged"
            severity = "low"
            priority = "P2-Acknowledged"
        else:
            drift_status = "drifted"
            severity = "critical" if target_type in ("network_device", "golden_image") else "high"
            priority = "P0-Drifted"
    elif is_stale:
        drift_status = "stale_attestation"
        severity = "medium"
        priority = "P1-Stale"
    elif observed_sha and observed_sha == pinned:
        drift_status = "aligned"
        severity = "info"
        priority = "P3-Aligned"
    else:
        drift_status = "unchecked"
        severity = "low"
        priority = "P2-Unchecked"

    bid = int(baseline.get("id") or 0)
    if drift_status == "drifted":
        if chk_id is not None and observed_sha == chk_sha:
            source_key = f"baseline:{bid}:{chk_id}"
        elif cfg_vid is not None:
            source_key = f"baseline:{bid}:cfg_{cfg_vid}"
        else:
            source_key = f"baseline:{bid}:drifted"
    elif drift_status == "stale_attestation":
        source_key = f"baseline:{bid}:stale"
    else:
        source_key = f"baseline:{bid}:{chk_id if chk_id is not None else 'stale'}"

    return {
        "drift_status": drift_status,
        "drift_status_label": DRIFT_STATUS_LABELS[drift_status],
        "severity": severity,
        "priority": priority,
        "observed_sha256": observed_sha,
        "observed_source": observed_source,
        "observed_source_ref": observed_source_ref,
        "days_since_attested": days_since_attested,
        "is_stale": is_stale,
        "latest_check_id": chk_id,
        "latest_checked_at": latest_checked_at,
        "ack_reason": ack_reason,
        "ack_by": ack_by,
        "source_key": source_key,
    }


# ------------------------------------------------------------------ CRUD & Drift Checks

def create_config_baseline(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    name: str,
    target_type: str = "server",
    asset_id: Optional[int] = None,
    cfg_source_id: Optional[int] = None,
    image_ref: str = "",
    pinned_sha256: str,
    baseline_version: str = "1.0",
    owner_name: str = "",
    review_cadence_days: int = 90,
    last_attested_at: str = "",
    status: str = "active",
    notes: str = "",
    observed_sha256: str = "",
    observed_source: str = "manual",
    observed_source_ref: str = "",
    diff_summary: str = "",
    actor: str = "system",
    idem_key: str = "",
) -> dict[str, Any]:
    """Pin an org-scoped golden configuration baseline with optional initial drift check."""
    _ensure_schema(conn)
    oid = int(org_id)
    ikey = str(idem_key or "").strip()[:120]

    if ikey:
        prev = _safe_query(
            conn,
            "SELECT id FROM config_baselines WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
            (oid, ikey),
        )
        if prev:
            prev_id = int(_row_get(prev[0], "id", 0, 0))
            reg = build_baseline_register(conn, oid)
            existing = next((b for b in reg["all_baselines"] if b["id"] == prev_id), None)
            if existing:
                return {
                    "baseline": existing,
                    "initial_check": None,
                    "idempotent_replay": True,
                }

    nm = str(name or "").strip()[:160]
    if not nm:
        raise ValueError("Baseline name is required.")
    ttype = _normalize_target_type(target_type)
    sha = _normalize_sha256(pinned_sha256, "pinned_sha256")
    st = _normalize_status(status)
    cadence = int(review_cadence_days or 90)
    if cadence < 1 or cadence > 3650:
        raise ValueError("review_cadence_days must be between 1 and 3650.")

    aid: Optional[int] = int(asset_id) if asset_id not in (None, "") else None
    if aid is not None:
        arows = _safe_query(conn, "SELECT id FROM assets WHERE id=? AND org_id=?", (aid, oid))
        if not arows:
            raise ValueError(f"Asset #{aid} not found in organization #{oid}.")

    csid: Optional[int] = int(cfg_source_id) if cfg_source_id not in (None, "") else None
    ts = _db.now()
    att = str(last_attested_at or "").strip()[:40] or ts[:10]
    if len(att) >= 10:
        try:
            date.fromisoformat(att[:10])
        except ValueError:
            raise ValueError("Invalid last_attested_at; expected YYYY-MM-DD.")
    else:
        raise ValueError("Invalid last_attested_at; expected YYYY-MM-DD.")

    cur = conn.execute(
        "INSERT INTO config_baselines("
        "org_id, name, target_type, asset_id, cfg_source_id, image_ref, pinned_sha256, "
        "baseline_version, owner_name, review_cadence_days, last_attested_at, status, "
        "notes, approved_by, idem_key, created_at, updated_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            oid,
            nm,
            ttype,
            aid,
            csid,
            str(image_ref or "").strip()[:240],
            sha,
            str(baseline_version or "1.0").strip()[:40] or "1.0",
            str(owner_name or "").strip()[:120],
            cadence,
            att,
            st,
            str(notes or "").strip()[:1000],
            str(actor or "system")[:120],
            ikey,
            ts,
            ts,
        ),
    )
    bid = int(cur.lastrowid)
    _record_audit(
        conn,
        oid,
        actor,
        f"Pinned golden baseline #{bid} '{nm}' ({ttype}) sha256={sha[:12]}...",
        ts,
    )

    initial_check = None
    obs_raw = str(observed_sha256 or "").strip()
    if obs_raw:
        initial_check = record_baseline_check(
            conn,
            oid,
            baseline_id=bid,
            observed_sha256=obs_raw,
            source=observed_source or "manual",
            source_ref=observed_source_ref,
            diff_summary=diff_summary,
            actor=actor,
        )

    reg = build_baseline_register(conn, oid)
    created = next((b for b in reg["all_baselines"] if b["id"] == bid), None)
    return {
        "baseline": created,
        "initial_check": initial_check,
        "idempotent_replay": False,
    }


def record_baseline_check(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    baseline_id: int,
    observed_sha256: str = "",
    source: str = "manual",
    source_ref: str = "",
    diff_summary: str = "",
    sync_cfg_versions: bool = False,
    actor: str = "system",
) -> dict[str, Any]:
    """Record a drift check against a golden baseline (explicit SHA-256 or live cfg_versions sync)."""
    _ensure_schema(conn)
    oid = int(org_id)
    bid = int(baseline_id)
    brows = _safe_query(
        conn,
        "SELECT id, name, target_type, asset_id, cfg_source_id, pinned_sha256, status "
        "FROM config_baselines WHERE id=? AND org_id=?",
        (bid, oid),
    )
    if not brows:
        raise ValueError(f"Baseline #{bid} not found in organization #{oid}.")
    brow = brows[0]
    pinned = str(_row_get(brow, "pinned_sha256", 5, "")).strip().lower()
    aid = _row_get(brow, "asset_id", 3, None)
    csid = _row_get(brow, "cfg_source_id", 4, None)
    src = _normalize_source(source)
    sref = str(source_ref or "").strip()[:240]
    dsum = str(diff_summary or "").strip()[:500]

    obs_raw = str(observed_sha256 or "").strip()
    if sync_cfg_versions or (not obs_raw and src == "cfg_versions"):
        cfg_snap = _latest_cfg_version_for_baseline(conn, oid, asset_id=aid, cfg_source_id=csid)
        if not cfg_snap:
            raise ValueError(
                f"No org-scoped cfg_versions snapshot found for baseline #{bid} "
                "(link an asset_id or cfg_source_id with collected config versions)."
            )
        obs_sha = cfg_snap["sha256"]
        src = "cfg_versions"
        sref = sref or cfg_snap["source_ref"]
        if not dsum and cfg_snap.get("note"):
            dsum = f"Synced from {sref}: {cfg_snap['note']}"[:500]
    else:
        obs_sha = _normalize_sha256(obs_raw, "observed_sha256")

    drift_st = "aligned" if obs_sha == pinned else "drifted"
    if not dsum:
        dsum = "Observed digest matches pinned golden baseline." if drift_st == "aligned" else (
            f"SHA-256 mismatch: pinned {pinned[:12]}... vs observed {obs_sha[:12]}..."
        )

    ts = _db.now()
    cur = conn.execute(
        "INSERT INTO config_baseline_checks("
        "org_id, baseline_id, observed_sha256, source, source_ref, drift_status, "
        "diff_summary, ack_reason, ack_by, ack_at, checked_by, checked_at"
        ") VALUES(?,?,?,?,?,?,?,'','','',?,?)",
        (oid, bid, obs_sha, src, sref, drift_st, dsum, str(actor or "system")[:120], ts),
    )
    cid = int(cur.lastrowid)
    conn.execute("UPDATE config_baselines SET updated_at=? WHERE id=? AND org_id=?", (ts, bid, oid))
    _record_audit(
        conn,
        oid,
        actor,
        f"Recorded drift check #{cid} for baseline #{bid} ({src}): {drift_st} sha256={obs_sha[:12]}...",
        ts,
    )
    return {
        "id": cid,
        "org_id": oid,
        "baseline_id": bid,
        "observed_sha256": obs_sha,
        "source": src,
        "source_ref": sref,
        "drift_status": drift_st,
        "diff_summary": dsum,
        "checked_by": str(actor or "system"),
        "checked_at": ts,
    }


def acknowledge_baseline_drift(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    baseline_id: int,
    check_id: Optional[int] = None,
    ack_reason: str,
    actor: str = "system",
) -> dict[str, Any]:
    """Acknowledge a drifted baseline check with mandatory justification and audit log."""
    _ensure_schema(conn)
    oid = int(org_id)
    bid = int(baseline_id)
    reason = str(ack_reason or "").strip()[:500]
    if not reason:
        raise ValueError("A non-empty acknowledgement justification (ack_reason) is required.")

    brows = _safe_query(
        conn,
        "SELECT id, name, asset_id, cfg_source_id, pinned_sha256 FROM config_baselines WHERE id=? AND org_id=?",
        (bid, oid),
    )
    if not brows:
        raise ValueError(f"Baseline #{bid} not found in organization #{oid}.")
    brow = brows[0]

    target_cid: Optional[int] = None
    if check_id is not None:
        crows = _safe_query(
            conn,
            "SELECT id, drift_status, observed_sha256 FROM config_baseline_checks "
            "WHERE id=? AND baseline_id=? AND org_id=?",
            (int(check_id), bid, oid),
        )
        if not crows:
            raise ValueError(f"Drift check #{check_id} not found for baseline #{bid} in organization #{oid}.")
        target_cid = int(_row_get(crows[0], "id", 0, 0))
        if str(_row_get(crows[0], "drift_status", 1, "")) == "aligned":
            raise ValueError(f"Check #{target_cid} is already aligned and does not require acknowledgement.")
    else:
        crows = _safe_query(
            conn,
            "SELECT id, drift_status FROM config_baseline_checks "
            "WHERE baseline_id=? AND org_id=? ORDER BY id DESC LIMIT 1",
            (bid, oid),
        )
        if crows and str(_row_get(crows[0], "drift_status", 1, "")) in ("drifted", "acknowledged"):
            target_cid = int(_row_get(crows[0], "id", 0, 0))
        else:
            # Drift may have been detected live from cfg_versions without a persisted check row yet.
            cfg_snap = _latest_cfg_version_for_baseline(
                conn,
                oid,
                asset_id=_row_get(brow, "asset_id", 2, None),
                cfg_source_id=_row_get(brow, "cfg_source_id", 3, None),
            )
            pinned = str(_row_get(brow, "pinned_sha256", 4, "")).strip().lower()
            if cfg_snap and cfg_snap["sha256"] != pinned:
                rec = record_baseline_check(
                    conn,
                    oid,
                    baseline_id=bid,
                    observed_sha256=cfg_snap["sha256"],
                    source="cfg_versions",
                    source_ref=cfg_snap["source_ref"],
                    actor=actor,
                )
                target_cid = int(rec["id"])
            else:
                raise ValueError(f"Baseline #{bid} has no active drifted check to acknowledge.")

    ts = _db.now()
    who = str(actor or "system")[:120]
    conn.execute(
        "UPDATE config_baseline_checks "
        "SET drift_status='acknowledged', ack_reason=?, ack_by=?, ack_at=? "
        "WHERE id=? AND org_id=?",
        (reason, who, ts, target_cid, oid),
    )
    conn.execute("UPDATE config_baselines SET updated_at=? WHERE id=? AND org_id=?", (ts, bid, oid))
    _record_audit(
        conn,
        oid,
        who,
        f"Acknowledged drift on baseline #{bid} (check #{target_cid}): {reason[:160]}",
        ts,
    )
    return {
        "baseline_id": bid,
        "check_id": target_cid,
        "drift_status": "acknowledged",
        "ack_reason": reason,
        "ack_by": who,
        "ack_at": ts,
    }


# ------------------------------------------------------------------ Register Builder

def build_baseline_register(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    drift_status: str = "",
    target_type: str = "",
    q: str = "",
    as_of: Optional[date] = None,
) -> dict[str, Any]:
    """Build the org-scoped Golden Baseline & Drift Register with live cfg_versions correlation."""
    _ensure_schema(conn)
    oid = int(org_id)
    ref_date = as_of or datetime.now(timezone.utc).date()

    # Load org-scoped asset names
    asset_map: dict[int, str] = {}
    for arow in _safe_query(conn, "SELECT id, name FROM assets WHERE org_id=?", (oid,)):
        asset_map[int(_row_get(arow, "id", 0, 0))] = str(_row_get(arow, "name", 1, ""))

    # Load org-scoped ConMon POA&M links for baselines
    poam_map: dict[str, int] = {}
    for prow in _safe_query(
        conn,
        "SELECT source_key, poam_id FROM conmon_poam_links WHERE org_id=? AND source_key LIKE 'baseline:%'",
        (oid,),
    ):
        poam_map[str(_row_get(prow, "source_key", 0, ""))] = int(_row_get(prow, "poam_id", 1, 0))

    # Load latest check per baseline
    latest_checks: dict[int, dict[str, Any]] = {}
    recent_checks: list[dict[str, Any]] = []
    bname_map: dict[int, str] = {}

    brows = _safe_query(
        conn,
        "SELECT id, org_id, name, target_type, asset_id, cfg_source_id, image_ref, "
        "pinned_sha256, baseline_version, owner_name, review_cadence_days, last_attested_at, "
        "status, notes, approved_by, created_at, updated_at "
        "FROM config_baselines WHERE org_id=? ORDER BY id DESC",
        (oid,),
    )
    for r in brows:
        bname_map[int(_row_get(r, "id", 0, 0))] = str(_row_get(r, "name", 2, ""))

    crows = _safe_query(
        conn,
        "SELECT id, org_id, baseline_id, observed_sha256, source, source_ref, drift_status, "
        "diff_summary, ack_reason, ack_by, ack_at, checked_by, checked_at "
        "FROM config_baseline_checks WHERE org_id=? ORDER BY id DESC",
        (oid,),
    )
    for cr in crows:
        bid = int(_row_get(cr, "baseline_id", 2, 0))
        cdict = {
            "id": int(_row_get(cr, "id", 0, 0)),
            "org_id": int(_row_get(cr, "org_id", 1, oid)),
            "baseline_id": bid,
            "baseline_name": bname_map.get(bid, f"Baseline #{bid}"),
            "observed_sha256": str(_row_get(cr, "observed_sha256", 3, "")),
            "source": str(_row_get(cr, "source", 4, "manual")),
            "source_label": CHECK_SOURCE_LABELS.get(str(_row_get(cr, "source", 4, "manual")), "Manual"),
            "source_ref": str(_row_get(cr, "source_ref", 5, "")),
            "drift_status": str(_row_get(cr, "drift_status", 6, "aligned")),
            "diff_summary": str(_row_get(cr, "diff_summary", 7, "")),
            "ack_reason": str(_row_get(cr, "ack_reason", 8, "")),
            "ack_by": str(_row_get(cr, "ack_by", 9, "")),
            "ack_at": str(_row_get(cr, "ack_at", 10, "")),
            "checked_by": str(_row_get(cr, "checked_by", 11, "")),
            "checked_at": str(_row_get(cr, "checked_at", 12, "")),
        }
        if bid not in latest_checks:
            latest_checks[bid] = cdict
        if len(recent_checks) < 50:
            recent_checks.append(cdict)

    all_baselines: list[dict[str, Any]] = []
    for r in brows:
        bid = int(_row_get(r, "id", 0, 0))
        aid_raw = _row_get(r, "asset_id", 4, None)
        aid = int(aid_raw) if aid_raw is not None else None
        csid_raw = _row_get(r, "cfg_source_id", 5, None)
        csid = int(csid_raw) if csid_raw is not None else None
        ttype = str(_row_get(r, "target_type", 3, "server"))
        bdict: dict[str, Any] = {
            "id": bid,
            "org_id": int(_row_get(r, "org_id", 1, oid)),
            "name": str(_row_get(r, "name", 2, "")),
            "target_type": ttype,
            "target_type_label": TARGET_TYPE_LABELS.get(ttype, ttype),
            "asset_id": aid,
            "asset_name": asset_map.get(aid, "") if aid is not None else "",
            "cfg_source_id": csid,
            "image_ref": str(_row_get(r, "image_ref", 6, "")),
            "pinned_sha256": str(_row_get(r, "pinned_sha256", 7, "")),
            "baseline_version": str(_row_get(r, "baseline_version", 8, "1.0")),
            "owner_name": str(_row_get(r, "owner_name", 9, "")),
            "review_cadence_days": int(_row_get(r, "review_cadence_days", 10, 90)),
            "last_attested_at": str(_row_get(r, "last_attested_at", 11, "")),
            "status": str(_row_get(r, "status", 12, "active")),
            "notes": str(_row_get(r, "notes", 13, "")),
            "approved_by": str(_row_get(r, "approved_by", 14, "")),
            "created_at": str(_row_get(r, "created_at", 15, "")),
            "updated_at": str(_row_get(r, "updated_at", 16, "")),
        }

        cfg_snap = _latest_cfg_version_for_baseline(conn, oid, asset_id=aid, cfg_source_id=csid)
        ev = evaluate_baseline_drift(bdict, latest_checks.get(bid), cfg_snap, as_of=ref_date)
        bdict.update(ev)
        bdict["poam_id"] = poam_map.get(ev["source_key"])
        all_baselines.append(bdict)

    all_baselines.sort(key=lambda x: (_DRIFT_ORDER.get(x["drift_status"], 9), -int(x["id"])))

    # Summary KPIs across active baselines (and total count)
    active = [b for b in all_baselines if b["status"] == "active"]
    aligned_cnt = sum(1 for b in active if b["drift_status"] == "aligned")
    drifted_cnt = sum(1 for b in active if b["drift_status"] == "drifted")
    ack_cnt = sum(1 for b in active if b["drift_status"] == "acknowledged")
    stale_cnt = sum(1 for b in active if b["drift_status"] == "stale_attestation")
    unchecked_cnt = sum(1 for b in active if b["drift_status"] == "unchecked")
    promoted_cnt = sum(1 for b in active if b["poam_id"] is not None)
    aligned_pct = round((100.0 * aligned_cnt / len(active)), 1) if active else 0.0

    summary = {
        "active_baselines": len(active),
        "total_baselines": len(all_baselines),
        "aligned_count": aligned_cnt,
        "drifted_count": drifted_cnt,
        "acknowledged_count": ack_cnt,
        "stale_count": stale_cnt,
        "unchecked_count": unchecked_cnt,
        "at_risk_count": drifted_cnt + stale_cnt,
        "aligned_pct": aligned_pct,
        "promoted_poam_count": promoted_cnt,
        "checks_recorded": len(crows),
    }

    # Apply filters
    ds_filter = str(drift_status or "").strip().lower()
    tt_filter = str(target_type or "").strip().lower()
    q_filter = str(q or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for b in all_baselines:
        if ds_filter:
            if ds_filter == "at_risk":
                if b["drift_status"] not in ("drifted", "stale_attestation"):
                    continue
            elif b["drift_status"] != ds_filter:
                continue
        if tt_filter and b["target_type"] != tt_filter:
            continue
        if q_filter:
            hay = " ".join([
                str(b["name"]),
                str(b["target_type"]),
                str(b["asset_name"]),
                str(b["image_ref"]),
                str(b["pinned_sha256"]),
                str(b["observed_sha256"]),
                str(b["baseline_version"]),
                str(b["owner_name"]),
                str(b["notes"]),
            ]).lower()
            if q_filter not in hay:
                continue
        filtered.append(b)

    # Available org-scoped assets for UI dropdown
    org_assets = [
        {"id": int(_row_get(ar, "id", 0, 0)), "name": str(_row_get(ar, "name", 1, ""))}
        for ar in _safe_query(conn, "SELECT id, name FROM assets WHERE org_id=? ORDER BY name, id LIMIT 200", (oid,))
    ]

    return {
        "org_id": oid,
        "as_of": ref_date.isoformat(),
        "summary": summary,
        "baselines": filtered,
        "all_baselines": all_baselines,
        "recent_checks": recent_checks,
        "org_assets": org_assets,
    }


# ------------------------------------------------------------------ 1-Click ConMon POA&M Promotion

def promote_baseline_to_poam(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    baseline_id: Optional[int] = None,
    actor: str = "system",
    as_of: Optional[date] = None,
) -> dict[str, Any]:
    """Promote drifted or stale configuration baselines into POA&M via ConMon SLA policy."""
    _ensure_schema(conn)
    oid = int(org_id)
    now_dt = datetime.now(timezone.utc)
    ref_date = as_of or now_dt.date()
    as_of_date = ref_date.isoformat()
    as_of_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    data = build_baseline_register(conn, oid, as_of=ref_date)
    if baseline_id is not None:
        bid = int(baseline_id)
        candidates = [
            b for b in data["all_baselines"]
            if b["id"] == bid and b["drift_status"] in ("drifted", "stale_attestation")
        ]
    else:
        candidates = [
            b for b in data["all_baselines"]
            if b["status"] == "active" and b["drift_status"] == "drifted"
        ]

    policy = conmon.get_conmon_sla_policy(conn, oid)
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
        sla_sev = sev if sev in ("critical", "high", "medium") else "medium"
        sla_days = conmon._sla_days_for_severity(policy, sla_sev)
        due_date = (now_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")

        if plan_id is None:
            plan_id = conmon._ensure_org_poam_plan(conn, oid, actor, as_of_date, as_of_iso)
            cnt_rows = _safe_query(conn, "SELECT COUNT(*) AS c FROM poam_items WHERE plan_id=?", (plan_id,))
            next_seq = int(_row_get(cnt_rows[0], "c", 0, 0)) if cnt_rows else 0

        next_seq += 1
        item_key = f"POAM-{plan_id}-{next_seq:04d}"
        control_id = "CM-2" if item["drift_status"] == "drifted" else "CM-6"
        title = (
            f"Config Baseline {item['drift_status_label']} ({control_id}): "
            f"{item['name']} [{item['target_type']}] v{item['baseline_version']}"
        )[:240]
        detail = (
            f"Baseline #{item['id']} | Target: {item['target_type']} | "
            f"Pinned SHA-256: {item['pinned_sha256']} | "
            f"Observed SHA-256: {item['observed_sha256'] or 'none'} ({item['observed_source'] or 'n/a'}) | "
            f"Status: {item['drift_status']} | Last Attested: {item['last_attested_at']} "
            f"({item['days_since_attested']}d / cadence {item['review_cadence_days']}d)"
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
                control_id,
                str(item["owner_name"] or actor or "system"),
                "Configuration Baseline Drift & Golden-Image Attestation",
                due_date,
                f"Promoted from Config Baselines {skey} (ConMon SLA={sla_days}d)",
                "Config Baselines (CM-2/CM-6)",
                conmon._poam_risk_label(sla_sev),
                "Ongoing",
                detail,
                item["asset_id"],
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
                "config_baselines",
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
            "baseline_id": item["id"],
            "poam_id": poam_item_id,
            "item_key": item_key,
            "control_id": control_id,
            "severity": sev,
            "due_date": due_date,
        })

    if promoted_items:
        _record_audit(
            conn,
            oid,
            actor,
            f"Promoted {len(promoted_items)} config baseline drift item(s) to POA&M (skipped={skipped_existing})",
            as_of_iso,
        )

    return {
        "promoted_count": len(promoted_items),
        "skipped_existing": skipped_existing,
        "promoted": promoted_items,
    }


# ------------------------------------------------------------------ CM-2 / CM-6 Evidence Emission

def emit_baseline_evidence(
    org_id: int,
    *,
    actor: str = "system",
    as_of: Optional[date] = None,
) -> dict[str, Any]:
    """Emit canonical SHA-256 CM-2/CM-6 baseline attestation & drift evidence and refresh aligned attestations."""
    oid = int(org_id)
    ref_date = as_of or datetime.now(timezone.utc).date()
    ts = _db.now()

    with _db.conn() as c:
        data = build_baseline_register(c, oid, as_of=ref_date)
        aligned_ids = [
            int(b["id"])
            for b in data["all_baselines"]
            if b["status"] == "active" and b["drift_status"] == "aligned"
        ]
        for bid in aligned_ids:
            c.execute(
                "UPDATE config_baselines SET last_attested_at=?, updated_at=? WHERE id=? AND org_id=?",
                (ref_date.isoformat(), ts, bid, oid),
            )
        if aligned_ids:
            data = build_baseline_register(c, oid, as_of=ref_date)

    s = data["summary"]
    payload: dict[str, Any] = {
        "schema": "mmit.config_baselines.v1",
        "org_id": oid,
        "as_of": data["as_of"],
        "nist_controls": ["CM-2", "CM-6"],
        "summary": s,
        "re_attested_baseline_ids": aligned_ids,
        "baselines": [
            {
                "id": b["id"],
                "name": b["name"],
                "target_type": b["target_type"],
                "asset_id": b["asset_id"],
                "cfg_source_id": b["cfg_source_id"],
                "image_ref": b["image_ref"],
                "baseline_version": b["baseline_version"],
                "pinned_sha256": b["pinned_sha256"],
                "observed_sha256": b["observed_sha256"],
                "observed_source": b["observed_source"],
                "drift_status": b["drift_status"],
                "severity": b["severity"],
                "priority": b["priority"],
                "last_attested_at": b["last_attested_at"],
                "review_cadence_days": b["review_cadence_days"],
                "ack_reason": b["ack_reason"],
                "ack_by": b["ack_by"],
                "poam_id": b["poam_id"],
            }
            for b in data["all_baselines"]
        ],
    }

    state_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    source_id = f"config-baseline-snapshot-{oid}-{data['as_of']}-{state_hash[:12]}"

    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="config_baseline",
        source_id=source_id,
        title=f"Configuration Baseline Attestation & Drift Snapshot ({data['as_of']})"[:240],
        summary=(
            f"CM-2/CM-6 baseline attestation snapshot: {s['active_baselines']} active baselines — "
            f"{s['aligned_count']} aligned ({s['aligned_pct']}%), {s['drifted_count']} drifted, "
            f"{s['acknowledged_count']} acknowledged, {s['stale_count']} stale."
        ),
        actor=str(actor or "system"),
        controls=["CM-2", "CM-6"],
        payload=payload,
    )
    ev["re_attested_count"] = len(aligned_ids)
    return ev


# ------------------------------------------------------------------ Exports (CSV, JSON, ReportLab PDF)

def export_baselines_csv(data: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id",
        "name",
        "target_type",
        "asset_id",
        "asset_name",
        "cfg_source_id",
        "image_ref",
        "baseline_version",
        "pinned_sha256",
        "observed_sha256",
        "observed_source",
        "observed_source_ref",
        "drift_status",
        "severity",
        "priority",
        "owner_name",
        "review_cadence_days",
        "last_attested_at",
        "days_since_attested",
        "ack_reason",
        "ack_by",
        "poam_id",
        "status",
    ])
    for b in data["baselines"]:
        writer.writerow([
            b["id"],
            _csv_safe(b["name"]),
            _csv_safe(b["target_type"]),
            b["asset_id"] if b["asset_id"] is not None else "",
            _csv_safe(b["asset_name"]),
            b["cfg_source_id"] if b["cfg_source_id"] is not None else "",
            _csv_safe(b["image_ref"]),
            _csv_safe(b["baseline_version"]),
            _csv_safe(b["pinned_sha256"]),
            _csv_safe(b["observed_sha256"]),
            _csv_safe(b["observed_source"]),
            _csv_safe(b["observed_source_ref"]),
            _csv_safe(b["drift_status"]),
            _csv_safe(b["severity"]),
            _csv_safe(b["priority"]),
            _csv_safe(b["owner_name"]),
            b["review_cadence_days"],
            _csv_safe(b["last_attested_at"]),
            b["days_since_attested"],
            _csv_safe(b["ack_reason"]),
            _csv_safe(b["ack_by"]),
            b["poam_id"] if b["poam_id"] is not None else "",
            _csv_safe(b["status"]),
        ])
    return buf.getvalue()


def export_baselines_json(data: dict[str, Any]) -> dict[str, Any]:
    body = {
        "schema": "mmit.config_baselines.export.v1",
        "nist_controls": ["CM-2", "CM-6"],
        "org_id": data["org_id"],
        "as_of": data["as_of"],
        "summary": data["summary"],
        "baselines": [{k: b.get(k) for k in KEEP_CONFIG_BASELINES} for b in data["baselines"]],
        "recent_checks": data["recent_checks"],
    }
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    return {"sha256": digest, **body}


def export_baselines_pdf(data: dict[str, Any], *, actor: str = "system") -> bytes:
    """Build an offline ReportLab PDF CM-2/CM-6 Baseline Attestation & Drift Report."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    stamped = export_baselines_json(data)
    digest = stamped["sha256"]
    s = data["summary"]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title="Configuration Baseline Attestation & Drift Report (NIST CM-2 / CM-6)",
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=14, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=11, spaceBefore=10, spaceAfter=4)
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8, leading=10)

    story: list[Any] = [
        Paragraph("Configuration Baseline Attestation &amp; Drift Report", h1),
        Paragraph(
            f"NIST SP 800-53 CM-2 / CM-6 | Organization #{data['org_id']} | As of {data['as_of']} | "
            f"Generated by {actor}",
            small,
        ),
        Paragraph(f"Canonical SHA-256 Digest: {digest}", small),
        Spacer(1, 0.14 * inch),
        Paragraph("Executive Summary", h2),
    ]

    kpi_rows = [
        ["Metric", "Value", "Metric", "Value"],
        ["Active Baselines", str(s["active_baselines"]), "Aligned (%)", f"{s['aligned_count']} ({s['aligned_pct']}%)"],
        ["Drifted", str(s["drifted_count"]), "Acknowledged", str(s["acknowledged_count"])],
        ["Stale Attestation", str(s["stale_count"]), "Unchecked", str(s["unchecked_count"])],
        ["Promoted to POA&M", str(s["promoted_poam_count"]), "Checks Recorded", str(s["checks_recorded"])],
    ]
    kpi_tbl = Table(kpi_rows, colWidths=[1.85 * inch, 1.55 * inch, 1.95 * inch, 1.95 * inch])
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

    story.append(Paragraph("Golden Baseline &amp; Drift Register", h2))
    rows = [["Baseline", "Type", "Ver", "Pinned SHA", "Observed SHA", "Drift", "Priority", "Attested"]]
    for b in data["baselines"][:80]:
        rows.append([
            str(b["name"])[:24],
            str(b["target_type"])[:14],
            str(b["baseline_version"])[:8],
            str(b["pinned_sha256"])[:12],
            (str(b["observed_sha256"])[:12] if b["observed_sha256"] else "—"),
            str(b["drift_status_label"])[:16],
            str(b["priority"])[:15],
            str(b["last_attested_at"])[:10],
        ])
    if len(rows) == 1:
        rows.append(["No configuration baselines recorded.", "", "", "", "", "", "", ""])

    tbl = Table(
        rows,
        colWidths=[1.45 * inch, 0.85 * inch, 0.42 * inch, 0.92 * inch, 0.92 * inch, 1.0 * inch, 0.98 * inch, 0.76 * inch],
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

@router.get("/compliance/config-baselines", response_class=HTMLResponse)
def ui_config_baselines(
    request: Request,
    drift_status: str = "",
    target_type: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_read(u)
    oid = _active_org_id(u)

    with _db.conn() as c:
        data = build_baseline_register(
            c,
            oid,
            drift_status=drift_status,
            target_type=target_type,
            q=q,
        )

    return render(
        request,
        "config_baselines.html",
        u,
        title="Configuration Baselines & Drift (CM-2 / CM-6)",
        summary=data["summary"],
        baselines=data["baselines"],
        all_baselines=data["all_baselines"],
        recent_checks=data["recent_checks"],
        org_assets=data["org_assets"],
        as_of=data["as_of"],
        can_manage=_can_manage(u),
        valid_target_types=VALID_TARGET_TYPES,
        target_type_labels=TARGET_TYPE_LABELS,
        valid_drift_statuses=VALID_DRIFT_STATUSES,
        drift_status_labels=DRIFT_STATUS_LABELS,
        valid_check_sources=VALID_CHECK_SOURCES,
        check_source_labels=CHECK_SOURCE_LABELS,
        filter_drift_status=str(drift_status or "").strip().lower(),
        filter_target_type=str(target_type or "").strip().lower(),
        filter_q=str(q or "").strip(),
        msg=msg,
        err=err,
    )


@router.post("/compliance/config-baselines/create")
def ui_create_baseline(
    request: Request,
    name: str = Form(""),
    target_type: str = Form("server"),
    asset_id: str = Form(""),
    cfg_source_id: str = Form(""),
    image_ref: str = Form(""),
    pinned_sha256: str = Form(""),
    baseline_version: str = Form("1.0"),
    owner_name: str = Form(""),
    review_cadence_days: str = Form("90"),
    last_attested_at: str = Form(""),
    notes: str = Form(""),
    observed_sha256: str = Form(""),
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or u.get("name") or "operator")

    try:
        aid = int(asset_id) if str(asset_id).strip() else None
        csid = int(cfg_source_id) if str(cfg_source_id).strip() else None
        cad = int(review_cadence_days) if str(review_cadence_days).strip() else 90
        with _db.conn() as c:
            res = create_config_baseline(
                c,
                oid,
                name=name,
                target_type=target_type,
                asset_id=aid,
                cfg_source_id=csid,
                image_ref=image_ref,
                pinned_sha256=pinned_sha256,
                baseline_version=baseline_version,
                owner_name=owner_name,
                review_cadence_days=cad,
                last_attested_at=last_attested_at,
                notes=notes,
                observed_sha256=observed_sha256,
                observed_source="manual",
                actor=actor,
            )
        b = res["baseline"] or {}
        return RedirectResponse(
            f"/compliance/config-baselines?msg={quote('Pinned golden baseline: ' + str(b.get('name', name)))}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/config-baselines?err={quote(str(exc))}",
            status_code=303,
        )


@router.post("/compliance/config-baselines/check")
def ui_record_check(
    request: Request,
    baseline_id: str = Form(""),
    observed_sha256: str = Form(""),
    source: str = Form("manual"),
    source_ref: str = Form(""),
    diff_summary: str = Form(""),
    sync_cfg_versions: str = Form(""),
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or u.get("name") or "operator")

    try:
        bid = int(baseline_id)
        do_sync = str(sync_cfg_versions or "").strip().lower() in ("1", "true", "yes", "on")
        with _db.conn() as c:
            chk = record_baseline_check(
                c,
                oid,
                baseline_id=bid,
                observed_sha256=observed_sha256,
                source=source,
                source_ref=source_ref,
                diff_summary=diff_summary,
                sync_cfg_versions=do_sync,
                actor=actor,
            )
        return RedirectResponse(
            f"/compliance/config-baselines?msg={quote('Drift check recorded: ' + str(chk['drift_status']))}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/config-baselines?err={quote(str(exc))}",
            status_code=303,
        )


@router.post("/compliance/config-baselines/ack")
def ui_ack_drift(
    request: Request,
    baseline_id: str = Form(""),
    check_id: str = Form(""),
    ack_reason: str = Form(""),
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or u.get("name") or "operator")

    try:
        bid = int(baseline_id)
        cid = int(check_id) if str(check_id).strip() else None
        with _db.conn() as c:
            ack = acknowledge_baseline_drift(
                c,
                oid,
                baseline_id=bid,
                check_id=cid,
                ack_reason=ack_reason,
                actor=actor,
            )
        return RedirectResponse(
            f"/compliance/config-baselines?msg={quote('Acknowledged drift for baseline #' + str(ack['baseline_id']))}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/config-baselines?err={quote(str(exc))}",
            status_code=303,
        )


@router.post("/compliance/config-baselines/promote")
def ui_promote_baseline(
    request: Request,
    baseline_id: str = Form(""),
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or u.get("name") or "operator")

    bid = int(baseline_id) if str(baseline_id).strip() else None
    with _db.conn() as c:
        res = promote_baseline_to_poam(c, oid, baseline_id=bid, actor=actor)
    msg = f"Promoted {res['promoted_count']} baseline item(s) to POA&M (already linked: {res['skipped_existing']})."
    return RedirectResponse(f"/compliance/config-baselines?msg={quote(msg)}", status_code=303)


@router.post("/compliance/config-baselines/evidence")
def ui_emit_evidence(request: Request):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or u.get("name") or "operator")

    ev = emit_baseline_evidence(oid, actor=actor)
    msg = (
        f"Sealed CM-2/CM-6 Evidence Vault artifact #{ev.get('evidence_artifact_id')} "
        f"(SHA-256 {str(ev.get('sha256', ''))[:12]}..., re-attested {ev.get('re_attested_count', 0)} aligned)."
    )
    return RedirectResponse(f"/compliance/config-baselines?msg={quote(msg)}", status_code=303)


@router.get("/compliance/config-baselines/export.csv")
def ui_export_csv(
    request: Request,
    drift_status: str = "",
    target_type: str = "",
    q: str = "",
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_read(u)
    oid = _active_org_id(u)

    with _db.conn() as c:
        data = build_baseline_register(c, oid, drift_status=drift_status, target_type=target_type, q=q)
    csv_text = export_baselines_csv(data)
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="config-baselines-cm2-cm6.csv"'},
    )


@router.get("/compliance/config-baselines/export.json")
def ui_export_json(
    request: Request,
    drift_status: str = "",
    target_type: str = "",
    q: str = "",
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_read(u)
    oid = _active_org_id(u)

    with _db.conn() as c:
        data = build_baseline_register(c, oid, drift_status=drift_status, target_type=target_type, q=q)
    return JSONResponse(
        export_baselines_json(data),
        headers={"Content-Disposition": 'attachment; filename="config-baselines-cm2-cm6.json"'},
    )


@router.get("/compliance/config-baselines/export.pdf")
def ui_export_pdf(
    request: Request,
    drift_status: str = "",
    target_type: str = "",
    q: str = "",
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_read(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or u.get("name") or "operator")

    with _db.conn() as c:
        data = build_baseline_register(c, oid, drift_status=drift_status, target_type=target_type, q=q)
    pdf_bytes = export_baselines_pdf(data, actor=actor)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="config-baselines-cm2-cm6-report.pdf"'},
    )


# ------------------------------------------------------------------ Integrator API v1

@router.get("/api/v1/compliance/config-baselines")
def api_list_config_baselines(
    request: Request,
    drift_status: str = "",
    target_type: str = "",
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
        "active_baselines": 0,
        "total_baselines": 0,
        "aligned_count": 0,
        "drifted_count": 0,
        "acknowledged_count": 0,
        "stale_count": 0,
        "unchecked_count": 0,
        "at_risk_count": 0,
        "promoted_poam_count": 0,
        "checks_recorded": 0,
    }
    with _db.conn() as c:
        for oid in org_ids:
            data = build_baseline_register(
                c,
                oid,
                drift_status=drift_status,
                target_type=target_type,
                q=q,
            )
            s = data["summary"]
            for k in agg:
                agg[k] += int(s.get(k, 0))
            for item in data["baselines"]:
                rows.append({k: item.get(k) for k in KEEP_CONFIG_BASELINES})

    agg["aligned_pct"] = (
        round((100.0 * agg["aligned_count"] / agg["active_baselines"]), 1)
        if agg["active_baselines"]
        else 0.0
    )

    resp = apiq.listing_py(
        request,
        tok,
        "config_baselines",
        rows,
        COLS_CONFIG_BASELINES,
        KEEP_CONFIG_BASELINES,
    )
    payload = json.loads(resp.body)
    payload["summary"] = agg
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)


@router.post("/api/v1/compliance/config-baselines")
def api_create_config_baseline(
    request: Request,
    body: ConfigBaselineCreateIn,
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
            res = create_config_baseline(
                c,
                target_org,
                name=body.name,
                target_type=body.target_type,
                asset_id=body.asset_id,
                cfg_source_id=body.cfg_source_id,
                image_ref=body.image_ref,
                pinned_sha256=body.pinned_sha256,
                baseline_version=body.baseline_version,
                owner_name=body.owner_name,
                review_cadence_days=body.review_cadence_days,
                last_attested_at=body.last_attested_at,
                status=body.status,
                notes=body.notes,
                observed_sha256=body.observed_sha256,
                observed_source=body.observed_source,
                observed_source_ref=body.observed_source_ref,
                diff_summary=body.diff_summary,
                actor=actor,
                idem_key=idem_key,
            )
    except ValueError as exc:
        raise ApiError(422, "invalid_input", str(exc))

    replayed = bool(res.get("idempotent_replay"))
    apiq.log_read(tok, "compliance/config-baselines", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
    return JSONResponse(res, status_code=200 if replayed else 201, headers=hdrs)


migrate()


def audit_config_baseline_drift() -> dict:
    """NIST SP 800-53 CM-2 / CM-3 & CIS Controls v8 Golden Configuration Baseline & Drift Integrity Auditor."""
    from datetime import datetime, timezone
    from ..db import q as _q

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    try:
        baselines = _q("SELECT id, name, pinned_sha256 FROM config_baselines")
    except Exception:
        baselines = []
    try:
        checks = _q("SELECT id, baseline_id, observed_sha256, drift_status, ack_by FROM config_baseline_checks ORDER BY id DESC LIMIT 500")
    except Exception:
        checks = []

    pin_by_id = {b.get("id"): str(b.get("pinned_sha256") or "").strip().lower() for b in baselines}
    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append({"severity": severity, "control": control, "code": code, "resource": resource, "detail": detail, "remediation": remediation})

    for b in baselines:
        if not str(b.get("pinned_sha256") or "").strip():
            _add("medium", "NIST CM-2", "CONFIG_BASELINE_UNPINNED", f"config_baseline:{b.get('id')}:{b.get('name')}",
                 f"Configuration baseline '{b.get('name')}' has no pinned_sha256 digest.",
                 "Pin a verified SHA-256 golden configuration digest for automated drift detection.")

    for ck in checks:
        ds = str(ck.get("drift_status") or "aligned").strip().lower()
        ack = str(ck.get("ack_by") or "").strip()
        obs = str(ck.get("observed_sha256") or "").strip().lower()
        pin = pin_by_id.get(ck.get("baseline_id"), "")
        if ds not in ("aligned", "clean", "ok") and not ack:
            _add("high", "NIST CM-3 / CIS v8", "CONFIG_BASELINE_UNACKED_DRIFT", f"config_baseline_check:{ck.get('id')}",
                 f"Configuration drift check #{ck.get('id')} (baseline #{ck.get('baseline_id')}) is unacknowledged (status={ds}).",
                 "Investigate unauthorized configuration change, rollback or approve via change control, and acknowledge.")
        if ds == "aligned" and pin and obs and obs != pin:
            _add("critical", "NIST SI-7 / CM-2", "CONFIG_BASELINE_HASH_MISMATCH", f"config_baseline_check:{ck.get('id')}",
                 f"Check #{ck.get('id')} claims aligned but observed_sha256 disagrees with pinned_sha256.",
                 "Re-run baseline verification and investigate potential drift-check tampering.")

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    return {
        "audited_at": now_iso,
        "frameworks": ["NIST SP 800-53 CM-2 / CM-3 / SI-7", "CIS Controls v8 Secure Configuration", "SOC 2 CC8.1"],
        "summary": {"score": score, "grade": grade, "baselines_audited": len(baselines), "checks_audited": len(checks), "findings_total": len(findings), "severity_counts": sev_counts},
        "findings": findings,
    }


def _config_baseline_drift_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Golden Configuration Baseline & Drift Integrity Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** baselines={s['baselines_audited']}, checks={s['checks_audited']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "", "| Severity | Control | Code | Resource | Detail |", "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | NIST CM-2 / CM-3 | CLEAN | config_baselines | All golden configuration baselines are pinned and drift-free |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/config-baseline-drift-audit")
def api_config_baseline_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require, user
    from . import apiq
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        require(user(request), "Admin", "ISSO", "Auditor", "Server", "Network")
    report = audit_config_baseline_drift()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_config_baseline_drift_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
