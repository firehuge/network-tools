"""Business Continuity & DR Exercise / RTO-RPO Tracker (NIST SP 800-53 CP-4 / ISO 22301).

Org-scoped disaster recovery service target register and exercise tracker linking
critical services/assets to target RTO/RPO SLAs, logging failover/restore drills
with deterministic actual-vs-target SLA evaluation, linking CP-9 backup restore
verification tests, promoting breached exercises or overdue services into POA&M
via the ConMon SLA engine, and automatically emitting canonical SHA-256 CP-4
(and CP-9 when linked) evidence into Evidence Vault and Auto-Evidence.

Offline-first, strict CSP, WCAG 2.1 AA, strict org tenancy, formula-safe CSV,
canonical SHA-256 JSON, offline ReportLab PDF exports, and versioned REST API v1.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Optional, Sequence
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db as _db
from .. import exports_pdf
from .. import main as _main
from ..db import now
from ..main import audit, render, user
from . import apiq, auto_evidence, conmon, tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = frozenset({"ISSO", "Auditor", "Server", "Network", "PM", "Contracts", "Finance"})
MANAGE_ROLES = frozenset({"ISSO", "Server", "Network", "PM"})

VALID_TIERS = (
    "tier0_mission_critical",
    "tier1_high",
    "tier2_standard",
    "tier3_low",
)
TIER_LABELS = {
    "tier0_mission_critical": "Tier 0 — Mission Critical",
    "tier1_high": "Tier 1 — High",
    "tier2_standard": "Tier 2 — Standard",
    "tier3_low": "Tier 3 — Low",
}

VALID_TARGET_STATUSES = ("active", "retired")

VALID_EXERCISE_TYPES = (
    "tabletop",
    "walkthrough",
    "backup_restore",
    "failover_drill",
    "full_cutover",
)
EXERCISE_TYPE_LABELS = {
    "tabletop": "Tabletop",
    "walkthrough": "Walkthrough",
    "backup_restore": "Backup Restore",
    "failover_drill": "Failover Drill",
    "full_cutover": "Full Cutover",
}

VALID_OUTCOMES = ("passed", "passed_with_findings", "failed")
OUTCOME_LABELS = {
    "passed": "Passed",
    "passed_with_findings": "Passed with Findings",
    "failed": "Failed",
}

VALID_SLA_STATUSES = ("met", "rto_breach", "rpo_breach", "both_breach", "failed")
SLA_STATUS_LABELS = {
    "met": "SLA Met",
    "rto_breach": "RTO Breach",
    "rpo_breach": "RPO Breach",
    "both_breach": "RTO & RPO Breach",
    "failed": "Exercise Failed",
}

_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_ORG_TABLES = ("dr_service_targets", "dr_exercises")

SCHEMA = """
CREATE TABLE IF NOT EXISTS dr_service_targets(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    service_name TEXT NOT NULL,
    asset_id INTEGER,
    tier TEXT NOT NULL DEFAULT 'tier1_high',
    target_rto_minutes INTEGER NOT NULL DEFAULT 60,
    target_rpo_minutes INTEGER NOT NULL DEFAULT 15,
    test_cadence_days INTEGER NOT NULL DEFAULT 180,
    recovery_site TEXT NOT NULL DEFAULT '',
    owner_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dr_targets_org ON dr_service_targets(org_id, status, tier);

CREATE TABLE IF NOT EXISTS dr_exercises(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    exercise_type TEXT NOT NULL DEFAULT 'tabletop',
    executed_at TEXT NOT NULL,
    actual_rto_minutes INTEGER NOT NULL DEFAULT 0,
    actual_rpo_minutes INTEGER NOT NULL DEFAULT 0,
    sla_status TEXT NOT NULL DEFAULT 'met',
    outcome TEXT NOT NULL DEFAULT 'passed',
    backup_restore_test_id INTEGER,
    participants TEXT NOT NULL DEFAULT '',
    findings_summary TEXT NOT NULL DEFAULT '',
    remediation_notes TEXT NOT NULL DEFAULT '',
    evidence_artifact_id INTEGER,
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    idem_key TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dr_exercises_org ON dr_exercises(org_id, executed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_dr_exercises_target ON dr_exercises(org_id, target_id, executed_at DESC);
CREATE INDEX IF NOT EXISTS ix_dr_exercises_idem ON dr_exercises(org_id, idem_key);
"""

COLS_DR_EXERCISES = [
    ("id", "DR exercise ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("target_id", "DR service target ID", "int"),
    ("service_name", "Protected service or system name", "text"),
    ("asset_id", "Optional linked asset ID", "int"),
    ("asset_name", "Optional linked asset name", "text"),
    ("tier", "Service criticality tier (tier0_mission_critical|tier1_high|tier2_standard|tier3_low)", "text"),
    ("target_rto_minutes", "Target Recovery Time Objective in minutes", "int"),
    ("target_rpo_minutes", "Target Recovery Point Objective in minutes", "int"),
    ("exercise_type", "Exercise type (tabletop|walkthrough|backup_restore|failover_drill|full_cutover)", "text"),
    ("executed_at", "ISO date or UTC timestamp when exercise was executed", "text"),
    ("actual_rto_minutes", "Measured actual RTO in minutes", "int"),
    ("actual_rpo_minutes", "Measured actual RPO in minutes", "int"),
    ("sla_status", "Evaluated SLA status (met|rto_breach|rpo_breach|both_breach|failed)", "text"),
    ("outcome", "Exercise outcome (passed|passed_with_findings|failed)", "text"),
    ("backup_restore_test_id", "Optional linked CP-9 backup_restore_tests ID", "int"),
    ("backup_restore_status", "Status of linked CP-9 backup restore test", "text"),
    ("participants", "Exercise participants", "text"),
    ("findings_summary", "Exercise findings summary", "text"),
    ("remediation_notes", "Remediation notes", "text"),
    ("evidence_artifact_id", "Linked CP-4 Evidence Vault artifact ID", "int"),
    ("evidence_sha256", "Canonical SHA-256 hex digest of CP-4 evidence", "text"),
    ("source_key", "Stable POA&M deduplication source key", "text"),
    ("poam_id", "Linked POA&M item ID if promoted", "int"),
    ("actor", "User or token actor that logged the exercise", "text"),
    ("created_at", "UTC timestamp when exercise was recorded", "text"),
]

KEEP_DR_EXERCISES = tuple(c[0] for c in COLS_DR_EXERCISES)


class DrExerciseCreateIn(BaseModel):
    """Input payload for POST /api/v1/compliance/dr-exercises."""

    target_id: Optional[int] = Field(None, ge=1, description="Existing org-scoped dr_service_targets.id")
    service_name: str = Field("", max_length=160, description="Service name (creates a target when target_id is omitted)")
    asset_id: Optional[int] = Field(None, ge=1, description="Optional org-scoped assets.id when creating a target")
    tier: str = Field("tier1_high", max_length=40, description="tier0_mission_critical|tier1_high|tier2_standard|tier3_low")
    target_rto_minutes: int = Field(60, ge=1, le=525600, description="Target RTO in minutes (>= 1)")
    target_rpo_minutes: int = Field(15, ge=0, le=525600, description="Target RPO in minutes (>= 0)")
    test_cadence_days: int = Field(180, ge=1, le=1095, description="Required DR test cadence in days")
    recovery_site: str = Field("", max_length=160)
    owner_name: str = Field("", max_length=120)
    exercise_type: str = Field("failover_drill", max_length=40, description="tabletop|walkthrough|backup_restore|failover_drill|full_cutover")
    executed_at: str = Field("", max_length=40, description="ISO date (YYYY-MM-DD) or UTC timestamp; defaults to now")
    actual_rto_minutes: int = Field(0, ge=0, le=525600)
    actual_rpo_minutes: int = Field(0, ge=0, le=525600)
    outcome: str = Field("passed", max_length=40, description="passed|passed_with_findings|failed")
    backup_restore_test_id: Optional[int] = Field(None, ge=1, description="Optional org-scoped CP-9 backup_restore_tests.id")
    participants: str = Field("", max_length=400)
    findings_summary: str = Field("", max_length=2000)
    remediation_notes: str = Field("", max_length=2000)


# ------------------------------------------------------------------ Schema & Helpers

def _register_org_tables() -> None:
    for tbl in _ORG_TABLES:
        if tbl not in ten.ORG_TABLES:
            ten.ORG_TABLES.append(tbl)
    ten._tables.clear()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def migrate() -> None:
    _register_org_tables()
    with _db.conn() as c:
        _ensure_schema(c)


def _safe_query(conn: sqlite3.Connection, sql: str, params: Sequence[Any] = ()) -> list[Any]:
    try:
        return list(conn.execute(sql, tuple(params)).fetchall())
    except sqlite3.OperationalError:
        return []


def _row_get(row: Any, key: str, idx: int = 0, default: Any = None) -> Any:
    if row is None:
        return default
    if isinstance(row, dict):
        return row.get(key, default)
    try:
        val = row[key]
        return default if val is None else val
    except (KeyError, TypeError, IndexError):
        try:
            val = row[idx]
            return default if val is None else val
        except (IndexError, TypeError):
            return default


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in _DANGEROUS_CSV_PREFIXES:
        return "'" + text
    return text


def _parse_iso_date(val: Any) -> Optional[date]:
    s = str(val or "").strip()
    if not s:
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return None


def _normalize_executed_at(val: str) -> str:
    s = str(val or "").strip()
    if not s:
        return now()
    if len(s) == 10:
        d = _parse_iso_date(s)
        if d is None:
            raise ValueError("executed_at must be a valid ISO date (YYYY-MM-DD) or ISO timestamp.")
        return d.isoformat()
    d = _parse_iso_date(s)
    if d is None:
        raise ValueError("executed_at must be a valid ISO date (YYYY-MM-DD) or ISO timestamp.")
    return s[:32]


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
        raise HTTPException(status_code=403, detail="Insufficient role for DR Exercises & RTO/RPO Tracker")


def _require_manage(u: dict[str, Any]) -> None:
    if not _can_manage(u):
        raise HTTPException(status_code=403, detail="ISSO, Server, Network, PM, or admin role required")


def _active_org_id(u: dict[str, Any], requested_org_id: Optional[int] = None) -> int:
    if u.get("is_platform_admin") or u.get("platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        allowed = sorted({int(r["id"]) for r in rows} or {1})
    else:
        allowed = sorted({int(o) for o in (ten.admin_orgs(u) or ())} | {int(o) for o in (ten.view_orgs(u) or ())})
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


def _record_audit(conn: sqlite3.Connection, org_id: int, actor: str, detail: str, ts: str) -> None:
    try:
        conn.execute(
            "INSERT INTO audit(ts, actor, action, target, detail, org_id) VALUES(?,?,?,?,?,?)",
            (ts, str(actor or "system"), "dr_exercises", f"org:{int(org_id)}", str(detail)[:400], int(org_id)),
        )
    except sqlite3.OperationalError:
        pass


# ------------------------------------------------------------------ Deterministic SLA Evaluator

def evaluate_dr_sla(
    target_rto: int,
    target_rpo: int,
    actual_rto: int,
    actual_rpo: int,
    outcome: str,
) -> str:
    """Deterministically evaluate DR exercise SLA status against target RTO/RPO."""
    out = str(outcome or "").strip().lower()
    if out == "failed":
        return "failed"
    rto_breached = int(actual_rto) > int(target_rto)
    rpo_breached = int(actual_rpo) > int(target_rpo)
    if rto_breached and rpo_breached:
        return "both_breach"
    if rto_breached:
        return "rto_breach"
    if rpo_breached:
        return "rpo_breach"
    return "met"


def _severity_for_dr_issue(tier: str, sla_status: str, *, overdue: bool = False) -> str:
    t = str(tier or "tier1_high").strip().lower()
    st = str(sla_status or "").strip().lower()
    if t == "tier0_mission_critical":
        if st in ("failed", "both_breach"):
            return "critical"
        return "high"
    if st in ("failed", "both_breach"):
        return "high"
    if t == "tier1_high":
        return "high" if not overdue else "medium"
    return "medium"


# ------------------------------------------------------------------ CRUD & Evidence

def create_dr_target(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    service_name: str,
    asset_id: Optional[int] = None,
    tier: str = "tier1_high",
    target_rto_minutes: int = 60,
    target_rpo_minutes: int = 15,
    test_cadence_days: int = 180,
    recovery_site: str = "",
    owner_name: str = "",
    status: str = "active",
    notes: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Create an org-scoped DR service target with RTO/RPO objectives."""
    _ensure_schema(conn)
    oid = int(org_id)
    sname = auto_evidence._scrub_str(str(service_name or "").strip(), max_len=160)
    if not sname:
        raise ValueError("service_name is required.")
    t_val = str(tier or "tier1_high").strip().lower()
    if t_val not in VALID_TIERS:
        raise ValueError(f"tier must be one of: {', '.join(VALID_TIERS)}")
    st_val = str(status or "active").strip().lower()
    if st_val not in VALID_TARGET_STATUSES:
        raise ValueError(f"status must be one of: {', '.join(VALID_TARGET_STATUSES)}")
    try:
        rto = int(target_rto_minutes)
        rpo = int(target_rpo_minutes)
        cadence = int(test_cadence_days)
    except (TypeError, ValueError) as exc:
        raise ValueError("target_rto_minutes, target_rpo_minutes, and test_cadence_days must be integers.") from exc
    if rto < 1:
        raise ValueError("target_rto_minutes must be >= 1.")
    if rpo < 0:
        raise ValueError("target_rpo_minutes must be >= 0.")
    if cadence < 1:
        raise ValueError("test_cadence_days must be >= 1.")

    clean_asset_id: Optional[int] = None
    if asset_id is not None and str(asset_id).strip() != "":
        aid = int(asset_id)
        arow = _safe_query(conn, "SELECT id FROM assets WHERE id=? AND org_id=?", (aid, oid))
        if not arow:
            raise ValueError("Linked asset not found in organization scope.")
        clean_asset_id = aid

    rec_site = auto_evidence._scrub_str(str(recovery_site or "").strip(), max_len=160)
    owner = auto_evidence._scrub_str(str(owner_name or "").strip(), max_len=120)
    clean_notes = auto_evidence._scrub_str(str(notes or "").strip(), max_len=2000)
    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip(), max_len=120) or "system"
    ts = now()

    cur = conn.execute(
        "INSERT INTO dr_service_targets("
        "org_id, service_name, asset_id, tier, target_rto_minutes, target_rpo_minutes, "
        "test_cadence_days, recovery_site, owner_name, status, notes, created_by, created_at, updated_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            oid, sname, clean_asset_id, t_val, rto, rpo, cadence,
            rec_site, owner, st_val, clean_notes, clean_actor, ts, ts,
        ),
    )
    tid = int(cur.lastrowid)
    _record_audit(conn, oid, clean_actor, f"Created DR target #{tid} ({sname}, RTO={rto}m, RPO={rpo}m)", ts)
    row = conn.execute("SELECT * FROM dr_service_targets WHERE id=?", (tid,)).fetchone()
    return dict(row) if row else {"id": tid, "org_id": oid, "service_name": sname}


def log_dr_exercise(
    org_id: int,
    *,
    target_id: int,
    exercise_type: str = "failover_drill",
    executed_at: str = "",
    actual_rto_minutes: int = 0,
    actual_rpo_minutes: int = 0,
    outcome: str = "passed",
    backup_restore_test_id: Optional[int] = None,
    participants: str = "",
    findings_summary: str = "",
    remediation_notes: str = "",
    actor: str = "system",
    idem_key: str = "",
) -> dict[str, Any]:
    """Record a DR exercise, evaluate RTO/RPO SLA, and emit canonical SHA-256 CP-4 evidence."""
    oid = int(org_id)
    tid = int(target_id)
    ex_type = str(exercise_type or "failover_drill").strip().lower()
    if ex_type not in VALID_EXERCISE_TYPES:
        raise ValueError(f"exercise_type must be one of: {', '.join(VALID_EXERCISE_TYPES)}")
    out_val = str(outcome or "passed").strip().lower()
    if out_val not in VALID_OUTCOMES:
        raise ValueError(f"outcome must be one of: {', '.join(VALID_OUTCOMES)}")
    try:
        act_rto = int(actual_rto_minutes)
        act_rpo = int(actual_rpo_minutes)
    except (TypeError, ValueError) as exc:
        raise ValueError("actual_rto_minutes and actual_rpo_minutes must be integers.") from exc
    if act_rto < 0 or act_rpo < 0:
        raise ValueError("actual_rto_minutes and actual_rpo_minutes must be >= 0.")

    exec_ts = _normalize_executed_at(executed_at)
    clean_participants = auto_evidence._scrub_str(str(participants or "").strip(), max_len=400)
    clean_findings = auto_evidence._scrub_str(str(findings_summary or "").strip(), max_len=2000)
    clean_remed = auto_evidence._scrub_str(str(remediation_notes or "").strip(), max_len=2000)
    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip(), max_len=120) or "system"
    ikey = str(idem_key or "").strip()[:120]

    with _db.conn() as c:
        _ensure_schema(c)
        if ikey:
            prev = _safe_query(
                c,
                "SELECT * FROM dr_exercises WHERE org_id=? AND idem_key=? LIMIT 1",
                (oid, ikey),
            )
            if prev:
                pdict = dict(prev[0])
                trow = c.execute(
                    "SELECT * FROM dr_service_targets WHERE org_id=? AND id=?",
                    (oid, int(pdict["target_id"])),
                ).fetchone()
                return {
                    "target": dict(trow) if trow else {"id": pdict["target_id"]},
                    "exercise": pdict,
                    "evidence": {
                        "evidence_artifact_id": pdict.get("evidence_artifact_id"),
                        "sha256": pdict.get("evidence_sha256", ""),
                    },
                    "idempotent_replay": True,
                }

        trow = c.execute(
            "SELECT * FROM dr_service_targets WHERE org_id=? AND id=?",
            (oid, tid),
        ).fetchone()
        if not trow:
            raise ValueError("DR service target not found in organization scope.")
        tdict = dict(trow)

        br_meta: Optional[dict[str, Any]] = None
        clean_br_id: Optional[int] = None
        if backup_restore_test_id is not None and str(backup_restore_test_id).strip() != "":
            brid = int(backup_restore_test_id)
            brows = _safe_query(
                c,
                "SELECT id, backup_name, status, evidence_sha256, created_at "
                "FROM backup_restore_tests WHERE org_id=? AND id=?",
                (oid, brid),
            )
            if not brows:
                raise ValueError("Linked CP-9 backup restore test not found in organization scope.")
            clean_br_id = brid
            br_meta = dict(brows[0])

        sla_status = evaluate_dr_sla(
            int(tdict["target_rto_minutes"]),
            int(tdict["target_rpo_minutes"]),
            act_rto,
            act_rpo,
            out_val,
        )
        ts = now()
        cur = c.execute(
            "INSERT INTO dr_exercises("
            "org_id, target_id, exercise_type, executed_at, actual_rto_minutes, actual_rpo_minutes, "
            "sla_status, outcome, backup_restore_test_id, participants, findings_summary, "
            "remediation_notes, evidence_artifact_id, evidence_sha256, idem_key, actor, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL,'',?,?,?)",
            (
                oid, tid, ex_type, exec_ts, act_rto, act_rpo,
                sla_status, out_val, clean_br_id, clean_participants,
                clean_findings, clean_remed, ikey, clean_actor, ts,
            ),
        )
        ex_id = int(cur.lastrowid)
        _record_audit(
            c,
            oid,
            clean_actor,
            f"Logged DR exercise #{ex_id} for {tdict['service_name']} ({ex_type}, sla={sla_status}, outcome={out_val})",
            ts,
        )

    controls = ["CP-4", "CP-9"] if clean_br_id is not None else ["CP-4"]
    payload: dict[str, Any] = {
        "schema": "mmit.dr_exercise.v1",
        "exercise_id": ex_id,
        "org_id": oid,
        "target_id": tid,
        "service_name": str(tdict.get("service_name") or ""),
        "tier": str(tdict.get("tier") or ""),
        "recovery_site": str(tdict.get("recovery_site") or ""),
        "target_rto_minutes": int(tdict["target_rto_minutes"]),
        "target_rpo_minutes": int(tdict["target_rpo_minutes"]),
        "exercise_type": ex_type,
        "executed_at": exec_ts,
        "actual_rto_minutes": act_rto,
        "actual_rpo_minutes": act_rpo,
        "sla_status": sla_status,
        "outcome": out_val,
        "participants": clean_participants,
        "findings_summary": clean_findings,
        "remediation_notes": clean_remed,
        "backup_restore_test": br_meta,
        "nist_controls": controls,
        "iso_reference": "ISO 22301",
        "actor": clean_actor,
        "recorded_at": ts,
    }
    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="dr_exercise",
        source_id=f"dr-exercise-{ex_id}",
        title=f"DR Exercise ({EXERCISE_TYPE_LABELS.get(ex_type, ex_type)}): {tdict['service_name']} — {SLA_STATUS_LABELS.get(sla_status, sla_status)}"[:240],
        summary=(
            f"Service {tdict['service_name']} ({tdict['tier']}) executed {ex_type} on {exec_ts}: "
            f"RTO {act_rto}m vs target {tdict['target_rto_minutes']}m, "
            f"RPO {act_rpo}m vs target {tdict['target_rpo_minutes']}m, "
            f"SLA={sla_status}, outcome={out_val} (NIST {', '.join(controls)})."
        )[:500],
        actor=clean_actor,
        controls=controls,
        payload=payload,
    )
    ev_art_id = ev.get("evidence_artifact_id")
    ev_sha = str(ev.get("sha256") or "")

    with _db.conn() as c:
        c.execute(
            "UPDATE dr_exercises SET evidence_artifact_id=?, evidence_sha256=? WHERE org_id=? AND id=?",
            (ev_art_id, ev_sha, oid, ex_id),
        )
        ex_row = c.execute("SELECT * FROM dr_exercises WHERE id=?", (ex_id,)).fetchone()
        ex_dict = dict(ex_row) if ex_row else {"id": ex_id}

    return {
        "target": tdict,
        "exercise": ex_dict,
        "evidence": ev,
        "idempotent_replay": False,
    }


# ------------------------------------------------------------------ Register & Rollup

def build_dr_register(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    tier: str = "",
    sla_status: str = "",
    exercise_type: str = "",
    overdue_only: bool = False,
    q: str = "",
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Build org-scoped DR service readiness + exercise history + summary KPIs."""
    _ensure_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    today = now_dt.date()

    target_rows = _safe_query(
        conn,
        "SELECT * FROM dr_service_targets WHERE org_id=? ORDER BY status ASC, tier ASC, service_name ASC, id ASC",
        (oid,),
    )
    ex_rows = _safe_query(
        conn,
        "SELECT * FROM dr_exercises WHERE org_id=? ORDER BY executed_at DESC, id DESC",
        (oid,),
    )
    asset_rows = _safe_query(conn, "SELECT id, name, type FROM assets WHERE org_id=?", (oid,))
    asset_map = {int(_row_get(r, "id", 0, 0)): dict(r) for r in asset_rows}

    br_rows = _safe_query(
        conn,
        "SELECT id, backup_name, status, evidence_sha256, created_at "
        "FROM backup_restore_tests WHERE org_id=? ORDER BY id DESC",
        (oid,),
    )
    br_map = {int(_row_get(r, "id", 0, 0)): dict(r) for r in br_rows}

    poam_rows = _safe_query(
        conn,
        "SELECT source_key, poam_id FROM conmon_poam_links WHERE org_id=? AND source_key LIKE 'dr:%'",
        (oid,),
    )
    poam_map = {
        str(_row_get(r, "source_key", 0, "")): int(_row_get(r, "poam_id", 1, 0))
        for r in poam_rows
    }

    target_map: dict[int, dict[str, Any]] = {}
    ex_by_target: dict[int, list[dict[str, Any]]] = {}
    for r in target_rows:
        d = dict(r)
        target_map[int(d["id"])] = d
        ex_by_target[int(d["id"])] = []

    all_exercises: list[dict[str, Any]] = []
    for r in ex_rows:
        ex = dict(r)
        tid = int(ex["target_id"])
        t = target_map.get(tid, {})
        aid = t.get("asset_id")
        asset = asset_map.get(int(aid)) if aid is not None else None
        brid = ex.get("backup_restore_test_id")
        br = br_map.get(int(brid)) if brid is not None else None
        skey = f"dr:{tid}:{int(ex['id'])}"
        enriched = {
            "id": int(ex["id"]),
            "org_id": oid,
            "target_id": tid,
            "service_name": str(t.get("service_name") or f"Target #{tid}"),
            "asset_id": int(aid) if aid is not None else None,
            "asset_name": str(asset.get("name") or "") if asset else "",
            "tier": str(t.get("tier") or "tier1_high"),
            "tier_label": TIER_LABELS.get(str(t.get("tier") or ""), str(t.get("tier") or "")),
            "target_rto_minutes": int(t.get("target_rto_minutes") or 0),
            "target_rpo_minutes": int(t.get("target_rpo_minutes") or 0),
            "exercise_type": str(ex.get("exercise_type") or "tabletop"),
            "exercise_type_label": EXERCISE_TYPE_LABELS.get(str(ex.get("exercise_type") or ""), str(ex.get("exercise_type") or "")),
            "executed_at": str(ex.get("executed_at") or ""),
            "actual_rto_minutes": int(ex.get("actual_rto_minutes") or 0),
            "actual_rpo_minutes": int(ex.get("actual_rpo_minutes") or 0),
            "sla_status": str(ex.get("sla_status") or "met"),
            "sla_status_label": SLA_STATUS_LABELS.get(str(ex.get("sla_status") or ""), str(ex.get("sla_status") or "")),
            "outcome": str(ex.get("outcome") or "passed"),
            "outcome_label": OUTCOME_LABELS.get(str(ex.get("outcome") or ""), str(ex.get("outcome") or "")),
            "backup_restore_test_id": int(brid) if brid is not None else None,
            "backup_restore_status": str(br.get("status") or "") if br else "",
            "backup_restore_name": str(br.get("backup_name") or "") if br else "",
            "participants": str(ex.get("participants") or ""),
            "findings_summary": str(ex.get("findings_summary") or ""),
            "remediation_notes": str(ex.get("remediation_notes") or ""),
            "evidence_artifact_id": ex.get("evidence_artifact_id"),
            "evidence_sha256": str(ex.get("evidence_sha256") or ""),
            "source_key": skey,
            "poam_id": poam_map.get(skey),
            "promotable": str(ex.get("sla_status") or "met") != "met",
            "severity": _severity_for_dr_issue(str(t.get("tier") or "tier1_high"), str(ex.get("sla_status") or "met")),
            "actor": str(ex.get("actor") or ""),
            "created_at": str(ex.get("created_at") or ""),
        }
        all_exercises.append(enriched)
        if tid in ex_by_target:
            ex_by_target[tid].append(enriched)

    all_targets: list[dict[str, Any]] = []
    for r in target_rows:
        t = dict(r)
        tid = int(t["id"])
        exs = ex_by_target.get(tid, [])
        latest = exs[0] if exs else None
        aid = t.get("asset_id")
        asset = asset_map.get(int(aid)) if aid is not None else None
        last_date = _parse_iso_date(latest["executed_at"]) if latest else None
        days_since: Optional[int] = (today - last_date).days if last_date is not None else None
        cadence = int(t.get("test_cadence_days") or 180)
        is_active = str(t.get("status") or "active") == "active"
        is_overdue = bool(is_active and (days_since is None or days_since > cadence))
        latest_cp9 = next((e for e in exs if e.get("backup_restore_test_id") is not None), None)
        skey = f"dr:{tid}:overdue"
        all_targets.append({
            "id": tid,
            "org_id": oid,
            "service_name": str(t.get("service_name") or ""),
            "asset_id": int(aid) if aid is not None else None,
            "asset_name": str(asset.get("name") or "") if asset else "",
            "tier": str(t.get("tier") or "tier1_high"),
            "tier_label": TIER_LABELS.get(str(t.get("tier") or ""), str(t.get("tier") or "")),
            "target_rto_minutes": int(t.get("target_rto_minutes") or 60),
            "target_rpo_minutes": int(t.get("target_rpo_minutes") or 15),
            "test_cadence_days": cadence,
            "recovery_site": str(t.get("recovery_site") or ""),
            "owner_name": str(t.get("owner_name") or ""),
            "status": str(t.get("status") or "active"),
            "notes": str(t.get("notes") or ""),
            "exercise_count": len(exs),
            "last_tested_at": latest["executed_at"] if latest else "",
            "last_sla_status": latest["sla_status"] if latest else "",
            "last_sla_label": latest["sla_status_label"] if latest else "Never Tested",
            "last_actual_rto": latest["actual_rto_minutes"] if latest else None,
            "last_actual_rpo": latest["actual_rpo_minutes"] if latest else None,
            "days_since_last_test": days_since,
            "overdue": is_overdue,
            "latest_cp9_id": latest_cp9["backup_restore_test_id"] if latest_cp9 else None,
            "latest_cp9_status": latest_cp9["backup_restore_status"] if latest_cp9 else "",
            "source_key": skey,
            "poam_id": poam_map.get(skey),
            "severity": _severity_for_dr_issue(str(t.get("tier") or "tier1_high"), "overdue", overdue=True),
            "created_at": str(t.get("created_at") or ""),
            "updated_at": str(t.get("updated_at") or ""),
        })

    # Summary KPIs (unfiltered org-wide)
    active_targets = [t for t in all_targets if t["status"] == "active"]
    total_ex = len(all_exercises)
    met_ex = sum(1 for e in all_exercises if e["sla_status"] == "met")
    breach_ex = sum(1 for e in all_exercises if e["sla_status"] != "met")
    overdue_targets = sum(1 for t in active_targets if t["overdue"])
    linked_cp9_count = sum(1 for e in all_exercises if e["backup_restore_test_id"] is not None)
    sla_met_pct = round((100.0 * met_ex / total_ex), 1) if total_ex else 0.0
    promoted_poam_count = sum(1 for e in all_exercises if e["poam_id"]) + sum(1 for t in all_targets if t["poam_id"])

    summary = {
        "active_targets": len(active_targets),
        "total_targets": len(all_targets),
        "exercises_logged": total_ex,
        "sla_met_count": met_ex,
        "sla_met_pct": sla_met_pct,
        "breach_count": breach_ex,
        "overdue_targets": overdue_targets,
        "linked_cp9_count": linked_cp9_count,
        "promoted_poam_count": promoted_poam_count,
    }

    # Apply filters
    f_tier = str(tier or "").strip().lower()
    f_sla = str(sla_status or "").strip().lower()
    f_type = str(exercise_type or "").strip().lower()
    f_q = str(q or "").strip().lower()

    filtered_targets = list(all_targets)
    if f_tier:
        filtered_targets = [t for t in filtered_targets if t["tier"] == f_tier]
    if overdue_only:
        filtered_targets = [t for t in filtered_targets if t["overdue"]]
    if f_q:
        filtered_targets = [
            t for t in filtered_targets
            if f_q in t["service_name"].lower()
            or f_q in t["recovery_site"].lower()
            or f_q in t["owner_name"].lower()
            or f_q in t["asset_name"].lower()
        ]

    filtered_exercises = list(all_exercises)
    if f_tier:
        filtered_exercises = [e for e in filtered_exercises if e["tier"] == f_tier]
    if f_sla:
        filtered_exercises = [e for e in filtered_exercises if e["sla_status"] == f_sla]
    if f_type:
        filtered_exercises = [e for e in filtered_exercises if e["exercise_type"] == f_type]
    if overdue_only:
        overdue_tids = {t["id"] for t in all_targets if t["overdue"]}
        filtered_exercises = [e for e in filtered_exercises if e["target_id"] in overdue_tids]
    if f_q:
        filtered_exercises = [
            e for e in filtered_exercises
            if f_q in e["service_name"].lower()
            or f_q in e["participants"].lower()
            or f_q in e["findings_summary"].lower()
            or f_q in e["exercise_type"].lower()
            or f_q in e["sla_status"].lower()
        ]

    return {
        "org_id": oid,
        "summary": summary,
        "targets": filtered_targets,
        "all_targets": all_targets,
        "exercises": filtered_exercises,
        "all_exercises": all_exercises,
        "assets": [dict(r) for r in asset_rows],
        "backup_restore_tests": [dict(r) for r in br_rows[:50]],
    }


# ------------------------------------------------------------------ ConMon SLA POA&M Promotion

def promote_dr_to_poam(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    actor: str,
    source_keys: Optional[list[str]] = None,
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Idempotently promote breached DR exercises or overdue DR targets into poam_items."""
    _ensure_schema(conn)
    conmon._ensure_action_loop_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.strftime("%Y-%m-%d")
    as_of_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    policy = conmon.get_conmon_sla_policy(conn, oid)
    data = build_dr_register(conn, oid, as_of=now_dt)

    # Build unified candidate list (breached exercises + overdue active targets)
    candidates: list[dict[str, Any]] = []
    for ex in data["all_exercises"]:
        if ex["sla_status"] != "met":
            candidates.append({
                "source_key": ex["source_key"],
                "source_id": str(ex["id"]),
                "kind": "exercise_breach",
                "service_name": ex["service_name"],
                "tier": ex["tier"],
                "severity": ex["severity"],
                "asset_id": ex["asset_id"],
                "owner_name": "",
                "title": (
                    f"DR {ex['sla_status_label']}: {ex['service_name']} "
                    f"(RTO {ex['actual_rto_minutes']}/{ex['target_rto_minutes']}m, "
                    f"RPO {ex['actual_rpo_minutes']}/{ex['target_rpo_minutes']}m)"
                )[:240],
                "detail": (
                    f"DR Exercise #{ex['id']} ({ex['exercise_type']}) on {ex['executed_at']} | "
                    f"Service: {ex['service_name']} ({ex['tier']}) | "
                    f"SLA: {ex['sla_status']} | Outcome: {ex['outcome']} | "
                    f"Findings: {ex['findings_summary'] or 'none'} | Controls: NIST CP-4"
                )[:600],
            })
    for tgt in data["all_targets"]:
        if tgt["overdue"]:
            candidates.append({
                "source_key": tgt["source_key"],
                "source_id": str(tgt["id"]),
                "kind": "target_overdue",
                "service_name": tgt["service_name"],
                "tier": tgt["tier"],
                "severity": tgt["severity"],
                "asset_id": tgt["asset_id"],
                "owner_name": tgt["owner_name"],
                "title": (
                    f"DR Test Overdue: {tgt['service_name']} "
                    f"(cadence {tgt['test_cadence_days']}d, last tested: {tgt['last_tested_at'] or 'never'})"
                )[:240],
                "detail": (
                    f"DR Service Target #{tgt['id']} | Service: {tgt['service_name']} ({tgt['tier']}) | "
                    f"Target RTO/RPO: {tgt['target_rto_minutes']}m/{tgt['target_rpo_minutes']}m | "
                    f"Cadence: {tgt['test_cadence_days']}d | Days since test: {tgt['days_since_last_test']} | "
                    f"Controls: NIST CP-4"
                )[:600],
            })

    if source_keys is not None:
        wanted = {str(k).strip() for k in source_keys if str(k).strip()}
        candidates = [c for c in candidates if c["source_key"] in wanted]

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
        due_date = (now_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")

        if plan_id is None:
            plan_id = conmon._ensure_org_poam_plan(conn, oid, actor, as_of_date, as_of_iso)
            cnt_rows = _safe_query(conn, "SELECT COUNT(*) AS c FROM poam_items WHERE plan_id=?", (plan_id,))
            next_seq = int(_row_get(cnt_rows[0], "c", 0, 0)) if cnt_rows else 0

        next_seq += 1
        item_key = f"POAM-{plan_id}-{next_seq:04d}"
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
                cand["title"],
                "CP-4",
                str(cand["owner_name"] or actor or "system"),
                "Business Continuity & Disaster Recovery",
                due_date,
                f"Promoted from DR Exercise Tracker {skey} (ConMon SLA={sla_days}d)",
                "BC/DR Exercise & RTO/RPO Tracker",
                conmon._poam_risk_label(sev),
                "Ongoing",
                cand["detail"],
                cand["asset_id"],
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
                "dr_exercises",
                cand["source_id"],
                poam_item_id,
                sev,
                cand["title"],
                str(actor or "system"),
                as_of_iso,
            ),
        )
        existing_keys.add(skey)
        promoted_items.append({
            "source_key": skey,
            "kind": cand["kind"],
            "service_name": cand["service_name"],
            "poam_item_id": poam_item_id,
            "item_key": item_key,
            "severity": sev,
            "sla_days": sla_days,
            "scheduled_completion": due_date,
        })

    if promoted_items:
        _record_audit(
            conn,
            oid,
            actor,
            f"Promoted {len(promoted_items)} DR finding(s) to POA&M via ConMon SLA",
            as_of_iso,
        )

    return {
        "org_id": oid,
        "promoted": len(promoted_items),
        "skipped_existing": skipped_existing,
        "items": promoted_items,
    }


# ------------------------------------------------------------------ Exports (CSV / JSON / PDF)

def export_dr_csv(data: dict[str, Any]) -> str:
    """Build formula-safe CSV export of DR exercise history and RTO/RPO SLA results."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "exercise_id", "service_name", "tier", "exercise_type", "executed_at",
        "target_rto_minutes", "actual_rto_minutes", "target_rpo_minutes", "actual_rpo_minutes",
        "sla_status", "outcome", "backup_restore_test_id", "backup_restore_status",
        "participants", "findings_summary", "remediation_notes",
        "evidence_artifact_id", "evidence_sha256", "poam_id", "actor",
    ])
    for ex in data.get("exercises", []):
        w.writerow([
            _csv_safe(ex["id"]),
            _csv_safe(ex["service_name"]),
            _csv_safe(ex["tier"]),
            _csv_safe(ex["exercise_type"]),
            _csv_safe(ex["executed_at"]),
            _csv_safe(ex["target_rto_minutes"]),
            _csv_safe(ex["actual_rto_minutes"]),
            _csv_safe(ex["target_rpo_minutes"]),
            _csv_safe(ex["actual_rpo_minutes"]),
            _csv_safe(ex["sla_status"]),
            _csv_safe(ex["outcome"]),
            _csv_safe(ex["backup_restore_test_id"] or ""),
            _csv_safe(ex["backup_restore_status"]),
            _csv_safe(ex["participants"]),
            _csv_safe(ex["findings_summary"]),
            _csv_safe(ex["remediation_notes"]),
            _csv_safe(ex["evidence_artifact_id"] or ""),
            _csv_safe(ex["evidence_sha256"]),
            _csv_safe(ex["poam_id"] or ""),
            _csv_safe(ex["actor"]),
        ])
    return buf.getvalue()


def export_dr_json(data: dict[str, Any]) -> dict[str, Any]:
    """Build canonical SHA-256-stamped JSON report of DR targets and exercises."""
    payload: dict[str, Any] = {
        "schema": "mmit.dr_exercises_report.v1",
        "nist_controls": ["CP-4", "CP-9"],
        "iso_reference": "ISO 22301",
        "generated_at": now(),
        "org_id": data["org_id"],
        "summary": data["summary"],
        "targets": data["targets"],
        "exercises": data["exercises"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def build_dr_pdf(data: dict[str, Any], *, actor: str = "system") -> bytes:
    """Build an offline ReportLab PDF DR Exercise & RTO/RPO Compliance Report (NIST CP-4 / ISO 22301)."""
    cols = [
        SimpleNamespace(key="executed_at", label="Executed", type="text", width=72),
        SimpleNamespace(key="service_name", label="Service", type="text", width=115),
        SimpleNamespace(key="tier", label="Tier", type="text", width=70),
        SimpleNamespace(key="exercise_type", label="Type", type="text", width=72),
        SimpleNamespace(key="rto", label="RTO (Act/Tgt)", type="text", width=68),
        SimpleNamespace(key="rpo", label="RPO (Act/Tgt)", type="text", width=68),
        SimpleNamespace(key="sla_status", label="SLA", type="text", width=64),
        SimpleNamespace(key="outcome", label="Outcome", type="text", width=64),
        SimpleNamespace(key="evidence_sha256", label="CP-4 SHA-256", type="text", width=75),
    ]
    rows = [
        {
            "executed_at": str(ex["executed_at"])[:10],
            "service_name": ex["service_name"],
            "tier": ex["tier"],
            "exercise_type": ex["exercise_type_label"],
            "rto": f"{ex['actual_rto_minutes']}m / {ex['target_rto_minutes']}m",
            "rpo": f"{ex['actual_rpo_minutes']}m / {ex['target_rpo_minutes']}m",
            "sla_status": ex["sla_status_label"],
            "outcome": ex["outcome_label"],
            "evidence_sha256": (ex["evidence_sha256"][:12] + "...") if ex["evidence_sha256"] else "-",
        }
        for ex in data.get("exercises", [])
    ]
    report_obj = export_dr_json(data)
    digest = str(report_obj["report_sha256"])
    s = data["summary"]
    ts = now()
    filters_desc = [
        f"Org #{data['org_id']} | Active Services: {s['active_targets']} | Overdue: {s['overdue_targets']}",
        f"Exercises Logged: {s['exercises_logged']} | SLA Met: {s['sla_met_pct']}% | Breaches: {s['breach_count']}",
        f"Linked CP-9 Restores: {s['linked_cp9_count']} | Promoted POA&Ms: {s['promoted_poam_count']}",
        "Standards: NIST SP 800-53 CP-4 (Contingency Plan Testing) / CP-9 / ISO 22301",
    ]
    meta = {
        "title": "BC/DR Exercise & RTO/RPO Compliance Report (NIST CP-4 / ISO 22301)",
        "key": f"dr-exercises-org-{data['org_id']}",
        "version": getattr(_main, "VERSION", "0.60.0-beta.1"),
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


# ------------------------------------------------------------------ Web UI Routes

@router.get("/compliance/dr-exercises", response_class=HTMLResponse)
def ui_dr_exercises(
    request: Request,
    tier: str = "",
    sla_status: str = "",
    exercise_type: str = "",
    overdue_only: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    _require_read(u)
    org_id = _active_org_id(u)
    ov = str(overdue_only or "").strip().lower() in ("1", "true", "yes", "on")
    with _db.conn() as c:
        data = build_dr_register(
            c,
            org_id,
            tier=tier,
            sla_status=sla_status,
            exercise_type=exercise_type,
            overdue_only=ov,
            q=q,
        )
    return render(
        request,
        "dr_exercises.html",
        u,
        summary=data["summary"],
        targets=data["targets"],
        all_targets=data["all_targets"],
        exercises=data["exercises"],
        assets=data["assets"],
        backup_restore_tests=data["backup_restore_tests"],
        can_manage=_can_manage(u),
        valid_tiers=VALID_TIERS,
        tier_labels=TIER_LABELS,
        valid_exercise_types=VALID_EXERCISE_TYPES,
        exercise_type_labels=EXERCISE_TYPE_LABELS,
        valid_outcomes=VALID_OUTCOMES,
        outcome_labels=OUTCOME_LABELS,
        valid_sla_statuses=VALID_SLA_STATUSES,
        sla_status_labels=SLA_STATUS_LABELS,
        filter_tier=tier,
        filter_sla_status=sla_status,
        filter_exercise_type=exercise_type,
        filter_overdue_only=ov,
        filter_q=q,
        msg=msg,
        err=err,
    )


@router.post("/compliance/dr-exercises/targets")
def ui_create_dr_target(
    service_name: str = Form(""),
    asset_id: str = Form(""),
    tier: str = Form("tier1_high"),
    target_rto_minutes: int = Form(60),
    target_rpo_minutes: int = Form(15),
    test_cadence_days: int = Form(180),
    recovery_site: str = Form(""),
    owner_name: str = Form(""),
    notes: str = Form(""),
    u=Depends(user),
):
    _require_manage(u)
    org_id = _active_org_id(u)
    actor = str(u.get("username") or "user")
    aid = int(asset_id) if str(asset_id or "").strip().isdigit() else None
    try:
        with _db.conn() as c:
            rec = create_dr_target(
                c,
                org_id,
                service_name=service_name,
                asset_id=aid,
                tier=tier,
                target_rto_minutes=target_rto_minutes,
                target_rpo_minutes=target_rpo_minutes,
                test_cadence_days=test_cadence_days,
                recovery_site=recovery_site,
                owner_name=owner_name,
                notes=notes,
                actor=actor,
            )
        audit(u, "compliance.dr_exercises.target_create", target=f"target={rec['id']} org={org_id}")
        return RedirectResponse(
            f"/compliance/dr-exercises?msg={quote('DR service target added: ' + str(rec['service_name']))}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/dr-exercises?err={quote(str(exc))}",
            status_code=303,
        )


@router.post("/compliance/dr-exercises/log")
def ui_log_dr_exercise(
    target_id: int = Form(...),
    exercise_type: str = Form("failover_drill"),
    executed_at: str = Form(""),
    actual_rto_minutes: int = Form(0),
    actual_rpo_minutes: int = Form(0),
    outcome: str = Form("passed"),
    backup_restore_test_id: str = Form(""),
    participants: str = Form(""),
    findings_summary: str = Form(""),
    remediation_notes: str = Form(""),
    u=Depends(user),
):
    _require_manage(u)
    org_id = _active_org_id(u)
    actor = str(u.get("username") or "user")
    brid = int(backup_restore_test_id) if str(backup_restore_test_id or "").strip().isdigit() else None
    try:
        res = log_dr_exercise(
            org_id,
            target_id=target_id,
            exercise_type=exercise_type,
            executed_at=executed_at,
            actual_rto_minutes=actual_rto_minutes,
            actual_rpo_minutes=actual_rpo_minutes,
            outcome=outcome,
            backup_restore_test_id=brid,
            participants=participants,
            findings_summary=findings_summary,
            remediation_notes=remediation_notes,
            actor=actor,
        )
        ex = res["exercise"]
        audit(u, "compliance.dr_exercises.log", target=f"exercise={ex['id']} sla={ex['sla_status']} org={org_id}")
        return RedirectResponse(
            f"/compliance/dr-exercises?msg={quote('Logged DR exercise #' + str(ex['id']) + ' (' + str(ex['sla_status']) + ') and sealed CP-4 evidence')}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/dr-exercises?err={quote(str(exc))}",
            status_code=303,
        )


@router.post("/compliance/dr-exercises/promote")
def ui_promote_dr_poam(
    source_key: str = Form(""),
    u=Depends(user),
):
    _require_manage(u)
    org_id = _active_org_id(u)
    actor = str(u.get("username") or "user")
    keys = [source_key.strip()] if source_key.strip() else None
    with _db.conn() as c:
        res = promote_dr_to_poam(c, org_id, actor=actor, source_keys=keys)
    audit(u, "compliance.dr_exercises.promote_poam", target=f"promoted={res['promoted']} org={org_id}")
    msg = f"Promoted {res['promoted']} DR item(s) to POA&M ({res['skipped_existing']} already linked)."
    return RedirectResponse(f"/compliance/dr-exercises?msg={quote(msg)}", status_code=303)


@router.get("/compliance/dr-exercises/export.csv")
def ui_export_dr_csv(
    tier: str = "",
    sla_status: str = "",
    exercise_type: str = "",
    overdue_only: str = "",
    q: str = "",
    u=Depends(user),
):
    _require_read(u)
    org_id = _active_org_id(u)
    ov = str(overdue_only or "").strip().lower() in ("1", "true", "yes", "on")
    with _db.conn() as c:
        data = build_dr_register(
            c, org_id, tier=tier, sla_status=sla_status,
            exercise_type=exercise_type, overdue_only=ov, q=q,
        )
    csv_text = export_dr_csv(data)
    audit(u, "compliance.dr_exercises.export", target=f"format=csv org={org_id}")
    return Response(
        csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="dr-exercises.csv"'},
    )


@router.get("/compliance/dr-exercises/export.json")
def ui_export_dr_json(
    tier: str = "",
    sla_status: str = "",
    exercise_type: str = "",
    overdue_only: str = "",
    q: str = "",
    u=Depends(user),
):
    _require_read(u)
    org_id = _active_org_id(u)
    ov = str(overdue_only or "").strip().lower() in ("1", "true", "yes", "on")
    with _db.conn() as c:
        data = build_dr_register(
            c, org_id, tier=tier, sla_status=sla_status,
            exercise_type=exercise_type, overdue_only=ov, q=q,
        )
    payload = export_dr_json(data)
    audit(u, "compliance.dr_exercises.export", target=f"format=json org={org_id}")
    return Response(
        json.dumps(payload, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="dr-exercises.json"'},
    )


@router.get("/compliance/dr-exercises/export.pdf")
def ui_export_dr_pdf(
    tier: str = "",
    sla_status: str = "",
    exercise_type: str = "",
    overdue_only: str = "",
    q: str = "",
    u=Depends(user),
):
    _require_read(u)
    org_id = _active_org_id(u)
    ov = str(overdue_only or "").strip().lower() in ("1", "true", "yes", "on")
    with _db.conn() as c:
        data = build_dr_register(
            c, org_id, tier=tier, sla_status=sla_status,
            exercise_type=exercise_type, overdue_only=ov, q=q,
        )
    pdf_bytes = build_dr_pdf(data, actor=str(u.get("username") or "user"))
    audit(u, "compliance.dr_exercises.export", target=f"format=pdf org={org_id}")
    return Response(
        pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="dr-exercises-cp4-report.pdf"'},
    )


# ------------------------------------------------------------------ Integrator API v1

@router.get("/api/v1/compliance/dr-exercises")
def api_list_dr_exercises(
    request: Request,
    tier: str = "",
    sla_status: str = "",
    exercise_type: str = "",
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
        "active_targets": 0,
        "total_targets": 0,
        "exercises_logged": 0,
        "sla_met_count": 0,
        "breach_count": 0,
        "overdue_targets": 0,
        "linked_cp9_count": 0,
        "promoted_poam_count": 0,
    }
    with _db.conn() as c:
        for oid in org_ids:
            data = build_dr_register(
                c,
                oid,
                tier=tier,
                sla_status=sla_status,
                exercise_type=exercise_type,
                q=q,
            )
            s = data["summary"]
            for k in agg:
                agg[k] += int(s.get(k, 0))
            for ex in data["exercises"]:
                rows.append({k: ex.get(k) for k in KEEP_DR_EXERCISES})

    agg["sla_met_pct"] = (
        round(100.0 * agg["sla_met_count"] / agg["exercises_logged"], 1)
        if agg["exercises_logged"]
        else 0.0
    )

    resp = apiq.listing_py(request, tok, "dr_exercises", rows, COLS_DR_EXERCISES, KEEP_DR_EXERCISES)
    payload = json.loads(resp.body)
    payload["summary"] = agg
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)


@router.post("/api/v1/compliance/dr-exercises")
def api_create_dr_exercise(
    request: Request,
    body: DrExerciseCreateIn,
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

    try:
        # Check idempotency replay before creating an inline target
        if idem_key:
            with _db.conn() as c:
                _ensure_schema(c)
                prev = _safe_query(
                    c,
                    "SELECT * FROM dr_exercises WHERE org_id=? AND idem_key=? LIMIT 1",
                    (target_org, idem_key),
                )
                if prev:
                    pdict = dict(prev[0])
                    trow = c.execute(
                        "SELECT * FROM dr_service_targets WHERE org_id=? AND id=?",
                        (target_org, int(pdict["target_id"])),
                    ).fetchone()
                    apiq.log_read(tok, "compliance/dr-exercises", 1)
                    return JSONResponse(
                        {
                            "target": dict(trow) if trow else {"id": pdict["target_id"]},
                            "exercise": pdict,
                            "evidence": {
                                "evidence_artifact_id": pdict.get("evidence_artifact_id"),
                                "sha256": pdict.get("evidence_sha256", ""),
                            },
                            "idempotent_replay": True,
                        },
                        status_code=200,
                        headers={"Idempotent-Replayed": "true"},
                    )

        tid = body.target_id
        if tid is None:
            if not body.service_name.strip():
                raise ValueError("Provide either target_id or service_name to create a DR service target.")
            with _db.conn() as c:
                trec = create_dr_target(
                    c,
                    target_org,
                    service_name=body.service_name,
                    asset_id=body.asset_id,
                    tier=body.tier,
                    target_rto_minutes=body.target_rto_minutes,
                    target_rpo_minutes=body.target_rpo_minutes,
                    test_cadence_days=body.test_cadence_days,
                    recovery_site=body.recovery_site,
                    owner_name=body.owner_name,
                    actor=actor,
                )
                tid = int(trec["id"])

        res = log_dr_exercise(
            target_org,
            target_id=int(tid),
            exercise_type=body.exercise_type,
            executed_at=body.executed_at,
            actual_rto_minutes=body.actual_rto_minutes,
            actual_rpo_minutes=body.actual_rpo_minutes,
            outcome=body.outcome,
            backup_restore_test_id=body.backup_restore_test_id,
            participants=body.participants,
            findings_summary=body.findings_summary,
            remediation_notes=body.remediation_notes,
            actor=actor,
            idem_key=idem_key,
        )
    except ValueError as exc:
        raise ApiError(422, "invalid_input", str(exc))

    replayed = bool(res.get("idempotent_replay"))
    apiq.log_read(tok, "compliance/dr-exercises", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
    return JSONResponse(res, status_code=200 if replayed else 201, headers=hdrs)


migrate()


def audit_dr_tabletop_cadence() -> dict:
    """NIST SP 800-53 CP-4, ISO 22301 & SOC 2 A1.3 Disaster Recovery Tabletop & RTO/RPO SLA Auditor."""
    from datetime import datetime, timezone
    from ..db import q as _q

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    try:
        targets = _q("SELECT id, service_name, tier, target_rto_minutes, target_rpo_minutes, test_cadence_days, recovery_site, status FROM dr_service_targets WHERE LOWER(COALESCE(status,'active'))='active'")
    except Exception:
        targets = []
    try:
        exercises = _q("SELECT id, target_id, exercise_type, executed_at, actual_rto_minutes, actual_rpo_minutes, sla_status, outcome FROM dr_exercises ORDER BY id DESC")
    except Exception:
        exercises = []

    latest_by_target = {}
    for ex_row in exercises:
        tid = ex_row.get("target_id")
        if tid not in latest_by_target:
            latest_by_target[tid] = ex_row

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append({"severity": severity, "control": control, "code": code, "resource": resource, "detail": detail, "remediation": remediation})

    for t in targets:
        tid = t.get("id")
        sname = str(t.get("service_name") or f"dr-target-{tid}")
        cadence = int(t.get("test_cadence_days") or 180)
        if not str(t.get("recovery_site") or "").strip():
            _add("high", "NIST CP-6 / ISO 22301", "DR_TARGET_NO_RECOVERY_SITE", f"dr_target:{tid}:{sname}",
                 f"Active DR service target '{sname}' has no alternate recovery_site configured.",
                 "Assign a geographically separated warm/hot DR recovery site and validate failover connectivity.")
        latest = latest_by_target.get(tid)
        if not latest:
            _add("high", "NIST CP-4 / SOC 2 A1.3", "DR_EXERCISE_OVERDUE", f"dr_target:{tid}:{sname}",
                 f"Active DR service target '{sname}' has zero recorded DR tabletop or failover exercises.",
                 "Execute and log a DR failover or tabletop exercise within the configured cadence.")
        else:
            ex_at = str(latest.get("executed_at") or "").strip()
            if ex_at:
                try:
                    dt = datetime.fromisoformat(ex_at.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    age = max(0, int((now_dt - dt).total_seconds() // 86400))
                    if age > cadence:
                        _add("high", "NIST CP-4 / ISO 22301", "DR_EXERCISE_OVERDUE", f"dr_target:{tid}:{sname}",
                             f"DR target '{sname}' last exercise was {age} days ago (cadence {cadence}d).",
                             "Schedule and execute the overdue DR exercise and archive after-action evidence.")
                except Exception:
                    pass
            ar = int(latest.get("actual_rto_minutes") or 0)
            ap = int(latest.get("actual_rpo_minutes") or 0)
            tr = int(t.get("target_rto_minutes") or 60)
            tp = int(t.get("target_rpo_minutes") or 15)
            if str(latest.get("sla_status") or "met").lower() != "met" or str(latest.get("outcome") or "passed").lower() != "passed" or ar > tr or ap > tp:
                _add("critical", "NIST CP-4 / SOC 2 A1.3", "DR_RTO_RPO_SLA_BREACH", f"dr_exercise:{latest.get('id')}:{sname}",
                     f"Latest DR exercise for '{sname}' breached RTO/RPO or failed (actual {ar}m/{ap}m vs target {tr}m/{tp}m, outcome={latest.get('outcome')}).",
                     "Open a corrective action plan, remediate replication/failover bottlenecks, and re-test.")

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    return {
        "audited_at": now_iso,
        "frameworks": ["NIST SP 800-53 CP-4 / CP-6", "ISO 22301 Business Continuity", "SOC 2 Availability A1.3"],
        "summary": {"score": score, "grade": grade, "active_targets": len(targets), "exercises_audited": len(exercises), "findings_total": len(findings), "severity_counts": sev_counts},
        "findings": findings,
    }


def _dr_tabletop_cadence_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Disaster Recovery Tabletop & RTO/RPO SLA Cadence Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** active_targets={s['active_targets']}, exercises={s['exercises_audited']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "", "| Severity | Control | Code | Resource | Detail |", "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | NIST CP-4 / ISO 22301 | CLEAN | dr_exercises | All active DR targets have recovery sites, current exercises, and met RTO/RPO SLAs |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/dr-tabletop-cadence-audit")
def api_dr_tabletop_cadence_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require
    from . import apiq
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        require(user(request), "Admin", "ISSO", "Auditor", "Server", "Network")
    report = audit_dr_tabletop_cadence()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_dr_tabletop_cadence_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
