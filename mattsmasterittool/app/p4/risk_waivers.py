"""Policy Exception, Risk Waiver & Compensating Control Register (NIST SP 800-53 PM-9 / CA-5).

Org-scoped policy exception and risk waiver workflow featuring:
  - Mandatory compensating control documentation (creation and approval reject blank controls)
  - Hard expiration tracking with deterministic expiry buckets:
      expired (< today UTC), expiring_14d (0..14d), expiring_30d (15..30d), active (> 30d)
  - Strict separation of duties (no self-approval): requester cannot approve their own waiver
    (rejected with HTTP 403 and logged to the audit log)
  - Human-in-UI final compliance decisions (approved / rejected / revoked)
  - 1-click idempotent POA&M promotion into org-scoped poam_items
  - Canonical SHA-256 NIST PM-9 / CA-5 decision evidence emitted into evidence_vault_artifacts,
    evidence_vault_links, and auto_evidence_events
  - Formula-safe CSV, SHA-256 JSON, and offline ReportLab PDF certificate exports
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
from types import SimpleNamespace
from typing import Any, Iterable, Optional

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

VALID_SEVERITIES = ("critical", "high", "low", "medium")
VALID_STATUSES = ("approved", "expired", "pending", "rejected", "revoked")
DECIDABLE_DECISIONS = ("approved", "rejected", "revoked")
VALID_EXPIRY_BUCKETS = ("active", "expired", "expiring_14d", "expiring_30d")
VALID_EVENT_TYPES = (
    "approved",
    "evidence_emitted",
    "poam_linked",
    "rejected",
    "renewed",
    "requested",
    "revoked",
)

NIST_CONTROLS = ("PM-9", "CA-5")
_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

SCHEMA = """
CREATE TABLE IF NOT EXISTS risk_waivers(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    waiver_code TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    policy_or_control_ref TEXT NOT NULL,
    scope_assets TEXT NOT NULL DEFAULT '',
    risk_severity TEXT NOT NULL DEFAULT 'medium',
    business_justification TEXT NOT NULL DEFAULT '',
    compensating_controls TEXT NOT NULL,
    linked_finding_ref TEXT NOT NULL DEFAULT '',
    linked_poam_id INTEGER,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_by TEXT NOT NULL DEFAULT 'system',
    requested_at TEXT NOT NULL,
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL DEFAULT '',
    decision_rationale TEXT NOT NULL DEFAULT '',
    evidence_artifact_id INTEGER,
    report_sha256 TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    idem_key TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_rw_org ON risk_waivers(org_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_rw_org_status ON risk_waivers(org_id, status, expires_at);
CREATE INDEX IF NOT EXISTS ix_rw_org_idem ON risk_waivers(org_id, idem_key);

CREATE TABLE IF NOT EXISTS risk_waiver_events(
    id INTEGER PRIMARY KEY,
    waiver_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rwe_waiver ON risk_waiver_events(waiver_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_rwe_org ON risk_waiver_events(org_id, waiver_id);
"""


def migrate() -> None:
    with db.conn() as c:
        c.executescript(SCHEMA)


class SeparationOfDutiesError(PermissionError):
    """Raised when a waiver requester attempts to self-approve their own waiver."""


class HumanApprovalRequiredError(PermissionError):
    """Raised when an API caller attempts a human-in-UI waiver decision."""


# ---------------------------------------------------------------- API v1 Columns & Models

COLS_RISK_WAIVERS = [
    ("id", "Waiver ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("waiver_code", "Deterministic readable waiver code (e.g. RW-0001)", "text"),
    ("title", "Waiver title", "text"),
    ("policy_or_control_ref", "Policy or security control reference (e.g. NIST AC-2, CIS 5.1)", "text"),
    ("scope_assets", "Scoped systems, hosts, or subnets", "text"),
    ("risk_severity", "Risk severity (critical, high, medium, low)", "text"),
    ("business_justification", "Business or operational justification", "text"),
    ("compensating_controls", "Mandatory compensating controls", "text"),
    ("linked_finding_ref", "Linked finding or assessment reference", "text"),
    ("linked_poam_id", "Linked org-scoped POA&M item ID", "int"),
    ("expires_at", "Hard expiration date (YYYY-MM-DD UTC)", "text"),
    ("days_until_expiry", "Whole calendar days remaining until expires_at (negative if expired)", "int"),
    ("expiry_bucket", "Expiry bucket (expired, expiring_14d, expiring_30d, active)", "text"),
    ("hard_expiry_alert", "True when an approved waiver has passed expires_at", "bool"),
    ("status", "Recorded workflow status (pending, approved, rejected, revoked, expired)", "text"),
    ("effective_status", "Effective status reflecting hard expiry when approved past expires_at", "text"),
    ("requested_by", "Requester username or token actor", "text"),
    ("requested_at", "UTC request timestamp", "text"),
    ("decided_by", "Human approver / reviewer username", "text"),
    ("decided_at", "UTC decision timestamp", "text"),
    ("decision_rationale", "Decision rationale recorded by reviewer", "text"),
    ("evidence_artifact_id", "Linked Evidence Vault artifact ID (NIST PM-9 / CA-5)", "int"),
    ("report_sha256", "Deterministic SHA-256 digest of the sealed PM-9 / CA-5 decision payload", "text"),
    ("updated_at", "UTC last updated timestamp", "text"),
]
KEEP_RISK_WAIVERS = {"id", "org_id", "waiver_code", "title", "status", "effective_status", "expiry_bucket"}


class RiskWaiverCreateIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID within token scope")
    title: str = Field(default="", max_length=200, description="Short descriptive title of the policy exception or risk waiver")
    policy_or_control_ref: str = Field(default="", max_length=120, description="Policy or control ID (e.g. NIST AC-2, CIS 5.1)")
    scope_assets: str = Field(default="", max_length=500, description="Affected assets, systems, or enclaves")
    risk_severity: str = Field(default="medium", max_length=32, description="Severity: critical, high, medium, or low")
    business_justification: str = Field(default="", max_length=2000, description="Operational or business justification")
    compensating_controls: str = Field(default="", max_length=2000, description="Mandatory compensating control documentation")
    linked_finding_ref: str = Field(default="", max_length=200, description="Optional finding or scanner reference")
    linked_poam_id: Optional[int] = Field(default=None, description="Optional org-scoped poam_items ID")
    expires_at: str = Field(default="", max_length=32, description="Required hard expiration date (YYYY-MM-DD)")
    status: Optional[str] = Field(default=None, max_length=32, description="Must remain pending via API; approvals are human-in-UI only")
    action: Optional[str] = Field(default=None, max_length=32, description="Must not request approve/reject/revoke via API")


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


def classify_expiry(
    expires_at: str,
    *,
    as_of_date: Optional[dt.date] = None,
) -> tuple[str, Optional[int]]:
    """Deterministically classify a waiver's hard expiration date against today (UTC).

    Buckets:
      - expired: expires_at < today (days_left < 0)
      - expiring_14d: 0 <= days_left <= 14
      - expiring_30d: 15 <= days_left <= 30
      - active: days_left > 30
    """
    today = as_of_date or dt.datetime.now(dt.timezone.utc).date()
    exp = _parse_iso_date(expires_at)
    if exp is None:
        return "expired", None
    days_left = (exp - today).days
    if days_left < 0:
        return "expired", days_left
    if days_left <= 14:
        return "expiring_14d", days_left
    if days_left <= 30:
        return "expiring_30d", days_left
    return "active", days_left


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
        raise HTTPException(status_code=403, detail="Insufficient permissions for risk waivers")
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


def _format_waiver(row: dict[str, Any], *, as_of_date: Optional[dt.date] = None) -> dict[str, Any]:
    bucket, days_left = classify_expiry(str(row.get("expires_at") or ""), as_of_date=as_of_date)
    raw_status = str(row.get("status") or "pending").strip().lower()
    hard_expiry_alert = raw_status == "approved" and bucket == "expired"
    effective_status = "expired" if hard_expiry_alert else raw_status
    return {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "waiver_code": str(row.get("waiver_code") or f"RW-{int(row['id']):04d}"),
        "title": str(row.get("title") or ""),
        "policy_or_control_ref": str(row.get("policy_or_control_ref") or ""),
        "scope_assets": str(row.get("scope_assets") or ""),
        "risk_severity": str(row.get("risk_severity") or "medium").lower(),
        "business_justification": str(row.get("business_justification") or ""),
        "compensating_controls": str(row.get("compensating_controls") or ""),
        "linked_finding_ref": str(row.get("linked_finding_ref") or ""),
        "linked_poam_id": int(row["linked_poam_id"]) if row.get("linked_poam_id") is not None else None,
        "expires_at": str(row.get("expires_at") or ""),
        "days_until_expiry": days_left,
        "expiry_bucket": bucket,
        "hard_expiry_alert": hard_expiry_alert,
        "status": raw_status,
        "effective_status": effective_status,
        "requested_by": str(row.get("requested_by") or ""),
        "requested_at": str(row.get("requested_at") or ""),
        "decided_by": str(row.get("decided_by") or ""),
        "decided_at": str(row.get("decided_at") or ""),
        "decision_rationale": str(row.get("decision_rationale") or ""),
        "evidence_artifact_id": int(row["evidence_artifact_id"]) if row.get("evidence_artifact_id") is not None else None,
        "report_sha256": str(row.get("report_sha256") or ""),
        "updated_at": str(row.get("updated_at") or ""),
    }


def _record_event(
    conn: Any,
    *,
    waiver_id: int,
    org_id: int,
    event_type: str,
    actor: str,
    details: str,
    ts: str,
) -> None:
    et = event_type if event_type in VALID_EVENT_TYPES else "requested"
    conn.execute(
        "INSERT INTO risk_waiver_events(waiver_id, org_id, event_type, actor, details, created_at) "
        "VALUES(?,?,?,?,?,?)",
        (
            int(waiver_id),
            int(org_id),
            et,
            auto_evidence._scrub_str(str(actor or "system"), max_len=120),
            auto_evidence._scrub_str(str(details or ""), max_len=1000),
            ts,
        ),
    )


def _validate_org_poam_id(org_id: int, poam_id: Optional[int]) -> Optional[int]:
    if poam_id is None:
        return None
    pid = int(poam_id)
    row = _q_one("SELECT id FROM poam_items WHERE id=? AND org_id=?", (pid, int(org_id)))
    if not row:
        raise ValueError(f"POA&M item #{pid} not found in organization {org_id}")
    return pid


# ---------------------------------------------------------------- Core Engine

def create_waiver(
    org_id: int,
    *,
    title: str,
    policy_or_control_ref: str,
    compensating_controls: str,
    expires_at: str,
    scope_assets: str = "",
    risk_severity: str = "medium",
    business_justification: str = "",
    linked_finding_ref: str = "",
    linked_poam_id: Optional[int] = None,
    requested_by: str = "system",
    idem_key: str = "",
) -> tuple[dict[str, Any], bool]:
    """Create a pending org-scoped risk waiver enforcing mandatory fields."""
    migrate()
    oid = int(org_id)
    ik = str(idem_key or "").strip()[:120]
    if ik:
        existing = _q_one(
            "SELECT * FROM risk_waivers WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
            (oid, ik),
        )
        if existing:
            return _format_waiver(existing), True

    clean_title = auto_evidence._scrub_str(str(title or "").strip(), max_len=200)
    if not clean_title:
        raise ValueError("Waiver title is required")

    clean_ref = auto_evidence._scrub_str(str(policy_or_control_ref or "").strip(), max_len=120)
    if not clean_ref:
        raise ValueError("Policy or control reference is required")

    clean_comp = auto_evidence._scrub_str(str(compensating_controls or "").strip(), max_len=2000)
    if not clean_comp:
        raise ValueError("Mandatory compensating control documentation is required")

    exp_date = _parse_iso_date(expires_at)
    if exp_date is None:
        raise ValueError("Valid hard expiration date (YYYY-MM-DD) is required")
    clean_exp = exp_date.isoformat()

    sev = str(risk_severity or "medium").strip().lower()
    if sev not in VALID_SEVERITIES:
        raise ValueError(f"Invalid risk_severity: {sev!r}")

    clean_scope = auto_evidence._scrub_str(str(scope_assets or "").strip(), max_len=500)
    clean_just = auto_evidence._scrub_str(str(business_justification or "").strip(), max_len=2000)
    clean_finding = auto_evidence._scrub_str(str(linked_finding_ref or "").strip(), max_len=200)
    clean_actor = auto_evidence._scrub_str(str(requested_by or "system").strip() or "system", max_len=120)
    valid_poam_id = _validate_org_poam_id(oid, linked_poam_id)

    ts = now()
    with db.conn() as c:
        cnt_row = c.execute("SELECT COUNT(*) AS c FROM risk_waivers WHERE org_id=?", (oid,)).fetchone()
        seq = int(cnt_row["c"] if cnt_row else 0) + 1
        code = f"RW-{seq:04d}"
        cur = c.execute(
            "INSERT INTO risk_waivers("
            "org_id, waiver_code, title, policy_or_control_ref, scope_assets, risk_severity, "
            "business_justification, compensating_controls, linked_finding_ref, linked_poam_id, "
            "expires_at, status, requested_by, requested_at, decided_by, decided_at, "
            "decision_rationale, evidence_artifact_id, report_sha256, updated_at, idem_key"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                oid,
                code,
                clean_title,
                clean_ref,
                clean_scope,
                sev,
                clean_just,
                clean_comp,
                clean_finding,
                valid_poam_id,
                clean_exp,
                "pending",
                clean_actor,
                ts,
                "",
                "",
                "",
                None,
                "",
                ts,
                ik,
            ),
        )
        wid = int(cur.lastrowid)
        _record_event(
            c,
            waiver_id=wid,
            org_id=oid,
            event_type="requested",
            actor=clean_actor,
            details=f"Requested waiver {code} for {clean_ref} (severity={sev}, expires={clean_exp})",
            ts=ts,
        )
        if valid_poam_id is not None:
            _record_event(
                c,
                waiver_id=wid,
                org_id=oid,
                event_type="poam_linked",
                actor=clean_actor,
                details=f"Linked to POA&M item #{valid_poam_id} on creation",
                ts=ts,
            )

    row = _q_one("SELECT * FROM risk_waivers WHERE org_id=? AND id=?", (oid, wid))
    return _format_waiver(row), False


def decide_waiver(
    org_id: int,
    waiver_id: int,
    *,
    decision: str,
    rationale: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Record a human-in-UI waiver decision with strict SoD and PM-9/CA-5 evidence emission."""
    migrate()
    oid = int(org_id)
    wid = int(waiver_id)
    dec = str(decision or "").strip().lower()
    if dec not in DECIDABLE_DECISIONS:
        raise ValueError(f"Invalid decision: {dec!r}; expected one of {', '.join(DECIDABLE_DECISIONS)}")

    row = _q_one("SELECT * FROM risk_waivers WHERE org_id=? AND id=?", (oid, wid))
    if not row:
        raise ValueError(f"Risk waiver #{wid} not found in organization {oid}")

    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip() or "system", max_len=120)
    requester = str(row.get("requested_by") or "").strip()

    # Strict Separation of Duties: requester CANNOT self-approve their own waiver.
    if dec == "approved" and requester and clean_actor.lower() == requester.lower():
        raise SeparationOfDutiesError(
            f"Separation of duties violation: requester '{requester}' cannot self-approve waiver {row['waiver_code']}."
        )

    # Mandatory compensating control documentation check on approval.
    comp = str(row.get("compensating_controls") or "").strip()
    if dec == "approved" and not comp:
        raise ValueError("Cannot approve risk waiver without documented compensating controls")

    clean_rat = auto_evidence._scrub_str(str(rationale or "").strip(), max_len=1000)
    ts = now()

    # Emit canonical SHA-256 NIST PM-9 / CA-5 decision evidence.
    decision_payload = {
        "schema": "mmit.risk_waiver_decision.v1",
        "waiver_id": wid,
        "waiver_code": str(row.get("waiver_code") or f"RW-{wid:04d}"),
        "org_id": oid,
        "title": str(row.get("title") or ""),
        "policy_or_control_ref": str(row.get("policy_or_control_ref") or ""),
        "scope_assets": str(row.get("scope_assets") or ""),
        "risk_severity": str(row.get("risk_severity") or "medium"),
        "business_justification": str(row.get("business_justification") or ""),
        "compensating_controls": comp,
        "linked_finding_ref": str(row.get("linked_finding_ref") or ""),
        "linked_poam_id": int(row["linked_poam_id"]) if row.get("linked_poam_id") is not None else None,
        "expires_at": str(row.get("expires_at") or ""),
        "requested_by": requester,
        "requested_at": str(row.get("requested_at") or ""),
        "decision": dec,
        "decided_by": clean_actor,
        "decided_at": ts,
        "decision_rationale": clean_rat,
        "separation_of_duties_verified": bool(dec != "approved" or (requester.lower() != clean_actor.lower())),
        "nist_controls": list(NIST_CONTROLS),
    }

    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="risk_waiver_decision",
        source_id=f"risk-waiver-{wid}-{dec}",
        title=f"Risk Waiver Decision ({dec.upper()}): {row['waiver_code']} — {row['title']}"[:240],
        summary=(
            f"Policy exception / risk waiver {row['waiver_code']} ({row['policy_or_control_ref']}, "
            f"severity={row['risk_severity']}, expires={row['expires_at']}) marked {dec} by {clean_actor}; "
            f"controls: {', '.join(NIST_CONTROLS)}."
        ),
        actor=clean_actor,
        controls=list(NIST_CONTROLS),
        payload=decision_payload,
    )

    art_id = int(ev["evidence_artifact_id"]) if ev.get("evidence_artifact_id") else None
    sha_hex = str(ev.get("sha256") or "")

    with db.conn() as c:
        c.execute(
            "UPDATE risk_waivers SET status=?, decided_by=?, decided_at=?, decision_rationale=?, "
            "evidence_artifact_id=?, report_sha256=?, updated_at=? WHERE org_id=? AND id=?",
            (dec, clean_actor, ts, clean_rat, art_id, sha_hex, ts, oid, wid),
        )
        _record_event(
            c,
            waiver_id=wid,
            org_id=oid,
            event_type=dec,
            actor=clean_actor,
            details=clean_rat or f"Waiver marked {dec}",
            ts=ts,
        )
        _record_event(
            c,
            waiver_id=wid,
            org_id=oid,
            event_type="evidence_emitted",
            actor=clean_actor,
            details=f"Emitted NIST PM-9/CA-5 evidence artifact #{art_id} (sha256={sha_hex[:16]})",
            ts=ts,
        )

    updated = _q_one("SELECT * FROM risk_waivers WHERE org_id=? AND id=?", (oid, wid))
    res = _format_waiver(updated)
    res["evidence_event"] = ev
    return res


def promote_waiver_to_poam(
    org_id: int,
    waiver_id: int,
    *,
    actor: str = "system",
) -> tuple[dict[str, Any], bool]:
    """Idempotently promote/link a risk waiver to an org-scoped poam_items entry."""
    migrate()
    oid = int(org_id)
    wid = int(waiver_id)
    row = _q_one("SELECT * FROM risk_waivers WHERE org_id=? AND id=?", (oid, wid))
    if not row:
        raise ValueError(f"Risk waiver #{wid} not found in organization {oid}")

    if row.get("linked_poam_id") is not None:
        existing_poam = _q_one(
            "SELECT id FROM poam_items WHERE id=? AND org_id=?",
            (int(row["linked_poam_id"]), oid),
        )
        if existing_poam:
            return _format_waiver(row), True

    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip() or "system", max_len=120)
    now_dt = dt.datetime.now(dt.timezone.utc)
    as_of_date = now_dt.strftime("%Y-%m-%d")
    as_of_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    ts = now()

    sev = str(row.get("risk_severity") or "medium").lower()
    weakness = (
        f"Risk Waiver {row['waiver_code']} ({row['policy_or_control_ref']}): {row['title']}"
    )[:240]
    comments = (
        f"Promoted from Risk Waiver {row['waiver_code']} | Severity: {sev} | "
        f"Expires: {row['expires_at']} | Compensating controls: {row['compensating_controls']} | "
        f"Controls: NIST PM-9 / CA-5"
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
                f"{row['policy_or_control_ref']} / PM-9 / CA-5"[:120],
                str(row.get("requested_by") or clean_actor),
                "Information Security & System Owners",
                str(row.get("expires_at") or as_of_date),
                f"Remediate or re-evaluate waiver {row['waiver_code']} before {row['expires_at']}",
                "Risk Waiver & Exception Register",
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
            "UPDATE risk_waivers SET linked_poam_id=?, updated_at=? WHERE org_id=? AND id=?",
            (poam_id, ts, oid, wid),
        )
        _record_event(
            c,
            waiver_id=wid,
            org_id=oid,
            event_type="poam_linked",
            actor=clean_actor,
            details=f"Promoted to POA&M item #{poam_id} ({item_key})",
            ts=ts,
        )

    updated = _q_one("SELECT * FROM risk_waivers WHERE org_id=? AND id=?", (oid, wid))
    return _format_waiver(updated), False


def load_waiver_for_orgs(
    waiver_id: int,
    allowed_orgs: Iterable[int],
    *,
    as_of_date: Optional[dt.date] = None,
) -> Optional[dict[str, Any]]:
    migrate()
    allowed = {int(o) for o in allowed_orgs}
    row = _q_one("SELECT * FROM risk_waivers WHERE id=?", (int(waiver_id),))
    if not row or int(row["org_id"]) not in allowed:
        return None
    w = _format_waiver(row, as_of_date=as_of_date)
    w["events"] = ten.q_raw(
        "SELECT id, waiver_id, org_id, event_type, actor, details, created_at "
        "FROM risk_waiver_events WHERE org_id=? AND waiver_id=? ORDER BY id DESC",
        (int(row["org_id"]), int(waiver_id)),
    )
    return w


def list_org_waivers(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    status: str = "",
    expiry_bucket: str = "",
    severity: str = "",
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
        return {
            "waivers": [],
            "summary": _empty_summary(),
        }

    rows: list[dict[str, Any]] = []
    for oid in org_ids:
        rows.extend(
            ten.q_raw("SELECT * FROM risk_waivers WHERE org_id=? ORDER BY id DESC", (oid,))
        )
    rows.sort(key=lambda r: int(r["id"]), reverse=True)

    all_formatted = [_format_waiver(r, as_of_date=as_of_date) for r in rows]

    st_f = str(status or "").strip().lower()
    bkt_f = str(expiry_bucket or "").strip().lower()
    sev_f = str(severity or "").strip().lower()
    q_f = str(q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for w in all_formatted:
        if st_f and w["status"] != st_f and w["effective_status"] != st_f:
            continue
        if bkt_f and w["expiry_bucket"] != bkt_f:
            continue
        if sev_f and w["risk_severity"] != sev_f:
            continue
        if q_f:
            hay = " ".join([
                w["waiver_code"],
                w["title"],
                w["policy_or_control_ref"],
                w["scope_assets"],
                w["compensating_controls"],
                w["linked_finding_ref"],
                w["requested_by"],
                w["decided_by"],
            ]).lower()
            if q_f not in hay:
                continue
        filtered.append(w)

    summary = _compute_summary(filtered)
    return {
        "waivers": filtered,
        "summary": summary,
    }


def _empty_summary() -> dict[str, int]:
    return {
        "total": 0,
        "pending": 0,
        "approved": 0,
        "rejected": 0,
        "revoked": 0,
        "expired_status": 0,
        "bucket_active": 0,
        "bucket_expiring_30d": 0,
        "bucket_expiring_14d": 0,
        "bucket_expired": 0,
        "hard_expiry_alerts": 0,
        "poam_linked": 0,
        "evidence_emitted": 0,
    }


def _compute_summary(waivers: list[dict[str, Any]]) -> dict[str, int]:
    s = _empty_summary()
    s["total"] = len(waivers)
    for w in waivers:
        st = w["status"]
        if st == "pending":
            s["pending"] += 1
        elif st == "approved":
            s["approved"] += 1
        elif st == "rejected":
            s["rejected"] += 1
        elif st == "revoked":
            s["revoked"] += 1
        elif st == "expired":
            s["expired_status"] += 1

        bkt = w["expiry_bucket"]
        if bkt == "active":
            s["bucket_active"] += 1
        elif bkt == "expiring_30d":
            s["bucket_expiring_30d"] += 1
        elif bkt == "expiring_14d":
            s["bucket_expiring_14d"] += 1
        elif bkt == "expired":
            s["bucket_expired"] += 1

        if w["hard_expiry_alert"]:
            s["hard_expiry_alerts"] += 1
        if w["linked_poam_id"] is not None:
            s["poam_linked"] += 1
        if w["evidence_artifact_id"] is not None:
            s["evidence_emitted"] += 1
    return s


# ---------------------------------------------------------------- Exports

def build_csv_export(waivers: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "waiver_code",
        "org_id",
        "title",
        "policy_or_control_ref",
        "scope_assets",
        "risk_severity",
        "status",
        "effective_status",
        "expires_at",
        "expiry_bucket",
        "days_until_expiry",
        "hard_expiry_alert",
        "compensating_controls",
        "business_justification",
        "linked_finding_ref",
        "linked_poam_id",
        "requested_by",
        "requested_at",
        "decided_by",
        "decided_at",
        "decision_rationale",
        "evidence_artifact_id",
        "report_sha256",
    ])
    for w in waivers:
        writer.writerow([
            _csv_safe(w["waiver_code"]),
            _csv_safe(w["org_id"]),
            _csv_safe(w["title"]),
            _csv_safe(w["policy_or_control_ref"]),
            _csv_safe(w["scope_assets"]),
            _csv_safe(w["risk_severity"]),
            _csv_safe(w["status"]),
            _csv_safe(w["effective_status"]),
            _csv_safe(w["expires_at"]),
            _csv_safe(w["expiry_bucket"]),
            _csv_safe(w["days_until_expiry"]),
            _csv_safe("yes" if w["hard_expiry_alert"] else "no"),
            _csv_safe(w["compensating_controls"]),
            _csv_safe(w["business_justification"]),
            _csv_safe(w["linked_finding_ref"]),
            _csv_safe(w["linked_poam_id"]),
            _csv_safe(w["requested_by"]),
            _csv_safe(w["requested_at"]),
            _csv_safe(w["decided_by"]),
            _csv_safe(w["decided_at"]),
            _csv_safe(w["decision_rationale"]),
            _csv_safe(w["evidence_artifact_id"]),
            _csv_safe(w["report_sha256"]),
        ])
    return buf.getvalue()


def build_json_export(org_id: int, data: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "schema": "mmit.risk_waiver_register.v1",
        "org_id": int(org_id),
        "nist_controls": list(NIST_CONTROLS),
        "summary": data["summary"],
        "waivers": data["waivers"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def build_certificate_pdf(waiver: dict[str, Any], *, actor: str = "system") -> bytes:
    """Build an offline ReportLab PDF Waiver Decision Certificate (NIST PM-9 / CA-5)."""
    cols = [
        SimpleNamespace(key="field", label="Attribute", type="text", width=155),
        SimpleNamespace(key="value", label="Recorded Value", type="text", width=525),
    ]
    rows = [
        {"field": "Waiver Code", "value": waiver["waiver_code"]},
        {"field": "Title", "value": waiver["title"]},
        {"field": "Policy / Control Reference", "value": waiver["policy_or_control_ref"]},
        {"field": "Scope / Assets", "value": waiver["scope_assets"] or "-"},
        {"field": "Risk Severity", "value": waiver["risk_severity"].upper()},
        {"field": "Workflow Status", "value": f"{waiver['status']} (effective: {waiver['effective_status']})"},
        {"field": "Hard Expiration (UTC)", "value": f"{waiver['expires_at']} ({waiver['expiry_bucket']})"},
        {"field": "Compensating Controls", "value": waiver["compensating_controls"]},
        {"field": "Business Justification", "value": waiver["business_justification"] or "-"},
        {"field": "Linked Finding / POA&M", "value": f"Finding: {waiver['linked_finding_ref'] or '-'} | POA&M: {waiver['linked_poam_id'] or '-'}"},
        {"field": "Requested By / At", "value": f"{waiver['requested_by']} @ {waiver['requested_at']}"},
        {"field": "Decided By / At", "value": f"{waiver['decided_by'] or '-'} @ {waiver['decided_at'] or '-'}"},
        {"field": "Decision Rationale", "value": waiver["decision_rationale"] or "-"},
        {"field": "Evidence Vault Artifact", "value": f"#{waiver['evidence_artifact_id']} (NIST PM-9 / CA-5)" if waiver["evidence_artifact_id"] else "Pending decision"},
    ]
    digest = str(waiver.get("report_sha256") or "") or hashlib.sha256(
        json.dumps(waiver, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    ts = now()
    filters_desc = [
        f"Waiver {waiver['waiver_code']} — Status: {waiver['status']} (Effective: {waiver['effective_status']})",
        f"Policy / Control: {waiver['policy_or_control_ref']} | Severity: {waiver['risk_severity'].upper()} | Expires: {waiver['expires_at']}",
        f"NIST Controls: {', '.join(NIST_CONTROLS)} | Evidence Artifact: {waiver['evidence_artifact_id'] or 'pending'}",
        f"Requested By: {waiver['requested_by']} | Decided By: {waiver['decided_by'] or 'pending'}",
    ]
    meta = {
        "title": f"Risk Waiver Decision Certificate (NIST PM-9 / CA-5) — {waiver['waiver_code']}",
        "key": f"risk-waiver-{waiver['id']}",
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


# ---------------------------------------------------------------- Web UI Routes

@router.get("/compliance/risk-waivers", response_class=HTMLResponse)
def ui_risk_waivers(
    request: Request,
    org_id: str = "",
    waiver_id: str = "",
    status: str = "",
    expiry_bucket: str = "",
    severity: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, org_choices = _resolve_web_org(u, req_oid)

    st_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    bkt_clean = expiry_bucket.strip().lower() if expiry_bucket.strip().lower() in VALID_EXPIRY_BUCKETS else ""
    sev_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_clean = q.strip()[:120]

    data = list_org_waivers(
        {active_org},
        target_org=active_org,
        status=st_clean,
        expiry_bucket=bkt_clean,
        severity=sev_clean,
        q_text=q_clean,
    )

    selected_waiver = None
    if str(waiver_id or "").isdigit():
        selected_waiver = load_waiver_for_orgs(int(waiver_id), {active_org})
    if selected_waiver is None and data["waivers"]:
        selected_waiver = load_waiver_for_orgs(data["waivers"][0]["id"], {active_org})

    org_poams = ten.q_raw(
        "SELECT id, item_key, weakness FROM poam_items WHERE org_id=? ORDER BY LOWER(item_key), id",
        (active_org,),
    )

    return render(
        request,
        "risk_waivers.html",
        u,
        active_org=active_org,
        org_choices=org_choices,
        can_write=_can_write(u),
        waivers=data["waivers"],
        summary=data["summary"],
        selected_waiver=selected_waiver,
        org_poams=org_poams,
        status=st_clean,
        expiry_bucket=bkt_clean,
        severity=sev_clean,
        q=q_clean,
        statuses=VALID_STATUSES,
        expiry_buckets=VALID_EXPIRY_BUCKETS,
        severities=VALID_SEVERITIES,
        decisions=DECIDABLE_DECISIONS,
        msg=msg,
        err=err,
    )


@router.post("/compliance/risk-waivers/create")
def ui_create_waiver(
    request: Request,
    org_id: str = Form(default=""),
    title: str = Form(default=""),
    policy_or_control_ref: str = Form(default=""),
    scope_assets: str = Form(default=""),
    risk_severity: str = Form(default="medium"),
    business_justification: str = Form(default=""),
    compensating_controls: str = Form(default=""),
    linked_finding_ref: str = Form(default=""),
    linked_poam_id: str = Form(default=""),
    expires_at: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    poam_int = int(linked_poam_id) if str(linked_poam_id or "").isdigit() else None
    actor = str(u.get("username") or "user")
    try:
        waiver, _ = create_waiver(
            active_org,
            title=title,
            policy_or_control_ref=policy_or_control_ref,
            scope_assets=scope_assets,
            risk_severity=risk_severity,
            business_justification=business_justification,
            compensating_controls=compensating_controls,
            linked_finding_ref=linked_finding_ref,
            linked_poam_id=poam_int,
            expires_at=expires_at,
            requested_by=actor,
        )
        audit(
            u,
            "compliance.risk_waivers.create",
            target=f"waiver={waiver['waiver_code']} id={waiver['id']} org={active_org}",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return RedirectResponse(
        f"/compliance/risk-waivers?org_id={active_org}&waiver_id={waiver['id']}&msg=Risk+waiver+created",
        status_code=303,
    )


@router.post("/compliance/risk-waivers/{waiver_id}/decide")
def ui_decide_waiver(
    waiver_id: int,
    request: Request,
    org_id: str = Form(default=""),
    decision: str = Form(...),
    decision_rationale: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")
    try:
        waiver = decide_waiver(
            active_org,
            waiver_id,
            decision=decision,
            rationale=decision_rationale,
            actor=actor,
        )
        audit(
            u,
            "compliance.risk_waivers.decide",
            target=(
                f"waiver={waiver['waiver_code']} id={waiver['id']} decision={waiver['status']} "
                f"artifact={waiver['evidence_artifact_id']} org={active_org}"
            ),
        )
    except SeparationOfDutiesError as exc:
        audit(
            u,
            "compliance.risk_waivers.sod_violation",
            target=f"waiver_id={waiver_id} actor={actor} org={active_org}",
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404 if "not found" in str(exc).lower() else 400, detail=str(exc))
    return RedirectResponse(
        f"/compliance/risk-waivers?org_id={active_org}&waiver_id={waiver['id']}&msg=Waiver+{waiver['status']}",
        status_code=303,
    )


@router.post("/compliance/risk-waivers/{waiver_id}/promote-poam")
def ui_promote_poam(
    waiver_id: int,
    request: Request,
    org_id: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")
    try:
        waiver, already_linked = promote_waiver_to_poam(active_org, waiver_id, actor=actor)
        audit(
            u,
            "compliance.risk_waivers.promote_poam",
            target=(
                f"waiver={waiver['waiver_code']} id={waiver['id']} poam={waiver['linked_poam_id']} "
                f"reused={int(already_linked)} org={active_org}"
            ),
        )
    except ValueError as exc:
        raise HTTPException(status_code=404 if "not found" in str(exc).lower() else 400, detail=str(exc))
    return RedirectResponse(
        f"/compliance/risk-waivers?org_id={active_org}&waiver_id={waiver['id']}&msg=POA%26M+linked",
        status_code=303,
    )


@router.get("/compliance/risk-waivers/export.csv")
def ui_export_csv(
    org_id: str = "",
    status: str = "",
    expiry_bucket: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    data = list_org_waivers(
        {active_org},
        target_org=active_org,
        status=status.strip().lower() if status.strip().lower() in VALID_STATUSES else "",
        expiry_bucket=expiry_bucket.strip().lower() if expiry_bucket.strip().lower() in VALID_EXPIRY_BUCKETS else "",
        severity=severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else "",
        q_text=q.strip()[:120],
    )
    csv_body = build_csv_export(data["waivers"])
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="risk-waivers-org-{active_org}.csv"'},
    )


@router.get("/compliance/risk-waivers/export.json")
def ui_export_json(
    org_id: str = "",
    status: str = "",
    expiry_bucket: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    data = list_org_waivers(
        {active_org},
        target_org=active_org,
        status=status.strip().lower() if status.strip().lower() in VALID_STATUSES else "",
        expiry_bucket=expiry_bucket.strip().lower() if expiry_bucket.strip().lower() in VALID_EXPIRY_BUCKETS else "",
        severity=severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else "",
        q_text=q.strip()[:120],
    )
    payload = build_json_export(active_org, data)
    return JSONResponse(
        payload,
        headers={"Content-Disposition": f'attachment; filename="risk-waivers-org-{active_org}.json"'},
    )


@router.get("/compliance/risk-waivers/{waiver_id}/certificate.pdf")
def ui_certificate_pdf(
    waiver_id: int,
    org_id: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    waiver = load_waiver_for_orgs(waiver_id, {active_org})
    if not waiver:
        raise HTTPException(status_code=404, detail="Risk waiver not found in organization")
    pdf_bytes = build_certificate_pdf(waiver, actor=str(u.get("username") or "user"))
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="risk-waiver-{waiver["waiver_code"]}.pdf"'
        },
    )


# ---------------------------------------------------------------- REST API v1

@router.get("/api/v1/compliance/risk-waivers")
def api_list_risk_waivers(
    request: Request,
    org_id: Optional[int] = None,
    status: str = "",
    expiry_bucket: str = "",
    severity: str = "",
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    st_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    bkt_clean = expiry_bucket.strip().lower() if expiry_bucket.strip().lower() in VALID_EXPIRY_BUCKETS else ""
    sev_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""

    data = list_org_waivers(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        status=st_clean,
        expiry_bucket=bkt_clean,
        severity=sev_clean,
        q_text=q.strip()[:120],
    )
    resp = apiq.listing_py(
        request,
        tok,
        "risk_waivers",
        data["waivers"],
        COLS_RISK_WAIVERS,
        KEEP_RISK_WAIVERS,
    )
    payload = json.loads(resp.body)
    payload["summary"] = data["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/compliance/risk-waivers")
def api_create_risk_waiver(
    request: Request,
    body: RiskWaiverCreateIn,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")

    # Enforce human-in-UI approval guard on API mutations.
    if body.status and body.status.strip().lower() != "pending":
        raise ApiError(
            403,
            "human_approval_required",
            "Final waiver decisions (approve/reject/revoke) must be completed by a human reviewer in the web UI.",
        )
    if body.action and body.action.strip().lower() in ("approve", "approved", "reject", "rejected", "revoke", "revoked", "decide"):
        raise ApiError(
            403,
            "human_approval_required",
            "Final waiver decisions (approve/reject/revoke) must be completed by a human reviewer in the web UI.",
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
        waiver, replayed = create_waiver(
            target_org,
            title=body.title,
            policy_or_control_ref=body.policy_or_control_ref,
            scope_assets=body.scope_assets,
            risk_severity=body.risk_severity,
            business_justification=body.business_justification,
            compensating_controls=body.compensating_controls,
            linked_finding_ref=body.linked_finding_ref,
            linked_poam_id=body.linked_poam_id,
            expires_at=body.expires_at,
            requested_by=actor,
            idem_key=idem_key,
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))

    apiq.log_read(tok, "compliance/risk-waivers", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotency-Replayed"] = "true"
    return JSONResponse(
        {
            "item": waiver,
            "replayed": replayed,
        },
        status_code=200 if replayed else 201,
        headers=hdrs,
    )


migrate()


def audit_risk_waiver_expiry_sod() -> dict:
    """NIST SP 800-53 CA-5 / PM-9 & SOC 2 CC3.2 Risk Waiver Expiry, Compensating Controls & SoD Auditor."""
    from datetime import date, datetime, timezone
    from ..db import q as _q

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    today = now_dt.date()

    try:
        waivers = _q("SELECT id, title, risk_severity, compensating_controls, expires_at, status, requested_by, decided_by FROM risk_waivers")
    except Exception:
        waivers = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append({"severity": severity, "control": control, "code": code, "resource": resource, "detail": detail, "remediation": remediation})

    for w in waivers:
        wid = w.get("id")
        wt = str(w.get("title") or f"waiver-{wid}")
        st = str(w.get("status") or "pending").strip().lower()
        exp = str(w.get("expires_at") or "").strip()[:10]
        if st == "approved" and exp:
            try:
                if today > date.fromisoformat(exp):
                    _add("critical", "NIST CA-5 / PM-9", "RISK_WAIVER_EXPIRED", f"risk_waiver:{wid}:{wt}",
                         f"Approved risk waiver '{wt}' expired on {exp} without remediation or formal renewal.",
                         "Remediate the underlying finding immediately or submit a new time-bounded AO risk acceptance.")
            except Exception:
                pass
        req = str(w.get("requested_by") or "").strip().lower()
        dec = str(w.get("decided_by") or "").strip().lower()
        if req and dec and req == dec and req != "system":
            _add("critical", "NIST AC-5 / Risk SoD", "RISK_WAIVER_SOD_SELF_APPROVAL", f"risk_waiver:{wid}:{wt}",
                 f"Risk waiver '{wt}' was self-approved by requester '{req}'.",
                 "Require an independent Authorizing Official (AO) or CISO sign-off on all risk waivers.")
        if str(w.get("risk_severity") or "").strip().lower() in ("high", "critical") and not str(w.get("compensating_controls") or "").strip():
            _add("high", "NIST PM-9 / SOC 2 CC3.2", "RISK_WAIVER_NO_COMPENSATING_CONTROLS", f"risk_waiver:{wid}:{wt}",
                 f"High/Critical risk waiver '{wt}' has no documented compensating controls.",
                 "Specify enforceable compensating controls and monitoring before granting risk acceptance.")

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    return {
        "audited_at": now_iso,
        "frameworks": ["NIST SP 800-53 CA-5 / PM-9 / AC-5", "SOC 2 CC3.2 Risk Acceptance Governance", "FedRAMP Deviation & Risk Waiver Policy"],
        "summary": {"score": score, "grade": grade, "waivers_audited": len(waivers), "findings_total": len(findings), "severity_counts": sev_counts},
        "findings": findings,
    }


def _risk_waiver_expiry_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Risk Waiver Expiry, Compensating Controls & SoD Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** waivers={s['waivers_audited']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "", "| Severity | Control | Code | Resource | Detail |", "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | NIST CA-5 / PM-9 | CLEAN | risk_waivers | Zero expired risk waivers, self-approvals, or uncompensated high-risk waivers |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/risk-waiver-expiry-audit")
def api_risk_waiver_expiry_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require, user
    from . import apiq
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        require(user(request), "Admin", "ISSO", "Auditor", "Server", "Network")
    report = audit_risk_waiver_expiry_sod()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_risk_waiver_expiry_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
