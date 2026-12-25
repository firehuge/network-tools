"""Incident Response Runbooks & Tabletop Exercise Tracker (NIST SP 800-53 IR-3 / IR-4).

Org-scoped incident response playbooks (4 built-in alphabetical templates +
custom org playbooks), DFARS 7012 72-hour reporting clock tracking, step-by-step
execution checklists with owners/timestamps/notes, and Tabletop After-Action
Reports (AAR) that automatically emit secret-redacted SHA-256 IR-3/IR-4
evidence into 'evidence_vault_artifacts', 'evidence_vault_links', and
'auto_evidence_events'.

Offline-first, strict CSP, WCAG 2.1 AA, strict org tenancy, formula-safe
CSV/JSON/PDF exports, and versioned REST API v1.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import re
from types import SimpleNamespace
from typing import Any, Iterable, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db
from .. import main as _main
from ..db import now
from ..main import audit, render, require, user
from .. import exports_pdf
from . import apiq, auto_evidence, tenancy as ten
from .apiq import ApiError

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS ir_runbooks (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    slug TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    severity TEXT NOT NULL DEFAULT 'high',
    dfars_72h_applicable INTEGER NOT NULL DEFAULT 0,
    owner TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    steps_json TEXT NOT NULL DEFAULT '[]',
    is_builtin INTEGER NOT NULL DEFAULT 0,
    idem_key TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ir_runbooks_org ON ir_runbooks(org_id, title);
CREATE UNIQUE INDEX IF NOT EXISTS ux_ir_runbooks_org_slug ON ir_runbooks(org_id, slug) WHERE slug != '';
CREATE INDEX IF NOT EXISTS ix_ir_runbooks_idem ON ir_runbooks(org_id, idem_key);

CREATE TABLE IF NOT EXISTS ir_exercises (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    runbook_id INTEGER NOT NULL,
    runbook_title TEXT NOT NULL DEFAULT '',
    run_type TEXT NOT NULL DEFAULT 'tabletop',
    title TEXT NOT NULL DEFAULT '',
    incident_ref TEXT NOT NULL DEFAULT '',
    dfars_72h_applicable INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    dfars_deadline_at TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'in_progress',
    facilitator TEXT NOT NULL DEFAULT '',
    participants TEXT NOT NULL DEFAULT '',
    checklist_state_json TEXT NOT NULL DEFAULT '[]',
    aar_summary TEXT NOT NULL DEFAULT '',
    lessons_learned TEXT NOT NULL DEFAULT '',
    follow_up_actions TEXT NOT NULL DEFAULT '',
    evidence_artifact_id INTEGER,
    evidence_controls_json TEXT NOT NULL DEFAULT '[]',
    report_sha256 TEXT NOT NULL DEFAULT '',
    idem_key TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    completed_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ir_exercises_org ON ir_exercises(org_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_ir_exercises_runbook ON ir_exercises(org_id, runbook_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_ir_exercises_idem ON ir_exercises(org_id, idem_key);
"""

READ_ROLES = ("ISSO", "Auditor", "Server", "Network")
WRITE_ROLES = ("ISSO", "Server", "Network")

VALID_CATEGORIES = ("availability", "general", "identity", "malware", "network")
VALID_SEVERITIES = ("critical", "high", "low", "medium")
VALID_RUN_TYPES = ("live_incident", "tabletop")
VALID_EXERCISE_STATUSES = ("completed", "in_progress")
VALID_STEP_STATUSES = ("completed", "in_progress", "pending", "skipped")
VALID_PHASES = ("Detection", "Containment", "Eradication", "Recovery", "Post-Incident")

_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SLUG_RE = re.compile(r"[^a-z0-9]+")

# Alphabetical by title (4 built-in org-scoped playbooks)
BUILTIN_RUNBOOKS: tuple[dict[str, Any], ...] = (
    {
        "slug": "credential-compromise",
        "title": "Credential Compromise",
        "category": "identity",
        "severity": "critical",
        "dfars_72h_applicable": 1,
        "owner": "ISSO",
        "description": (
            "Respond to suspected or confirmed compromise of privileged, user, "
            "or service credentials, including MFA bypass and session hijacking."
        ),
        "steps": [
            {
                "step_id": "step-1",
                "order": 1,
                "phase": "Detection",
                "title": "Confirm anomalous sign-in and scope affected accounts",
                "guidance": "Correlate IdP sign-in logs, MFA challenges, and audit events to identify compromised identities and blast radius.",
                "default_owner": "SOC / ISSO",
            },
            {
                "step_id": "step-2",
                "order": 2,
                "phase": "Containment",
                "title": "Revoke active sessions, tokens, and disable compromised credentials",
                "guidance": "Invalidate SSO/OIDC sessions, revoke API keys/PATs, and suspend affected accounts while preserving audit logs.",
                "default_owner": "Identity Admin",
            },
            {
                "step_id": "step-3",
                "order": 3,
                "phase": "Eradication",
                "title": "Rotate secrets and remove unauthorized persistence",
                "guidance": "Rotate passwords, MFA factors, SSH keys, and service tokens; verify no unauthorized OAuth apps or role grants remain.",
                "default_owner": "Identity Admin",
            },
            {
                "step_id": "step-4",
                "order": 4,
                "phase": "Recovery",
                "title": "Re-enable verified accounts under hardened MFA policy",
                "guidance": "Restore access with phishing-resistant MFA verified out-of-band and monitor authentication telemetry for 72 hours.",
                "default_owner": "ISSO",
            },
            {
                "step_id": "step-5",
                "order": 5,
                "phase": "Post-Incident",
                "title": "Assess DFARS 7012 72-hour reporting and complete AAR",
                "guidance": "Determine whether covered defense information (CDI/CUI) was impacted, file within 72 hours if applicable, and seal IR-3/IR-4 AAR.",
                "default_owner": "ISSO",
            },
        ],
    },
    {
        "slug": "ddos-service-availability",
        "title": "DDoS / Service Availability",
        "category": "availability",
        "severity": "high",
        "dfars_72h_applicable": 0,
        "owner": "Network Lead",
        "description": (
            "Mitigate volumetric, protocol, or application-layer denial-of-service "
            "events degrading public or internal service availability."
        ),
        "steps": [
            {
                "step_id": "step-1",
                "order": 1,
                "phase": "Detection",
                "title": "Validate traffic anomaly and classify attack vector",
                "guidance": "Inspect edge flow telemetry, SYN/HTTP error rates, and saturation metrics to distinguish volumetric vs. L7 flood.",
                "default_owner": "Network Lead",
            },
            {
                "step_id": "step-2",
                "order": 2,
                "phase": "Containment",
                "title": "Engage upstream scrubbing and apply edge rate-limiting",
                "guidance": "Activate ISP/WAF DDoS mitigation profiles, geo/ASN throttles, and connection limits on exposed VIPs.",
                "default_owner": "Network Lead",
            },
            {
                "step_id": "step-3",
                "order": 3,
                "phase": "Eradication",
                "title": "Tune filtering signatures and shed non-critical load",
                "guidance": "Refine L7 challenge rules, block confirmed botnet sources, and isolate origin infrastructure from direct IP reachability.",
                "default_owner": "Server / Network",
            },
            {
                "step_id": "step-4",
                "order": 4,
                "phase": "Recovery",
                "title": "Restore full service capacity and verify health probes",
                "guidance": "Gradually relax emergency blocks while validating latency, error budgets, and synthetic availability checks.",
                "default_owner": "Server Lead",
            },
            {
                "step_id": "step-5",
                "order": 5,
                "phase": "Post-Incident",
                "title": "Document capacity gaps and publish IR-3/IR-4 AAR",
                "guidance": "Capture peak bandwidth/RPS metrics, update mitigation runbook thresholds, and record lessons learned.",
                "default_owner": "Incident Commander",
            },
        ],
    },
    {
        "slug": "firewall-misconfiguration-exposure",
        "title": "Firewall Misconfiguration / Exposure",
        "category": "network",
        "severity": "high",
        "dfars_72h_applicable": 1,
        "owner": "Firewall Admin",
        "description": (
            "Contain and remediate unintended firewall rule exposure (e.g., "
            "any-to-any permits, exposed management ports 22/23/80/3389, or "
            "policy drift) and assess unauthorized access."
        ),
        "steps": [
            {
                "step_id": "step-1",
                "order": 1,
                "phase": "Detection",
                "title": "Identify exposed rules, ports, and exposure window",
                "guidance": "Diff active firewall policy against last known-good configuration and determine exact start time of the exposure.",
                "default_owner": "Firewall Admin",
            },
            {
                "step_id": "step-2",
                "order": 2,
                "phase": "Containment",
                "title": "Roll back or restrict offending rule via emergency change",
                "guidance": "Apply least-privilege replacement or roll back to validated baseline while capturing pre-rollback rule hit counts.",
                "default_owner": "Firewall Admin",
            },
            {
                "step_id": "step-3",
                "order": 3,
                "phase": "Eradication",
                "title": "Audit firewall and host logs for unauthorized connections",
                "guidance": "Review session logs, IDS alerts, and target host auth logs across the exposure window for probing or lateral movement.",
                "default_owner": "ISSO",
            },
            {
                "step_id": "step-4",
                "order": 4,
                "phase": "Recovery",
                "title": "Verify rule hygiene and pre-flight policy checks",
                "guidance": "Run N-07 rule hygiene and N-08 policy diff verification to confirm zero unintended exposures remain.",
                "default_owner": "Firewall Admin",
            },
            {
                "step_id": "step-5",
                "order": 5,
                "phase": "Post-Incident",
                "title": "Evaluate DFARS 72h reporting obligation and close AAR",
                "guidance": "If unauthorized access to CUI boundary occurred, initiate 72h reporting workflow and emit IR-3/IR-4 AAR evidence.",
                "default_owner": "ISSO",
            },
        ],
    },
    {
        "slug": "ransomware-containment-recovery",
        "title": "Ransomware Containment & Recovery",
        "category": "malware",
        "severity": "critical",
        "dfars_72h_applicable": 1,
        "owner": "Incident Commander",
        "description": (
            "Rapidly isolate ransomware encryption activity, preserve forensic "
            "artifacts, track DFARS 7012 72-hour reporting, and recover from "
            "verified clean CP-9 backups."
        ),
        "steps": [
            {
                "step_id": "step-1",
                "order": 1,
                "phase": "Detection",
                "title": "Confirm ransomware indicators and declare incident severity",
                "guidance": "Validate ransom note, mass file encryption, or EDR alerts; open incident command bridge and start DFARS 72h clock.",
                "default_owner": "Incident Commander",
            },
            {
                "step_id": "step-2",
                "order": 2,
                "phase": "Containment",
                "title": "Isolate infected hosts, segments, and immutable backup vaults",
                "guidance": "Quarantine affected endpoints/VLANs, block C2 egress, disable compromised AD accounts, and verify offline backup isolation.",
                "default_owner": "Network / Server Lead",
            },
            {
                "step_id": "step-3",
                "order": 3,
                "phase": "Eradication",
                "title": "Preserve forensic images and remove malicious persistence",
                "guidance": "Capture volatile memory/disk artifacts, identify initial access vector, and rebuild compromised hosts from clean gold images.",
                "default_owner": "ISSO / Server Lead",
            },
            {
                "step_id": "step-4",
                "order": 4,
                "phase": "Recovery",
                "title": "Restore from CP-9 verified clean backups in staged waves",
                "guidance": "Validate backup integrity hashes before restore, reset krbtgt/privileged credentials, and bring critical services online incrementally.",
                "default_owner": "Server Lead",
            },
            {
                "step_id": "step-5",
                "order": 5,
                "phase": "Post-Incident",
                "title": "Submit DFARS 7012 72-hour report (if CUI/CDI impacted)",
                "guidance": "Complete mandatory cyber incident notification within 72 hours of discovery and preserve media per contractual clauses.",
                "default_owner": "ISSO",
            },
            {
                "step_id": "step-6",
                "order": 6,
                "phase": "Post-Incident",
                "title": "Finalize After-Action Report and emit IR-3/IR-4 evidence",
                "guidance": "Document root cause, timeline, recovery RTO/RPO, and follow-up POA&M actions; seal SHA-256 AAR into Evidence Vault.",
                "default_owner": "Incident Commander",
            },
        ],
    },
)


def migrate() -> None:
    for tbl in ("ir_runbooks", "ir_exercises"):
        if tbl not in ten.ORG_TABLES:
            ten.ORG_TABLES.append(tbl)
    with db.conn() as c:
        c.executescript(SCHEMA)
    ten._tables.clear()


# ---------------------------------------------------------------- API v1 columns & models

COLS_IR_EXERCISES = [
    ("id", "Exercise or live IR run ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("runbook_id", "Linked IR runbook ID", "int"),
    ("runbook_title", "Linked IR runbook title", "text"),
    ("run_type", "Execution type (tabletop or live_incident)", "text"),
    ("title", "Exercise or incident run title", "text"),
    ("incident_ref", "Optional ticket or DFARS incident reference", "text"),
    ("dfars_72h_applicable", "Whether DFARS 7012 72-hour reporting clock applies", "bool"),
    ("started_at", "UTC timestamp when the run started", "text"),
    ("dfars_deadline_at", "UTC DFARS 72-hour reporting deadline when applicable", "text"),
    ("dfars_clock_status", "Computed DFARS 72h clock status (not_applicable|on_track|urgent_lt_24h|overdue|completed)", "text"),
    ("status", "Run status (in_progress or completed)", "text"),
    ("facilitator", "Exercise facilitator or incident commander", "text"),
    ("participants", "Comma-separated participants", "text"),
    ("steps_total", "Total checklist steps in this run", "int"),
    ("steps_completed", "Completed checklist steps in this run", "int"),
    ("aar_summary", "After-Action Report executive summary", "text"),
    ("lessons_learned", "After-Action Report lessons learned", "text"),
    ("follow_up_actions", "After-Action Report follow-up actions", "text"),
    ("evidence_artifact_id", "Evidence Vault artifact ID when IR-3/IR-4 evidence is emitted", "int"),
    ("evidence_controls", "Comma-separated NIST SP 800-53 controls linked (IR-3, IR-4)", "text"),
    ("report_sha256", "Deterministic SHA-256 hex digest of canonical AAR evidence", "text"),
    ("created_by", "Actor who initiated the run", "text"),
    ("completed_at", "UTC completion timestamp", "text"),
    ("updated_at", "UTC last updated timestamp", "text"),
]
KEEP_IR_EXERCISES = {c[0] for c in COLS_IR_EXERCISES}


class IrRunbookStepIn(BaseModel):
    phase: str = Field(default="Detection", max_length=32)
    title: str = Field(..., min_length=2, max_length=200)
    guidance: str = Field(default="", max_length=800)
    default_owner: str = Field(default="", max_length=120)


class IrStepUpdateIn(BaseModel):
    step_id: str = Field(..., min_length=1, max_length=64)
    status: str = Field(default="completed", max_length=32)
    owner: str = Field(default="", max_length=120)
    notes: str = Field(default="", max_length=1000)


class IrRunbookActionIn(BaseModel):
    action: str = Field(
        default="start_exercise",
        description="Operation to perform: create_runbook, start_exercise, or complete_exercise",
        max_length=32,
    )
    org_id: Optional[int] = Field(default=None, description="Target organization ID within token scope")
    # create_runbook fields
    title: str = Field(default="", max_length=200)
    category: str = Field(default="general", max_length=32)
    severity: str = Field(default="high", max_length=16)
    dfars_72h_applicable: bool = Field(default=False)
    owner: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=1000)
    steps: list[IrRunbookStepIn] = Field(default_factory=list)
    # start_exercise fields
    runbook_id: Optional[int] = Field(default=None)
    run_type: str = Field(default="tabletop", max_length=32)
    incident_ref: str = Field(default="", max_length=120)
    facilitator: str = Field(default="", max_length=120)
    participants: str = Field(default="", max_length=500)
    # complete_exercise fields
    exercise_id: Optional[int] = Field(default=None)
    aar_summary: str = Field(default="", max_length=4000)
    lessons_learned: str = Field(default="", max_length=4000)
    follow_up_actions: str = Field(default="", max_length=4000)
    step_updates: list[IrStepUpdateIn] = Field(default_factory=list)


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


def _parse_iso_utc(ts: str) -> Optional[dt.datetime]:
    raw = str(ts or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def _compute_dfars_deadline(started_at: str, applicable: bool) -> str:
    if not applicable:
        return ""
    base = _parse_iso_utc(started_at) or dt.datetime.now(dt.timezone.utc)
    deadline = base + dt.timedelta(hours=72)
    return deadline.strftime("%Y-%m-%dT%H:%M:%SZ")


def _dfars_clock_info(applicable: bool, deadline_at: str, status: str, as_of: Optional[dt.datetime] = None) -> dict[str, Any]:
    if not applicable:
        return {"status": "not_applicable", "hours_remaining": None, "label": "N/A"}
    if status == "completed":
        return {"status": "completed", "hours_remaining": 0.0, "label": "Completed"}
    dl = _parse_iso_utc(deadline_at)
    if not dl:
        return {"status": "on_track", "hours_remaining": 72.0, "label": "72.0h left"}
    ref = as_of or dt.datetime.now(dt.timezone.utc)
    hrs = round((dl - ref).total_seconds() / 3600.0, 1)
    if hrs < 0:
        return {"status": "overdue", "hours_remaining": hrs, "label": f"OVERDUE ({abs(hrs):.1f}h)"}
    if hrs <= 24.0:
        return {"status": "urgent_lt_24h", "hours_remaining": hrs, "label": f"URGENT ({hrs:.1f}h left)"}
    return {"status": "on_track", "hours_remaining": hrs, "label": f"{hrs:.1f}h left"}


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
        raise HTTPException(status_code=403, detail="Insufficient permissions for IR runbooks")
    if requested_org is not None:
        if int(requested_org) not in allowed:
            raise HTTPException(status_code=403, detail="Organization not in your allowed scope")
        active = int(requested_org)
    else:
        cur = u.get("active_org") or u.get("org_id")
        active = int(cur) if (cur is not None and int(cur) in allowed) else allowed[0]
    choices: list[dict[str, Any]] = []
    for oid in allowed:
        row = _q_one("SELECT id, name FROM orgs WHERE id=?", (oid,))
        choices.append({"id": oid, "name": str(row["name"]) if row else f"Org #{oid}"})
    choices.sort(key=lambda x: (x["name"].lower(), x["id"]))
    return active, choices


def _normalize_steps(raw_steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, st in enumerate(raw_steps[:50], start=1):
        title = auto_evidence._scrub_str(str(st.get("title") or "").strip(), max_len=200)
        if not title:
            continue
        phase = str(st.get("phase") or "Detection").strip()
        if phase not in VALID_PHASES:
            phase = "Detection"
        guidance = auto_evidence._scrub_str(str(st.get("guidance") or "").strip(), max_len=800)
        owner = auto_evidence._scrub_str(str(st.get("default_owner") or st.get("owner") or "").strip(), max_len=120)
        step_id = str(st.get("step_id") or f"step-{idx}").strip()[:64]
        out.append({
            "step_id": step_id,
            "order": len(out) + 1,
            "phase": phase,
            "title": title,
            "guidance": guidance,
            "default_owner": owner,
        })
    if not out:
        out.append({
            "step_id": "step-1",
            "order": 1,
            "phase": "Detection",
            "title": "Verify alert and open incident bridge",
            "guidance": "Validate scope, assign roles, and record initial timeline.",
            "default_owner": "Incident Commander",
        })
    return out


def _parse_steps_text(steps_text: str) -> list[dict[str, Any]]:
    """Parse newline-delimited 'Phase | Title | Default Owner | Guidance' lines."""
    parsed: list[dict[str, Any]] = []
    for line in (steps_text or "").splitlines():
        raw = line.strip()
        if not raw:
            continue
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) >= 2 and parts[0] in VALID_PHASES:
            phase = parts[0]
            title = parts[1]
            owner = parts[2] if len(parts) >= 3 else ""
            guidance = parts[3] if len(parts) >= 4 else ""
        else:
            phase = "Detection"
            title = parts[0]
            owner = parts[1] if len(parts) >= 2 else ""
            guidance = parts[2] if len(parts) >= 3 else ""
        parsed.append({"phase": phase, "title": title, "default_owner": owner, "guidance": guidance})
    return _normalize_steps(parsed)


def _format_runbook(row: dict[str, Any]) -> dict[str, Any]:
    try:
        steps = json.loads(row.get("steps_json") or "[]")
        if not isinstance(steps, list):
            steps = []
    except Exception:
        steps = []
    return {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "slug": str(row.get("slug") or ""),
        "title": str(row.get("title") or ""),
        "category": str(row.get("category") or "general"),
        "severity": str(row.get("severity") or "high"),
        "dfars_72h_applicable": bool(row.get("dfars_72h_applicable")),
        "owner": str(row.get("owner") or ""),
        "description": str(row.get("description") or ""),
        "steps": steps,
        "steps_count": len(steps),
        "is_builtin": bool(row.get("is_builtin")),
        "created_by": str(row.get("created_by") or "system"),
        "created_at": str(row.get("created_at") or ""),
        "updated_at": str(row.get("updated_at") or ""),
    }


def _format_exercise(row: dict[str, Any], as_of: Optional[dt.datetime] = None) -> dict[str, Any]:
    try:
        checklist = json.loads(row.get("checklist_state_json") or "[]")
        if not isinstance(checklist, list):
            checklist = []
    except Exception:
        checklist = []
    try:
        controls = json.loads(row.get("evidence_controls_json") or "[]")
        if not isinstance(controls, list):
            controls = []
    except Exception:
        controls = []
    dfars_app = bool(row.get("dfars_72h_applicable"))
    status = str(row.get("status") or "in_progress")
    deadline = str(row.get("dfars_deadline_at") or "")
    clock = _dfars_clock_info(dfars_app, deadline, status, as_of=as_of)
    completed_cnt = sum(1 for st in checklist if str(st.get("status") or "") == "completed")
    return {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "runbook_id": int(row["runbook_id"]),
        "runbook_title": str(row.get("runbook_title") or ""),
        "run_type": str(row.get("run_type") or "tabletop"),
        "title": str(row.get("title") or ""),
        "incident_ref": str(row.get("incident_ref") or ""),
        "dfars_72h_applicable": dfars_app,
        "started_at": str(row.get("started_at") or ""),
        "dfars_deadline_at": deadline,
        "dfars_clock_status": clock["status"],
        "dfars_clock_label": clock["label"],
        "dfars_hours_remaining": clock["hours_remaining"],
        "status": status,
        "facilitator": str(row.get("facilitator") or ""),
        "participants": str(row.get("participants") or ""),
        "checklist": checklist,
        "steps_total": len(checklist),
        "steps_completed": completed_cnt,
        "aar_summary": str(row.get("aar_summary") or ""),
        "lessons_learned": str(row.get("lessons_learned") or ""),
        "follow_up_actions": str(row.get("follow_up_actions") or ""),
        "evidence_artifact_id": int(row["evidence_artifact_id"]) if row.get("evidence_artifact_id") else None,
        "evidence_controls_list": [str(c) for c in controls],
        "evidence_controls": ", ".join(str(c) for c in controls),
        "report_sha256": str(row.get("report_sha256") or ""),
        "created_by": str(row.get("created_by") or "system"),
        "completed_at": str(row.get("completed_at") or ""),
        "updated_at": str(row.get("updated_at") or ""),
    }


# ---------------------------------------------------------------- Core Engine

def ensure_default_runbooks(org_id: int) -> list[dict[str, Any]]:
    """Idempotently seed the 4 built-in alphabetical IR playbooks for org_id."""
    oid = int(org_id)
    ts = now()
    with db.conn() as c:
        for tpl in BUILTIN_RUNBOOKS:
            c.execute(
                "INSERT OR IGNORE INTO ir_runbooks("
                "org_id, slug, title, category, severity, dfars_72h_applicable, owner, "
                "description, steps_json, is_builtin, idem_key, created_by, created_at, updated_at"
                ") VALUES(?,?,?,?,?,?,?,?,?,1,'','system',?,?)",
                (
                    oid,
                    tpl["slug"],
                    tpl["title"],
                    tpl["category"],
                    tpl["severity"],
                    int(tpl["dfars_72h_applicable"]),
                    tpl["owner"],
                    tpl["description"],
                    json.dumps(tpl["steps"], sort_keys=True),
                    ts,
                    ts,
                ),
            )
    rows = ten.q_raw(
        "SELECT * FROM ir_runbooks WHERE org_id=? ORDER BY LOWER(title) ASC, id ASC",
        (oid,),
    )
    return [_format_runbook(r) for r in rows]


def create_custom_runbook(
    org_id: int,
    *,
    title: str,
    category: str = "general",
    severity: str = "high",
    dfars_72h_applicable: bool = False,
    owner: str = "",
    description: str = "",
    steps: Optional[list[dict[str, Any]]] = None,
    actor: str = "system",
    idem_key: str = "",
) -> dict[str, Any]:
    oid = int(org_id)
    clean_idem = (idem_key or "").strip()[:128]
    if clean_idem:
        existing = _q_one(
            "SELECT * FROM ir_runbooks WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
            (oid, clean_idem))
        if existing:
            res = _format_runbook(existing)
            res["idempotent_replay"] = True
            return res

    clean_title = auto_evidence._scrub_str(str(title or "").strip(), max_len=200)
    if len(clean_title) < 2:
        raise ValueError("Runbook title must be at least 2 characters.")
    cat = str(category or "general").strip().lower()
    if cat not in VALID_CATEGORIES:
        cat = "general"
    sev = str(severity or "high").strip().lower()
    if sev not in VALID_SEVERITIES:
        sev = "high"
    clean_owner = auto_evidence._scrub_str(str(owner or "").strip(), max_len=120) or "ISSO"
    clean_desc = auto_evidence._scrub_str(str(description or "").strip(), max_len=1000)
    norm_steps = _normalize_steps(steps or [])
    ts = now()
    slug_base = _SLUG_RE.sub("-", clean_title.lower()).strip("-")[:48] or "runbook"
    slug = f"custom-{slug_base}-{hashlib.sha256(f'{oid}:{clean_title}:{ts}'.encode('utf-8')).hexdigest()[:8]}"

    with db.conn() as c:
        cur = c.execute(
            "INSERT INTO ir_runbooks("
            "org_id, slug, title, category, severity, dfars_72h_applicable, owner, "
            "description, steps_json, is_builtin, idem_key, created_by, created_at, updated_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,0,?,?,?,?)",
            (
                oid,
                slug,
                clean_title,
                cat,
                sev,
                1 if dfars_72h_applicable else 0,
                clean_owner,
                clean_desc,
                json.dumps(norm_steps, sort_keys=True),
                clean_idem,
                auto_evidence._scrub_str(str(actor or "system"), max_len=120),
                ts,
                ts,
            ),
        )
        new_id = int(cur.lastrowid)

    row = _q_one("SELECT * FROM ir_runbooks WHERE org_id=? AND id=?", (oid, new_id))
    res = _format_runbook(row)
    res["idempotent_replay"] = False
    return res


def start_exercise(
    org_id: int,
    *,
    runbook_id: int,
    run_type: str = "tabletop",
    title: str = "",
    incident_ref: str = "",
    facilitator: str = "",
    participants: str = "",
    actor: str = "system",
    idem_key: str = "",
) -> dict[str, Any]:
    oid = int(org_id)
    clean_idem = (idem_key or "").strip()[:128]
    if clean_idem:
        existing = _q_one(
            "SELECT * FROM ir_exercises WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
            (oid, clean_idem))
        if existing:
            res = _format_exercise(existing)
            res["idempotent_replay"] = True
            return res

    ensure_default_runbooks(oid)
    rb_row = _q_one(
        "SELECT * FROM ir_runbooks WHERE org_id=? AND id=?",
        (oid, int(runbook_id)))
    if not rb_row:
        raise ValueError("IR runbook not found in organization scope.")

    rb = _format_runbook(rb_row)
    rt = str(run_type or "tabletop").strip().lower()
    if rt not in VALID_RUN_TYPES:
        raise ValueError(f"Unsupported run_type '{rt}'. Must be tabletop or live_incident.")

    started = now()
    dfars_app = bool(rb["dfars_72h_applicable"])
    deadline = _compute_dfars_deadline(started, dfars_app)
    clean_title = auto_evidence._scrub_str(
        str(title or "").strip() or f"{rb['title']} ({'Tabletop' if rt == 'tabletop' else 'Live Incident'})",
        max_len=200,
    )
    clean_ref = auto_evidence._scrub_str(str(incident_ref or "").strip(), max_len=120)
    clean_fac = auto_evidence._scrub_str(str(facilitator or actor or "ISSO").strip(), max_len=120)
    clean_part = auto_evidence._scrub_str(str(participants or "").strip(), max_len=500)

    checklist = [
        {
            "step_id": str(st.get("step_id") or f"step-{i}"),
            "order": int(st.get("order") or i),
            "phase": str(st.get("phase") or "Detection"),
            "title": str(st.get("title") or ""),
            "guidance": str(st.get("guidance") or ""),
            "status": "pending",
            "owner": str(st.get("default_owner") or rb["owner"] or ""),
            "completed_at": "",
            "notes": "",
        }
        for i, st in enumerate(rb["steps"], start=1)
    ]

    with db.conn() as c:
        cur = c.execute(
            "INSERT INTO ir_exercises("
            "org_id, runbook_id, runbook_title, run_type, title, incident_ref, "
            "dfars_72h_applicable, started_at, dfars_deadline_at, status, "
            "facilitator, participants, checklist_state_json, aar_summary, "
            "lessons_learned, follow_up_actions, evidence_artifact_id, "
            "evidence_controls_json, report_sha256, idem_key, created_by, completed_at, updated_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,'in_progress',?,?,?,'','','',NULL,'[]','',?,?, '', ?)",
            (
                oid,
                int(rb["id"]),
                rb["title"],
                rt,
                clean_title,
                clean_ref,
                1 if dfars_app else 0,
                started,
                deadline,
                clean_fac,
                clean_part,
                json.dumps(checklist, sort_keys=True),
                clean_idem,
                auto_evidence._scrub_str(str(actor or "system"), max_len=120),
                started,
            ),
        )
        new_id = int(cur.lastrowid)

    row = _q_one("SELECT * FROM ir_exercises WHERE org_id=? AND id=?", (oid, new_id))
    res = _format_exercise(row)
    res["idempotent_replay"] = False
    return res


def update_exercise_step(
    org_id: int,
    exercise_id: int,
    *,
    step_id: str,
    status: str,
    owner: str = "",
    notes: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    oid = int(org_id)
    row = _q_one(
        "SELECT * FROM ir_exercises WHERE org_id=? AND id=?",
        (oid, int(exercise_id)))
    if not row:
        raise ValueError("IR exercise not found in organization scope.")

    st_status = str(status or "completed").strip().lower()
    if st_status not in VALID_STEP_STATUSES:
        raise ValueError(f"Unsupported step status '{st_status}'.")

    ex_obj = _format_exercise(row)
    checklist = ex_obj["checklist"]
    matched = False
    ts = now()
    for item in checklist:
        if str(item.get("step_id") or "") == str(step_id or "").strip():
            item["status"] = st_status
            if owner.strip():
                item["owner"] = auto_evidence._scrub_str(owner.strip(), max_len=120)
            if notes is not None:
                item["notes"] = auto_evidence._scrub_str(str(notes).strip(), max_len=1000)
            if st_status == "completed":
                item["completed_at"] = ts
            elif st_status in ("pending", "in_progress"):
                item["completed_at"] = ""
            matched = True
            break
    if not matched:
        raise ValueError(f"Checklist step '{step_id}' not found on exercise #{exercise_id}.")

    with db.conn() as c:
        c.execute(
            "UPDATE ir_exercises SET checklist_state_json=?, updated_at=? WHERE org_id=? AND id=?",
            (json.dumps(checklist, sort_keys=True), ts, oid, int(exercise_id)),
        )

    updated = _q_one("SELECT * FROM ir_exercises WHERE org_id=? AND id=?", (oid, int(exercise_id)))
    return _format_exercise(updated)


def emit_exercise_evidence(
    org_id: int,
    exercise_id: int,
    *,
    actor: str = "system",
) -> dict[str, Any]:
    """Emit idempotent SHA-256 IR-3/IR-4 evidence for an IR exercise into Evidence Vault & Auto-Evidence."""
    oid = int(org_id)
    row = _q_one(
        "SELECT * FROM ir_exercises WHERE org_id=? AND id=?",
        (oid, int(exercise_id)))
    if not row:
        raise ValueError("IR exercise not found in organization scope.")

    ex_obj = _format_exercise(row)
    controls = ["IR-3", "IR-4"] if ex_obj["run_type"] == "tabletop" else ["IR-4"]
    aar_payload = {
        "schema": "mmit.ir_aar.v1",
        "exercise_id": ex_obj["id"],
        "org_id": oid,
        "runbook_id": ex_obj["runbook_id"],
        "runbook_title": ex_obj["runbook_title"],
        "run_type": ex_obj["run_type"],
        "title": ex_obj["title"],
        "incident_ref": ex_obj["incident_ref"],
        "dfars_72h_applicable": ex_obj["dfars_72h_applicable"],
        "started_at": ex_obj["started_at"],
        "dfars_deadline_at": ex_obj["dfars_deadline_at"],
        "completed_at": ex_obj["completed_at"],
        "status": ex_obj["status"],
        "facilitator": ex_obj["facilitator"],
        "participants": ex_obj["participants"],
        "steps_total": ex_obj["steps_total"],
        "steps_completed": ex_obj["steps_completed"],
        "checklist": ex_obj["checklist"],
        "aar_summary": ex_obj["aar_summary"],
        "lessons_learned": ex_obj["lessons_learned"],
        "follow_up_actions": ex_obj["follow_up_actions"],
        "nist_controls": controls,
    }

    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="ir_exercise",
        source_id=f"ir-exercise-{ex_obj['id']}",
        title=f"IR After-Action Report: {ex_obj['title']}"[:240],
        summary=(
            f"{ex_obj['run_type']} run of '{ex_obj['runbook_title']}' "
            f"({ex_obj['steps_completed']}/{ex_obj['steps_total']} steps completed; "
            f"controls: {', '.join(controls)})."
        ),
        actor=actor or "system",
        controls=controls,
        payload=aar_payload,
    )

    ts = now()
    with db.conn() as c:
        c.execute(
            "UPDATE ir_exercises SET evidence_artifact_id=?, evidence_controls_json=?, "
            "report_sha256=?, updated_at=? WHERE org_id=? AND id=?",
            (
                int(ev["evidence_artifact_id"]) if ev.get("evidence_artifact_id") else None,
                json.dumps(controls),
                str(ev.get("sha256") or ""),
                ts,
                oid,
                int(exercise_id),
            ),
        )

    updated = _q_one("SELECT * FROM ir_exercises WHERE org_id=? AND id=?", (oid, int(exercise_id)))
    res = _format_exercise(updated)
    res["evidence_event"] = ev
    return res


def complete_exercise(
    org_id: int,
    exercise_id: int,
    *,
    aar_summary: str = "",
    lessons_learned: str = "",
    follow_up_actions: str = "",
    step_updates: Optional[list[dict[str, Any]]] = None,
    actor: str = "system",
) -> dict[str, Any]:
    oid = int(org_id)
    row = _q_one(
        "SELECT * FROM ir_exercises WHERE org_id=? AND id=?",
        (oid, int(exercise_id)))
    if not row:
        raise ValueError("IR exercise not found in organization scope.")

    for su in (step_updates or []):
        update_exercise_step(
            oid,
            int(exercise_id),
            step_id=str(su.get("step_id") or ""),
            status=str(su.get("status") or "completed"),
            owner=str(su.get("owner") or ""),
            notes=str(su.get("notes") or ""),
            actor=actor,
        )

    ts = now()
    clean_sum = auto_evidence._scrub_str(str(aar_summary or "").strip(), max_len=4000)
    clean_lessons = auto_evidence._scrub_str(str(lessons_learned or "").strip(), max_len=4000)
    clean_actions = auto_evidence._scrub_str(str(follow_up_actions or "").strip(), max_len=4000)

    with db.conn() as c:
        c.execute(
            "UPDATE ir_exercises SET status='completed', aar_summary=?, lessons_learned=?, "
            "follow_up_actions=?, completed_at=?, updated_at=? WHERE org_id=? AND id=?",
            (clean_sum, clean_lessons, clean_actions, ts, ts, oid, int(exercise_id)),
        )

    return emit_exercise_evidence(oid, int(exercise_id), actor=actor)


def list_org_ir_data(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    run_type: str = "",
    status: str = "",
    category: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    org_ids = sorted({int(o) for o in allowed_orgs})
    if target_org is not None:
        if int(target_org) not in org_ids:
            return {"runbooks": [], "exercises": [], "summary": _empty_summary()}
        org_ids = [int(target_org)]

    runbooks: list[dict[str, Any]] = []
    exercises: list[dict[str, Any]] = []
    rb_cat_by_id: dict[int, str] = {}

    for oid in org_ids:
        rbs = ensure_default_runbooks(oid)
        for rb in rbs:
            rb_cat_by_id[rb["id"]] = rb["category"]
            if category and rb["category"] != category:
                continue
            runbooks.append(rb)
        ex_rows = ten.q_raw(
            "SELECT * FROM ir_exercises WHERE org_id=? ORDER BY id DESC",
            (oid,),
        )
        for er in ex_rows:
            ex = _format_exercise(er)
            if run_type and ex["run_type"] != run_type:
                continue
            if status and ex["status"] != status:
                continue
            if category and rb_cat_by_id.get(ex["runbook_id"], "") != category:
                continue
            if q_text:
                hay = (
                    f"{ex['title']} {ex['runbook_title']} {ex['incident_ref']} "
                    f"{ex['facilitator']} {ex['participants']} {ex['aar_summary']}"
                ).lower()
                if q_text.lower() not in hay:
                    continue
            exercises.append(ex)

    runbooks.sort(key=lambda r: (r["title"].lower(), r["org_id"], r["id"]))
    exercises.sort(key=lambda e: (-e["id"],))

    summary = {
        "playbooks_total": len(runbooks),
        "builtin_playbooks": sum(1 for r in runbooks if r["is_builtin"]),
        "custom_playbooks": sum(1 for r in runbooks if not r["is_builtin"]),
        "exercises_total": len(exercises),
        "in_progress_exercises": sum(1 for e in exercises if e["status"] == "in_progress"),
        "completed_exercises": sum(1 for e in exercises if e["status"] == "completed"),
        "tabletop_exercises": sum(1 for e in exercises if e["run_type"] == "tabletop"),
        "live_incidents": sum(1 for e in exercises if e["run_type"] == "live_incident"),
        "dfars_tracked_exercises": sum(1 for e in exercises if e["dfars_72h_applicable"]),
        "dfars_overdue_exercises": sum(1 for e in exercises if e["dfars_clock_status"] == "overdue"),
        "evidence_emitted_count": sum(1 for e in exercises if e["evidence_artifact_id"]),
        "ir3_evidence_count": sum(1 for e in exercises if "IR-3" in e["evidence_controls_list"]),
        "ir4_evidence_count": sum(1 for e in exercises if "IR-4" in e["evidence_controls_list"]),
    }
    return {"runbooks": runbooks, "exercises": exercises, "summary": summary}


def _empty_summary() -> dict[str, int]:
    return {
        "playbooks_total": 0,
        "builtin_playbooks": 0,
        "custom_playbooks": 0,
        "exercises_total": 0,
        "in_progress_exercises": 0,
        "completed_exercises": 0,
        "tabletop_exercises": 0,
        "live_incidents": 0,
        "dfars_tracked_exercises": 0,
        "dfars_overdue_exercises": 0,
        "evidence_emitted_count": 0,
        "ir3_evidence_count": 0,
        "ir4_evidence_count": 0,
    }


def load_exercise_for_orgs(exercise_id: int, allowed_orgs: Iterable[int]) -> Optional[dict[str, Any]]:
    allowed = {int(o) for o in allowed_orgs}
    for oid in sorted(allowed):
        row = _q_one(
            "SELECT * FROM ir_exercises WHERE org_id=? AND id=?",
            (oid, int(exercise_id)))
        if row:
            return _format_exercise(row)
    return None


# ---------------------------------------------------------------- Exports (CSV / JSON / PDF)

def build_export_csv(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    run_type: str = "",
    status: str = "",
    q_text: str = "",
) -> str:
    data = list_org_ir_data(
        allowed_orgs,
        target_org=target_org,
        run_type=run_type,
        status=status,
        q_text=q_text,
    )
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = [
        "id", "org_id", "runbook_id", "runbook_title", "run_type", "title",
        "incident_ref", "dfars_72h_applicable", "started_at", "dfars_deadline_at",
        "dfars_clock_status", "status", "facilitator", "participants",
        "steps_completed", "steps_total", "evidence_artifact_id",
        "evidence_controls", "report_sha256", "aar_summary", "lessons_learned",
        "follow_up_actions", "completed_at",
    ]
    w.writerow(cols)
    for ex in data["exercises"]:
        w.writerow([_csv_safe(ex.get(c, "")) for c in cols])
    return buf.getvalue()


def build_export_json(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    run_type: str = "",
    status: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    data = list_org_ir_data(
        allowed_orgs,
        target_org=target_org,
        run_type=run_type,
        status=status,
        q_text=q_text,
    )
    payload: dict[str, Any] = {
        "schema": "mmit.ir_runbooks.export.v1",
        "generated_at": now(),
        "summary": data["summary"],
        "runbooks": data["runbooks"],
        "exercises": data["exercises"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def build_aar_pdf(exercise: dict[str, Any], *, actor: str = "system") -> bytes:
    """Build an offline ReportLab PDF After-Action Report (NIST IR-3 / IR-4)."""
    cols = [
        SimpleNamespace(key="order", label="#", type="int", width=28),
        SimpleNamespace(key="phase", label="Phase", type="text", width=85),
        SimpleNamespace(key="title", label="Checklist Step", type="text", width=180),
        SimpleNamespace(key="status", label="Status", type="text", width=65),
        SimpleNamespace(key="owner", label="Owner", type="text", width=85),
        SimpleNamespace(key="completed_at", label="Completed (UTC)", type="text", width=95),
        SimpleNamespace(key="notes", label="Notes", type="text", width=130),
    ]
    rows = [
        {
            "order": st.get("order", ""),
            "phase": st.get("phase", ""),
            "title": st.get("title", ""),
            "status": st.get("status", ""),
            "owner": st.get("owner", ""),
            "completed_at": st.get("completed_at", "") or "-",
            "notes": st.get("notes", "") or "-",
        }
        for st in exercise.get("checklist", [])
    ]
    digest = str(exercise.get("report_sha256") or "") or hashlib.sha256(
        json.dumps(exercise, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    ts = now()
    filters_desc = [
        f"Exercise #{exercise['id']} ({exercise['run_type']})",
        f"Runbook: {exercise['runbook_title']}",
        f"Status: {exercise['status']} ({exercise['steps_completed']}/{exercise['steps_total']} steps)",
        f"Facilitator: {exercise['facilitator'] or '-'}",
        f"DFARS 72h: {exercise['dfars_clock_label']} (Deadline: {exercise['dfars_deadline_at'] or 'N/A'})",
        f"NIST Controls: {exercise['evidence_controls'] or 'IR-3/IR-4'} | Vault Artifact: {exercise['evidence_artifact_id'] or 'pending'}",
    ]
    if exercise.get("aar_summary"):
        filters_desc.append(f"AAR Summary: {exercise['aar_summary'][:180]}")
    if exercise.get("lessons_learned"):
        filters_desc.append(f"Lessons Learned: {exercise['lessons_learned'][:180]}")
    if exercise.get("follow_up_actions"):
        filters_desc.append(f"Follow-Up Actions: {exercise['follow_up_actions'][:180]}")

    meta = {
        "title": f"IR After-Action Report (NIST IR-3/IR-4) — {exercise['title']}",
        "key": f"ir-aar-{exercise['id']}",
        "version": getattr(_main, "VERSION", "0.58.0-beta.1"),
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

@router.get("/security/ir-runbooks", response_class=HTMLResponse)
def ui_ir_runbooks(
    request: Request,
    org_id: str = "",
    exercise_id: str = "",
    run_type: str = "",
    status: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, org_choices = _resolve_web_org(u, req_oid)

    rt_clean = run_type.strip().lower() if run_type.strip().lower() in VALID_RUN_TYPES else ""
    st_clean = status.strip().lower() if status.strip().lower() in VALID_EXERCISE_STATUSES else ""
    q_clean = q.strip()[:120]

    data = list_org_ir_data(
        {active_org},
        target_org=active_org,
        run_type=rt_clean,
        status=st_clean,
        q_text=q_clean,
    )

    selected_exercise = None
    if str(exercise_id or "").isdigit():
        selected_exercise = load_exercise_for_orgs(int(exercise_id), {active_org})
    if selected_exercise is None and data["exercises"]:
        selected_exercise = data["exercises"][0]

    return render(
        request,
        "ir_runbooks.html",
        u,
        active_org=active_org,
        org_choices=org_choices,
        can_write=_can_write(u),
        runbooks=data["runbooks"],
        exercises=data["exercises"],
        summary=data["summary"],
        selected_exercise=selected_exercise,
        run_type=rt_clean,
        status=st_clean,
        q=q_clean,
        categories=VALID_CATEGORIES,
        severities=VALID_SEVERITIES,
        run_types=VALID_RUN_TYPES,
        step_statuses=VALID_STEP_STATUSES,
        msg=msg,
        err=err,
    )


@router.post("/security/ir-runbooks/playbook")
def ui_create_playbook(
    request: Request,
    org_id: str = Form(default=""),
    title: str = Form(default=""),
    category: str = Form(default="general"),
    severity: str = Form(default="high"),
    dfars_72h_applicable: str = Form(default=""),
    owner: str = Form(default=""),
    description: str = Form(default=""),
    steps_text: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    try:
        steps = _parse_steps_text(steps_text)
        created = create_custom_runbook(
            active_org,
            title=title,
            category=category,
            severity=severity,
            dfars_72h_applicable=str(dfars_72h_applicable).strip().lower() in ("1", "true", "yes", "on"),
            owner=owner,
            description=description,
            steps=steps,
            actor=str(u.get("username") or "user"),
        )
        audit(u, "security.ir_runbooks.playbook_create", target=f"runbook={created['id']} org={active_org}")
    except ValueError as exc:
        return RedirectResponse(f"/security/ir-runbooks?org_id={active_org}&err={exc}", status_code=303)
    return RedirectResponse(
        f"/security/ir-runbooks?org_id={active_org}&msg=Playbook+created",
        status_code=303,
    )


@router.post("/security/ir-runbooks/exercise/start")
def ui_start_exercise(
    request: Request,
    org_id: str = Form(default=""),
    runbook_id: int = Form(...),
    run_type: str = Form(default="tabletop"),
    title: str = Form(default=""),
    incident_ref: str = Form(default=""),
    facilitator: str = Form(default=""),
    participants: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    try:
        ex = start_exercise(
            active_org,
            runbook_id=runbook_id,
            run_type=run_type,
            title=title,
            incident_ref=incident_ref,
            facilitator=facilitator,
            participants=participants,
            actor=str(u.get("username") or "user"),
        )
        audit(u, "security.ir_runbooks.exercise_start", target=f"exercise={ex['id']} runbook={runbook_id} org={active_org}")
    except ValueError as exc:
        return RedirectResponse(f"/security/ir-runbooks?org_id={active_org}&err={exc}", status_code=303)
    return RedirectResponse(
        f"/security/ir-runbooks?org_id={active_org}&exercise_id={ex['id']}&msg=Exercise+started",
        status_code=303,
    )


@router.post("/security/ir-runbooks/exercise/{exercise_id}/step")
def ui_update_exercise_step(
    exercise_id: int,
    request: Request,
    org_id: str = Form(default=""),
    step_id: str = Form(...),
    status: str = Form(default="completed"),
    owner: str = Form(default=""),
    notes: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    try:
        update_exercise_step(
            active_org,
            exercise_id,
            step_id=step_id,
            status=status,
            owner=owner,
            notes=notes,
            actor=str(u.get("username") or "user"),
        )
        audit(u, "security.ir_runbooks.step_update", target=f"exercise={exercise_id} step={step_id} status={status} org={active_org}")
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return RedirectResponse(
        f"/security/ir-runbooks?org_id={active_org}&exercise_id={exercise_id}&msg=Step+updated",
        status_code=303,
    )


@router.post("/security/ir-runbooks/exercise/{exercise_id}/complete")
def ui_complete_exercise(
    exercise_id: int,
    request: Request,
    org_id: str = Form(default=""),
    aar_summary: str = Form(default=""),
    lessons_learned: str = Form(default=""),
    follow_up_actions: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    try:
        ex = complete_exercise(
            active_org,
            exercise_id,
            aar_summary=aar_summary,
            lessons_learned=lessons_learned,
            follow_up_actions=follow_up_actions,
            actor=str(u.get("username") or "user"),
        )
        audit(
            u,
            "security.ir_runbooks.exercise_complete",
            target=f"exercise={exercise_id} artifact={ex['evidence_artifact_id']} org={active_org}",
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return RedirectResponse(
        f"/security/ir-runbooks?org_id={active_org}&exercise_id={exercise_id}&msg=Exercise+completed+and+IR-3/IR-4+evidence+emitted",
        status_code=303,
    )


@router.post("/security/ir-runbooks/exercise/{exercise_id}/emit-evidence")
def ui_emit_exercise_evidence(
    exercise_id: int,
    request: Request,
    org_id: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    try:
        ex = emit_exercise_evidence(
            active_org,
            exercise_id,
            actor=str(u.get("username") or "user"),
        )
        audit(
            u,
            "security.ir_runbooks.evidence_emit",
            target=f"exercise={exercise_id} artifact={ex['evidence_artifact_id']} org={active_org}",
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return RedirectResponse(
        f"/security/ir-runbooks?org_id={active_org}&exercise_id={exercise_id}&msg=IR-3/IR-4+evidence+sealed",
        status_code=303,
    )


@router.get("/security/ir-runbooks/export.csv")
def ui_export_csv(
    org_id: str = "",
    run_type: str = "",
    status: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    body = build_export_csv(
        {active_org},
        target_org=active_org,
        run_type=run_type.strip().lower(),
        status=status.strip().lower(),
        q_text=q.strip()[:120],
    )
    audit(u, "security.ir_runbooks.export", target=f"format=csv org={active_org}")
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="ir-runbooks-org{active_org}.csv"'},
    )


@router.get("/security/ir-runbooks/export.json")
def ui_export_json(
    org_id: str = "",
    run_type: str = "",
    status: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    doc = build_export_json(
        {active_org},
        target_org=active_org,
        run_type=run_type.strip().lower(),
        status=status.strip().lower(),
        q_text=q.strip()[:120],
    )
    audit(u, "security.ir_runbooks.export", target=f"format=json org={active_org}")
    return Response(
        json.dumps(doc, indent=2, sort_keys=True) + "\n",
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="ir-runbooks-org{active_org}.json"'},
    )


@router.get("/security/ir-runbooks/exercise/{exercise_id}/aar.pdf")
def ui_export_aar_pdf(
    exercise_id: int,
    org_id: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    ex = load_exercise_for_orgs(exercise_id, {active_org})
    if not ex:
        raise HTTPException(status_code=404, detail="IR exercise not found in organization scope.")
    pdf_bytes = build_aar_pdf(ex, actor=str(u.get("username") or "user"))
    audit(u, "security.ir_runbooks.export", target=f"format=pdf exercise={exercise_id} org={active_org}")
    return Response(
        pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="ir-aar-exercise-{exercise_id}.pdf"'},
    )


# ---------------------------------------------------------------- REST API v1

@router.get("/api/v1/security/ir-runbooks")
def api_list_ir_runbooks(
    request: Request,
    org_id: Optional[int] = None,
    run_type: str = "",
    status: str = "",
    category: str = "",
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    rt_clean = (run_type or "").strip().lower()
    if rt_clean and rt_clean not in VALID_RUN_TYPES:
        raise ApiError(400, "invalid_parameter", f"Unsupported run_type '{rt_clean}'")
    st_clean = (status or "").strip().lower()
    if st_clean and st_clean not in VALID_EXERCISE_STATUSES:
        raise ApiError(400, "invalid_parameter", f"Unsupported status '{st_clean}'")
    cat_clean = (category or "").strip().lower()
    if cat_clean and cat_clean not in VALID_CATEGORIES:
        raise ApiError(400, "invalid_parameter", f"Unsupported category '{cat_clean}'")

    data = list_org_ir_data(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        run_type=rt_clean,
        status=st_clean,
        category=cat_clean,
        q_text=(q or "").strip()[:120],
    )
    resp = apiq.listing_py(
        request,
        tok,
        "ir_runbooks",
        data["exercises"],
        COLS_IR_EXERCISES,
        KEEP_IR_EXERCISES,
    )
    payload = json.loads(resp.body)
    payload["summary"] = data["summary"]
    payload["playbooks"] = data["runbooks"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/security/ir-runbooks")
def api_mutate_ir_runbooks(
    request: Request,
    body: IrRunbookActionIn,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")

    req_org = body.org_id if body.org_id is not None else org_id
    if req_org is None:
        tok_org = tok.get("org_id")
        target_org = int(tok_org) if (tok_org is not None and int(tok_org) in allowed) else min(allowed)
    else:
        target_org = int(req_org)
        if target_org not in allowed:
            raise ApiError(403, "forbidden", "Organization not allowed for this token")

    idem_key = (request.headers.get("idempotency-key") or "").strip()
    actor = f"token:{tok.get('name') or tok.get('id') or 'api'}"
    act = str(body.action or "start_exercise").strip().lower()

    try:
        if act == "create_runbook":
            res = create_custom_runbook(
                target_org,
                title=body.title,
                category=body.category,
                severity=body.severity,
                dfars_72h_applicable=bool(body.dfars_72h_applicable),
                owner=body.owner,
                description=body.description,
                steps=[s.model_dump() for s in body.steps],
                actor=actor,
                idem_key=idem_key,
            )
            replayed = bool(res.get("idempotent_replay"))
            out = {"action": act, "runbook": res, "idempotent_replay": replayed}
        elif act == "start_exercise":
            if body.runbook_id is None:
                raise ValueError("runbook_id is required for action='start_exercise'.")
            res = start_exercise(
                target_org,
                runbook_id=int(body.runbook_id),
                run_type=body.run_type,
                title=body.title,
                incident_ref=body.incident_ref,
                facilitator=body.facilitator,
                participants=body.participants,
                actor=actor,
                idem_key=idem_key,
            )
            replayed = bool(res.get("idempotent_replay"))
            out = {"action": act, "exercise": res, "idempotent_replay": replayed}
        elif act == "complete_exercise":
            if body.exercise_id is None:
                raise ValueError("exercise_id is required for action='complete_exercise'.")
            res = complete_exercise(
                target_org,
                int(body.exercise_id),
                aar_summary=body.aar_summary,
                lessons_learned=body.lessons_learned,
                follow_up_actions=body.follow_up_actions,
                step_updates=[su.model_dump() for su in body.step_updates],
                actor=actor,
            )
            replayed = False
            out = {"action": act, "exercise": res, "idempotent_replay": False}
        else:
            raise ValueError(f"Unsupported action '{act}'. Must be create_runbook, start_exercise, or complete_exercise.")
    except ValueError as exc:
        raise ApiError(422, "invalid_input", str(exc))

    apiq.log_read(tok, "security/ir-runbooks", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
    return JSONResponse(out, status_code=200 if replayed else 201, headers=hdrs)


migrate()


def audit_ir_runbook_readiness(
    max_runbook_age_days: int = 365,
    max_drill_age_days: int = 180,
) -> dict:
    """NIST SP 800-53 IR-3/IR-4/IR-8, DFARS 252.204-7012 & SOC 2 CC7.4 Incident Response Runbook, Tabletop Drill & AAR Evidence Auditor."""
    now_dt = dt.datetime.now(dt.timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_runbook_age_days = max(30, min(int(max_runbook_age_days or 365), 1825))
    max_drill_age_days = max(30, min(int(max_drill_age_days or 180), 730))

    def _safe_rows(sql: str) -> list:
        try:
            return db.q(sql) or []
        except Exception:
            return []

    def _parse_iso(ts: str):
        if not ts:
            return None
        s = str(ts).strip().replace("Z", "+00:00")
        for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                d = dt.datetime.fromisoformat(s) if fmt is None else dt.datetime.strptime(s[:19], fmt)
                return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
            except Exception:
                continue
        return None

    runbooks = _safe_rows("SELECT id, org_id, title, category, severity, dfars_72h_applicable, owner, updated_at FROM ir_runbooks ORDER BY id")
    exercises = _safe_rows(
        "SELECT id, org_id, runbook_id, runbook_title, run_type, title, dfars_72h_applicable, "
        "started_at, dfars_deadline_at, status, aar_summary, report_sha256, completed_at FROM ir_exercises ORDER BY id DESC"
    )

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # 1. Runbook Ownership & Annual Review Freshness (IR-8)
    unowned_runbooks = 0
    stale_runbooks = 0
    for rb in runbooks:
        rlabel = f"ir-runbook-{rb['id']}:{rb.get('title') or 'playbook'}"
        if not str(rb.get("owner") or "").strip():
            unowned_runbooks += 1
            _add(
                "medium",
                "NIST IR-8 / ISO 27001 A.5.24",
                "IR_RUNBOOK_UNOWNED",
                rlabel,
                f"Incident response playbook '{rb.get('title')}' has no assigned owner.",
                "Assign a named incident commander or security operations owner to every IR playbook.",
            )
        dt_up = _parse_iso(rb.get("updated_at") or "")
        age_d = (now_dt - dt_up).days if dt_up else None
        if age_d is None or age_d > max_runbook_age_days:
            stale_runbooks += 1
            _add(
                "medium",
                "NIST IR-8",
                "IR_RUNBOOK_STALE",
                rlabel,
                f"IR playbook '{rb.get('title')}' was last reviewed {age_d if age_d is not None else 'never'}d ago (max {max_runbook_age_days}d).",
                "Review and update playbook escalation paths, contacts, and containment steps annually.",
            )

    # 2. Exercises: DFARS 72h Clock, AAR Evidence & Tabletop Drill Freshness (IR-3 / IR-4 / DFARS 7012)
    dfars_overdue = 0
    missing_aar = 0
    newest_completed = None
    for ex_row in exercises:
        st = str(ex_row.get("status") or "").strip().lower()
        elabel = f"ir-exercise-{ex_row['id']}:{ex_row.get('title') or ex_row.get('runbook_title') or 'drill'}"
        if st not in ("completed", "closed", "done") and int(ex_row.get("dfars_72h_applicable") or 0) == 1:
            dl = _parse_iso(ex_row.get("dfars_deadline_at") or "")
            if dl and dl < now_dt:
                dfars_overdue += 1
                _add(
                    "critical",
                    "DFARS 252.204-7012 / IR-6",
                    "IR_DFARS_72H_OVERDUE",
                    elabel,
                    f"Open DFARS-applicable incident/exercise '{ex_row.get('title')}' passed its 72-hour reporting deadline ({ex_row.get('dfars_deadline_at')}).",
                    "Escalate immediately to CISO/ISSO and submit mandatory DoD DIBNet cyber incident report.",
                )
        if st in ("completed", "closed", "done"):
            dt_c = _parse_iso(ex_row.get("completed_at") or "")
            if dt_c and (newest_completed is None or dt_c > newest_completed):
                newest_completed = dt_c
            if not str(ex_row.get("aar_summary") or "").strip() or not str(ex_row.get("report_sha256") or "").strip():
                missing_aar += 1
                _add(
                    "high",
                    "NIST IR-3 / IR-4",
                    "IR_EXERCISE_MISSING_AAR_EVIDENCE",
                    elabel,
                    f"Completed IR exercise '{ex_row.get('title')}' is missing an After-Action Report summary or SHA-256 evidence hash.",
                    "Record AAR lessons learned and seal the immutable SHA-256 IR-3/IR-4 evidence artifact.",
                )

    stale_drill = 0
    if exercises:
        if newest_completed is None or (now_dt - newest_completed).days > max_drill_age_days:
            stale_drill = 1
            age_d = (now_dt - newest_completed).days if newest_completed else "none"
            _add(
                "high",
                "NIST IR-3 / SOC 2 CC7.4",
                "IR_TABLETOP_DRILL_STALE",
                "ir-exercises:latest",
                f"No completed IR tabletop or live exercise within the last {max_drill_age_days} days (latest: {age_d}).",
                "Schedule and complete a cross-functional IR tabletop exercise and archive its AAR.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 IR-3 / IR-4 / IR-6 / IR-8",
            "DFARS 252.204-7012 (72-Hour Cyber Incident Reporting)",
            "SOC 2 CC7.4 & ISO 27001 A.5.24",
        ],
        "thresholds": {
            "max_runbook_age_days": max_runbook_age_days,
            "max_drill_age_days": max_drill_age_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "runbooks_total": len(runbooks),
            "unowned_runbooks": unowned_runbooks,
            "stale_runbooks": stale_runbooks,
            "exercises_total": len(exercises),
            "dfars_72h_overdue": dfars_overdue,
            "missing_aar_evidence": missing_aar,
            "stale_tabletop_drill": stale_drill,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _ir_runbook_readiness_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Incident Response Runbook, Tabletop Drill & DFARS 72h Readiness Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Runbooks:** {s['runbooks_total']} total ({s['unowned_runbooks']} unowned, {s['stale_runbooks']} stale)",
        f"- **Exercises & Drills:** {s['exercises_total']} total ({s['dfars_72h_overdue']} DFARS 72h overdue, {s['missing_aar_evidence']} missing AAR/SHA-256, stale_drill={s['stale_tabletop_drill']})",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | IR-3 / IR-8 | CLEAN | ir_runbooks | Zero IR playbook, tabletop drill, AAR evidence, or DFARS 72h readiness findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/ir-runbook-readiness-audit")
def api_ir_runbook_readiness_audit(
    request: Request,
    max_runbook_age_days: int = 365,
    max_drill_age_days: int = 180,
    format: str = "json",
):
    from fastapi.responses import PlainTextResponse

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_ir_runbook_readiness(
        max_runbook_age_days=max_runbook_age_days,
        max_drill_age_days=max_drill_age_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_ir_runbook_readiness_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
