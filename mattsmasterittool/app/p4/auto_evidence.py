"""Automatic SHA-256 Compliance Evidence Pipeline (NIST SP 800-53 CM-3 / SI-2 / CP-9).

Emits immutable, secret-redacted, SHA-256-sealed compliance evidence into
`auto_evidence_events`, `evidence_vault_artifacts`, and `evidence_vault_links`
whenever governed operational workflows complete:
  - Approved change completion -> CM-3
  - Host firewall push completion -> CM-3
  - Service restart completion -> CM-3, SI-2
  - Ansible playbook run completion -> CM-3, SI-2
  - Scheduled / manual backup restore verification -> CP-9

Every emission is strictly idempotent per `(org_id, event_type, source_id)` and
defensively scrubs sensitive keys/tokens before canonical JSON serialization.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from typing import Any, Optional, Sequence

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import db
from ..db import now
from ..main import audit, render, user
from . import apiq, evidence_auto, tenancy as ten
from .apiq import ApiError

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS auto_evidence_events(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    controls_json TEXT NOT NULL DEFAULT '[]',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL,
    evidence_artifact_id INTEGER,
    actor TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    UNIQUE(org_id, event_type, source_id)
);
CREATE INDEX IF NOT EXISTS ix_auto_evidence_org ON auto_evidence_events(org_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_auto_evidence_type ON auto_evidence_events(org_id, event_type, id DESC);
"""

READ_ROLES = frozenset({"ISSO", "Auditor", "Server", "Network"})
VALID_EVENT_TYPES = (
    "access_review",
    "ansible_run",
    "backup_restore_verify",
    "change_completed",
    "config_baseline",
    "dr_exercise",
    "host_fw_push",
    "ir_exercise",
    "pia_assessment",
    "risk_waiver_decision",
    "security_training",
    "service_restart",
    "ssp_control_narrative",
    "vendor_risk_review",
)
EVENT_TYPE_LABELS = {
    "access_review": "Privileged Access Review (AC-2 / AC-6)",
    "ansible_run": "Ansible Playbook Run",
    "backup_restore_verify": "Backup Restore Verification",
    "change_completed": "Approved Change Completed",
    "config_baseline": "Configuration Baseline Attestation & Drift (CM-2 / CM-6)",
    "dr_exercise": "DR Exercise / RTO-RPO Test (CP-4)",
    "host_fw_push": "Host Firewall Push",
    "ir_exercise": "IR Tabletop / Incident AAR",
    "pia_assessment": "Privacy Impact Assessment Decision (PT-2 / RA-8)",
    "risk_waiver_decision": "Risk Waiver Decision (PM-9 / CA-5)",
    "security_training": "Security Training Snapshot (AT-2 / AT-3)",
    "service_restart": "Service Restart",
    "ssp_control_narrative": "SSP Control Narrative Package (PL-2)",
    "vendor_risk_review": "TPRM Vendor Risk Review",
}
_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|phrase)?|secret|token|api[_-]?key|private[_-]?key|authorization|"
    r"cookie|credential|bearer|hmac|cert[_-]?key|client[_-]?secret|access[_-]?key)",
    re.IGNORECASE,
)
_INLINE_SECRET_RE = re.compile(
    r"((?:(?:token|password|passphrase|secret|api[_-]?key)\s*[:=]\s*|\bbearer\s+))([^\s,;\"']+)",
    re.IGNORECASE,
)


def migrate() -> None:
    with db.conn() as c:
        c.executescript(SCHEMA)
    ten._tables.clear()


# ---------------------------------------------------------------- API v1 columns

COLS_AUTO_EVIDENCE = [
    ("id", "Auto-evidence event ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("event_type", "Operational workflow event type", "text"),
    ("source_id", "Stable idempotent source identifier", "text"),
    ("controls", "Mapped NIST SP 800-53 control IDs", "text"),
    ("controls_json", "JSON array of mapped NIST SP 800-53 control IDs", "text"),
    ("title", "Human-readable evidence title", "text"),
    ("summary", "Factual summary of the completed operation", "text"),
    ("sha256", "Deterministic SHA-256 hex digest of canonical evidence payload", "text"),
    ("evidence_artifact_id", "Linked Evidence Vault artifact ID", "int"),
    ("actor", "User or system actor that executed the operation", "text"),
    ("created_at", "UTC timestamp when evidence was sealed", "text"),
]

KEEP_AUTO_EVIDENCE = tuple(c[0] for c in COLS_AUTO_EVIDENCE)


# ---------------------------------------------------------------- Helpers & Auth

def _formula_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _DANGEROUS_PREFIXES:
        return "'" + s
    return s


def _scrub_str(val: str, max_len: int = 4000) -> str:
    cleaned = _INLINE_SECRET_RE.sub(r"\1[REDACTED]", val)
    return cleaned[:max_len]


def _sanitize_payload(obj: Any, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and inline secret patterns."""
    if _depth > 12:
        return "[TRUNCATED]"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _SENSITIVE_KEY_RE.search(ks):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = _sanitize_payload(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [_sanitize_payload(item, _depth + 1) for item in obj[:200]]
    if isinstance(obj, str):
        return _scrub_str(obj)
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return _scrub_str(str(obj))


def _user_groups(u: dict[str, Any]) -> set[str]:
    raw = u.get("groups") or u.get("group_list") or ()
    if isinstance(raw, str):
        return {g.strip() for g in raw.split(",") if g.strip()}
    return {str(g).strip() for g in raw if str(g).strip()}


def _allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    adm = {int(o) for o in (ten.admin_orgs(u) or ())}
    if adm:
        return adm
    if _user_groups(u) & READ_ROLES:
        return {int(o) for o in (ten.view_orgs(u) or ())}
    return set()


def _active_org(u: dict[str, Any]) -> int:
    allowed = sorted(_allowed_orgs(u))
    if not allowed:
        raise HTTPException(status_code=403, detail="Insufficient permissions for compliance auto-evidence")
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


def _can_read(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    if ten.admin_orgs(u):
        return True
    return bool((_user_groups(u) & READ_ROLES) and _allowed_orgs(u))


def _require_read(u: dict[str, Any]) -> int:
    if not _can_read(u):
        raise HTTPException(status_code=403, detail="Insufficient permissions for compliance auto-evidence")
    return _active_org(u)


def _normalize_controls(controls: Sequence[str]) -> list[str]:
    cleaned = sorted({str(c).strip().upper() for c in (controls or ()) if str(c).strip()})
    return cleaned or ["CM-3"]


def _format_row(r: dict[str, Any]) -> dict[str, Any]:
    try:
        ctrls = json.loads(r.get("controls_json") or "[]")
        if not isinstance(ctrls, list):
            ctrls = []
    except Exception:
        ctrls = []
    d = dict(r)
    d["controls"] = ", ".join(str(c) for c in ctrls)
    d["controls_list"] = [str(c) for c in ctrls]
    d["event_label"] = EVENT_TYPE_LABELS.get(str(r.get("event_type") or ""), str(r.get("event_type") or ""))
    return d


# ---------------------------------------------------------------- Core Emission Engine

def emit_operational_evidence(
    conn: Any = None,
    *,
    org_id: int,
    event_type: str,
    source_id: str,
    title: str,
    summary: str,
    actor: str,
    controls: Sequence[str],
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Idempotently seal and record SHA-256 operational compliance evidence.

    Computes deterministic SHA-256 over canonical, secret-redacted JSON,
    ingests an Evidence Vault artifact, links every mapped NIST SP 800-53
    control, and stores a provenance row in `auto_evidence_events`.
    Duplicate calls for the same `(org_id, event_type, source_id)` return the
    existing record without duplicating vault artifacts or links.
    """
    oid = int(org_id or 1)
    ev_type = str(event_type or "").strip().lower()
    if ev_type not in VALID_EVENT_TYPES:
        raise ValueError(f"Unsupported event_type: {event_type!r}")
    src_id = str(source_id or "").strip()[:160]
    if not src_id:
        raise ValueError("source_id is required")

    existing = db.q(
        "SELECT id, org_id, event_type, source_id, controls_json, title, summary, sha256, "
        "evidence_artifact_id, actor, created_at "
        "FROM auto_evidence_events WHERE org_id=? AND event_type=? AND source_id=? LIMIT 1",
        (oid, ev_type, src_id),
        one=True,
    )
    if existing:
        out = _format_row(existing)
        out["deduplicated"] = True
        return out

    ctrl_list = _normalize_controls(controls)
    clean_title = _scrub_str(str(title or f"{ev_type} {src_id}").strip(), max_len=240)
    clean_summary = _scrub_str(str(summary or "").strip(), max_len=1000)
    clean_actor = _scrub_str(str(actor or "system").strip(), max_len=120) or "system"
    clean_payload = _sanitize_payload(payload if isinstance(payload, dict) else {"value": payload})

    envelope = {
        "schema": "mmit.auto_evidence.v1",
        "framework": "nist-800-53",
        "controls": ctrl_list,
        "org_id": oid,
        "event_type": ev_type,
        "source_id": src_id,
        "title": clean_title,
        "summary": clean_summary,
        "actor": clean_actor,
        "payload": clean_payload,
    }
    canonical_bytes = (
        json.dumps(envelope, sort_keys=True, separators=(",", ":"), default=str) + "\n"
    ).encode("utf-8")
    digest = hashlib.sha256(canonical_bytes).hexdigest()

    safe_src_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", src_id).strip("-")[:64] or "event"
    assessment_ref = f"auto-evidence:{ev_type}:org-{oid}:{src_id}"
    filename = f"auto-evidence-{ev_type}-org{oid}-{safe_src_slug}.json"

    existing_art = db.q(
        "SELECT id, sha256 FROM evidence_vault_artifacts WHERE org_id=? AND assessment_ref=? ORDER BY id DESC LIMIT 1",
        (oid, assessment_ref),
        one=True,
    )
    if existing_art and str(existing_art.get("sha256") or "") == digest:
        artifact_id = int(existing_art["id"])
    else:
        art = evidence_auto.ingest_evidence_artifact(
            org_id=oid,
            filename=filename,
            data=canonical_bytes,
            uploaded_by=clean_actor,
            title=clean_title,
            content_type="application/json",
            framework_key="nist-800-53",
            control_id=ctrl_list[0],
            assessment_ref=assessment_ref,
            notes=f"Automated operational evidence ({ev_type}): {clean_summary}"[:1000],
        )
        artifact_id = int(art["id"])

    for cid in ctrl_list:
        evidence_auto.link_artifact_control(
            org_id=oid,
            artifact_id=artifact_id,
            framework_key="nist-800-53",
            control_id=cid,
            assessment_ref=assessment_ref,
            linked_by=clean_actor,
        )

    ts = now()
    controls_json = json.dumps(ctrl_list)
    if conn is not None:
        conn.execute(
            "INSERT OR IGNORE INTO auto_evidence_events("
            "org_id, event_type, source_id, controls_json, title, summary, sha256, "
            "evidence_artifact_id, actor, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?)",
            (oid, ev_type, src_id, controls_json, clean_title, clean_summary, digest, artifact_id, clean_actor, ts),
        )
    else:
        db.ex(
            "INSERT OR IGNORE INTO auto_evidence_events("
            "org_id, event_type, source_id, controls_json, title, summary, sha256, "
            "evidence_artifact_id, actor, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?)",
            (oid, ev_type, src_id, controls_json, clean_title, clean_summary, digest, artifact_id, clean_actor, ts),
        )

    row = db.q(
        "SELECT id, org_id, event_type, source_id, controls_json, title, summary, sha256, "
        "evidence_artifact_id, actor, created_at "
        "FROM auto_evidence_events WHERE org_id=? AND event_type=? AND source_id=? LIMIT 1",
        (oid, ev_type, src_id),
        one=True,
    )
    out = _format_row(row) if row else {
        "id": 0,
        "org_id": oid,
        "event_type": ev_type,
        "source_id": src_id,
        "controls_json": controls_json,
        "controls": ", ".join(ctrl_list),
        "controls_list": ctrl_list,
        "title": clean_title,
        "summary": clean_summary,
        "sha256": digest,
        "evidence_artifact_id": artifact_id,
        "actor": clean_actor,
        "created_at": ts,
        "event_label": EVENT_TYPE_LABELS.get(ev_type, ev_type),
    }
    out["deduplicated"] = False
    return out


def register_existing_evidence_event(
    *,
    org_id: int,
    event_type: str,
    source_id: str,
    title: str,
    summary: str,
    sha256: str,
    evidence_artifact_id: int,
    actor: str,
    controls: Sequence[str],
) -> dict[str, Any]:
    """Index an already-ingested Evidence Vault artifact (e.g. CP-9 restore test) without duplicating it."""
    oid = int(org_id or 1)
    ev_type = str(event_type or "").strip().lower()
    src_id = str(source_id or "").strip()[:160]
    ctrl_list = _normalize_controls(controls)
    controls_json = json.dumps(ctrl_list)
    ts = now()
    db.ex(
        "INSERT OR IGNORE INTO auto_evidence_events("
        "org_id, event_type, source_id, controls_json, title, summary, sha256, "
        "evidence_artifact_id, actor, created_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            oid,
            ev_type,
            src_id,
            controls_json,
            _scrub_str(title, 240),
            _scrub_str(summary, 1000),
            str(sha256 or "")[:128],
            int(evidence_artifact_id) if evidence_artifact_id else None,
            _scrub_str(actor or "system", 120),
            ts,
        ),
    )
    row = db.q(
        "SELECT id, org_id, event_type, source_id, controls_json, title, summary, sha256, "
        "evidence_artifact_id, actor, created_at "
        "FROM auto_evidence_events WHERE org_id=? AND event_type=? AND source_id=? LIMIT 1",
        (oid, ev_type, src_id),
        one=True,
    )
    return _format_row(row) if row else {}


# ---------------------------------------------------------------- Query & Summary Rollup

def _build_summary(org_id: int, all_rows: list[dict[str, Any]]) -> dict[str, Any]:
    org_row = db.q("SELECT name FROM orgs WHERE id=?", (int(org_id),), one=True)
    org_name = str(org_row["name"]) if org_row else f"Org {int(org_id)}"
    by_event_type: dict[str, int] = {et: 0 for et in VALID_EVENT_TYPES}
    by_control: dict[str, int] = {"CM-3": 0, "SI-2": 0, "CP-9": 0}
    for r in all_rows:
        et = str(r.get("event_type") or "")
        by_event_type[et] = by_event_type.get(et, 0) + 1
        for cid in r.get("controls_list") or []:
            key = str(cid).upper()
            by_control[key] = by_control.get(key, 0) + 1
    return {
        "org_id": int(org_id),
        "org_name": org_name,
        "total_events": len(all_rows),
        "by_event_type": by_event_type,
        "by_control": by_control,
    }


def list_auto_evidence(
    org_id: int,
    *,
    event_type: str = "",
    control: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_rows = db.q(
        "SELECT id, org_id, event_type, source_id, controls_json, title, summary, sha256, "
        "evidence_artifact_id, actor, created_at "
        "FROM auto_evidence_events WHERE org_id=? ORDER BY id DESC",
        (int(org_id),),
    )
    all_rows = [_format_row(r) for r in raw_rows]
    summary = _build_summary(int(org_id), all_rows)

    et_f = (event_type or "").strip().lower()
    ctrl_f = (control or "").strip().upper()
    q_f = (q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for r in all_rows:
        if et_f and r["event_type"] != et_f:
            continue
        if ctrl_f:
            cset = {c.upper() for c in (r.get("controls_list") or [])}
            if ctrl_f not in cset:
                continue
        if q_f:
            hay = " ".join(
                str(r.get(k) or "")
                for k in ("event_type", "source_id", "controls", "title", "summary", "sha256", "actor")
            ).lower()
            if q_f not in hay:
                continue
        filtered.append(r)
    return filtered, summary


# ---------------------------------------------------------------- Formula-safe Exports

def build_auto_evidence_csv(
    org_id: int,
    *,
    event_type: str = "",
    control: str = "",
    q_text: str = "",
) -> bytes:
    rows, _ = list_auto_evidence(org_id, event_type=event_type, control=control, q_text=q_text)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Event ID", "Org ID", "Event Type", "Source ID", "Controls",
        "Title", "Summary", "SHA-256", "Evidence Artifact ID", "Actor", "Created At",
    ])
    for r in rows:
        w.writerow([
            _formula_safe(r["id"]),
            _formula_safe(r["org_id"]),
            _formula_safe(r["event_type"]),
            _formula_safe(r["source_id"]),
            _formula_safe(r["controls"]),
            _formula_safe(r["title"]),
            _formula_safe(r["summary"]),
            _formula_safe(r["sha256"]),
            _formula_safe(r["evidence_artifact_id"]),
            _formula_safe(r["actor"]),
            _formula_safe(r["created_at"]),
        ])
    return buf.getvalue().encode("utf-8")


def build_auto_evidence_json(
    org_id: int,
    *,
    event_type: str = "",
    control: str = "",
    q_text: str = "",
) -> bytes:
    rows, summary = list_auto_evidence(org_id, event_type=event_type, control=control, q_text=q_text)
    clean_items = [{k: r.get(k) for k in KEEP_AUTO_EVIDENCE} for r in rows]
    doc = {
        "schema": "mmit.auto_evidence.export.v1",
        "summary": summary,
        "count": len(clean_items),
        "items": clean_items,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


# ---------------------------------------------------------------- UI Routes

@router.get("/compliance/auto-evidence", response_class=HTMLResponse)
def ui_auto_evidence(
    request: Request,
    event_type: str = "",
    control: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    et_clean = event_type.strip().lower() if event_type.strip().lower() in VALID_EVENT_TYPES else ""
    ctrl_clean = control.strip().upper()[:24]
    q_clean = q.strip()[:120]
    rows, summary = list_auto_evidence(org_id, event_type=et_clean, control=ctrl_clean, q_text=q_clean)
    return render(
        request,
        "auto_evidence.html",
        u,
        summary=summary,
        events=rows,
        event_types=VALID_EVENT_TYPES,
        event_type_labels=EVENT_TYPE_LABELS,
        filter_event_type=et_clean,
        filter_control=ctrl_clean,
        filter_q=q_clean,
    )


@router.get("/compliance/auto-evidence/export.csv")
def ui_auto_evidence_export_csv(
    event_type: str = "",
    control: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    data = build_auto_evidence_csv(org_id, event_type=event_type, control=control, q_text=q)
    audit(u, f"Exported compliance auto-evidence CSV (org {org_id})")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-auto-evidence-org{org_id}.csv"'},
    )


@router.get("/compliance/auto-evidence/export.json")
def ui_auto_evidence_export_json(
    event_type: str = "",
    control: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    data = build_auto_evidence_json(org_id, event_type=event_type, control=control, q_text=q)
    audit(u, f"Exported compliance auto-evidence JSON (org {org_id})")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-auto-evidence-org{org_id}.json"'},
    )


# ---------------------------------------------------------------- Integrator REST API

@router.get("/api/v1/compliance/auto-evidence")
def api_list_auto_evidence(
    request: Request,
    event_type: Optional[str] = None,
    control: Optional[str] = None,
    q: Optional[str] = None,
    org_id: Optional[int] = None,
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

    et_clean = (event_type or "").strip().lower()
    if et_clean and et_clean not in VALID_EVENT_TYPES:
        raise ApiError(
            400,
            "invalid_parameter",
            f"event_type must be one of: {', '.join(VALID_EVENT_TYPES)}",
        )
    ctrl_clean = (control or "").strip().upper()[:24]
    q_clean = (q or "").strip()[:120]

    rows, summary = list_auto_evidence(
        target_org,
        event_type=et_clean,
        control=ctrl_clean,
        q_text=q_clean,
    )
    resp = apiq.listing_py(
        request,
        tok,
        "auto_evidence_events",
        rows,
        COLS_AUTO_EVIDENCE,
        KEEP_AUTO_EVIDENCE,
    )
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


# ── Pillar 86: Automated Evidence Collection Freshness & Coverage Auditor ────
def audit_auto_evidence_freshness(org_id: int | None = None) -> dict:
    from datetime import datetime, timezone
    from app import db as _db
    now = datetime.now(timezone.utc)
    if org_id is not None:
        rows = _db.q("SELECT id, event_type, source_id, controls_json, sha256, evidence_artifact_id, created_at FROM auto_evidence_events WHERE org_id=? ORDER BY id DESC LIMIT 500", (org_id,))
    else:
        rows = _db.q("SELECT id, event_type, source_id, controls_json, sha256, evidence_artifact_id, created_at FROM auto_evidence_events ORDER BY id DESC LIMIT 500")

    missing_sha = 0
    unlinked_artifact = 0
    empty_controls = 0
    stale_latest = False
    findings = []

    newest_age_d = None
    for r in rows:
        if not (r.get("sha256") or "").strip():
            missing_sha += 1
            findings.append({"severity": "high", "control": "NIST AU-9 / CA-7",
                             "item": f"auto-ev:{r.get('id')}:{r.get('event_type')}",
                             "issue": "Automated evidence event missing SHA-256 integrity hash"})
        if not r.get("evidence_artifact_id"):
            unlinked_artifact += 1
            findings.append({"severity": "medium", "control": "NIST CA-7 / AU-11",
                             "item": f"auto-ev:{r.get('id')}:{r.get('event_type')}",
                             "issue": "Automated evidence event not linked to a vaulted evidence artifact"})
        cj = (r.get("controls_json") or "").strip()
        if not cj or cj == "[]":
            empty_controls += 1
        ca = (r.get("created_at") or "").strip()
        if ca:
            try:
                dt = datetime.fromisoformat(ca.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_d = (now - dt).total_seconds() / 86400.0
                if newest_age_d is None or age_d < newest_age_d:
                    newest_age_d = age_d
            except Exception:
                pass

    if rows and newest_age_d is not None and newest_age_d > 30:
        stale_latest = True
        findings.append({"severity": "high", "control": "NIST CA-7 / FedRAMP ConMon",
                         "item": "auto-evidence-cadence",
                         "issue": f"Most recent automated evidence collection is stale ({int(newest_age_d)}d > 30d)"})

    score = max(0, 100 - missing_sha * 18 - min(unlinked_artifact, 5) * 10 - (20 if stale_latest else 0) - min(empty_controls, 5) * 4)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "auto_evidence_freshness",
        "score": score,
        "grade": grade,
        "controls": ["NIST CA-7", "NIST AU-9", "NIST AU-11", "FedRAMP ConMon"],
        "summary": {
            "total_events": len(rows),
            "missing_sha256": missing_sha,
            "unlinked_artifacts": unlinked_artifact,
            "empty_control_mappings": empty_controls,
            "stale_collection": stale_latest,
        },
        "findings": findings[:50],
    }


def _auto_evidence_freshness_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Automated Evidence Collection Freshness & Coverage Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Events audited: {s['total_events']} | Missing SHA-256: {s['missing_sha256']}",
        f"- Unlinked artifacts: {s['unlinked_artifacts']} | Empty control mappings: {s['empty_control_mappings']} | Stale (>30d): {s['stale_collection']}",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/auto-evidence-freshness-audit")
def api_v1_auto_evidence_freshness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_auto_evidence_freshness(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_auto_evidence_freshness_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
