"""One-Click Assessor Audit Bundle Builder (v0.56.0-beta.1).

Packages org-scoped assessor artifacts into a single verifiable offline ZIP
archive with deterministic paths, manifest.json, SHA256SUMS, and optional
Ed25519 manifest signature (manifest.json.sig + manifest.pub.pem).

Strictly org-isolated, formula-safe, zero secrets, offline-first.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import zipfile
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from .. import db, fips
from ..db import now
from ..main import audit, render, user
from . import (
    apiq,
    auto_evidence,
    backup_verify,
    conmon,
    evidence,
    grc,
    itil_iso20k,
    tenancy as ten,
)
from .apiq import ApiError

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_bundle_runs(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    bundle_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    sections_json TEXT NOT NULL DEFAULT '[]',
    artifact_count INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    bundle_sha256 TEXT NOT NULL DEFAULT '',
    manifest_sha256 TEXT NOT NULL DEFAULT '',
    signed INTEGER NOT NULL DEFAULT 0,
    signer_fingerprint TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'system',
    source TEXT NOT NULL DEFAULT 'ui',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_bundle_runs_org ON audit_bundle_runs(org_id, id DESC);
"""

READ_ROLES = frozenset({"ISSO", "Auditor", "Server", "Network"})

# Alphabetically ordered selectable artifact sections
SECTION_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "auto_evidence",
        "Auto-Evidence Index",
        "Org-scoped SHA-256 operational evidence events and Evidence Vault metadata (auto-evidence-index.json).",
    ),
    (
        "conmon",
        "ConMon Readiness (JSON + PDF)",
        "FedRAMP / NIST SP 800-53 CA-7 monthly continuous monitoring readiness report (conmon-readiness.json, conmon-readiness.pdf).",
    ),
    (
        "cp9_restore",
        "CP-9 Backup Restore-Test Log",
        "Org-scoped non-destructive backup restore verification runs and schedule state (cp9-restore-tests.json).",
    ),
    (
        "crypto_atrest",
        "Crypto & At-Rest Inventory",
        "Live FIPS runtime posture, cryptographic algorithm inventory, and at-rest encryption posture (crypto-atrest-inventory.json).",
    ),
    (
        "itil_iso20k",
        "ITIL 4 / ISO 20000-1 Crosswalk (XLSX)",
        "Auditor-ready ITIL 4 and ISO/IEC 20000-1 clause crosswalk workbook (itil-iso20k-crosswalk.xlsx).",
    ),
    (
        "oscal_ar",
        "OSCAL Assessment-Results",
        "Schema-validated NIST OSCAL 1.2.3 assessment-results document (oscal-assessment-results.json).",
    ),
    (
        "poam",
        "POA&M Export (CSV + XLSX)",
        "Formula-safe organization Plan of Action & Milestones export (poam.csv, poam.xlsx).",
    ),
)

VALID_SECTIONS: frozenset[str] = frozenset(k for k, _, _ in SECTION_SPECS)
DEFAULT_SECTIONS: tuple[str, ...] = tuple(k for k, _, _ in SECTION_SPECS)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|passphrase|credential|"
    r"authorization|cookie|fernet|client[_-]?secret|access[_-]?key|hmac[_-]?secret|webhook[_-]?secret)",
    re.IGNORECASE,
)
_SECRET_VAL_RE = re.compile(
    r"(ghp_[A-Za-z0-9]{10,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._~+/=-]{12,}|"
    r"mmit_pat_[A-Za-z0-9._-]{8,})",
    re.IGNORECASE,
)
_SAFE_ARCNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")

COLS_AUDIT_BUNDLE = [
    ("id", "Run ID", "int"),
    ("org_id", "Org ID", "int"),
    ("bundle_id", "Bundle ID", "text"),
    ("filename", "Filename", "text"),
    ("sections", "Sections", "text"),
    ("artifact_count", "Artifact Count", "int"),
    ("size_bytes", "Size (Bytes)", "int"),
    ("bundle_sha256", "Bundle SHA-256", "text"),
    ("manifest_sha256", "Manifest SHA-256", "text"),
    ("signed", "Signed", "bool"),
    ("signer_fingerprint", "Signer Fingerprint", "text"),
    ("actor", "Actor", "text"),
    ("source", "Source", "text"),
    ("created_at", "Created At", "text"),
]
KEEP_AUDIT_BUNDLE = [c[0] for c in COLS_AUDIT_BUNDLE]


class AuditBundleIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID (must be allowed for token)")
    sections: Optional[list[str]] = Field(
        default=None,
        description="Optional list of artifact section keys to include (defaults to all 7 sections)",
    )


def migrate() -> None:
    if "audit_bundle_runs" not in ten.ORG_TABLES:
        ten.ORG_TABLES.append("audit_bundle_runs")


def _formula_safe(val: Any) -> str:
    if val is None:
        return ""
    s = str(val)
    stripped = s.lstrip(" ")
    if stripped and stripped[0] in _FORMULA_PREFIXES:
        return "'" + s
    return s


def _scrub_str(val: Any, max_len: int = 4000) -> str:
    if val is None:
        return ""
    s = str(val)
    if _SECRET_VAL_RE.search(s):
        s = _SECRET_VAL_RE.sub("[REDACTED]", s)
    if len(s) > max_len:
        s = s[:max_len]
    return s


def _sanitize_obj(obj: Any, _depth: int = 0) -> Any:
    if _depth > 12:
        return "[TRUNCATED]"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _SECRET_KEY_RE.search(ks):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = _sanitize_obj(v, _depth + 1)
        return out
    if isinstance(obj, list):
        return [_sanitize_obj(x, _depth + 1) for x in obj]
    if isinstance(obj, tuple):
        return [_sanitize_obj(x, _depth + 1) for x in obj]
    if isinstance(obj, str):
        return _scrub_str(obj)
    return obj


def _safe_arcname(name: str) -> str:
    if not name or name.startswith("/") or "\\" in name or ".." in name.split("/"):
        raise ValueError(f"Unsafe archive path: {name!r}")
    if not _SAFE_ARCNAME_RE.match(name):
        raise ValueError(f"Invalid archive path: {name!r}")
    return name


def _user_groups(u: dict[str, Any]) -> set[str]:
    if not u:
        return set()
    g = u.get("groups")
    if isinstance(g, (set, list, tuple)):
        return {str(x) for x in g}
    return {x.strip() for x in str(g or "").split(",") if x.strip()}


def _allowed_orgs(u: dict[str, Any]) -> set[int]:
    if not u:
        return set()
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    adm = {int(o) for o in (ten.admin_orgs(u) or ())}
    if adm:
        return adm
    if _user_groups(u) & READ_ROLES:
        return {int(o) for o in (ten.view_orgs(u) or ())}
    return set()


def _can_read(u: dict[str, Any]) -> bool:
    if not u:
        return False
    if u.get("is_platform_admin"):
        return True
    if ten.admin_orgs(u):
        return True
    return bool((_user_groups(u) & READ_ROLES) and _allowed_orgs(u))


def _require_read(u: dict[str, Any]) -> set[int]:
    if not _can_read(u):
        raise HTTPException(403, "Forbidden")
    return _allowed_orgs(u)


def _org_name(conn: sqlite3.Connection, org_id: int) -> str:
    row = conn.execute("SELECT name FROM orgs WHERE id=?", (org_id,)).fetchone()
    return str(row["name"]) if row and row["name"] else f"Org #{org_id}"


def _allowed_org_choices(allowed: set[int]) -> list[dict[str, Any]]:
    if not allowed:
        return []
    with db.conn() as c:
        rows = c.execute("SELECT id, name FROM orgs ORDER BY LOWER(name), id").fetchall()
    out = [{"id": int(r["id"]), "name": str(r["name"] or f"Org #{r['id']}")} for r in rows if int(r["id"]) in allowed]
    if not out:
        for oid in sorted(allowed):
            out.append({"id": oid, "name": f"Org #{oid}"})
    return out


def _normalize_sections(sections: Optional[list[str]]) -> list[str]:
    if sections is None:
        return list(DEFAULT_SECTIONS)
    cleaned = [str(s).strip().lower() for s in sections if str(s).strip()]
    if not cleaned:
        raise ValueError("At least one artifact section must be selected")
    invalid = [s for s in cleaned if s not in VALID_SECTIONS]
    if invalid:
        raise ValueError(f"Unknown section(s): {', '.join(sorted(set(invalid)))}")
    return sorted(set(cleaned))


def _load_ed25519_private_key(signing_key_pem: Optional[str] = None) -> tuple[Any, bytes, str]:
    """Load optional Ed25519 private key from explicit PEM, env var, or settings.

    Returns (private_key, public_pem_bytes, fingerprint) or (None, b"", "") when
    unconfigured. Never invents a key.
    """
    raw_pem = ""
    if signing_key_pem is not None:
        raw_pem = signing_key_pem.strip()
    else:
        env_pem = (os.environ.get("MMIT_AUDIT_BUNDLE_ED25519_KEY_PEM") or "").strip()
        env_file = (os.environ.get("MMIT_AUDIT_BUNDLE_ED25519_KEY_FILE") or "").strip()
        setting_file = ""
        if not env_pem and not env_file:
            try:
                with db.conn() as c:
                    row = c.execute(
                        "SELECT v FROM settings WHERE k=?",
                        ("audit_bundle_ed25519_key_file",),
                    ).fetchone()
                    if row and row["v"]:
                        setting_file = str(row["v"]).strip()
            except sqlite3.Error:
                setting_file = ""
        if env_pem:
            raw_pem = env_pem
        elif env_file or setting_file:
            key_path = Path(env_file or setting_file)
            if key_path.is_file():
                raw_pem = key_path.read_text(encoding="utf-8").strip()

    if not raw_pem:
        return None, b"", ""

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = serialization.load_pem_private_key(raw_pem.encode("utf-8"), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Configured signing key is not an Ed25519 private key")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint = hashlib.sha256(pub_pem).hexdigest()[:32]
    return priv, pub_pem, fingerprint


def signing_status() -> dict[str, Any]:
    """Return non-secret signing configuration status for UI display."""
    try:
        priv, _, fp = _load_ed25519_private_key()
        if priv is not None:
            return {"configured": True, "algorithm": "Ed25519", "fingerprint": fp, "error": ""}
        return {"configured": False, "algorithm": "Ed25519", "fingerprint": "", "error": ""}
    except Exception as exc:
        return {"configured": False, "algorithm": "Ed25519", "fingerprint": "", "error": _scrub_str(str(exc), 200)}


def _build_crypto_atrest_json(org_id: int) -> bytes:
    payload = _sanitize_obj(fips.crypto_inventory_payload())
    doc = {
        "schema": "mmit.audit_bundle.crypto_atrest.v1",
        "org_id": int(org_id),
        "generated_at": now(),
        "posture": payload,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _build_oscal_ar_json(conn: sqlite3.Connection, org_id: int, app_version: str) -> bytes:
    live_rows: list[dict[str, Any]] = []
    try:
        rows = conn.execute(
            "SELECT i.*, r.asset_id, r.rule, r.plan_id, r.title, r.domain, r.fw_id, "
            "r.signoff_esign_id, a.name AS asset "
            "FROM linux_evid_items i "
            "JOIN linux_evid_results r ON r.id=i.result_id "
            "JOIN assets a ON a.id=r.asset_id "
            "WHERE a.org_id=? ORDER BY i.id",
            (org_id,),
        ).fetchall()
        for r in rows:
            d = dict(r)
            purged = conn.execute(
                "SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='purged' LIMIT 1",
                (d["id"],),
            ).fetchone()
            if not purged:
                live_rows.append(d)
    except sqlite3.Error:
        live_rows = []

    doc = evidence.oscal_results(org_id, live_rows, {}, False, app_version)
    errs = grc.validate_oscal(doc)
    if errs:
        raise ValueError("OSCAL assessment-results validation failed: " + "; ".join(errs[:3]))
    return (json.dumps(_sanitize_obj(doc), indent=2, sort_keys=True) + "\n").encode("utf-8")


POAM_HEADERS = [
    "Source",
    "Plan / System",
    "Item Key",
    "Control",
    "Weakness / Finding",
    "Risk / Severity",
    "Status",
    "Scheduled Completion",
    "POC",
    "Milestones",
    "Identified By",
    "Comments",
]


def _collect_org_poam_rows(conn: sqlite3.Connection, org_id: int) -> tuple[list[list[str]], list[list[str]]]:
    open_rows: list[list[str]] = []
    done_rows: list[list[str]] = []

    try:
        rows = conn.execute(
            "SELECT i.item_key, i.weakness, i.security_control, i.poc, i.scheduled_completion, "
            "i.milestones, i.identified_by, i.risk_level, i.status, i.completed_ts, i.comments, "
            "p.system_name "
            "FROM poam_items i "
            "LEFT JOIN poam_plans p ON p.id=i.plan_id "
            "WHERE i.org_id=? ORDER BY p.id, i.id",
            (org_id,),
        ).fetchall()
        for r in rows:
            status = str(r["status"] or "Ongoing")
            is_done = status.strip().lower() in ("completed", "closed", "resolved")
            row_vals = [
                _formula_safe(_scrub_str("poam_items")),
                _formula_safe(_scrub_str(r["system_name"] or "")),
                _formula_safe(_scrub_str(r["item_key"] or "")),
                _formula_safe(_scrub_str(r["security_control"] or "")),
                _formula_safe(_scrub_str(r["weakness"] or "")),
                _formula_safe(_scrub_str(r["risk_level"] or "")),
                _formula_safe(_scrub_str(status)),
                _formula_safe(_scrub_str(r["scheduled_completion"] or "")),
                _formula_safe(_scrub_str(r["poc"] or "")),
                _formula_safe(_scrub_str(r["milestones"] or "")),
                _formula_safe(_scrub_str(r["identified_by"] or "")),
                _formula_safe(_scrub_str(r["comments"] or "")),
            ]
            (done_rows if is_done else open_rows).append(row_vals)
    except sqlite3.Error:
        pass

    try:
        crows = conn.execute(
            "SELECT id, control_id, title, severity, status, due_date, owner, notes "
            "FROM cmp_poam WHERE org_id=? ORDER BY id",
            (org_id,),
        ).fetchall()
        for r in crows:
            status = str(r["status"] or "open")
            is_done = status.strip().lower() in ("completed", "closed", "resolved")
            row_vals = [
                _formula_safe("cmp_poam"),
                _formula_safe("Compliance POA&M"),
                _formula_safe(f"CMP-{r['id']}"),
                _formula_safe(_scrub_str(r["control_id"] or "")),
                _formula_safe(_scrub_str(r["title"] or "")),
                _formula_safe(_scrub_str(r["severity"] or "")),
                _formula_safe(_scrub_str(status)),
                _formula_safe(_scrub_str(r["due_date"] or "")),
                _formula_safe(_scrub_str(r["owner"] or "")),
                "",
                "Compliance Scanner",
                _formula_safe(_scrub_str(r["notes"] or "")),
            ]
            (done_rows if is_done else open_rows).append(row_vals)
    except sqlite3.Error:
        pass

    return open_rows, done_rows


def _build_poam_csv_and_xlsx(conn: sqlite3.Connection, org_id: int) -> tuple[bytes, bytes]:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    open_rows, done_rows = _collect_org_poam_rows(conn, org_id)

    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
    writer.writerow(POAM_HEADERS)
    for r in open_rows + done_rows:
        writer.writerow(r)
    csv_bytes = csv_buf.getvalue().encode("utf-8")

    wb = Workbook()
    ws_open = wb.active
    ws_open.title = "Open POA&M"
    hdr_font = Font(bold=True)
    hdr_fill = PatternFill("solid", fgColor="E2E8F0")

    ws_open.append(POAM_HEADERS)
    for col_idx in range(1, len(POAM_HEADERS) + 1):
        c = ws_open.cell(1, col_idx)
        c.font = hdr_font
        c.fill = hdr_fill
    for r in open_rows:
        ws_open.append(r)

    ws_done = wb.create_sheet("Completed POA&M")
    ws_done.append(POAM_HEADERS)
    for col_idx in range(1, len(POAM_HEADERS) + 1):
        c = ws_done.cell(1, col_idx)
        c.font = hdr_font
        c.fill = hdr_fill
    for r in done_rows:
        ws_done.append(r)

    xlsx_buf = io.BytesIO()
    wb.save(xlsx_buf)
    return csv_bytes, xlsx_buf.getvalue()


def _build_cp9_restore_json(conn: sqlite3.Connection, org_id: int) -> bytes:
    runs: list[dict[str, Any]] = []
    try:
        rows = conn.execute(
            "SELECT id, org_id, backup_name, backup_sha256, backup_format, status, "
            "integrity_ok, integrity_detail, table_count, parity_status, "
            "audit_chain_status, audit_rows_checked, duration_ms, scratch_cleaned, "
            "evidence_artifact_id, evidence_sha256, actor, created_at "
            "FROM backup_restore_tests WHERE org_id=? ORDER BY id DESC",
            (org_id,),
        ).fetchall()
        for r in rows:
            runs.append(
                {
                    "id": int(r["id"]),
                    "org_id": int(r["org_id"]),
                    "backup_name": Path(str(r["backup_name"] or "")).name,
                    "backup_sha256": _scrub_str(r["backup_sha256"] or "", 128),
                    "backup_format": _scrub_str(r["backup_format"] or "unknown", 64),
                    "status": _scrub_str(r["status"] or "", 32),
                    "integrity_ok": bool(r["integrity_ok"]),
                    "integrity_detail": _scrub_str(r["integrity_detail"] or "", 500),
                    "table_count": int(r["table_count"] or 0),
                    "parity_status": _scrub_str(r["parity_status"] or "", 32),
                    "audit_chain_status": _scrub_str(r["audit_chain_status"] or "", 32),
                    "audit_rows_checked": int(r["audit_rows_checked"] or 0),
                    "duration_ms": int(r["duration_ms"] or 0),
                    "scratch_cleaned": bool(r["scratch_cleaned"]),
                    "evidence_artifact_id": r["evidence_artifact_id"],
                    "evidence_sha256": _scrub_str(r["evidence_sha256"] or "", 128),
                    "actor": _scrub_str(r["actor"] or "", 128),
                    "created_at": _scrub_str(r["created_at"] or "", 64),
                }
            )
    except sqlite3.Error:
        runs = []

    schedule = _sanitize_obj(backup_verify.get_restore_schedule(org_id))
    passed = sum(1 for r in runs if r["status"] == "pass")
    failed = sum(1 for r in runs if r["status"] != "pass")
    doc = {
        "schema": "mmit.audit_bundle.cp9_restore_tests.v1",
        "org_id": int(org_id),
        "generated_at": now(),
        "schedule": schedule,
        "summary": {
            "total_runs": len(runs),
            "passed": passed,
            "failed": failed,
            "latest_status": runs[0]["status"] if runs else "none",
        },
        "runs": runs,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _build_auto_evidence_index_json(conn: sqlite3.Connection, org_id: int) -> bytes:
    events: list[dict[str, Any]] = []
    try:
        rows = conn.execute(
            "SELECT id, org_id, event_type, source_id, controls_json, title, summary, "
            "sha256, evidence_artifact_id, actor, created_at "
            "FROM auto_evidence_events WHERE org_id=? ORDER BY id DESC",
            (org_id,),
        ).fetchall()
        for r in rows:
            try:
                ctrls = json.loads(r["controls_json"] or "[]")
            except (TypeError, ValueError):
                ctrls = []
            events.append(
                {
                    "id": int(r["id"]),
                    "org_id": int(r["org_id"]),
                    "event_type": _scrub_str(r["event_type"] or "", 64),
                    "source_id": _scrub_str(r["source_id"] or "", 128),
                    "controls": [str(x) for x in ctrls] if isinstance(ctrls, list) else [],
                    "title": _scrub_str(r["title"] or "", 256),
                    "summary": _scrub_str(r["summary"] or "", 500),
                    "sha256": _scrub_str(r["sha256"] or "", 128),
                    "evidence_artifact_id": r["evidence_artifact_id"],
                    "actor": _scrub_str(r["actor"] or "", 128),
                    "created_at": _scrub_str(r["created_at"] or "", 64),
                }
            )
    except sqlite3.Error:
        events = []

    vault_artifacts: list[dict[str, Any]] = []
    try:
        vrows = conn.execute(
            "SELECT id, org_id, title, filename, media_type, file_kind, size_bytes, "
            "sha256, created_by, created_at "
            "FROM evidence_vault_artifacts WHERE org_id=? ORDER BY id DESC",
            (org_id,),
        ).fetchall()
        for r in vrows:
            vault_artifacts.append(
                {
                    "id": int(r["id"]),
                    "org_id": int(r["org_id"]),
                    "title": _scrub_str(r["title"] or "", 256),
                    "filename": Path(str(r["filename"] or "")).name,
                    "media_type": _scrub_str(r["media_type"] or "", 128),
                    "file_kind": _scrub_str(r["file_kind"] or "", 32),
                    "size_bytes": int(r["size_bytes"] or 0),
                    "sha256": _scrub_str(r["sha256"] or "", 128),
                    "created_by": _scrub_str(r["created_by"] or "", 128),
                    "created_at": _scrub_str(r["created_at"] or "", 64),
                }
            )
    except sqlite3.Error:
        vault_artifacts = []

    doc = {
        "schema": "mmit.audit_bundle.auto_evidence_index.v1",
        "org_id": int(org_id),
        "generated_at": now(),
        "summary": {
            "auto_evidence_events": len(events),
            "vault_artifacts": len(vault_artifacts),
        },
        "events": events,
        "vault_artifacts": vault_artifacts,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def build_audit_bundle(
    org_id: int,
    *,
    sections: Optional[list[str]] = None,
    actor: str = "system",
    source: str = "ui",
    signing_key_pem: Optional[str] = None,
    audit_user: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Build an org-scoped verifiable offline assessor audit bundle ZIP."""
    from .. import meta as _meta

    selected = _normalize_sections(sections)
    app_version = getattr(_meta, "APP_VERSION", "0.56.0-beta.1")
    now_dt = dt.datetime.now(dt.timezone.utc)
    generated_at = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    stamp = now_dt.strftime("%Y%m%d-%H%M%SZ")
    bundle_id = f"ab-{org_id}-{stamp}-{secrets.token_hex(4)}"
    filename = f"mmit-audit-bundle-org{org_id}-{stamp}.zip"

    priv_key, pub_pem, signer_fp = _load_ed25519_private_key(signing_key_pem)
    signed = priv_key is not None

    files: dict[str, bytes] = {}
    artifact_meta: list[dict[str, Any]] = []

    def _add(arcname: str, section_key: str, data: bytes) -> None:
        clean = _safe_arcname(arcname)
        files[clean] = data
        artifact_meta.append(
            {
                "filename": clean,
                "section": section_key,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )

    with db.conn() as c:
        org_name = _org_name(c, org_id)

        if "auto_evidence" in selected:
            _add("auto-evidence-index.json", "auto_evidence", _build_auto_evidence_index_json(c, org_id))

        if "conmon" in selected:
            raw_cm = json.loads(conmon.build_conmon_json(org_id).decode("utf-8"))
            clean_cm = _sanitize_obj(raw_cm)
            _add("conmon-readiness.json", "conmon", (json.dumps(clean_cm, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            _add("conmon-readiness.pdf", "conmon", conmon.build_conmon_pdf(org_id, actor))

        if "cp9_restore" in selected:
            _add("cp9-restore-tests.json", "cp9_restore", _build_cp9_restore_json(c, org_id))

        if "crypto_atrest" in selected:
            _add("crypto-atrest-inventory.json", "crypto_atrest", _build_crypto_atrest_json(org_id))

        if "itil_iso20k" in selected:
            _add("itil-iso20k-crosswalk.xlsx", "itil_iso20k", itil_iso20k.build_auditor_xlsx(org_id, actor))

        if "oscal_ar" in selected:
            _add("oscal-assessment-results.json", "oscal_ar", _build_oscal_ar_json(c, org_id, app_version))

        if "poam" in selected:
            poam_csv, poam_xlsx = _build_poam_csv_and_xlsx(c, org_id)
            _add("poam.csv", "poam", poam_csv)
            _add("poam.xlsx", "poam", poam_xlsx)

    artifact_meta.sort(key=lambda item: item["filename"])
    manifest: dict[str, Any] = {
        "schema": "mmit.assessor.audit_bundle.manifest.v1",
        "bundle_id": bundle_id,
        "org_id": int(org_id),
        "org_name": _scrub_str(org_name, 200),
        "generated_at": generated_at,
        "mmit_version": app_version,
        "sections": selected,
        "artifact_count": len(artifact_meta),
        "signed": signed,
        "signer_algorithm": "Ed25519" if signed else "",
        "signer_fingerprint": signer_fp,
        "artifacts": artifact_meta,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    files[_safe_arcname("manifest.json")] = manifest_bytes

    if signed and priv_key is not None:
        sig_bytes = priv_key.sign(manifest_bytes)
        files[_safe_arcname("manifest.json.sig")] = sig_bytes
        files[_safe_arcname("manifest.pub.pem")] = pub_pem

    sha_lines = [
        f"{hashlib.sha256(files[name]).hexdigest()}  {name}"
        for name in sorted(files.keys())
    ]
    sha256sums_text = "\n".join(sha_lines) + "\n"
    files[_safe_arcname("SHA256SUMS")] = sha256sums_text.encode("utf-8")

    zip_time = (
        max(1980, now_dt.year),
        now_dt.month,
        now_dt.day,
        now_dt.hour,
        now_dt.minute,
        now_dt.second,
    )
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(files.keys()):
            zi = zipfile.ZipInfo(filename=name, date_time=zip_time)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, files[name])
    zip_bytes = zip_buf.getvalue()
    bundle_sha256 = hashlib.sha256(zip_bytes).hexdigest()

    with db.conn() as c:
        cur = c.execute(
            "INSERT INTO audit_bundle_runs("
            "org_id, bundle_id, filename, sections_json, artifact_count, size_bytes, "
            "bundle_sha256, manifest_sha256, signed, signer_fingerprint, actor, source, created_at"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                int(org_id),
                bundle_id,
                filename,
                json.dumps(selected),
                len(artifact_meta),
                len(zip_bytes),
                bundle_sha256,
                manifest_sha256,
                1 if signed else 0,
                signer_fp,
                _scrub_str(actor, 128),
                _scrub_str(source, 32),
                generated_at,
            ),
        )
        run_id = int(cur.lastrowid or 0)

    audit(
        audit_user or {"username": actor, "org_id": int(org_id)},
        f"assessor audit bundle generated org={org_id} bundle_id={bundle_id} artifacts={len(artifact_meta)} signed={signed}",
    )

    return {
        "id": run_id,
        "bundle_id": bundle_id,
        "org_id": int(org_id),
        "filename": filename,
        "artifact_count": len(artifact_meta),
        "size_bytes": len(zip_bytes),
        "bundle_sha256": bundle_sha256,
        "manifest_sha256": manifest_sha256,
        "signed": signed,
        "signer_fingerprint": signer_fp,
        "created_at": generated_at,
        "manifest": manifest,
        "sha256sums": sha256sums_text,
        "zip_bytes": zip_bytes,
    }


def _format_run_row(r: Any) -> dict[str, Any]:
    try:
        secs = json.loads(r["sections_json"] or "[]")
    except (TypeError, ValueError):
        secs = []
    return {
        "id": int(r["id"]),
        "org_id": int(r["org_id"]),
        "bundle_id": str(r["bundle_id"] or ""),
        "filename": str(r["filename"] or ""),
        "sections": ", ".join(str(x) for x in secs) if isinstance(secs, list) else "",
        "artifact_count": int(r["artifact_count"] or 0),
        "size_bytes": int(r["size_bytes"] or 0),
        "bundle_sha256": str(r["bundle_sha256"] or ""),
        "manifest_sha256": str(r["manifest_sha256"] or ""),
        "signed": bool(r["signed"]),
        "signer_fingerprint": str(r["signer_fingerprint"] or ""),
        "actor": str(r["actor"] or ""),
        "source": str(r["source"] or ""),
        "created_at": str(r["created_at"] or ""),
    }


def list_audit_bundle_runs(org_ids: set[int], *, target_org: Optional[int] = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    allowed = sorted(int(x) for x in org_ids) if org_ids else []
    if target_org is not None:
        if target_org not in allowed:
            return [], {"total_runs": 0, "signed_runs": 0, "unsigned_runs": 0, "total_bytes": 0, "latest_bundle_id": "", "latest_created_at": ""}
        allowed = [int(target_org)]
    if not allowed:
        return [], {"total_runs": 0, "signed_runs": 0, "unsigned_runs": 0, "total_bytes": 0, "latest_bundle_id": "", "latest_created_at": ""}

    rows: list[Any] = []
    with db.conn() as c:
        for oid in allowed:
            rows.extend(
                c.execute(
                    "SELECT id, org_id, bundle_id, filename, sections_json, artifact_count, size_bytes, "
                    "bundle_sha256, manifest_sha256, signed, signer_fingerprint, actor, source, created_at "
                    "FROM audit_bundle_runs WHERE org_id=? ORDER BY id DESC",
                    (int(oid),),
                ).fetchall()
            )
    rows.sort(key=lambda r: int(r["id"]), reverse=True)
    items = [_format_run_row(r) for r in rows]
    signed_runs = sum(1 for it in items if it["signed"])
    summary = {
        "total_runs": len(items),
        "signed_runs": signed_runs,
        "unsigned_runs": len(items) - signed_runs,
        "total_bytes": sum(it["size_bytes"] for it in items),
        "latest_bundle_id": items[0]["bundle_id"] if items else "",
        "latest_created_at": items[0]["created_at"] if items else "",
    }
    return items, summary


# ---------------- Web UI Routes ----------------


@router.get("/compliance/audit-bundle", response_class=HTMLResponse)
def ui_audit_bundle(request: Request, org_id: Optional[int] = None, msg: str = "", u=Depends(user)):
    allowed = _require_read(u)
    org_choices = _allowed_org_choices(allowed)
    default_org = int(u.get("org_id") or (org_choices[0]["id"] if org_choices else 1))
    if default_org not in allowed and org_choices:
        default_org = org_choices[0]["id"]
    selected_org = default_org
    if org_id is not None:
        if int(org_id) not in allowed:
            raise HTTPException(403, "Organization not allowed")
        selected_org = int(org_id)

    runs, summary = list_audit_bundle_runs(allowed, target_org=selected_org)
    sig_info = signing_status()
    return render(
        request,
        "audit_bundle.html",
        u,
        msg=msg,
        sections=SECTION_SPECS,
        org_choices=org_choices,
        selected_org=selected_org,
        runs=runs,
        summary=summary,
        signing=sig_info,
    )


@router.post("/compliance/audit-bundle/build")
def ui_audit_bundle_build(
    request: Request,
    org_id: Optional[int] = Form(default=None),
    sections: list[str] = Form(default=[]),
    u=Depends(user),
):
    allowed = _require_read(u)
    target_org = int(org_id) if org_id is not None else int(u.get("org_id") or min(allowed))
    if target_org not in allowed:
        raise HTTPException(403, "Organization not allowed")

    try:
        res = build_audit_bundle(
            target_org,
            sections=sections if sections else list(DEFAULT_SECTIONS),
            actor=str(u.get("username") or "user"),
            source="ui",
            audit_user=u,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    return Response(
        res["zip_bytes"],
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{res["filename"]}"',
            "X-Audit-Bundle-Id": res["bundle_id"],
            "X-Audit-Bundle-SHA256": res["bundle_sha256"],
        },
    )


# ---------------- REST API v1 Routes ----------------


@router.get("/api/v1/compliance/audit-bundle")
def api_list_audit_bundles(request: Request, org_id: Optional[int] = None):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = set(int(x) for x in apiq.allowed_orgs(tok))
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    items, summary = list_audit_bundle_runs(allowed, target_org=int(org_id) if org_id is not None else None)
    resp = apiq.listing_py(request, tok, "audit_bundle", items, COLS_AUDIT_BUNDLE, KEEP_AUDIT_BUNDLE)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/compliance/audit-bundle")
def api_build_audit_bundle(
    request: Request,
    body: Optional[AuditBundleIn] = None,
    org_id: Optional[int] = None,
    format: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = set(int(x) for x in apiq.allowed_orgs(tok))
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")

    req_org = body.org_id if (body and body.org_id is not None) else org_id
    if req_org is None:
        tok_org = tok.get("org_id")
        target_org = int(tok_org) if (tok_org is not None and int(tok_org) in allowed) else min(allowed)
    else:
        target_org = int(req_org)
        if target_org not in allowed:
            raise ApiError(403, "forbidden", "Organization not allowed for this token")

    req_sections = body.sections if (body and body.sections is not None) else None
    try:
        res = build_audit_bundle(
            target_org,
            sections=req_sections,
            actor=f"token:{tok.get('name') or tok.get('id') or 'api'}",
            source="api",
            audit_user={"username": f"token:{tok.get('name') or tok.get('id') or 'api'}", "org_id": target_org},
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))

    apiq.log_read(tok, "compliance/audit-bundle", res["artifact_count"])

    want_zip = (format or "").strip().lower() == "zip" or "application/zip" in (request.headers.get("accept") or "").lower()
    if want_zip:
        return Response(
            res["zip_bytes"],
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{res["filename"]}"',
                "X-Audit-Bundle-Id": res["bundle_id"],
                "X-Audit-Bundle-SHA256": res["bundle_sha256"],
            },
        )

    return JSONResponse(
        {
            "bundle_id": res["bundle_id"],
            "org_id": res["org_id"],
            "filename": res["filename"],
            "artifact_count": res["artifact_count"],
            "size_bytes": res["size_bytes"],
            "bundle_sha256": res["bundle_sha256"],
            "manifest_sha256": res["manifest_sha256"],
            "signed": res["signed"],
            "signer_fingerprint": res["signer_fingerprint"],
            "created_at": res["created_at"],
            "manifest": res["manifest"],
            "sha256sums": res["sha256sums"],
        }
    )


# ── Enterprise Audit Bundle Freshness & Signing Integrity Auditor (v6.7.0) ──

def audit_bundle_freshness() -> dict:
    """Audit SOC 2 / FedRAMP / ISO 27001 audit evidence bundle cryptographic signing,
    SHA-256 manifest completeness, and export cadence."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    try:
        rows = [dict(r) for r in _db.q(
            "SELECT id, org_id, bundle_id, filename, artifact_count, size_bytes, "
            "bundle_sha256, manifest_sha256, signed, signer_fingerprint, actor, created_at "
            "FROM audit_bundle_runs ORDER BY id DESC"
        )]
    except Exception:
        rows = []

    findings = []
    latest_dt = None
    for r in rows:
        bid = (r.get("bundle_id") or str(r.get("id"))).strip()
        b_sha = (r.get("bundle_sha256") or "").strip()
        m_sha = (r.get("manifest_sha256") or "").strip()
        signed = int(r.get("signed") or 0)
        fp = (r.get("signer_fingerprint") or "").strip()
        acnt = int(r.get("artifact_count") or 0)
        sz = int(r.get("size_bytes") or 0)
        cat = (r.get("created_at") or "").strip()

        if cat:
            try:
                dt = datetime.fromisoformat(cat.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if latest_dt is None or dt > latest_dt:
                    latest_dt = dt
            except Exception:
                pass

        if not b_sha or not m_sha:
            findings.append({
                "check_id": "ABUNDLE-MISSING-DIGEST",
                "severity": "critical",
                "control": "SOC 2 CC7.2 / NIST AU-9 / ISO 27001 A.8.15",
                "target": f"bundle:{bid}",
                "detail": f"Audit bundle {bid} is missing bundle_sha256 or manifest_sha256 cryptographic digest.",
                "remediation": "Re-export the evidence bundle with SHA256SUMS and manifest hashing enabled.",
            })
        if not signed or not fp:
            findings.append({
                "check_id": "ABUNDLE-UNSIGNED",
                "severity": "high",
                "control": "FedRAMP AU-10 / NIST SP 800-53 AU-9(3)",
                "target": f"bundle:{bid}",
                "detail": f"Audit bundle {bid} was exported unsigned or without a signer fingerprint.",
                "remediation": "Configure Ed25519 signing keys and re-sign all external auditor evidence bundles.",
            })
        if acnt <= 0 or sz <= 0:
            findings.append({
                "check_id": "ABUNDLE-EMPTY-ARTIFACTS",
                "severity": "medium",
                "control": "SOC 2 CC4.1",
                "target": f"bundle:{bid}",
                "detail": f"Audit bundle {bid} contains zero artifacts or zero payload bytes.",
                "remediation": "Verify selected evidence sections contain active compliance records before exporting.",
            })

    if latest_dt is not None and (now - latest_dt).days > 90:
        findings.append({
            "check_id": "ABUNDLE-STALE-EXPORT",
            "severity": "medium",
            "control": "FedRAMP ConMon / SOC 2 CC4.1",
            "target": "audit_bundle_runs",
            "detail": f"Most recent audit bundle export is {(now - latest_dt).days} days old (> 90-day quarterly cadence).",
            "remediation": "Generate and archive a fresh signed quarterly compliance evidence bundle.",
        })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["SOC 2 CC4.1/CC7.2", "FedRAMP AU-9/AU-10", "ISO 27001 A.8.15", "CMMC AU.L2-3.3.8"],
        "summary": {
            "bundles_total": len(rows),
            "signed_bundles": sum(1 for r in rows if int(r.get("signed") or 0) == 1 and (r.get("signer_fingerprint") or "").strip()),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/audit-bundle-freshness-audit")
def api_v1_audit_bundle_freshness_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_bundle_freshness()
    _apiq.log_read(tok, "audit-bundle-freshness-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# Audit Evidence Bundle Freshness & Signing Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- Bundles: {res['summary']['bundles_total']} | Signed: {res['summary']['signed_bundles']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
