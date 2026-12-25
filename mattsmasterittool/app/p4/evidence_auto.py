"""Audit Evidence Automation:
- Evidence Vault ingestion (PNG/JPEG/WebP/PDF/TXT), magic-byte & size validation,
  SHA-256 chain-of-custody, tenant-scoped path-safe storage, offline local text/OCR
  extraction (pypdf / pdftotext / PDF fallback / tesseract with graceful fallback),
  control/framework/assessment linking, and integrity verification.
- Guided Class-C evidence capture with attestation prompts, required artifact checklists,
  review cadence, expiry tracking (Current / Due Soon / Overdue), and renewal reminders.
- OSCAL assessment-results JSON diffing (newly passing, newly failing / regressions,
  unchanged, added, removed, summary deltas) with JSON and formula-safe CSV exports.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db as _db
from ..csvsafe import safe_cell
from ..db import conn, ex, now, q
from ..main import audit, render, require, user
from . import apiq, tenancy as ten

router = APIRouter()

VIEW_ROLES = ("Server", "Network", "ISSO", "Admin", "Auditor")
WRITE_ROLES = ("Server", "Network", "ISSO", "Admin")

MAX_EVIDENCE_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_TEXT_CHARS = 200_000
MAX_OSCAL_BYTES = 10 * 1024 * 1024  # 10 MiB

ALLOWED_EXT_BY_KIND = {
    "png": ".png",
    "jpeg": ".jpg",
    "webp": ".webp",
    "pdf": ".pdf",
    "txt": ".txt",
}
MEDIA_TYPE_BY_KIND = {
    "png": "image/png",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
    "pdf": "application/pdf",
    "txt": "text/plain",
}
TEXT_EXTENSIONS = frozenset({".txt", ".log", ".csv", ".json", ".md", ".conf", ".cfg"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_vault_artifacts(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  filename TEXT NOT NULL,
  media_type TEXT NOT NULL,
  file_kind TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  extracted_text TEXT NOT NULL DEFAULT '',
  ocr_engine TEXT NOT NULL DEFAULT 'none',
  ocr_status TEXT NOT NULL DEFAULT 'skipped',
  framework_key TEXT NOT NULL DEFAULT '',
  control_id TEXT NOT NULL DEFAULT '',
  assessment_ref TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  uploaded_by TEXT NOT NULL,
  uploaded_ts TEXT NOT NULL,
  verified_ts TEXT NOT NULL DEFAULT '',
  verified_ok INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_eva_org ON evidence_vault_artifacts(org_id, uploaded_ts);
CREATE INDEX IF NOT EXISTS ix_eva_ctrl ON evidence_vault_artifacts(org_id, framework_key, control_id);

CREATE TABLE IF NOT EXISTS evidence_vault_links(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  artifact_id INTEGER NOT NULL,
  framework_key TEXT NOT NULL,
  control_id TEXT NOT NULL,
  assessment_ref TEXT NOT NULL DEFAULT '',
  linked_by TEXT NOT NULL,
  linked_ts TEXT NOT NULL,
  UNIQUE(org_id, artifact_id, framework_key, control_id, assessment_ref)
);
CREATE INDEX IF NOT EXISTS ix_evl_art ON evidence_vault_links(org_id, artifact_id);

CREATE TABLE IF NOT EXISTS class_c_captures(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  framework_key TEXT NOT NULL DEFAULT 'nist-800-53',
  control_id TEXT NOT NULL,
  title TEXT NOT NULL,
  attestation_prompt TEXT NOT NULL DEFAULT '',
  checklist_json TEXT NOT NULL DEFAULT '[]',
  owner TEXT NOT NULL,
  cadence_days INTEGER NOT NULL DEFAULT 90,
  due_soon_days INTEGER NOT NULL DEFAULT 14,
  last_captured_ts TEXT NOT NULL DEFAULT '',
  next_due_ts TEXT NOT NULL,
  attestation_note TEXT NOT NULL DEFAULT '',
  artifact_ids_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL,
  created_ts TEXT NOT NULL,
  updated_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ccc_org_due ON class_c_captures(org_id, next_due_ts);

CREATE TABLE IF NOT EXISTS oscal_ar_diffs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  baseline_label TEXT NOT NULL,
  current_label TEXT NOT NULL,
  baseline_sha256 TEXT NOT NULL,
  current_sha256 TEXT NOT NULL,
  newly_passing_count INTEGER NOT NULL DEFAULT 0,
  newly_failing_count INTEGER NOT NULL DEFAULT 0,
  unchanged_count INTEGER NOT NULL DEFAULT 0,
  added_count INTEGER NOT NULL DEFAULT 0,
  removed_count INTEGER NOT NULL DEFAULT 0,
  summary_json TEXT NOT NULL DEFAULT '{}',
  diff_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL,
  created_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_oad_org ON oscal_ar_diffs(org_id, created_ts);
"""

# ---------------- API v1 column definitions ----------------
COLS_ARTIFACTS = (
    ("id", "Artifact ID", "int"),
    ("org_id", "Customer organization ID", "int"),
    ("title", "Human-readable evidence title", "text"),
    ("filename", "Sanitized original filename", "text"),
    ("media_type", "Validated MIME media type", "text"),
    ("file_kind", "Normalized file kind (png, jpeg, webp, pdf, txt)", "text"),
    ("size_bytes", "File size in bytes", "int"),
    ("sha256", "SHA-256 hex digest of stored file", "text"),
    ("ocr_engine", "Local text extraction engine used", "text"),
    ("ocr_status", "Local text extraction status (ok, unavailable, skipped, error)", "text"),
    ("extracted_text_chars", "Character length of extracted text", "int"),
    ("framework_key", "Primary compliance framework key", "text"),
    ("control_id", "Primary control identifier", "text"),
    ("assessment_ref", "Assessment or audit reference", "text"),
    ("notes", "Custody notes", "text"),
    ("uploaded_by", "Uploader username", "text"),
    ("uploaded_ts", "Upload timestamp (UTC ISO-8601)", "text"),
    ("verified_ts", "Last SHA-256 verification timestamp (UTC ISO-8601)", "text"),
    ("verified_ok", "Whether the last SHA-256 verification succeeded", "bool"),
)

COLS_CLASS_C = (
    ("id", "Class-C capture ID", "int"),
    ("org_id", "Customer organization ID", "int"),
    ("framework_key", "Compliance framework key", "text"),
    ("control_id", "Control identifier", "text"),
    ("title", "Capture item title", "text"),
    ("attestation_prompt", "Guided attestation prompt", "text"),
    ("owner", "Responsible owner username", "text"),
    ("cadence_days", "Review cadence in days", "int"),
    ("due_soon_days", "Window in days before expiry flagged Due Soon", "int"),
    ("last_captured_ts", "Timestamp of most recent evidence capture (UTC ISO-8601)", "text"),
    ("next_due_ts", "Next renewal due timestamp (UTC ISO-8601)", "text"),
    ("status", "Computed renewal status: Current, Due Soon, or Overdue", "text"),
    ("days_remaining", "Whole days until next_due_ts (negative if overdue)", "int"),
    ("attestation_note", "Most recent attestation note", "text"),
    ("artifact_count", "Number of linked evidence vault artifacts", "int"),
    ("checklist_done", "Number of completed checklist items", "int"),
    ("checklist_total", "Total checklist items", "int"),
    ("created_by", "Creator username", "text"),
    ("created_ts", "Creation timestamp (UTC ISO-8601)", "text"),
    ("updated_ts", "Last update timestamp (UTC ISO-8601)", "text"),
)

COLS_OSCAL_DIFFS = (
    ("id", "OSCAL diff ID", "int"),
    ("org_id", "Customer organization ID", "int"),
    ("title", "Diff title", "text"),
    ("baseline_label", "Baseline assessment-results label", "text"),
    ("current_label", "Current assessment-results label", "text"),
    ("baseline_sha256", "SHA-256 hex digest of baseline JSON", "text"),
    ("current_sha256", "SHA-256 hex digest of current JSON", "text"),
    ("newly_passing_count", "Controls remediated (not-satisfied -> satisfied)", "int"),
    ("newly_failing_count", "Regressions (satisfied -> not-satisfied)", "int"),
    ("unchanged_count", "Controls unchanged between assessments", "int"),
    ("added_count", "Controls present only in current assessment", "int"),
    ("removed_count", "Controls present only in baseline assessment", "int"),
    ("created_by", "Creator username", "text"),
    ("created_ts", "Creation timestamp (UTC ISO-8601)", "text"),
)


class ArtifactVerifyIn(BaseModel):
    confirm: bool = Field(True, description="Confirm on-disk SHA-256 verification")


class ClassCCreateIn(BaseModel):
    framework_key: str = Field("nist-800-53", max_length=64, description="Compliance framework key")
    control_id: str = Field(..., min_length=1, max_length=80, description="Control identifier (e.g. PE-2)")
    title: str = Field(..., min_length=1, max_length=200, description="Guided capture title")
    attestation_prompt: str = Field("", max_length=2000, description="Plain-English prompt for the evidence owner")
    checklist: list[str] = Field(default_factory=list, description="Required artifact checklist labels")
    owner: str = Field(..., min_length=1, max_length=120, description="Responsible owner username or email")
    cadence_days: int = Field(90, ge=1, le=1095, description="Renewal cadence in days")
    due_soon_days: int = Field(14, ge=1, le=180, description="Days before expiry flagged as Due Soon")
    next_due_ts: Optional[str] = Field(None, description="Optional explicit next due timestamp (UTC ISO-8601)")
    org_id: Optional[int] = Field(None, ge=1, description="Customer organization ID (defaults to token org)")


class OscalDiffIn(BaseModel):
    title: str = Field("OSCAL Assessment Results Diff", min_length=1, max_length=200, description="Diff label")
    baseline_label: str = Field("Baseline", max_length=120, description="Label for older/baseline document")
    current_label: str = Field("Current", max_length=120, description="Label for newer/current document")
    baseline_doc: dict[str, Any] = Field(..., description="Baseline OSCAL assessment-results JSON object")
    current_doc: dict[str, Any] = Field(..., description="Current OSCAL assessment-results JSON object")
    org_id: Optional[int] = Field(None, ge=1, description="Customer organization ID (defaults to token org)")


def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
    ten._tables.clear()


def tick():
    pass


# ---------------- Tenant & role helpers ----------------
def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(ts: Optional[dt.datetime] = None) -> str:
    return (ts or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: str) -> Optional[dt.datetime]:
    s = (ts or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        d = dt.datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc)
    except ValueError:
        try:
            d = dt.date.fromisoformat(s[:10])
            return dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc)
        except ValueError:
            return None


def _all_org_ids() -> set[int]:
    rows = q("SELECT id FROM orgs")
    return {int(r["id"]) for r in rows} if rows else {1}


def _user_allowed_orgs(u: dict) -> set[int]:
    if u.get("is_platform_admin"):
        return _all_org_ids()
    rows = q("SELECT org_id FROM org_members WHERE username=?", (u["username"],))
    if rows:
        return {int(r["org_id"]) for r in rows}
    if u.get("org_id") is not None:
        return {int(u["org_id"])}
    return {1}


def _user_default_org(u: dict, requested: Optional[int] = None) -> int:
    allowed = _user_allowed_orgs(u)
    if requested is not None:
        if int(requested) not in allowed:
            raise HTTPException(403, "Requested customer is outside your access scope")
        return int(requested)
    cur = u.get("org_id")
    if cur is not None and int(cur) in allowed:
        return int(cur)
    return min(allowed)


def _token_allowed_orgs(tok: dict) -> set[int]:
    oid = tok.get("org_id")
    if oid is not None:
        return {int(oid)}
    return _all_org_ids()


def _can_write(u: dict) -> bool:
    if u.get("is_platform_admin"):
        return True
    return bool(set(u.get("group_list") or []) & set(WRITE_ROLES))




# ---------------- B-24: Validation, storage, offline OCR/PDF extraction ----------------
def sanitize_filename(name: str, fallback: str = "evidence.bin") -> str:
    base = os.path.basename((name or "").replace("\\", "/")).strip()
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    return base[:120] or fallback


def validate_evidence_bytes(filename: str, data: bytes, content_type: str = "") -> tuple[str, str]:
    """Validate size and magic bytes. Returns (file_kind, media_type) or raises ValueError."""
    if not data:
        raise ValueError("Uploaded file is empty")
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ValueError(f"Uploaded file exceeds the {MAX_EVIDENCE_BYTES // (1024 * 1024)} MiB limit")

    ext = os.path.splitext(filename or "")[1].lower()
    ct = (content_type or "").split(";", 1)[0].strip().lower()

    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        kind = "png"
    elif data.startswith(b"\xff\xd8\xff"):
        kind = "jpeg"
    elif len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        kind = "webp"
    elif data.startswith(b"%PDF-"):
        kind = "pdf"
    else:
        # Plain text must be valid UTF-8 with no NUL bytes and have a text extension or text/plain MIME
        if b"\x00" in data:
            raise ValueError("File content does not match an allowed evidence format (PNG, JPEG, WebP, PDF, or plain text)")
        if ext in (".png", ".jpg", ".jpeg", ".webp", ".pdf"):
            raise ValueError(f"File magic bytes do not match extension {ext}")
        if ext not in TEXT_EXTENSIONS and ct != "text/plain":
            raise ValueError("Unsupported evidence file type; allowed formats are PNG, JPEG, WebP, PDF, and plain text")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Plain-text evidence must be valid UTF-8") from exc
        kind = "txt"

    # Guard against extension/magic mismatch for binary formats
    expected_exts = {
        "png": {".png", ""},
        "jpeg": {".jpg", ".jpeg", ""},
        "webp": {".webp", ""},
        "pdf": {".pdf", ""},
        "txt": TEXT_EXTENSIONS | {""},
    }
    if ext and ext not in expected_exts[kind]:
        raise ValueError(f"File extension {ext} does not match detected {kind.upper()} content")
    return kind, MEDIA_TYPE_BY_KIND[kind]


def _vault_root() -> str:
    root = os.path.join(_db.DATA_DIR, "evidence_vault")
    os.makedirs(root, mode=0o700, exist_ok=True)
    return os.path.realpath(root)


def _safe_vault_path(org_id: int, artifact_id: int, file_kind: str) -> tuple[str, str]:
    """Return (abs_path, rel_path) strictly confined to DATA_DIR/evidence_vault/<org_id>/."""
    ext = ALLOWED_EXT_BY_KIND[file_kind]
    org_int = int(org_id)
    art_int = int(artifact_id)
    if org_int < 1 or art_int < 1:
        raise ValueError("Invalid organization or artifact identifier")
    root = _vault_root()
    org_dir = os.path.join(root, str(org_int))
    os.makedirs(org_dir, mode=0o700, exist_ok=True)
    rel = f"{org_int}/{art_int}{ext}"
    full = os.path.realpath(os.path.join(root, rel))
    if not full.startswith(root + os.sep):
        raise ValueError("Invalid artifact storage path")
    return full, rel


def _resolve_existing_path(rel_path: str) -> str:
    root = _vault_root()
    cleaned = (rel_path or "").replace("\\", "/").lstrip("/")
    full = os.path.realpath(os.path.join(root, cleaned))
    if not full.startswith(root + os.sep):
        raise ValueError("Path traversal rejected")
    return full


_PDF_LITERAL_RE = re.compile(rb"\(([^()\\]{3,}|(?:\\.|[^()\\]){3,})\)")


def _pdf_literal_fallback(data: bytes) -> str:
    parts = []
    for m in _PDF_LITERAL_RE.finditer(data):
        raw = m.group(1)
        raw = raw.replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
        txt = raw.decode("latin-1", errors="ignore").strip()
        if txt and any(ch.isalnum() for ch in txt):
            parts.append(txt)
    return "\n".join(parts)[:MAX_TEXT_CHARS]


def extract_text_offline(data: bytes, file_kind: str) -> tuple[str, str, str]:
    """100% offline/air-gapped text extraction. Returns (text, engine, status)."""
    if file_kind == "txt":
        return data.decode("utf-8", errors="replace")[:MAX_TEXT_CHARS], "utf8", "ok"

    if file_kind == "pdf":
        # 1. Try pypdf in-process if installed
        try:
            import pypdf  # type: ignore

            reader = pypdf.PdfReader(io.BytesIO(data))
            pages = [p.extract_text() or "" for p in reader.pages]
            text = "\n".join(p for p in pages if p).strip()[:MAX_TEXT_CHARS]
            if text:
                return text, "pypdf", "ok"
        except ImportError:
            pass
        except Exception:
            pass

        # 2. Try pdftotext if installed
        pdftotext_bin = shutil.which("pdftotext")
        if pdftotext_bin:
            try:
                res = subprocess.run(
                    [pdftotext_bin, "-", "-"],
                    input=data,
                    capture_output=True,
                    timeout=30,
                    check=False,
                    shell=False,
                )
                if res.returncode == 0:
                    text = res.stdout.decode("utf-8", errors="replace").strip()[:MAX_TEXT_CHARS]
                    if text:
                        return text, "pdftotext", "ok"
            except Exception:
                pass

        # 3. Pure-Python PDF literal-string fallback
        fb = _pdf_literal_fallback(data)
        return fb, "pdf_fallback", "ok" if fb else "skipped"

    if file_kind in ("png", "jpeg", "webp"):
        tess_bin = shutil.which("tesseract")
        if not tess_bin:
            return "", "unavailable", "unavailable"
        ext = ALLOWED_EXT_BY_KIND[file_kind]
        try:
            with tempfile.TemporaryDirectory(prefix="mmit-ev-ocr-") as tmpdir:
                in_path = os.path.join(tmpdir, "input" + ext)
                fd = os.open(in_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                res = subprocess.run(
                    [tess_bin, in_path, "stdout"],
                    capture_output=True,
                    timeout=30,
                    check=False,
                    shell=False,
                )
                if res.returncode == 0:
                    return res.stdout.decode("utf-8", errors="replace").strip()[:MAX_TEXT_CHARS], "tesseract", "ok"
                return "", "tesseract", "error"
        except Exception:
            return "", "tesseract", "error"

    return "", "none", "skipped"


def ingest_evidence_artifact(
    *,
    org_id: int,
    filename: str,
    data: bytes,
    uploaded_by: str,
    title: str = "",
    content_type: str = "",
    framework_key: str = "",
    control_id: str = "",
    assessment_ref: str = "",
    notes: str = "",
) -> dict[str, Any]:
    """Validate, hash, persist under tenant-scoped vault, run offline extraction, and optionally link."""
    clean_name = sanitize_filename(filename)
    file_kind, media_type = validate_evidence_bytes(clean_name, data, content_type=content_type)
    sha256 = hashlib.sha256(data).hexdigest()
    extracted_text, ocr_engine, ocr_status = extract_text_offline(data, file_kind)
    ts = _iso()
    clean_title = (title or "").strip()[:200] or clean_name
    fk = (framework_key or "").strip()[:64]
    cid = (control_id or "").strip()[:80]
    aref = (assessment_ref or "").strip()[:120]
    clean_notes = (notes or "").strip()[:1000]

    aid = ex(
        "INSERT INTO evidence_vault_artifacts(org_id,title,filename,media_type,file_kind,size_bytes,sha256,rel_path,"
        "extracted_text,ocr_engine,ocr_status,framework_key,control_id,assessment_ref,notes,uploaded_by,uploaded_ts,verified_ts,verified_ok) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
        (
            int(org_id), clean_title, clean_name, media_type, file_kind, len(data), sha256, "",
            extracted_text, ocr_engine, ocr_status, fk, cid, aref, clean_notes, uploaded_by, ts, ts,
        ),
    )
    abs_path, rel_path = _safe_vault_path(int(org_id), int(aid), file_kind)
    fd = os.open(abs_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except Exception:
        ex("DELETE FROM evidence_vault_artifacts WHERE id=?", (aid,))
        raise
    ex("UPDATE evidence_vault_artifacts SET rel_path=? WHERE id=?", (rel_path, aid))

    if fk and cid:
        link_artifact_control(
            org_id=int(org_id),
            artifact_id=int(aid),
            framework_key=fk,
            control_id=cid,
            assessment_ref=aref,
            linked_by=uploaded_by,
        )

    ex(
        "INSERT INTO audit(ts,who,action) VALUES(?,?,?)",
        (now(), uploaded_by, f"evidence_vault: ingest id={aid} org={org_id} kind={file_kind} sha256={sha256[:12]} ocr={ocr_engine}:{ocr_status}"),
    )
    return get_artifact(int(aid), allowed_orgs={int(org_id)})  # type: ignore[return-value]


def link_artifact_control(
    *,
    org_id: int,
    artifact_id: int,
    framework_key: str,
    control_id: str,
    linked_by: str,
    assessment_ref: str = "",
) -> dict[str, Any]:
    fk = (framework_key or "").strip()[:64]
    cid = (control_id or "").strip()[:80]
    aref = (assessment_ref or "").strip()[:120]
    if not fk or not cid:
        raise ValueError("Framework and control ID are required")
    art = q("SELECT id, org_id FROM evidence_vault_artifacts WHERE id=? AND org_id=?", (int(artifact_id), int(org_id)), one=True)
    if not art:
        raise LookupError("Artifact not found")
    ts = _iso()
    ex(
        "INSERT OR IGNORE INTO evidence_vault_links(org_id,artifact_id,framework_key,control_id,assessment_ref,linked_by,linked_ts) "
        "VALUES(?,?,?,?,?,?,?)",
        (int(org_id), int(artifact_id), fk, cid, aref, linked_by, ts),
    )
    ex(
        "INSERT INTO audit(ts,who,action) VALUES(?,?,?)",
        (now(), linked_by, f"evidence_vault: link artifact={artifact_id} org={org_id} ctrl={fk}/{cid}"),
    )
    row = q(
        "SELECT * FROM evidence_vault_links WHERE org_id=? AND artifact_id=? AND framework_key=? AND control_id=? AND assessment_ref=?",
        (int(org_id), int(artifact_id), fk, cid, aref),
        one=True,
    )
    return dict(row)


def _format_artifact(row: dict[str, Any], include_text: bool = False, links: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    out = {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "title": row["title"],
        "filename": row["filename"],
        "media_type": row["media_type"],
        "file_kind": row["file_kind"],
        "size_bytes": int(row["size_bytes"]),
        "sha256": row["sha256"],
        "ocr_engine": row["ocr_engine"],
        "ocr_status": row["ocr_status"],
        "extracted_text_chars": len(row.get("extracted_text") or ""),
        "framework_key": row.get("framework_key") or "",
        "control_id": row.get("control_id") or "",
        "assessment_ref": row.get("assessment_ref") or "",
        "notes": row.get("notes") or "",
        "uploaded_by": row["uploaded_by"],
        "uploaded_ts": row["uploaded_ts"],
        "verified_ts": row.get("verified_ts") or "",
        "verified_ok": bool(row.get("verified_ok")),
    }
    if include_text:
        out["extracted_text"] = row.get("extracted_text") or ""
    if links is not None:
        out["links"] = links
    return out


def list_artifacts(allowed_orgs: set[int], framework_key: str = "", control_id: str = "", limit: int = 500) -> list[dict[str, Any]]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        return []
    fk = (framework_key or "").strip()
    cid = (control_id or "").strip()
    rows = q("SELECT * FROM evidence_vault_artifacts ORDER BY id DESC")
    out: list[dict[str, Any]] = []
    for r in rows:
        if int(r["org_id"]) not in allowed:
            continue
        if fk and (r.get("framework_key") or "") != fk:
            continue
        if cid and (r.get("control_id") or "") != cid:
            continue
        out.append(_format_artifact(dict(r), include_text=False))
        if len(out) >= int(limit):
            break
    return out


def get_artifact(artifact_id: int, allowed_orgs: set[int]) -> Optional[dict[str, Any]]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        return None
    row = q("SELECT * FROM evidence_vault_artifacts WHERE id=?", (int(artifact_id),), one=True)
    if row and int(row["org_id"]) not in allowed:
        row = None
    if not row:
        return None
    links = q(
        "SELECT id, framework_key, control_id, assessment_ref, linked_by, linked_ts FROM evidence_vault_links "
        "WHERE artifact_id=? AND org_id=? ORDER BY id ASC",
        (int(artifact_id), int(row["org_id"])),
    )
    return _format_artifact(dict(row), include_text=True, links=[dict(x) for x in links])


def verify_artifact_integrity(artifact_id: int, allowed_orgs: set[int], actor: str) -> dict[str, Any]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        raise LookupError("Artifact not found")
    row = q("SELECT * FROM evidence_vault_artifacts WHERE id=?", (int(artifact_id),), one=True)
    if row and int(row["org_id"]) not in allowed:
        row = None
    if not row:
        raise LookupError("Artifact not found")
    ts = _iso()
    expected = row["sha256"]
    actual = ""
    ok = False
    reason = "ok"
    try:
        full = _resolve_existing_path(row["rel_path"])
        if not os.path.isfile(full):
            reason = "missing_file"
        else:
            with open(full, "rb") as fh:
                actual = hashlib.sha256(fh.read()).hexdigest()
            ok = hmac.compare_digest(actual, expected)
            if not ok:
                reason = "sha256_mismatch"
    except Exception:
        reason = "path_error"

    ex(
        "UPDATE evidence_vault_artifacts SET verified_ts=?, verified_ok=? WHERE id=?",
        (ts, 1 if ok else 0, int(artifact_id)),
    )
    ex(
        "INSERT INTO audit(ts,who,action) VALUES(?,?,?)",
        (now(), actor, f"evidence_vault: verify id={artifact_id} org={row['org_id']} ok={int(ok)} reason={reason}"),
    )
    return {
        "artifact_id": int(artifact_id),
        "org_id": int(row["org_id"]),
        "expected_sha256": expected,
        "actual_sha256": actual,
        "verified_ok": ok,
        "reason": reason,
        "verified_ts": ts,
    }


def read_artifact_bytes(artifact_id: int, allowed_orgs: set[int], actor: str) -> tuple[dict[str, Any], bytes]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        raise LookupError("Artifact not found")
    row = q("SELECT * FROM evidence_vault_artifacts WHERE id=?", (int(artifact_id),), one=True)
    if row and int(row["org_id"]) not in allowed:
        row = None
    if not row:
        raise LookupError("Artifact not found")
    full = _resolve_existing_path(row["rel_path"])
    if not os.path.isfile(full):
        raise FileNotFoundError("Stored evidence file is missing on disk")
    with open(full, "rb") as fh:
        data = fh.read()
    ex(
        "INSERT INTO audit(ts,who,action) VALUES(?,?,?)",
        (now(), actor, f"evidence_vault: download id={artifact_id} org={row['org_id']} sha256={row['sha256'][:12]}"),
    )
    return dict(row), data


# ---------------- B-25: Guided Class-C Evidence Capture & Renewal Reminders ----------------
def compute_renewal_status(next_due_ts: str, due_soon_days: int = 14, now_dt: Optional[dt.datetime] = None) -> tuple[str, int]:
    """Return ('Overdue' | 'Due Soon' | 'Current', days_remaining)."""
    ref = now_dt or _utc_now()
    due_dt = _parse_iso(next_due_ts)
    if not due_dt:
        return "Overdue", -1
    delta_secs = (due_dt - ref).total_seconds()
    days_remaining = int(delta_secs // 86400)
    if delta_secs < 0:
        return "Overdue", days_remaining
    if delta_secs <= max(1, int(due_soon_days)) * 86400:
        return "Due Soon", days_remaining
    return "Current", days_remaining


def _format_class_c(row: dict[str, Any], now_dt: Optional[dt.datetime] = None) -> dict[str, Any]:
    checklist = json.loads(row.get("checklist_json") or "[]")
    artifact_ids = [int(x) for x in json.loads(row.get("artifact_ids_json") or "[]")]
    status, days_remaining = compute_renewal_status(row["next_due_ts"], int(row.get("due_soon_days") or 14), now_dt=now_dt)
    done_cnt = sum(1 for item in checklist if isinstance(item, dict) and item.get("checked"))
    return {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "framework_key": row["framework_key"],
        "control_id": row["control_id"],
        "title": row["title"],
        "attestation_prompt": row.get("attestation_prompt") or "",
        "checklist": checklist,
        "owner": row["owner"],
        "cadence_days": int(row["cadence_days"]),
        "due_soon_days": int(row["due_soon_days"]),
        "last_captured_ts": row.get("last_captured_ts") or "",
        "next_due_ts": row["next_due_ts"],
        "status": status,
        "days_remaining": days_remaining,
        "attestation_note": row.get("attestation_note") or "",
        "artifact_ids": artifact_ids,
        "artifact_count": len(artifact_ids),
        "checklist_done": done_cnt,
        "checklist_total": len(checklist),
        "created_by": row["created_by"],
        "created_ts": row["created_ts"],
        "updated_ts": row["updated_ts"],
    }


def create_class_c_capture(
    *,
    org_id: int,
    framework_key: str,
    control_id: str,
    title: str,
    owner: str,
    created_by: str,
    attestation_prompt: str = "",
    checklist: Optional[list[str]] = None,
    cadence_days: int = 90,
    due_soon_days: int = 14,
    next_due_ts: Optional[str] = None,
) -> dict[str, Any]:
    fk = (framework_key or "nist-800-53").strip()[:64] or "nist-800-53"
    cid = (control_id or "").strip()[:80]
    ttl = (title or "").strip()[:200]
    own = (owner or "").strip()[:120]
    if not cid or not ttl or not own:
        raise ValueError("Control ID, title, and owner are required")
    cad = max(1, min(1095, int(cadence_days)))
    soon = max(1, min(180, int(due_soon_days)))
    now_dt = _utc_now()
    ts = _iso(now_dt)
    if next_due_ts and next_due_ts.strip():
        parsed = _parse_iso(next_due_ts)
        if not parsed:
            raise ValueError("next_due_ts must be a valid ISO-8601 date or timestamp")
        due_iso = _iso(parsed)
    else:
        due_iso = _iso(now_dt + dt.timedelta(days=cad))

    items = [
        {"label": lbl.strip()[:200], "checked": False}
        for lbl in (checklist or [])
        if (lbl or "").strip()
    ]
    rec_id = ex(
        "INSERT INTO class_c_captures(org_id,framework_key,control_id,title,attestation_prompt,checklist_json,"
        "owner,cadence_days,due_soon_days,last_captured_ts,next_due_ts,attestation_note,artifact_ids_json,"
        "created_by,created_ts,updated_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            int(org_id), fk, cid, ttl, (attestation_prompt or "").strip()[:2000], json.dumps(items),
            own, cad, soon, "", due_iso, "", "[]", created_by, ts, ts,
        ),
    )
    ex(
        "INSERT INTO audit(ts,who,action) VALUES(?,?,?)",
        (now(), created_by, f"class_c_capture: create id={rec_id} org={org_id} ctrl={fk}/{cid} cadence={cad}d"),
    )
    return get_class_c_capture(int(rec_id), allowed_orgs={int(org_id)})  # type: ignore[return-value]


def get_class_c_capture(capture_id: int, allowed_orgs: set[int], now_dt: Optional[dt.datetime] = None) -> Optional[dict[str, Any]]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        return None
    row = q("SELECT * FROM class_c_captures WHERE id=?", (int(capture_id),), one=True)
    if row and int(row["org_id"]) not in allowed:
        row = None
    if not row:
        return None
    return _format_class_c(dict(row), now_dt=now_dt)


def list_class_c_captures(allowed_orgs: set[int], status_filter: str = "", now_dt: Optional[dt.datetime] = None) -> list[dict[str, Any]]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        return []
    rows = q("SELECT * FROM class_c_captures ORDER BY next_due_ts ASC, id ASC")
    out = [_format_class_c(dict(r), now_dt=now_dt) for r in rows if int(r["org_id"]) in allowed]
    if status_filter in ("Current", "Due Soon", "Overdue"):
        out = [x for x in out if x["status"] == status_filter]
    return out


def list_renewal_reminders(allowed_orgs: set[int], now_dt: Optional[dt.datetime] = None) -> list[dict[str, Any]]:
    items = list_class_c_captures(allowed_orgs, now_dt=now_dt)
    return [x for x in items if x["status"] in ("Overdue", "Due Soon")]


def record_class_c_capture(
    *,
    capture_id: int,
    allowed_orgs: set[int],
    actor: str,
    checked_labels: Optional[list[str]] = None,
    attestation_note: str = "",
    attach_artifact_ids: Optional[list[int]] = None,
    now_dt: Optional[dt.datetime] = None,
) -> dict[str, Any]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        raise LookupError("Capture item not found")
    row = q("SELECT * FROM class_c_captures WHERE id=?", (int(capture_id),), one=True)
    if row and int(row["org_id"]) not in allowed:
        row = None
    if not row:
        raise LookupError("Capture item not found")

    org_id = int(row["org_id"])
    checklist = json.loads(row.get("checklist_json") or "[]")
    checked_set = {x.strip() for x in (checked_labels or []) if (x or "").strip()}
    for item in checklist:
        if isinstance(item, dict):
            item["checked"] = item.get("label", "") in checked_set

    existing_ids = [int(x) for x in json.loads(row.get("artifact_ids_json") or "[]")]
    for aid in attach_artifact_ids or []:
        art = q("SELECT id FROM evidence_vault_artifacts WHERE id=? AND org_id=?", (int(aid), org_id), one=True)
        if not art:
            raise ValueError(f"Artifact #{aid} does not belong to this organization")
        if int(aid) not in existing_ids:
            existing_ids.append(int(aid))
        link_artifact_control(
            org_id=org_id,
            artifact_id=int(aid),
            framework_key=row["framework_key"],
            control_id=row["control_id"],
            assessment_ref=f"class-c-{capture_id}",
            linked_by=actor,
        )

    ref = now_dt or _utc_now()
    ts = _iso(ref)
    next_due = _iso(ref + dt.timedelta(days=int(row["cadence_days"])))
    note = (attestation_note or "").strip()[:2000]
    ex(
        "UPDATE class_c_captures SET checklist_json=?, attestation_note=?, artifact_ids_json=?, "
        "last_captured_ts=?, next_due_ts=?, updated_ts=? WHERE id=?",
        (json.dumps(checklist), note, json.dumps(existing_ids), ts, next_due, ts, int(capture_id)),
    )
    ex(
        "INSERT INTO audit(ts,who,action) VALUES(?,?,?)",
        (now(), actor, f"class_c_capture: record id={capture_id} org={org_id} artifacts={len(existing_ids)} next_due={next_due}"),
    )
    return get_class_c_capture(int(capture_id), allowed_orgs={org_id}, now_dt=ref)  # type: ignore[return-value]


# ---------------- B-26: OSCAL assessment-results Diffing ----------------
def _norm_state(raw: str) -> str:
    s = (raw or "").strip().lower()
    if s in ("satisfied", "pass", "passed", "not_a_finding", "compliant"):
        return "satisfied"
    if s in ("not-satisfied", "not_satisfied", "fail", "failed", "open", "non-compliant"):
        return "not-satisfied"
    return s or "unknown"


def parse_oscal_findings(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract normalized control/finding states from an OSCAL assessment-results document."""
    if not isinstance(doc, dict):
        raise ValueError("OSCAL document must be a JSON object")
    ar = doc.get("assessment-results") if "assessment-results" in doc else doc
    if not isinstance(ar, dict) or not isinstance(ar.get("results"), list):
        raise ValueError("Document must contain an OSCAL 'assessment-results' object with a 'results' list")

    findings: dict[str, dict[str, Any]] = {}
    for res in ar.get("results") or []:
        if not isinstance(res, dict):
            continue
        res_title = str(res.get("title") or "")
        for f in res.get("findings") or []:
            if not isinstance(f, dict):
                continue
            target = f.get("target") if isinstance(f.get("target"), dict) else {}
            status_obj = target.get("status") if isinstance(target.get("status"), dict) else {}
            ctrl_id = str(
                target.get("target-id")
                or f.get("control-id")
                or f.get("title")
                or f.get("uuid")
                or ""
            ).strip()
            if not ctrl_id:
                continue
            state = _norm_state(str(status_obj.get("state") or f.get("state") or ""))
            findings[ctrl_id] = {
                "control_id": ctrl_id,
                "title": str(f.get("title") or ctrl_id),
                "state": state,
                "reason": str(status_obj.get("reason") or ""),
                "description": str(f.get("description") or "")[:400],
                "result_title": res_title,
                "uuid": str(f.get("uuid") or ""),
            }
    return findings


def diff_oscal_assessment_results(
    baseline_doc: dict[str, Any],
    current_doc: dict[str, Any],
    baseline_label: str = "Baseline",
    current_label: str = "Current",
) -> dict[str, Any]:
    """Deterministic control-by-control diff between two OSCAL assessment-results documents."""
    base_map = parse_oscal_findings(baseline_doc)
    curr_map = parse_oscal_findings(current_doc)

    newly_passing: list[dict[str, Any]] = []
    newly_failing: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []

    all_ids = sorted(set(base_map) | set(curr_map))
    for cid in all_ids:
        b = base_map.get(cid)
        c = curr_map.get(cid)
        if b and c:
            b_state, c_state = b["state"], c["state"]
            if b_state != "satisfied" and c_state == "satisfied":
                change = "newly_passing"
                bucket = newly_passing
            elif b_state == "satisfied" and c_state != "satisfied":
                change = "newly_failing"
                bucket = newly_failing
            else:
                change = "unchanged"
                bucket = unchanged
            entry = {
                "control_id": cid,
                "title": c["title"] or b["title"],
                "change": change,
                "baseline_state": b_state,
                "current_state": c_state,
                "baseline_reason": b["reason"],
                "current_reason": c["reason"],
                "description": c["description"] or b["description"],
            }
            bucket.append(entry)
            rows.append(entry)
        elif c and not b:
            entry = {
                "control_id": cid,
                "title": c["title"],
                "change": "added",
                "baseline_state": "",
                "current_state": c["state"],
                "baseline_reason": "",
                "current_reason": c["reason"],
                "description": c["description"],
            }
            added.append(entry)
            rows.append(entry)
        elif b and not c:
            entry = {
                "control_id": cid,
                "title": b["title"],
                "change": "removed",
                "baseline_state": b["state"],
                "current_state": "",
                "baseline_reason": b["reason"],
                "current_reason": "",
                "description": b["description"],
            }
            removed.append(entry)
            rows.append(entry)

    base_total = len(base_map)
    curr_total = len(curr_map)
    base_pass = sum(1 for v in base_map.values() if v["state"] == "satisfied")
    base_fail = sum(1 for v in base_map.values() if v["state"] == "not-satisfied")
    curr_pass = sum(1 for v in curr_map.values() if v["state"] == "satisfied")
    curr_fail = sum(1 for v in curr_map.values() if v["state"] == "not-satisfied")
    base_rate = round((base_pass / base_total) * 100.0, 2) if base_total else 0.0
    curr_rate = round((curr_pass / curr_total) * 100.0, 2) if curr_total else 0.0

    summary = {
        "baseline_label": baseline_label,
        "current_label": current_label,
        "baseline_total": base_total,
        "baseline_passing": base_pass,
        "baseline_failing": base_fail,
        "baseline_pass_rate": base_rate,
        "current_total": curr_total,
        "current_passing": curr_pass,
        "current_failing": curr_fail,
        "current_pass_rate": curr_rate,
        "pass_rate_delta": round(curr_rate - base_rate, 2),
        "newly_passing": len(newly_passing),
        "newly_failing": len(newly_failing),
        "unchanged": len(unchanged),
        "added": len(added),
        "removed": len(removed),
        "net_remediated": len(newly_passing) - len(newly_failing),
    }
    return {
        "summary": summary,
        "newly_passing": newly_passing,
        "newly_failing": newly_failing,
        "unchanged": unchanged,
        "added": added,
        "removed": removed,
        "rows": rows,
    }


def save_oscal_diff(
    *,
    org_id: int,
    title: str,
    baseline_doc: dict[str, Any],
    current_doc: dict[str, Any],
    created_by: str,
    baseline_label: str = "Baseline",
    current_label: str = "Current",
) -> dict[str, Any]:
    b_lbl = (baseline_label or "Baseline").strip()[:120]
    c_lbl = (current_label or "Current").strip()[:120]
    ttl = (title or "OSCAL Assessment Results Diff").strip()[:200]
    b_sha = hashlib.sha256(json.dumps(baseline_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    c_sha = hashlib.sha256(json.dumps(current_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    result = diff_oscal_assessment_results(baseline_doc, current_doc, baseline_label=b_lbl, current_label=c_lbl)
    s = result["summary"]
    ts = _iso()
    did = ex(
        "INSERT INTO oscal_ar_diffs(org_id,title,baseline_label,current_label,baseline_sha256,current_sha256,"
        "newly_passing_count,newly_failing_count,unchanged_count,added_count,removed_count,summary_json,diff_json,"
        "created_by,created_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            int(org_id), ttl, b_lbl, c_lbl, b_sha, c_sha,
            s["newly_passing"], s["newly_failing"], s["unchanged"], s["added"], s["removed"],
            json.dumps(s), json.dumps(result), created_by, ts,
        ),
    )
    ex(
        "INSERT INTO audit(ts,who,action) VALUES(?,?,?)",
        (now(), created_by, f"oscal_diff: create id={did} org={org_id} pass={s['newly_passing']} fail={s['newly_failing']}"),
    )
    return get_oscal_diff(int(did), allowed_orgs={int(org_id)})  # type: ignore[return-value]


def _format_oscal_diff(row: dict[str, Any], include_detail: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "title": row["title"],
        "baseline_label": row["baseline_label"],
        "current_label": row["current_label"],
        "baseline_sha256": row["baseline_sha256"],
        "current_sha256": row["current_sha256"],
        "newly_passing_count": int(row["newly_passing_count"]),
        "newly_failing_count": int(row["newly_failing_count"]),
        "unchanged_count": int(row["unchanged_count"]),
        "added_count": int(row["added_count"]),
        "removed_count": int(row["removed_count"]),
        "created_by": row["created_by"],
        "created_ts": row["created_ts"],
    }
    if include_detail:
        diff_obj = json.loads(row.get("diff_json") or "{}")
        out["summary"] = diff_obj.get("summary") or json.loads(row.get("summary_json") or "{}")
        out["newly_passing"] = diff_obj.get("newly_passing") or []
        out["newly_failing"] = diff_obj.get("newly_failing") or []
        out["unchanged"] = diff_obj.get("unchanged") or []
        out["added"] = diff_obj.get("added") or []
        out["removed"] = diff_obj.get("removed") or []
        out["rows"] = diff_obj.get("rows") or []
    return out


def list_oscal_diffs(allowed_orgs: set[int], limit: int = 200) -> list[dict[str, Any]]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        return []
    rows = q("SELECT * FROM oscal_ar_diffs ORDER BY id DESC")
    out: list[dict[str, Any]] = []
    for r in rows:
        if int(r["org_id"]) not in allowed:
            continue
        out.append(_format_oscal_diff(dict(r), include_detail=False))
        if len(out) >= int(limit):
            break
    return out


def get_oscal_diff(diff_id: int, allowed_orgs: set[int]) -> Optional[dict[str, Any]]:
    allowed = {int(x) for x in allowed_orgs}
    if not allowed:
        return None
    row = q("SELECT * FROM oscal_ar_diffs WHERE id=?", (int(diff_id),), one=True)
    if row and int(row["org_id"]) not in allowed:
        row = None
    if not row:
        return None
    return _format_oscal_diff(dict(row), include_detail=True)


def oscal_diff_to_csv(diff_record: dict[str, Any]) -> str:
    """Export an OSCAL diff as formula-injection-safe CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["control_id", "title", "change", "baseline_state", "current_state", "baseline_reason", "current_reason", "description"])
    for r in diff_record.get("rows") or []:
        writer.writerow([
            safe_cell(r.get("control_id", "")),
            safe_cell(r.get("title", "")),
            safe_cell(r.get("change", "")),
            safe_cell(r.get("baseline_state", "")),
            safe_cell(r.get("current_state", "")),
            safe_cell(r.get("baseline_reason", "")),
            safe_cell(r.get("current_reason", "")),
            safe_cell(r.get("description", "")),
        ])
    return buf.getvalue()


# ---------------- UI Routes ----------------
@router.get("/evidence/vault", response_class=HTMLResponse)
def ui_evidence_vault(request: Request, framework: str = "", control: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW_ROLES)
    allowed = _user_allowed_orgs(u)
    artifacts = list_artifacts(allowed, framework_key=framework, control_id=control)
    stats = {
        "total": len(artifacts),
        "verified": sum(1 for a in artifacts if a["verified_ok"]),
        "ocr_ok": sum(1 for a in artifacts if a["ocr_status"] == "ok"),
        "linked": sum(1 for a in artifacts if a["control_id"]),
    }
    return render(
        request,
        "evidence_vault.html",
        u,
        artifacts=artifacts,
        stats=stats,
        can_write=_can_write(u),
        filters={"framework": framework, "control": control},
        msg=msg,
    )


@router.post("/evidence/vault/upload")
async def ui_evidence_upload(
    request: Request,
    file: UploadFile = File(...),
    title: str = Form(""),
    framework_key: str = Form(""),
    control_id: str = Form(""),
    assessment_ref: str = Form(""),
    notes: str = Form(""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    org_id = _user_default_org(u)
    data = await file.read(MAX_EVIDENCE_BYTES + 1)
    try:
        art = ingest_evidence_artifact(
            org_id=org_id,
            filename=file.filename or "evidence.bin",
            data=data,
            uploaded_by=u["username"],
            title=title,
            content_type=file.content_type or "",
            framework_key=framework_key,
            control_id=control_id,
            assessment_ref=assessment_ref,
            notes=notes,
        )
    except ValueError as exc:
        return RedirectResponse(f"/evidence/vault?msg={exc}", 303)
    return RedirectResponse(f"/evidence/vault?msg=Uploaded+artifact+%23{art['id']}+({art['sha256'][:12]})", 303)


@router.post("/evidence/vault/{aid}/link")
def ui_evidence_link(
    aid: int,
    framework_key: str = Form(...),
    control_id: str = Form(...),
    assessment_ref: str = Form(""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    allowed = _user_allowed_orgs(u)
    art = get_artifact(aid, allowed)
    if not art:
        raise HTTPException(404, "Artifact not found")
    try:
        link_artifact_control(
            org_id=int(art["org_id"]),
            artifact_id=aid,
            framework_key=framework_key,
            control_id=control_id,
            assessment_ref=assessment_ref,
            linked_by=u["username"],
        )
    except ValueError as exc:
        return RedirectResponse(f"/evidence/vault?msg={exc}", 303)
    return RedirectResponse(f"/evidence/vault?msg=Linked+artifact+%23{aid}+to+{control_id}", 303)


@router.post("/evidence/vault/{aid}/verify")
def ui_evidence_verify(aid: int, u=Depends(user)):
    require(u, *VIEW_ROLES)
    allowed = _user_allowed_orgs(u)
    try:
        res = verify_artifact_integrity(aid, allowed, actor=u["username"])
    except LookupError:
        raise HTTPException(404, "Artifact not found")
    status_txt = "SHA-256+verified" if res["verified_ok"] else f"Integrity+check+failed:+{res['reason']}"
    return RedirectResponse(f"/evidence/vault?msg=Artifact+%23{aid}:+{status_txt}", 303)


@router.get("/evidence/vault/{aid}/download")
def ui_evidence_download(aid: int, u=Depends(user)):
    require(u, *VIEW_ROLES)
    allowed = _user_allowed_orgs(u)
    try:
        meta, data = read_artifact_bytes(aid, allowed, actor=u["username"])
    except LookupError:
        raise HTTPException(404, "Artifact not found")
    except FileNotFoundError:
        raise HTTPException(404, "Evidence file missing on disk")
    safe_name = sanitize_filename(meta["filename"], "evidence.bin")
    return Response(
        content=data,
        media_type=meta["media_type"],
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Evidence-SHA256": meta["sha256"],
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/evidence/class-c", response_class=HTMLResponse)
def ui_class_c(request: Request, status: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW_ROLES)
    allowed = _user_allowed_orgs(u)
    all_items = list_class_c_captures(allowed)
    items = [x for x in all_items if not status or x["status"] == status]
    reminders = [x for x in all_items if x["status"] in ("Overdue", "Due Soon")]
    artifacts = list_artifacts(allowed, limit=100)
    stats = {
        "total": len(all_items),
        "current": sum(1 for x in all_items if x["status"] == "Current"),
        "due_soon": sum(1 for x in all_items if x["status"] == "Due Soon"),
        "overdue": sum(1 for x in all_items if x["status"] == "Overdue"),
    }
    return render(
        request,
        "evidence_class_c.html",
        u,
        items=items,
        reminders=reminders,
        artifacts=artifacts,
        stats=stats,
        can_write=_can_write(u),
        status_filter=status,
        msg=msg,
    )


@router.post("/evidence/class-c/create")
def ui_class_c_create(
    framework_key: str = Form("nist-800-53"),
    control_id: str = Form(...),
    title: str = Form(...),
    attestation_prompt: str = Form(""),
    checklist_text: str = Form(""),
    owner: str = Form(...),
    cadence_days: int = Form(90),
    due_soon_days: int = Form(14),
    next_due_ts: str = Form(""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    org_id = _user_default_org(u)
    checklist = [line.strip() for line in (checklist_text or "").splitlines() if line.strip()]
    try:
        rec = create_class_c_capture(
            org_id=org_id,
            framework_key=framework_key,
            control_id=control_id,
            title=title,
            attestation_prompt=attestation_prompt,
            checklist=checklist,
            owner=owner,
            cadence_days=cadence_days,
            due_soon_days=due_soon_days,
            next_due_ts=next_due_ts or None,
            created_by=u["username"],
        )
    except ValueError as exc:
        return RedirectResponse(f"/evidence/class-c?msg={exc}", 303)
    return RedirectResponse(f"/evidence/class-c?msg=Created+guided+capture+%23{rec['id']}", 303)


@router.post("/evidence/class-c/{cid}/record")
async def ui_class_c_record(request: Request, cid: int, u=Depends(user)):
    require(u, *WRITE_ROLES)
    allowed = _user_allowed_orgs(u)
    form = await request.form()
    checked_labels = [str(v) for v in form.getlist("checked")]
    note = str(form.get("attestation_note") or "")
    attach_ids: list[int] = []
    raw_aid = str(form.get("artifact_id") or "").strip()
    if raw_aid.isdigit():
        attach_ids.append(int(raw_aid))
    try:
        rec = record_class_c_capture(
            capture_id=cid,
            allowed_orgs=allowed,
            actor=u["username"],
            checked_labels=checked_labels,
            attestation_note=note,
            attach_artifact_ids=attach_ids,
        )
    except LookupError:
        raise HTTPException(404, "Capture item not found")
    except ValueError as exc:
        return RedirectResponse(f"/evidence/class-c?msg={exc}", 303)
    return RedirectResponse(f"/evidence/class-c?msg=Recorded+evidence+for+{rec['control_id']}", 303)


@router.get("/evidence/oscal-diff", response_class=HTMLResponse)
def ui_oscal_diff_home(request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW_ROLES)
    allowed = _user_allowed_orgs(u)
    diffs = list_oscal_diffs(allowed)
    return render(
        request,
        "evidence_oscal_diff.html",
        u,
        diffs=diffs,
        active_diff=None,
        can_write=_can_write(u),
        msg=msg,
    )


@router.post("/evidence/oscal-diff/compare")
async def ui_oscal_diff_compare(
    request: Request,
    title: str = Form("OSCAL Assessment Results Diff"),
    baseline_label: str = Form("Baseline"),
    current_label: str = Form("Current"),
    baseline_json: str = Form(""),
    current_json: str = Form(""),
    baseline_file: Optional[UploadFile] = File(None),
    current_file: Optional[UploadFile] = File(None),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    org_id = _user_default_org(u)
    try:
        if baseline_file and baseline_file.filename:
            b_bytes = await baseline_file.read(MAX_OSCAL_BYTES + 1)
            if len(b_bytes) > MAX_OSCAL_BYTES:
                raise ValueError("Baseline JSON exceeds 10 MiB limit")
            b_doc = json.loads(b_bytes.decode("utf-8"))
        else:
            b_doc = json.loads(baseline_json or "{}")
        if current_file and current_file.filename:
            c_bytes = await current_file.read(MAX_OSCAL_BYTES + 1)
            if len(c_bytes) > MAX_OSCAL_BYTES:
                raise ValueError("Current JSON exceeds 10 MiB limit")
            c_doc = json.loads(c_bytes.decode("utf-8"))
        else:
            c_doc = json.loads(current_json or "{}")
        saved = save_oscal_diff(
            org_id=org_id,
            title=title,
            baseline_doc=b_doc,
            current_doc=c_doc,
            baseline_label=baseline_label,
            current_label=current_label,
            created_by=u["username"],
        )
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return RedirectResponse(f"/evidence/oscal-diff?msg=Invalid+OSCAL+JSON:+{exc}", 303)
    return RedirectResponse(f"/evidence/oscal-diff/{saved['id']}", 303)


@router.get("/evidence/oscal-diff/{did:int}.json")
def ui_oscal_diff_json(did: int, u=Depends(user)):
    require(u, *VIEW_ROLES)
    allowed = _user_allowed_orgs(u)
    rec = get_oscal_diff(did, allowed)
    if not rec:
        raise HTTPException(404, "OSCAL diff not found")
    return JSONResponse(rec)


@router.get("/evidence/oscal-diff/{did:int}.csv")
def ui_oscal_diff_csv(did: int, u=Depends(user)):
    require(u, *VIEW_ROLES)
    allowed = _user_allowed_orgs(u)
    rec = get_oscal_diff(did, allowed)
    if not rec:
        raise HTTPException(404, "OSCAL diff not found")
    csv_body = oscal_diff_to_csv(rec)
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="oscal-diff-{did}.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/evidence/oscal-diff/{did:int}", response_class=HTMLResponse)
def ui_oscal_diff_detail(request: Request, did: int, u=Depends(user)):
    require(u, *VIEW_ROLES)
    allowed = _user_allowed_orgs(u)
    rec = get_oscal_diff(did, allowed)
    if not rec:
        raise HTTPException(404, "OSCAL diff not found")
    diffs = list_oscal_diffs(allowed)
    return render(
        request,
        "evidence_oscal_diff.html",
        u,
        diffs=diffs,
        active_diff=rec,
        can_write=_can_write(u),
        msg="",
    )


# ---------------- /api/v1/ Endpoints ----------------
@router.get("/api/v1/evidence/artifacts")
def api_list_artifacts(request: Request, framework_key: str = "", control_id: str = ""):
    tok = ten.api_auth(request, "compliance:read")
    allowed = _token_allowed_orgs(tok)
    rows = list_artifacts(allowed, framework_key=framework_key, control_id=control_id, limit=1000)
    return apiq.listing_py(request, tok, "Evidence vault artifacts", rows, COLS_ARTIFACTS, tuple(c[0] for c in COLS_ARTIFACTS))


@router.get("/api/v1/evidence/artifacts/{aid}")
def api_get_artifact(request: Request, aid: int):
    tok = ten.api_auth(request, "compliance:read")
    allowed = _token_allowed_orgs(tok)
    art = get_artifact(aid, allowed)
    if not art:
        raise apiq.ApiError(404, "not_found", "Evidence artifact not found")
    apiq.log_read(tok, f"evidence artifact {aid}", 1)
    return art


@router.post("/api/v1/evidence/artifacts/{aid}/verify")
def api_verify_artifact(request: Request, aid: int):
    tok = ten.api_auth(request, "compliance:read")
    allowed = _token_allowed_orgs(tok)
    try:
        res = verify_artifact_integrity(aid, allowed, actor=f"api:{tok['client_id']}")
    except LookupError:
        raise apiq.ApiError(404, "not_found", "Evidence artifact not found")
    apiq.log_read(tok, f"evidence verify {aid}", 1)
    return res


@router.get("/api/v1/evidence/class-c")
def api_list_class_c(request: Request, status: str = ""):
    tok = ten.api_auth(request, "compliance:read")
    allowed = _token_allowed_orgs(tok)
    rows = list_class_c_captures(allowed, status_filter=status)
    return apiq.listing_py(request, tok, "Guided Class-C evidence captures", rows, COLS_CLASS_C, tuple(c[0] for c in COLS_CLASS_C))


@router.post("/api/v1/evidence/class-c", status_code=201)
def api_create_class_c(request: Request, body: ClassCCreateIn):
    tok = ten.api_auth(request, "compliance:write")
    allowed = _token_allowed_orgs(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None:
        target_org = min(allowed)
    if int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested customer is outside token scope")
    try:
        rec = create_class_c_capture(
            org_id=int(target_org),
            framework_key=body.framework_key,
            control_id=body.control_id,
            title=body.title,
            attestation_prompt=body.attestation_prompt,
            checklist=body.checklist,
            owner=body.owner,
            cadence_days=body.cadence_days,
            due_soon_days=body.due_soon_days,
            next_due_ts=body.next_due_ts,
            created_by=f"api:{tok['client_id']}",
        )
    except ValueError as exc:
        raise apiq.ApiError(400, "invalid_class_c", str(exc))
    return rec


@router.get("/api/v1/evidence/class-c/reminders")
def api_list_class_c_reminders(request: Request):
    tok = ten.api_auth(request, "compliance:read")
    allowed = _token_allowed_orgs(tok)
    rows = list_renewal_reminders(allowed)
    return apiq.listing_py(request, tok, "Class-C evidence renewal reminders", rows, COLS_CLASS_C, tuple(c[0] for c in COLS_CLASS_C))


@router.get("/api/v1/oscal/diffs")
def api_list_oscal_diffs(request: Request):
    tok = ten.api_auth(request, "compliance:read")
    allowed = _token_allowed_orgs(tok)
    rows = list_oscal_diffs(allowed)
    return apiq.listing_py(request, tok, "OSCAL assessment-results diffs", rows, COLS_OSCAL_DIFFS, tuple(c[0] for c in COLS_OSCAL_DIFFS))


@router.post("/api/v1/oscal/diffs", status_code=201)
def api_create_oscal_diff(request: Request, body: OscalDiffIn):
    tok = ten.api_auth(request, "compliance:write")
    allowed = _token_allowed_orgs(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None:
        target_org = min(allowed)
    if int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested customer is outside token scope")
    try:
        rec = save_oscal_diff(
            org_id=int(target_org),
            title=body.title,
            baseline_doc=body.baseline_doc,
            current_doc=body.current_doc,
            baseline_label=body.baseline_label,
            current_label=body.current_label,
            created_by=f"api:{tok['client_id']}",
        )
    except ValueError as exc:
        raise apiq.ApiError(400, "invalid_oscal", str(exc))
    return rec


@router.get("/api/v1/oscal/diffs/{did}")
def api_get_oscal_diff(request: Request, did: int):
    tok = ten.api_auth(request, "compliance:read")
    allowed = _token_allowed_orgs(tok)
    rec = get_oscal_diff(did, allowed)
    if not rec:
        raise apiq.ApiError(404, "not_found", "OSCAL assessment diff not found")
    apiq.log_read(tok, f"oscal diff {did}", len(rec.get("rows") or []))
    return rec


# ── Enterprise Evidence Vault Chain-of-Custody & Class-C Capture Auditor (v6.7.0) ──

def audit_evidence_vault_custody() -> dict:
    """Audit NIST AU-9 / SOC 2 evidence vault SHA-256 chain of custody, OCR extraction health,
    control linkage completeness, and Class-C recurring attestation cadence."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    try:
        artifacts = [dict(r) for r in _db.q(
            "SELECT id, title, filename, sha256, ocr_status, framework_key, control_id "
            "FROM evidence_vault_artifacts ORDER BY id ASC"
        )]
    except Exception:
        artifacts = []
    try:
        links = [dict(r) for r in _db.q("SELECT artifact_id FROM evidence_vault_links")]
        linked_ids = {int(r["artifact_id"]) for r in links if r.get("artifact_id") is not None}
    except Exception:
        linked_ids = set()
    try:
        captures = [dict(r) for r in _db.q(
            "SELECT id, control_id, title, owner, next_due_ts FROM class_c_captures ORDER BY id ASC"
        )]
    except Exception:
        captures = []

    findings = []
    for a in artifacts:
        aid = a.get("id")
        sha = (a.get("sha256") or "").strip()
        ocr = (a.get("ocr_status") or "").strip().lower()
        cid = (a.get("control_id") or "").strip()

        if len(sha) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sha):
            findings.append({
                "check_id": "EVAULT-MISSING-SHA256",
                "severity": "critical",
                "control": "NIST AU-9 / SOC 2 CC7.2",
                "target": f"artifact:{aid}",
                "detail": f"Evidence vault artifact #{aid} ('{a.get('title')}') has a missing or malformed SHA-256 digest.",
                "remediation": "Re-hash artifact file from immutable storage and verify integrity before auditor submission.",
            })
        if ocr in ("error", "failed"):
            findings.append({
                "check_id": "EVAULT-OCR-FAILED",
                "severity": "medium",
                "control": "NIST CA-7 / SOC 2 CC4.1",
                "target": f"artifact:{aid}",
                "detail": f"Evidence artifact #{aid} ('{a.get('filename')}') failed OCR text extraction ({ocr}).",
                "remediation": "Re-upload a legible PDF/image or attach structured machine-readable evidence.",
            })
        if not cid and aid not in linked_ids:
            findings.append({
                "check_id": "EVAULT-ORPHAN-ARTIFACT",
                "severity": "medium",
                "control": "NIST CA-2 / ISO 27001 A.5.36",
                "target": f"artifact:{aid}",
                "detail": f"Evidence artifact #{aid} ('{a.get('title')}') is unlinked to any compliance control.",
                "remediation": "Map the artifact to its corresponding framework control in evidence_vault_links.",
            })

    for cap in captures:
        cid = cap.get("id")
        ndue = (cap.get("next_due_ts") or "").strip()
        if ndue:
            try:
                dt = datetime.fromisoformat(ndue.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt < now:
                    findings.append({
                        "check_id": "EVAULT-CAPTURE-OVERDUE",
                        "severity": "high",
                        "control": "FedRAMP CA-7 / NIST SP 800-53 CA-7",
                        "target": f"capture:{cid}",
                        "detail": f"Recurring Class-C capture '{cap.get('title')}' ({cap.get('control_id')}) is overdue since {ndue}.",
                        "remediation": "Complete the scheduled attestation capture and attach fresh supporting evidence.",
                    })
            except Exception:
                pass

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-53 AU-9/CA-7", "SOC 2 CC4.1/CC7.2", "FedRAMP ConMon", "ISO 27001 A.5.36"],
        "summary": {
            "vault_artifacts": len(artifacts),
            "class_c_captures": len(captures),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/evidence-vault-custody-audit")
def api_v1_evidence_vault_custody_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_evidence_vault_custody()
    _apiq.log_read(tok, "evidence-vault-custody-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# Evidence Vault Chain-of-Custody & Capture Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- Vault artifacts: {res['summary']['vault_artifacts']} | Class-C captures: {res['summary']['class_c_captures']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
