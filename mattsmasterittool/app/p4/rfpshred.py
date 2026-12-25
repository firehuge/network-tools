"""RFP shredder, compliance matrix, outline, color-team reviews, Q&A and submission workflow.

Deterministic, offline-first proposal workspace:
* Uploads DOCX, PDF (with optional local OCR for scanned PDFs), or pasted text and shreds
  Sections C (SOW/PWS), L (Instructions), M (Evaluation), H, and K into candidate requirements
  while skipping Table of Contents pages and dotted-leader TOC entries.
* Tracks amendments by diffing against prior requirements, flagging changed paragraphs, and
  preserving full prior-text history.
* Cross-links requirements to outline sections and owners, manages color-team reviews
  (Blue / Pink / Red / Gold / White glove) with per-opportunity reviewer scoping, blocks
  Final outline status and G4/Gold sign-off while open Must-fix comments remain, logs Q&A
  with SHA-256 integrity hashes, and records submission receipts.
* Exports formula-safe XLSX, CSV, and JSON compliance matrices.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import html
import io
import json
import logging
import os
import re
import zipfile
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from .. import csvsafe, security as sec
from ..db import conn, ex, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import entroles as R
from . import tenancy as ten

log = logging.getLogger("mmit.rfpshred")
router = APIRouter()

ten.SCOPES.update({
    "proposals:read": "Proposals workspace: requirements, compliance matrix, outline, reviews, and readiness",
    "proposals:write": "Proposals workspace: shred RFPs, manage requirements, outline sections, and reviews",
})

DOC_KINDS = ("RFP", "Amendment", "Q&A response", "Attachment")
SECTIONS = ("C", "L", "M", "H", "K", "Other")
REQ_TYPES = ("shall", "must", "will", "should", "may")
COMPLIANCE_VALS = ("Not started", "Drafting", "In review", "Compliant", "Partial", "Exception", "N/A")
OUTLINE_STATUSES = ("Not started", "Drafting", "In review", "Final")
REVIEW_COLORS = ("Blue", "Pink", "Red", "Gold", "White glove")
REVIEW_STATUSES = ("Scheduled", "In progress", "Completed", "Signed off")
COMMENT_SEVERITIES = ("Must fix", "Should fix", "Note")
COMMENT_DISPOSITIONS = ("Open", "Resolved", "Deferred", "Accepted")
CANDIDATE_STATUSES = ("Candidate", "Accepted", "Merged", "Rejected")

SCHEMA = """
CREATE TABLE IF NOT EXISTS bd_documents(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    opp_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'RFP',
    version TEXT DEFAULT '1.0',
    filename TEXT DEFAULT '',
    sha256 TEXT DEFAULT '',
    uploaded_by TEXT DEFAULT '',
    ts TEXT DEFAULT '',
    text_ref TEXT DEFAULT '',
    extracted_text TEXT DEFAULT '',
    ocr_used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_bd_documents_org_opp ON bd_documents(org_id, opp_id);

CREATE TABLE IF NOT EXISTS bd_outline(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    opp_id INTEGER NOT NULL,
    volume TEXT DEFAULT 'Volume I - Technical',
    number TEXT DEFAULT '1.0',
    title TEXT NOT NULL,
    page_limit INTEGER DEFAULT 0,
    owner TEXT DEFAULT '',
    writer TEXT DEFAULT '',
    status TEXT DEFAULT 'Not started',
    due TEXT DEFAULT '',
    content TEXT DEFAULT '',
    updated_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_bd_outline_org_opp ON bd_outline(org_id, opp_id);

CREATE TABLE IF NOT EXISTS bd_reviews(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    opp_id INTEGER NOT NULL,
    color TEXT NOT NULL DEFAULT 'Pink',
    scheduled TEXT DEFAULT '',
    chair TEXT DEFAULT '',
    status TEXT DEFAULT 'Scheduled',
    summary TEXT DEFAULT '',
    signed_by TEXT DEFAULT '',
    esign_id INTEGER,
    created_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_bd_reviews_org_opp ON bd_reviews(org_id, opp_id);

CREATE TABLE IF NOT EXISTS bd_review_reviewers(
    review_id INTEGER NOT NULL,
    opp_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL DEFAULT 1,
    username TEXT NOT NULL,
    PRIMARY KEY(review_id, username)
);
CREATE INDEX IF NOT EXISTS idx_bd_rev_reviewers_user ON bd_review_reviewers(username, opp_id);

CREATE TABLE IF NOT EXISTS bd_review_comments(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    review_id INTEGER NOT NULL,
    outline_id INTEGER,
    req_id INTEGER,
    reviewer TEXT DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'Note',
    comment TEXT NOT NULL,
    disposition TEXT NOT NULL DEFAULT 'Open',
    resolver TEXT DEFAULT '',
    ts TEXT DEFAULT '',
    resolved_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_bd_rev_comments_rev ON bd_review_comments(org_id, review_id);

CREATE TABLE IF NOT EXISTS bd_questions(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    opp_id INTEGER NOT NULL,
    number TEXT DEFAULT '',
    req_id INTEGER,
    question TEXT NOT NULL,
    submitted_ts TEXT DEFAULT '',
    answer TEXT DEFAULT '',
    answer_doc_id INTEGER,
    answer_sha256 TEXT DEFAULT '',
    impact_note TEXT DEFAULT '',
    created_by TEXT DEFAULT '',
    ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_bd_questions_org_opp ON bd_questions(org_id, opp_id);

CREATE TABLE IF NOT EXISTS bd_submission(
    opp_id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    method TEXT DEFAULT 'Portal',
    checklist TEXT DEFAULT '[]',
    receipt_ref TEXT DEFAULT '',
    receipt_sha256 TEXT DEFAULT '',
    submitted_by TEXT DEFAULT '',
    ts TEXT DEFAULT '',
    notes TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS bd_requirement_history(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    req_id INTEGER NOT NULL,
    opp_id INTEGER NOT NULL,
    version_doc_id INTEGER,
    old_text TEXT DEFAULT '',
    new_text TEXT DEFAULT '',
    changed_ts TEXT DEFAULT '',
    changed_by TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_bd_req_hist_req ON bd_requirement_history(org_id, req_id);
"""

REQ_EXTRA_COLS = (
    ("org_id", "INTEGER DEFAULT 1"),
    ("section", "TEXT DEFAULT 'Other'"),
    ("source_doc_id", "INTEGER"),
    ("page", "INTEGER DEFAULT 1"),
    ("para_ref", "TEXT DEFAULT ''"),
    ("eval_weight", "TEXT DEFAULT ''"),
    ("l_ref", "TEXT DEFAULT ''"),
    ("m_ref", "TEXT DEFAULT ''"),
    ("volume", "TEXT DEFAULT ''"),
    ("outline_id", "INTEGER"),
    ("compliance", "TEXT DEFAULT 'Not started'"),
    ("changed_by_amendment", "INTEGER DEFAULT 0"),
    ("amendment_note", "TEXT DEFAULT ''"),
    ("candidate_status", "TEXT DEFAULT 'Accepted'"),
)


def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        have = {r[1] for r in c.execute("PRAGMA table_info(bd_requirements)").fetchall()}
        if have:
            for col, decl in REQ_EXTRA_COLS:
                if col not in have:
                    c.execute(f"ALTER TABLE bd_requirements ADD COLUMN {col} {decl}")
            c.execute("UPDATE bd_requirements SET org_id=1 WHERE org_id IS NULL")
            c.execute("UPDATE bd_requirements SET section='Other' WHERE section IS NULL OR section=''")
            c.execute("UPDATE bd_requirements SET compliance=COALESCE(NULLIF(response_status,''),'Not started') WHERE compliance IS NULL OR compliance=''")
            c.execute("UPDATE bd_requirements SET candidate_status='Accepted' WHERE candidate_status IS NULL OR candidate_status=''")
            c.execute("CREATE INDEX IF NOT EXISTS idx_bd_req_org_opp ON bd_requirements(org_id, opp_id)")


# ---------------------------------------------------------------- API column specs
COLS_REQS = [
    ("id", "Requirement ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("opp_id", "Opportunity ID", "int"),
    ("ref", "Requirement reference"),
    ("section", "RFP section (C, L, M, H, K, Other)"),
    ("page", "Source page number", "int"),
    ("para_ref", "Source paragraph reference"),
    ("req_type", "Requirement modal verb (shall, must, will, should, may)"),
    ("text", "Requirement statement"),
    ("eval_weight", "Evaluation weight"),
    ("l_ref", "Linked Section L reference"),
    ("m_ref", "Linked Section M reference"),
    ("volume", "Assigned proposal volume"),
    ("outline_id", "Linked outline section ID", "int"),
    ("owner", "Assigned owner"),
    ("compliance", "Compliance status"),
    ("response_status", "Workflow status"),
    ("candidate_status", "Shred candidate status"),
    ("changed_by_amendment", "Flagged as changed by amendment", "bool"),
]

COLS_OUTLINE = [
    ("id", "Outline section ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("opp_id", "Opportunity ID", "int"),
    ("volume", "Proposal volume"),
    ("number", "Section number"),
    ("title", "Section title"),
    ("page_limit", "Page limit", "int"),
    ("owner", "Section owner"),
    ("writer", "Assigned writer"),
    ("status", "Drafting status"),
    ("due", "Due date", "date"),
    ("updated_ts", "Last updated timestamp", "datetime"),
]

COLS_REVIEWS = [
    ("id", "Review ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("opp_id", "Opportunity ID", "int"),
    ("color", "Review color (Blue, Pink, Red, Gold, White glove)"),
    ("scheduled", "Scheduled date", "date"),
    ("chair", "Review chair"),
    ("status", "Review status"),
    ("summary", "Review summary"),
    ("signed_by", "Sign-off user"),
    ("open_must_fix", "Open Must-fix comments count", "int"),
]

COLS_SHRED_RESULT = [
    ("doc_id", "Uploaded document ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("opp_id", "Opportunity ID", "int"),
    ("kind", "Document kind"),
    ("sha256", "Document SHA-256 hash"),
    ("extracted_count", "Candidate requirements extracted", "int"),
    ("changed_count", "Requirements flagged changed by amendment", "int"),
    ("ocr_used", "Whether OCR was used", "bool"),
]

COLS_READINESS = [
    ("opp_id", "Opportunity ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("total_requirements", "Total accepted requirements", "int"),
    ("compliant_count", "Compliant requirements", "int"),
    ("partial_count", "Partial compliance requirements", "int"),
    ("exception_count", "Exception requirements", "int"),
    ("gap_count", "Unaddressed or gap requirements", "int"),
    ("compliance_pct", "Compliance percentage", "num"),
    ("outline_total", "Total outline sections", "int"),
    ("outline_final", "Final outline sections", "int"),
    ("open_must_fix", "Open Must-fix review comments", "int"),
    ("qa_total", "Total Q&A items", "int"),
    ("qa_answered", "Answered Q&A items", "int"),
    ("ready_for_g4", "Whether G4 / Final submission gate is unblocked", "bool"),
    ("readiness_score", "Overall readiness score (0-100)", "int"),
]


# ---------------------------------------------------------------- helpers & tenant scoping

def _rq(sql: str, params: tuple = (), one: bool = False):
    """Execute an explicitly org_id-scoped query directly on conn()."""
    with conn() as c:
        cur = c.execute(sql, params)
        rows = [dict(r) for r in cur.fetchall()]
    return (rows[0] if rows else None) if one else rows


def _s(v: Any, maxlen: int = 0) -> str:
    txt = ("" if v is None else str(v)).strip()
    return txt[:maxlen] if maxlen and len(txt) > maxlen else txt


def _safe_filename(name: str, default: str = "document.txt") -> str:
    base = os.path.basename(_s(name) or default)
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    return (cleaned or default)[:120]


def _web_org_id(u: dict) -> int:
    active = u.get("active_org_id")
    if active:
        return int(active)
    orgs = u.get("orgs") or []
    if orgs:
        first = orgs[0]
        return int(first["id"] if isinstance(first, dict) else first)
    return 1


def _allowed_set(tok: dict) -> set[int]:
    if tok.get("org_id") is not None:
        return {int(tok["org_id"])}
    rows = q("SELECT id FROM orgs ORDER BY id")
    ids = {int(r["id"]) for r in rows}
    ids.add(1)
    return ids


def _opp_or_404(oid: int) -> dict:
    o = q("SELECT * FROM bd_opps WHERE id=?", (oid,), one=True)
    if not o:
        raise HTTPException(404, "Opportunity not found")
    return dict(o)


def _is_assigned_reviewer(u: dict, opp_id: int, org_id: int) -> bool:
    if not u or R.is_customer(u) or not R.staff(u):
        return False
    uname = u.get("username") or ""
    if not uname:
        return False
    row = q(
        "SELECT 1 FROM bd_review_reviewers WHERE org_id=? AND opp_id=? AND LOWER(username)=LOWER(?) LIMIT 1",
        (org_id, opp_id, uname),
        one=True,
    )
    return bool(row)


def _gate_read(u: dict, opp_id: Optional[int] = None, allow_reviewer: bool = False):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Proposal workspace is internal-only and unavailable to customer accounts.")
    if R.is_admin(u) or R.has_role(u, "Proposal", "BD", "Executive", "Finance", "PM"):
        return
    if allow_reviewer and opp_id is not None and _is_assigned_reviewer(u, opp_id, _web_org_id(u)):
        return
    raise HTTPException(403, "Proposal workspace requires Proposal, BD, or Executive access.")


def _gate_write(u: dict, allow_bd_outline: bool = False):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Proposal workspace is internal-only and unavailable to customer accounts.")
    if R.is_admin(u) or R.has_role(u, "Proposal"):
        return
    if allow_bd_outline and R.has_role(u, "BD"):
        return
    raise HTTPException(403, "This action requires Proposal write access.")


def _gate_review_access(u: dict, opp_id: int, org_id: int):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Review pages are internal-only and unavailable to customer accounts.")
    if R.is_admin(u) or R.has_role(u, "Proposal", "BD", "Executive"):
        return
    if _is_assigned_reviewer(u, opp_id, org_id):
        return
    raise HTTPException(403, "You are not assigned as a reviewer for this opportunity.")


def _gate_exec_signoff(u: dict):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Executive sign-off is internal-only.")
    if R.is_admin(u) or R.has_role(u, "Executive"):
        return
    raise HTTPException(403, "Gold team sign-off and G4 submit approval require Executive access.")


def _can_write(u: dict) -> bool:
    return bool(u and not R.is_customer(u) and R.staff(u) and (R.is_admin(u) or R.has_role(u, "Proposal")))


def _act(opp_id: int, who: str, kind: str, note: str):
    try:
        ex("INSERT INTO bd_activity(opp_id, ts, who, kind, note) VALUES(?,?,?,?,?)", (opp_id, now(), who, kind, note[:500]))
    except Exception:
        log.debug("bd_activity insert skipped", exc_info=True)


# ---------------------------------------------------------------- Deterministic Shredder
_MODAL_RE = re.compile(r"\b(shall|must|will|should|may)\b", re.IGNORECASE)
_SECTION_HEAD_RE = re.compile(
    r"^\s*(?:SECTION\s+([CLMHK])\b|(?:PART\s+[IVX]+\s*[-:]\s*)?SECTION\s+([CLMHK])\b|"
    r"([CLMHK])\s*[-–—:]\s*(?:STATEMENT\s+OF\s+WORK|SOW|PWS|PERFORMANCE\s+WORK\s+STATEMENT|"
    r"INSTRUCTIONS|EVALUATION|SPECIAL\s+CONTRACT|REPRESENTATIONS))",
    re.IGNORECASE,
)
_PARA_NUM_RE = re.compile(r"^\s*((?:[CLMHK]\.)?\d+(?:\.\d+){0,4})\b[\s.:)\-–—]+(.*)$")
_PAGE_MARK_RE = re.compile(r"^\s*(?:---\s*PAGE\s+(\d+)\s*---|\[PAGE\s+(\d+)\]|PAGE\s+(\d+)\s+OF\s+\d+)\s*$", re.IGNORECASE)
_TOC_HEAD_RE = re.compile(r"^\s*(?:TABLE\s+OF\s+CONTENTS|CONTENTS)\s*$", re.IGNORECASE)
_TOC_LINE_RE = re.compile(r"\.{3,}\s*\d+\s*$|^\s*(?:Section\s+[CLMHK]|[CLMHK]?\.\d[\d.]*)\s+.+\s+\d+\s*$", re.IGNORECASE)
_REF_TOKEN_RE = re.compile(r"\b([CLMHK]\.\d+(?:\.\d+)*)\b")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "have", "will", "shall", "must", "should", "may",
    "contractor", "offeror", "government", "proposal", "section", "provide", "include", "within", "all",
    "are", "not", "their", "its", "any", "each", "per", "such", "under", "into", "using", "based",
})


def _keywords(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]{4,}", (text or "").lower()) if w not in _STOPWORDS}


def extract_docx_text(raw_bytes: bytes) -> str:
    """Extract paragraph text from a DOCX zip archive without an external XML parser."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            if "word/document.xml" not in zf.namelist():
                return ""
            xml_str = zf.read("word/document.xml").decode("utf-8", errors="replace")
    except zipfile.BadZipFile:
        return ""
    paras = []
    for p_chunk in re.findall(r"<w:p\b[^>]*>(.*?)</w:p>", xml_str, flags=re.DOTALL):
        if '<w:br w:type="page"' in p_chunk or "<w:br w:type='page'" in p_chunk:
            paras.append("\f")
        texts = re.findall(r"<w:t\b[^>]*>(.*?)</w:t>", p_chunk, flags=re.DOTALL)
        line = html.unescape("".join(texts)).strip()
        if line:
            paras.append(line)
    return "\n".join(paras)


def extract_pdf_text(raw_bytes: bytes) -> tuple[str, bool, str]:
    """Extract page-delimited text from PDF. Uses pdfplumber; falls back to local OCR if scanned."""
    pages_text: list[str] = []
    try:
        import pdfplumber  # type: ignore
        with pdfplumber.open(io.BytesIO(raw_bytes)) as pdf:
            for idx, page in enumerate(pdf.pages, start=1):
                txt = (page.extract_text() or "").strip()
                pages_text.append(f"--- PAGE {idx} ---\n{txt}")
    except Exception:
        log.debug("pdfplumber extraction failed", exc_info=True)

    joined = "\n".join(p for p in pages_text if p.split("\n", 1)[-1].strip())
    if joined.strip():
        return "\n".join(pages_text), False, ""

    # Scanned PDF path: check if local OCR module is installed and enabled
    try:
        from . import ocr as _ocr
        from . import ocrengine as _eng
        info = _ocr.engine()
        if _ocr.enabled() and info.get("available"):
            res = _eng.extract_bytes(raw_bytes, ".pdf", _ocr.cfg())
            extracted = (res.get("text") or "").strip()
            if extracted:
                return extracted, True, ""
    except Exception:
        log.debug("OCR fallback unavailable", exc_info=True)

    notice = (
        "Scanned PDF detected with no embedded text layer. Local OCR is not enabled on this host; "
        "enable OCR in settings or paste the RFP text directly below."
    )
    return "", False, notice


def extract_text_from_upload(filename: str, raw_bytes: bytes) -> tuple[str, bool, str]:
    ext = os.path.splitext((filename or "").lower())[1]
    if ext == ".docx":
        return extract_docx_text(raw_bytes), False, ""
    if ext == ".pdf":
        return extract_pdf_text(raw_bytes)
    return raw_bytes.decode("utf-8", errors="replace"), False, ""


def _split_sentences(block: str) -> list[str]:
    cleaned = re.sub(r"\s+", " ", (block or "")).strip()
    if not cleaned:
        return []
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9(\"])", cleaned)
    return [p.strip() for p in parts if p.strip()]


def shred_rfp_text(text: str) -> list[dict]:
    """Deterministically shred RFP text into candidate requirements with section, page, and para_ref.

    Skips Table of Contents sections and dotted-leader TOC entries.
    """
    if not text or not text.strip():
        return []

    raw = text.replace("\r\n", "\n").replace("\r", "\n")
    if "\f" in raw:
        chunks = raw.split("\f")
        normalized_lines: list[str] = []
        for idx, ch in enumerate(chunks, start=1):
            normalized_lines.append(f"--- PAGE {idx} ---")
            normalized_lines.extend(ch.split("\n"))
    else:
        normalized_lines = raw.split("\n")

    current_page = 1
    current_section = "Other"
    current_para = ""
    in_toc = False
    results: list[dict] = []
    seen_keys: set[tuple[str, str, str]] = set()
    para_buffers: list[tuple[int, str, str, list[str]]] = []

    def _flush_buf(page: int, sec: str, pref: str, lines: list[str]):
        if lines:
            para_buffers.append((page, sec, pref, list(lines)))

    buf_lines: list[str] = []
    buf_page = 1
    buf_sec = "Other"
    buf_para = ""

    for raw_line in normalized_lines:
        line = raw_line.strip()
        if not line:
            _flush_buf(buf_page, buf_sec, buf_para, buf_lines)
            buf_lines = []
            continue

        pm = _PAGE_MARK_RE.match(line)
        if pm:
            _flush_buf(buf_page, buf_sec, buf_para, buf_lines)
            buf_lines = []
            current_page = int(pm.group(1) or pm.group(2) or pm.group(3))
            buf_page = current_page
            continue

        if _TOC_HEAD_RE.match(line):
            _flush_buf(buf_page, buf_sec, buf_para, buf_lines)
            buf_lines = []
            in_toc = True
            continue

        if _TOC_LINE_RE.search(line):
            in_toc = True
            continue

        sm = _SECTION_HEAD_RE.match(line)
        if sm and not _TOC_LINE_RE.search(line):
            _flush_buf(buf_page, buf_sec, buf_para, buf_lines)
            buf_lines = []
            in_toc = False
            sec_letter = (sm.group(1) or sm.group(2) or sm.group(3) or "Other").upper()
            current_section = sec_letter if sec_letter in SECTIONS else "Other"
            current_para = sec_letter
            buf_page = current_page
            buf_sec = current_section
            buf_para = current_para
            continue

        if in_toc:
            pm_num = _PARA_NUM_RE.match(line)
            if pm_num and not _TOC_LINE_RE.search(line) and _MODAL_RE.search(line):
                in_toc = False
            else:
                continue

        pm_num = _PARA_NUM_RE.match(line)
        if pm_num:
            _flush_buf(buf_page, buf_sec, buf_para, buf_lines)
            buf_lines = []
            pref = pm_num.group(1).upper()
            rest = pm_num.group(2).strip()
            if pref[0] in ("C", "L", "M", "H", "K") and "." in pref:
                current_section = pref[0]
            current_para = pref
            buf_page = current_page
            buf_sec = current_section
            buf_para = current_para
            if rest:
                buf_lines.append(rest)
            continue

        if not buf_lines:
            buf_page = current_page
            buf_sec = current_section
            buf_para = current_para
        buf_lines.append(line)

    _flush_buf(buf_page, buf_sec, buf_para, buf_lines)

    for page, sec, pref, lines in para_buffers:
        block = " ".join(lines)
        for sent in _split_sentences(block):
            m = _MODAL_RE.search(sent)
            if not m:
                continue
            verb = m.group(1).lower()
            norm_key = (sec, pref, re.sub(r"\s+", " ", sent.lower()))
            if norm_key in seen_keys:
                continue
            seen_keys.add(norm_key)
            refs_found = _REF_TOKEN_RE.findall(sent)
            l_ref = next((r for r in refs_found if r.startswith("L.")), pref if sec == "L" else "")
            m_ref = next((r for r in refs_found if r.startswith("M.")), pref if sec == "M" else "")
            results.append({
                "section": sec if sec in SECTIONS else "Other",
                "page": page,
                "para_ref": pref,
                "req_type": verb,
                "text": sent[:2000],
                "l_ref": l_ref,
                "m_ref": m_ref,
            })

    m_items = [r for r in results if r["section"] == "M"]
    if m_items:
        m_kw = [(r["para_ref"], _keywords(r["text"])) for r in m_items if r["para_ref"]]
        for r in results:
            if r["section"] == "L" and not r["m_ref"]:
                rkw = _keywords(r["text"])
                best_ref, best_ov = "", 0
                for mref, kw in m_kw:
                    ov = len(rkw & kw)
                    if ov > best_ov and ov >= 2:
                        best_ov = ov
                        best_ref = mref
                if best_ref:
                    r["m_ref"] = best_ref

    return results


def suggest_outline_links(org_id: int, opp_id: int) -> dict[int, int]:
    """Return suggested {req_id: outline_id} map based on shared refs and keyword overlap."""
    outlines = q("SELECT id, number, title, volume FROM bd_outline WHERE org_id=? AND opp_id=?", (org_id, opp_id))
    reqs = q("SELECT id, section, para_ref, text, outline_id FROM bd_requirements WHERE org_id=? AND opp_id=?", (org_id, opp_id))
    if not outlines or not reqs:
        return {}
    out_kw = [(int(o["id"]), _keywords(f"{o['volume']} {o['number']} {o['title']}")) for o in outlines]
    suggestions: dict[int, int] = {}
    for r in reqs:
        if r.get("outline_id"):
            continue
        rkw = _keywords(f"{r.get('para_ref') or ''} {r.get('text') or ''}")
        best_oid, best_ov = 0, 0
        for oid, kw in out_kw:
            ov = len(rkw & kw)
            if ov > best_ov:
                best_ov = ov
                best_oid = oid
        if best_oid and best_ov >= 1:
            suggestions[int(r["id"])] = best_oid
    return suggestions


def ingest_document_and_shred(
    org_id: int,
    opp_id: int,
    *,
    kind: str,
    version: str,
    filename: str,
    raw_bytes: bytes,
    pasted_text: str,
    actor: str,
) -> dict:
    """Store a bd_documents row and shred into bd_requirements (or diff if Amendment)."""
    kind = kind if kind in DOC_KINDS else "RFP"
    safe_name = _safe_filename(filename or f"{kind.lower().replace(' ', '_')}.txt")
    ocr_used = False
    ocr_notice = ""

    if raw_bytes:
        digest = hashlib.sha256(raw_bytes).hexdigest()
        extracted, ocr_used, ocr_notice = extract_text_from_upload(safe_name, raw_bytes)
        if not extracted and pasted_text.strip():
            extracted = pasted_text.strip()
    else:
        extracted = (pasted_text or "").strip()
        digest = hashlib.sha256(extracted.encode("utf-8")).hexdigest()

    ts = now()
    with conn() as c:
        cur = c.execute(
            """INSERT INTO bd_documents(org_id, opp_id, kind, version, filename, sha256, uploaded_by, ts, text_ref, extracted_text, ocr_used)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (org_id, opp_id, kind, _s(version, 40) or "1.0", safe_name, digest, actor, ts, safe_name, extracted[:500000], 1 if ocr_used else 0),
        )
        doc_id = int(cur.lastrowid)

    candidates = shred_rfp_text(extracted)
    extracted_count = 0
    changed_count = 0
    changed_ids: list[int] = []

    if kind == "Amendment":
        existing = q(
            "SELECT * FROM bd_requirements WHERE org_id=? AND opp_id=? ORDER BY id ASC",
            (org_id, opp_id),
        )
        by_para: dict[tuple[str, str], list[dict]] = {}
        for er in existing:
            key = (str(er.get("section") or "Other").upper(), str(er.get("para_ref") or "").upper())
            by_para.setdefault(key, []).append(dict(er))

        with conn() as c:
            for cand in candidates:
                key = (cand["section"].upper(), cand["para_ref"].upper())
                matches = by_para.get(key) or []
                norm_new = re.sub(r"\s+", " ", cand["text"]).strip()
                if matches:
                    matched_same = any(re.sub(r"\s+", " ", str(m.get("text") or "")).strip() == norm_new for m in matches)
                    if not matched_same:
                        target = matches[0]
                        old_text = str(target.get("text") or "")
                        c.execute(
                            """INSERT INTO bd_requirement_history(org_id, req_id, opp_id, version_doc_id, old_text, new_text, changed_ts, changed_by)
                               VALUES(?,?,?,?,?,?,?,?)""",
                            (org_id, target["id"], opp_id, doc_id, old_text, cand["text"], ts, actor),
                        )
                        c.execute(
                            """UPDATE bd_requirements
                               SET text=?, req_type=?, page=?, source_doc_id=?, changed_by_amendment=1, amendment_note=?
                               WHERE id=? AND org_id=?""",
                            (cand["text"], cand["req_type"], cand["page"], doc_id, f"Amended by {safe_name} ({version})", target["id"], org_id),
                        )
                        changed_count += 1
                        changed_ids.append(int(target["id"]))
                else:
                    base_n = (c.execute("SELECT COUNT(*) FROM bd_requirements WHERE org_id=? AND opp_id=?", (org_id, opp_id)).fetchone() or [0])[0]
                    ref = cand["para_ref"] or f"R-{base_n + 1:03d}"
                    cur = c.execute(
                        """INSERT INTO bd_requirements(
                            org_id, opp_id, ref, text, req_type, response_status, compliance, section, source_doc_id,
                            page, para_ref, l_ref, m_ref, changed_by_amendment, amendment_note, candidate_status, sort
                        ) VALUES(?,?,?,?,?,'Not started','Not started',?,?,?,?,?,?,1,?,'Accepted',?)""",
                        (
                            org_id, opp_id, ref[:40], cand["text"], cand["req_type"],
                            cand["section"], doc_id, cand["page"], cand["para_ref"][:40],
                            cand["l_ref"][:40], cand["m_ref"][:40], f"Added by {safe_name} ({version})", base_n + 1,
                        ),
                    )
                    changed_count += 1
                    changed_ids.append(int(cur.lastrowid))
    else:
        with conn() as c:
            base_n = (c.execute("SELECT COUNT(*) FROM bd_requirements WHERE org_id=? AND opp_id=?", (org_id, opp_id)).fetchone() or [0])[0]
            for idx, cand in enumerate(candidates, start=1):
                ref = f"{cand['para_ref']}" if cand["para_ref"] else f"R-{base_n + idx:03d}"
                c.execute(
                    """INSERT INTO bd_requirements(
                        org_id, opp_id, ref, text, req_type, response_status, compliance, section, source_doc_id,
                        page, para_ref, l_ref, m_ref, changed_by_amendment, candidate_status, sort
                    ) VALUES(?,?,?,?,?,'Not started','Not started',?,?,?,?,?,?,0,'Accepted',?)""",
                    (
                        org_id, opp_id, ref[:40], cand["text"], cand["req_type"],
                        cand["section"], doc_id, cand["page"], cand["para_ref"][:40],
                        cand["l_ref"][:40], cand["m_ref"][:40], base_n + idx,
                    ),
                )
                extracted_count += 1

    _act(opp_id, actor, "shred", f"Uploaded {kind} ({safe_name}, sha256={digest[:12]}): {extracted_count} extracted, {changed_count} amended")
    return {
        "doc_id": doc_id,
        "org_id": org_id,
        "opp_id": opp_id,
        "kind": kind,
        "sha256": digest,
        "extracted_count": extracted_count,
        "changed_count": changed_count,
        "changed_ids": changed_ids,
        "ocr_used": ocr_used,
        "ocr_notice": ocr_notice,
    }


def open_must_fix_count(org_id: int, opp_id: int) -> int:
    row = _rq(
        """SELECT COUNT(*) n
           FROM bd_review_comments c
           JOIN bd_reviews r ON r.id = c.review_id
           WHERE c.org_id=? AND r.opp_id=? AND c.severity='Must fix' AND c.disposition='Open'""",
        (org_id, opp_id),
        one=True,
    )
    return int((row or {}).get("n") or 0)


def compute_readiness(org_id: int, opp_id: int) -> dict:
    reqs = _rq(
        "SELECT compliance, response_status, candidate_status FROM bd_requirements WHERE org_id=? AND opp_id=? AND COALESCE(candidate_status,'Accepted')!='Rejected'",
        (org_id, opp_id),
    )
    total = len(reqs)
    compliant = sum(1 for r in reqs if (r.get("compliance") or r.get("response_status")) == "Compliant")
    partial = sum(1 for r in reqs if (r.get("compliance") or r.get("response_status")) == "Partial")
    exc = sum(1 for r in reqs if (r.get("compliance") or r.get("response_status")) == "Exception")
    na = sum(1 for r in reqs if (r.get("compliance") or r.get("response_status")) == "N/A")
    gaps = max(0, total - compliant - na)
    comp_pct = round(((compliant + na) / total) * 100.0, 1) if total else 0.0

    outlines = _rq("SELECT status FROM bd_outline WHERE org_id=? AND opp_id=?", (org_id, opp_id))
    out_total = len(outlines)
    out_final = sum(1 for o in outlines if o.get("status") == "Final")
    out_pct = (out_final / out_total) * 100.0 if out_total else 0.0

    must_fix = open_must_fix_count(org_id, opp_id)

    qas = _rq("SELECT answer FROM bd_questions WHERE org_id=? AND opp_id=?", (org_id, opp_id))
    qa_total = len(qas)
    qa_ans = sum(1 for x in qas if (x.get("answer") or "").strip())

    raw_score = int(round(comp_pct * 0.6 + out_pct * 0.4))
    if must_fix > 0:
        raw_score = max(0, raw_score - min(40, must_fix * 15))

    return {
        "opp_id": opp_id,
        "org_id": org_id,
        "total_requirements": total,
        "compliant_count": compliant,
        "partial_count": partial,
        "exception_count": exc,
        "gap_count": gaps,
        "compliance_pct": comp_pct,
        "outline_total": out_total,
        "outline_final": out_final,
        "open_must_fix": must_fix,
        "qa_total": qa_total,
        "qa_answered": qa_ans,
        "ready_for_g4": must_fix == 0,
        "readiness_score": max(0, min(100, raw_score)),
    }


def _matrix_rows(org_id: int, opp_id: int, section: str = "", compliance: str = "", owner: str = "", changed_only: bool = False) -> list[dict]:
    sql = """SELECT r.*, o.number AS outline_number, o.title AS outline_title, o.volume AS outline_volume
             FROM bd_requirements r
             LEFT JOIN bd_outline o ON o.id = r.outline_id AND o.org_id = r.org_id
             WHERE r.org_id=? AND r.opp_id=? AND COALESCE(r.candidate_status,'Accepted')!='Rejected'"""
    params: list[Any] = [org_id, opp_id]
    if section and section in SECTIONS:
        sql += " AND r.section=?"
        params.append(section)
    if compliance and compliance in COMPLIANCE_VALS:
        sql += " AND r.compliance=?"
        params.append(compliance)
    if owner:
        sql += " AND LOWER(COALESCE(r.owner,'')) LIKE ?"
        params.append(f"%{owner.lower()}%")
    if changed_only:
        sql += " AND COALESCE(r.changed_by_amendment,0)=1"
    sql += " ORDER BY COALESCE(r.sort, r.id) ASC, r.id ASC"
    return _rq(sql, tuple(params))


def _build_matrix_xlsx(opp: dict, rows: list[dict]) -> bytes:
    import openpyxl  # type: ignore

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Compliance Matrix"
    headers = [
        "Ref", "Section", "Page", "Para Ref", "Type", "Requirement",
        "L Ref", "M Ref", "Volume", "Outline", "Owner", "Compliance",
        "Status", "Changed by Amendment",
    ]
    ws.append([csvsafe.safe_cell(h) for h in headers])
    for r in rows:
        outline_lbl = f"{r.get('outline_number') or ''} {r.get('outline_title') or ''}".strip()
        vals = [
            r.get("ref") or "",
            r.get("section") or "Other",
            int(r.get("page") or 1),
            r.get("para_ref") or "",
            r.get("req_type") or "",
            r.get("text") or "",
            r.get("l_ref") or "",
            r.get("m_ref") or "",
            r.get("volume") or r.get("outline_volume") or "",
            outline_lbl,
            r.get("owner") or "",
            r.get("compliance") or r.get("response_status") or "Not started",
            r.get("response_status") or "Not started",
            "Yes" if r.get("changed_by_amendment") else "No",
        ]
        ws.append([csvsafe.safe_cell(v) for v in vals])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _countdown_info(opp: dict) -> dict:
    due_raw = (opp.get("response_due") or opp.get("due_ts") or "").strip()
    if not due_raw:
        return {"due_raw": "", "due_utc": "", "due_local": "", "delta_text": "No due date set", "overdue": False}
    try:
        iso = due_raw.replace("Z", "+00:00")
        if len(iso) == 10:
            due_dt = dt.datetime.fromisoformat(iso + "T17:00:00+00:00")
        else:
            due_dt = dt.datetime.fromisoformat(iso)
            if due_dt.tzinfo is None:
                due_dt = due_dt.replace(tzinfo=dt.timezone.utc)
        now_utc = dt.datetime.now(dt.timezone.utc)
        local_tz = dt.datetime.now().astimezone().tzinfo
        due_utc = due_dt.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        due_local = due_dt.astimezone(local_tz).strftime("%Y-%m-%d %H:%M %Z")
        diff = due_dt - now_utc
        overdue = diff.total_seconds() < 0
        secs = abs(int(diff.total_seconds()))
        days, rem = divmod(secs, 86400)
        hours, rem = divmod(rem, 3600)
        mins = rem // 60
        delta = f"{days}d {hours}h {mins}m " + ("overdue" if overdue else "remaining")
        return {"due_raw": due_raw, "due_utc": due_utc, "due_local": due_local, "delta_text": delta, "overdue": overdue}
    except Exception:
        return {"due_raw": due_raw, "due_utc": due_raw, "due_local": due_raw, "delta_text": due_raw, "overdue": False}


# ---------------------------------------------------------------- Web UI routes
@router.get("/proposals/{oid:int}/shred", response_class=HTMLResponse)
def shred_page(request: Request, oid: int, u=Depends(user)):
    _gate_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    docs = q("SELECT * FROM bd_documents WHERE org_id=? AND opp_id=? ORDER BY id DESC", (org_id, oid))
    reqs = _matrix_rows(org_id, oid)
    readiness = compute_readiness(org_id, oid)
    suggestions = suggest_outline_links(org_id, oid)
    return render(
        request, "proposal_shred.html", u=u, o=o, docs=docs, reqs=reqs,
        readiness=readiness, suggestions=suggestions, doc_kinds=DOC_KINDS,
        can_write=_can_write(u), active_sub="shred",
    )


@router.post("/proposals/{oid:int}/shred")
async def shred_upload(
    request: Request,
    oid: int,
    u=Depends(user),
    kind: str = Form("RFP"),
    version: str = Form("1.0"),
    pasted_text: str = Form(""),
    file: Optional[UploadFile] = File(None),
):
    _gate_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    raw_bytes = b""
    fname = ""
    if file is not None and file.filename:
        fname = _safe_filename(file.filename)
        raw_bytes = await sec.read_upload_limited(file, max_bytes=20 * 1024 * 1024)
    res = ingest_document_and_shred(
        org_id, oid, kind=kind, version=version, filename=fname,
        raw_bytes=raw_bytes, pasted_text=pasted_text, actor=u["username"],
    )
    audit(u, f"proposal #{oid} shredded {res['kind']} doc #{res['doc_id']} ({res['extracted_count']} reqs, {res['changed_count']} amended)")
    msg = res["ocr_notice"] if res["ocr_notice"] else (
        f"Processed {res['kind']} ({res['extracted_count']} extracted, {res['changed_count']} amended)."
    )
    return go(f"/proposals/{oid}/shred", msg)


@router.get("/proposals/{oid:int}/matrix", response_class=HTMLResponse)
def matrix_page(
    request: Request,
    oid: int,
    u=Depends(user),
    section: str = "",
    compliance: str = "",
    owner: str = "",
    changed: int = 0,
):
    _gate_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    rows = _matrix_rows(org_id, oid, section=section, compliance=compliance, owner=owner, changed_only=bool(changed))
    outlines = q("SELECT * FROM bd_outline WHERE org_id=? AND opp_id=? ORDER BY volume, number, id", (org_id, oid))
    qa_rows = q("SELECT * FROM bd_questions WHERE org_id=? AND opp_id=? AND req_id IS NOT NULL", (org_id, oid))
    qa_by_req: dict[int, list[dict]] = {}
    for qa in qa_rows:
        qa_by_req.setdefault(int(qa["req_id"]), []).append(dict(qa))
    readiness = compute_readiness(org_id, oid)
    return render(
        request, "proposal_matrix.html", u=u, o=o, rows=rows, outlines=outlines,
        qa_by_req=qa_by_req, readiness=readiness,
        sections=SECTIONS, compliance_vals=COMPLIANCE_VALS, req_types=REQ_TYPES,
        filters={"section": section, "compliance": compliance, "owner": owner, "changed": changed},
        can_write=_can_write(u), active_sub="matrix",
    )


@router.post("/proposals/{oid:int}/matrix/req")
def matrix_add_req(
    oid: int,
    u=Depends(user),
    ref: str = Form(""),
    section: str = Form("C"),
    page: int = Form(1),
    para_ref: str = Form(""),
    req_type: str = Form("shall"),
    text: str = Form(...),
    l_ref: str = Form(""),
    m_ref: str = Form(""),
    volume: str = Form(""),
    outline_id: str = Form(""),
    owner: str = Form(""),
    compliance: str = Form("Not started"),
):
    _gate_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    sec = section if section in SECTIONS else "Other"
    rtype = req_type.lower() if req_type.lower() in REQ_TYPES else "shall"
    comp = compliance if compliance in COMPLIANCE_VALS else "Not started"
    oid_val = int(outline_id) if str(outline_id).isdigit() else None
    base_n = (q("SELECT COUNT(*) n FROM bd_requirements WHERE org_id=? AND opp_id=?", (org_id, oid), one=True) or {}).get("n", 0)
    ref_val = _s(ref, 40) or _s(para_ref, 40) or f"R-{base_n + 1:03d}"
    ex(
        """INSERT INTO bd_requirements(
            org_id, opp_id, ref, text, req_type, response_status, compliance, section, page,
            para_ref, l_ref, m_ref, volume, outline_id, owner, candidate_status, sort
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'Accepted',?)""",
        (org_id, oid, ref_val, _s(text, 2000), rtype, comp, comp, sec, max(1, int(page or 1)),
         _s(para_ref, 40), _s(l_ref, 40), _s(m_ref, 40), _s(volume, 80), oid_val, _s(owner, 80), base_n + 1),
    )
    audit(u, f"proposal #{oid} added requirement {ref_val}")
    return go(f"/proposals/{oid}/matrix", f"Requirement {ref_val} added.")


@router.post("/proposals/{oid:int}/matrix/req/{rid:int}")
def matrix_edit_req(
    oid: int,
    rid: int,
    u=Depends(user),
    compliance: str = Form("Not started"),
    owner: str = Form(""),
    outline_id: str = Form(""),
    l_ref: str = Form(""),
    m_ref: str = Form(""),
    volume: str = Form(""),
    candidate_status: str = Form("Accepted"),
    response: str = Form(""),
):
    _gate_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    row = q("SELECT id FROM bd_requirements WHERE id=? AND org_id=? AND opp_id=?", (rid, org_id, oid), one=True)
    if not row:
        raise HTTPException(404, "Requirement not found")
    comp = compliance if compliance in COMPLIANCE_VALS else "Not started"
    cstatus = candidate_status if candidate_status in CANDIDATE_STATUSES else "Accepted"
    oid_val = int(outline_id) if str(outline_id).isdigit() else None
    ex(
        """UPDATE bd_requirements
           SET compliance=?, response_status=?, owner=?, outline_id=?, l_ref=?, m_ref=?, volume=?, candidate_status=?, response=?
           WHERE id=? AND org_id=? AND opp_id=?""",
        (comp, comp, _s(owner, 80), oid_val, _s(l_ref, 40), _s(m_ref, 40), _s(volume, 80), cstatus, _s(response, 4000), rid, org_id, oid),
    )
    return go(f"/proposals/{oid}/matrix", "Requirement updated.")


@router.get("/proposals/{oid:int}/matrix.xlsx")
def matrix_export_xlsx(oid: int, u=Depends(user)):
    _gate_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    rows = _matrix_rows(org_id, oid)
    data = _build_matrix_xlsx(o, rows)
    fname = _safe_filename(f"compliance_matrix_{o.get('number') or oid}.xlsx")
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/proposals/{oid:int}/matrix.csv")
def matrix_export_csv(oid: int, u=Depends(user)):
    _gate_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    rows = _matrix_rows(org_id, oid)
    buf = io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow(["Ref", "Section", "Page", "Para Ref", "Type", "Requirement", "L Ref", "M Ref", "Volume", "Outline", "Owner", "Compliance", "Changed"])
    for r in rows:
        outline_lbl = f"{r.get('outline_number') or ''} {r.get('outline_title') or ''}".strip()
        w.writerow([
            r.get("ref") or "", r.get("section") or "Other", r.get("page") or 1,
            r.get("para_ref") or "", r.get("req_type") or "", r.get("text") or "",
            r.get("l_ref") or "", r.get("m_ref") or "", r.get("volume") or "",
            outline_lbl, r.get("owner") or "", r.get("compliance") or "Not started",
            "Yes" if r.get("changed_by_amendment") else "No",
        ])
    fname = _safe_filename(f"compliance_matrix_{o.get('number') or oid}.csv")
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/proposals/{oid:int}/matrix.json")
def matrix_export_json(oid: int, u=Depends(user)):
    _gate_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    rows = _matrix_rows(org_id, oid)
    return JSONResponse({"opp_id": oid, "number": o.get("number"), "readiness": compute_readiness(org_id, oid), "requirements": rows})


@router.get("/proposals/{oid:int}/outline", response_class=HTMLResponse)
def outline_page(request: Request, oid: int, u=Depends(user)):
    _gate_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    sections = q("SELECT * FROM bd_outline WHERE org_id=? AND opp_id=? ORDER BY volume, number, id", (org_id, oid))
    must_fix = open_must_fix_count(org_id, oid)
    lib_items = []
    try:
        lib_items = q("SELECT id, kind, title, version, status FROM lib_items WHERE org_id=? AND status='Approved' ORDER BY title", (org_id,))
    except Exception:
        lib_items = []
    return render(
        request, "proposal_outline.html", u=u, o=o, sections=sections,
        outline_statuses=OUTLINE_STATUSES, open_must_fix=must_fix, lib_items=lib_items,
        can_write=_can_write(u) or R.has_role(u, "BD"), active_sub="outline",
    )


@router.post("/proposals/{oid:int}/outline")
def outline_add(
    oid: int,
    u=Depends(user),
    volume: str = Form("Volume I - Technical"),
    number: str = Form("1.0"),
    title: str = Form(...),
    page_limit: int = Form(0),
    owner: str = Form(""),
    writer: str = Form(""),
    due: str = Form(""),
    content: str = Form(""),
):
    _gate_write(u, allow_bd_outline=True)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    ex(
        """INSERT INTO bd_outline(org_id, opp_id, volume, number, title, page_limit, owner, writer, status, due, content, updated_ts)
           VALUES(?,?,?,?,?,?,?,?,'Not started',?,?,?)""",
        (org_id, oid, _s(volume, 120), _s(number, 40), _s(title, 200), max(0, int(page_limit or 0)),
         _s(owner, 80), _s(writer, 80), _s(due, 20), _s(content, 20000), now()),
    )
    audit(u, f"proposal #{oid} added outline section {_s(number, 40)} {_s(title, 80)}")
    return go(f"/proposals/{oid}/outline", "Outline section added.")


@router.post("/proposals/{oid:int}/outline/{sid:int}")
def outline_update(
    oid: int,
    sid: int,
    u=Depends(user),
    owner: str = Form(""),
    writer: str = Form(""),
    status: str = Form("Drafting"),
    due: str = Form(""),
    page_limit: int = Form(0),
    content: str = Form(""),
):
    _gate_write(u, allow_bd_outline=True)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    sec = q("SELECT * FROM bd_outline WHERE id=? AND org_id=? AND opp_id=?", (sid, org_id, oid), one=True)
    if not sec:
        raise HTTPException(404, "Outline section not found")
    st = status if status in OUTLINE_STATUSES else sec["status"]
    if st == "Final":
        mf = open_must_fix_count(org_id, oid)
        if mf > 0:
            raise HTTPException(409, f"Cannot mark section Final while {mf} open Must-fix review comment(s) remain.")
    ex(
        """UPDATE bd_outline
           SET owner=?, writer=?, status=?, due=?, page_limit=?, content=?, updated_ts=?
           WHERE id=? AND org_id=? AND opp_id=?""",
        (_s(owner, 80), _s(writer, 80), st, _s(due, 20), max(0, int(page_limit or 0)),
         _s(content, 50000) if content else (sec.get("content") or ""), now(), sid, org_id, oid),
    )
    return go(f"/proposals/{oid}/outline", f"Outline section updated ({st}).")


@router.get("/proposals/{oid:int}/reviews", response_class=HTMLResponse)
def reviews_page(request: Request, oid: int, u=Depends(user)):
    org_id = _web_org_id(u)
    _gate_review_access(u, oid, org_id)
    o = _opp_or_404(oid)
    revs = q("SELECT * FROM bd_reviews WHERE org_id=? AND opp_id=? ORDER BY id DESC", (org_id, oid))
    enriched = []
    for r in revs:
        d = dict(r)
        c_open = q(
            "SELECT COUNT(*) n FROM bd_review_comments WHERE org_id=? AND review_id=? AND severity='Must fix' AND disposition='Open'",
            (org_id, d["id"]),
            one=True,
        )
        d["open_must_fix"] = int((c_open or {}).get("n") or 0)
        d["reviewers"] = [
            x["username"] for x in q("SELECT username FROM bd_review_reviewers WHERE org_id=? AND review_id=?", (org_id, d["id"]))
        ]
        enriched.append(d)
    return render(
        request, "proposal_reviews.html", u=u, o=o, reviews=enriched,
        colors=REVIEW_COLORS, can_write=_can_write(u), active_sub="reviews",
    )


@router.post("/proposals/{oid:int}/reviews")
def review_create(
    oid: int,
    u=Depends(user),
    color: str = Form("Pink"),
    scheduled: str = Form(""),
    chair: str = Form(""),
    reviewers: str = Form(""),
    summary: str = Form(""),
):
    _gate_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    col = color if color in REVIEW_COLORS else "Pink"
    with conn() as c:
        cur = c.execute(
            """INSERT INTO bd_reviews(org_id, opp_id, color, scheduled, chair, status, summary, created_ts)
               VALUES(?,?,?,?,?,'Scheduled',?,?)""",
            (org_id, oid, col, _s(scheduled, 20), _s(chair, 80) or u["username"], _s(summary, 1000), now()),
        )
        rid = int(cur.lastrowid)
        for uname in [x.strip() for x in re.split(r"[,;\s]+", reviewers or "") if x.strip()]:
            c.execute(
                "INSERT OR IGNORE INTO bd_review_reviewers(review_id, opp_id, org_id, username) VALUES(?,?,?,?)",
                (rid, oid, org_id, uname[:80]),
            )
    _act(oid, u["username"], "review", f"Scheduled {col} team review #{rid}")
    return go(f"/proposals/{oid}/reviews/{rid}", f"{col} team review created.")


@router.get("/proposals/{oid:int}/reviews/{rid:int}", response_class=HTMLResponse)
def review_detail(request: Request, oid: int, rid: int, u=Depends(user)):
    org_id = _web_org_id(u)
    _gate_review_access(u, oid, org_id)
    o = _opp_or_404(oid)
    rev = q("SELECT * FROM bd_reviews WHERE id=? AND org_id=? AND opp_id=?", (rid, org_id, oid), one=True)
    if not rev:
        raise HTTPException(404, "Review not found")
    comments = q("SELECT * FROM bd_review_comments WHERE org_id=? AND review_id=? ORDER BY id ASC", (org_id, rid))
    outlines = q("SELECT id, number, title FROM bd_outline WHERE org_id=? AND opp_id=? ORDER BY number, id", (org_id, oid))
    reqs = q("SELECT id, ref, section FROM bd_requirements WHERE org_id=? AND opp_id=? ORDER BY id", (org_id, oid))
    reviewers = [x["username"] for x in q("SELECT username FROM bd_review_reviewers WHERE org_id=? AND review_id=?", (org_id, rid))]
    open_mf = open_must_fix_count(org_id, oid)
    return render(
        request, "proposal_review_detail.html", u=u, o=o, rev=dict(rev),
        comments=comments, outlines=outlines, reqs=reqs, reviewers=reviewers,
        severities=COMMENT_SEVERITIES, dispositions=COMMENT_DISPOSITIONS,
        open_must_fix=open_mf, can_write=_can_write(u),
        can_sign_gold=R.is_admin(u) or R.has_role(u, "Executive"), active_sub="reviews",
    )


@router.post("/proposals/{oid:int}/reviews/{rid:int}/comment")
def review_add_comment(
    oid: int,
    rid: int,
    u=Depends(user),
    severity: str = Form("Note"),
    comment: str = Form(...),
    outline_id: str = Form(""),
    req_id: str = Form(""),
):
    org_id = _web_org_id(u)
    _gate_review_access(u, oid, org_id)
    rev = q("SELECT id FROM bd_reviews WHERE id=? AND org_id=? AND opp_id=?", (rid, org_id, oid), one=True)
    if not rev:
        raise HTTPException(404, "Review not found")
    sev = severity if severity in COMMENT_SEVERITIES else "Note"
    out_val = int(outline_id) if str(outline_id).isdigit() else None
    req_val = int(req_id) if str(req_id).isdigit() else None
    ex(
        """INSERT INTO bd_review_comments(org_id, review_id, outline_id, req_id, reviewer, severity, comment, disposition, ts)
           VALUES(?,?,?,?,?,?,?,'Open',?)""",
        (org_id, rid, out_val, req_val, u["username"], sev, _s(comment, 2000), now()),
    )
    return go(f"/proposals/{oid}/reviews/{rid}", f"{sev} comment logged.")


@router.post("/proposals/{oid:int}/reviews/{rid:int}/comments/{cid:int}/resolve")
def review_resolve_comment(
    oid: int,
    rid: int,
    cid: int,
    u=Depends(user),
    disposition: str = Form("Resolved"),
):
    _gate_write(u)
    org_id = _web_org_id(u)
    disp = disposition if disposition in COMMENT_DISPOSITIONS else "Resolved"
    ex(
        "UPDATE bd_review_comments SET disposition=?, resolver=?, resolved_ts=? WHERE id=? AND org_id=? AND review_id=?",
        (disp, u["username"], now(), cid, org_id, rid),
    )
    return go(f"/proposals/{oid}/reviews/{rid}", f"Comment marked {disp}.")


@router.post("/proposals/{oid:int}/reviews/{rid:int}/signoff")
def review_signoff(
    oid: int,
    rid: int,
    u=Depends(user),
    password: str = Form(""),
    summary: str = Form(""),
):
    _gate_exec_signoff(u)
    org_id = _web_org_id(u)
    rev = q("SELECT * FROM bd_reviews WHERE id=? AND org_id=? AND opp_id=?", (rid, org_id, oid), one=True)
    if not rev:
        raise HTTPException(404, "Review not found")
    mf = open_must_fix_count(org_id, oid)
    if mf > 0:
        raise HTTPException(409, f"Sign-off blocked: {mf} open Must-fix review comment(s) remain.")
    esign_id = None
    if password:
        from . import approvals
        r, err = approvals.sign(u, password, "proposal_gold", rid, "Approved", summary or "Gold team sign-off", force=True)
        if err:
            raise HTTPException(400, err)
        esign_id = r["id"]
    ex(
        "UPDATE bd_reviews SET status='Signed off', signed_by=?, esign_id=?, summary=COALESCE(NULLIF(?,''), summary) WHERE id=? AND org_id=?",
        (u["username"], esign_id, _s(summary, 1000), rid, org_id),
    )
    _act(oid, u["username"], "review", f"{rev['color']} team review #{rid} signed off")
    audit(u, f"proposal #{oid} {rev['color']} team review #{rid} signed off")
    return go(f"/proposals/{oid}/reviews/{rid}", f"{rev['color']} team review signed off.")


@router.get("/proposals/{oid:int}/qa", response_class=HTMLResponse)
def qa_page(request: Request, oid: int, u=Depends(user)):
    _gate_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    questions = q(
        """SELECT q.*, r.ref AS req_ref, r.section AS req_section
           FROM bd_questions q
           LEFT JOIN bd_requirements r ON r.id = q.req_id AND r.org_id = q.org_id
           WHERE q.org_id=? AND q.opp_id=? ORDER BY q.id ASC""",
        (org_id, oid),
    )
    reqs = q("SELECT id, ref, section, text FROM bd_requirements WHERE org_id=? AND opp_id=? ORDER BY id ASC", (org_id, oid))
    return render(
        request, "proposal_qa.html", u=u, o=o, questions=questions, reqs=reqs,
        can_write=_can_write(u), active_sub="qa",
    )


@router.post("/proposals/{oid:int}/qa")
def qa_add(
    oid: int,
    u=Depends(user),
    number: str = Form(""),
    req_id: str = Form(""),
    question: str = Form(...),
):
    _gate_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    cnt = (q("SELECT COUNT(*) n FROM bd_questions WHERE org_id=? AND opp_id=?", (org_id, oid), one=True) or {}).get("n", 0)
    num = _s(number, 40) or f"Q-{cnt + 1:03d}"
    rid_val = int(req_id) if str(req_id).isdigit() else None
    ts = now()
    ex(
        """INSERT INTO bd_questions(org_id, opp_id, number, req_id, question, submitted_ts, created_by, ts)
           VALUES(?,?,?,?,?,?,?,?)""",
        (org_id, oid, num, rid_val, _s(question, 2000), ts, u["username"], ts),
    )
    return go(f"/proposals/{oid}/qa", f"Question {num} added.")


@router.post("/proposals/{oid:int}/qa/{qid:int}/answer")
async def qa_answer(
    oid: int,
    qid: int,
    u=Depends(user),
    answer: str = Form(...),
    impact_note: str = Form(""),
    file: Optional[UploadFile] = File(None),
):
    _gate_write(u)
    _opp_or_404(oid)
    org_id = _web_org_id(u)
    row = q("SELECT * FROM bd_questions WHERE id=? AND org_id=? AND opp_id=?", (qid, org_id, oid), one=True)
    if not row:
        raise HTTPException(404, "Question not found")
    ans_clean = _s(answer, 4000)
    raw = ans_clean.encode("utf-8")
    doc_id = None
    if file is not None and file.filename:
        fbytes = await sec.read_upload_limited(file, max_bytes=10 * 1024 * 1024)
        if fbytes:
            raw = fbytes
            digest_doc = hashlib.sha256(fbytes).hexdigest()
            with conn() as c:
                cur = c.execute(
                    """INSERT INTO bd_documents(org_id, opp_id, kind, version, filename, sha256, uploaded_by, ts, text_ref)
                       VALUES(?,?,'Q&A response','1.0',?,?,?,?,?)""",
                    (org_id, oid, _safe_filename(file.filename), digest_doc, u["username"], now(), _safe_filename(file.filename)),
                )
                doc_id = int(cur.lastrowid)
    ans_sha = hashlib.sha256(raw).hexdigest()
    ex(
        "UPDATE bd_questions SET answer=?, answer_doc_id=COALESCE(?, answer_doc_id), answer_sha256=?, impact_note=? WHERE id=? AND org_id=?",
        (ans_clean, doc_id, ans_sha, _s(impact_note, 1000), qid, org_id),
    )
    _act(oid, u["username"], "qa", f"Recorded answer for {row['number']} (sha256={ans_sha[:12]})")
    return go(f"/proposals/{oid}/qa", f"Answer recorded (SHA-256 {ans_sha[:12]}).")


@router.get("/proposals/{oid:int}/submit", response_class=HTMLResponse)
def submit_page(request: Request, oid: int, u=Depends(user)):
    _gate_read(u)
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    sub = q("SELECT * FROM bd_submission WHERE opp_id=? AND org_id=?", (oid, org_id), one=True)
    checklist = []
    if sub:
        try:
            checklist = json.loads(sub.get("checklist") or "[]")
        except ValueError:
            checklist = []
    if not checklist:
        checklist = [
            {"item": "Compliance matrix 100% reviewed", "done": False},
            {"item": "All Red-team Must-fix comments resolved", "done": False},
            {"item": "Pricing & executive summary aligned", "done": False},
            {"item": "Submission portal credentials & package verified", "done": False},
        ]
    countdown = _countdown_info(o)
    readiness = compute_readiness(org_id, oid)
    return render(
        request, "proposal_submit.html", u=u, o=o, sub=dict(sub) if sub else None,
        checklist=checklist, countdown=countdown, readiness=readiness,
        can_write=_can_write(u) or R.has_role(u, "Executive"), active_sub="submit",
    )


@router.post("/proposals/{oid:int}/submit")
async def submit_record(
    oid: int,
    u=Depends(user),
    method: str = Form("Portal"),
    receipt_ref: str = Form(""),
    checklist_json: str = Form("[]"),
    notes: str = Form(""),
    allow_without_receipt: int = Form(0),
    receipt_file: Optional[UploadFile] = File(None),
):
    if not (R.is_admin(u) or R.has_role(u, "Proposal", "Executive")):
        raise HTTPException(403, "Submission requires Proposal or Executive access.")
    o = _opp_or_404(oid)
    org_id = _web_org_id(u)
    mf = open_must_fix_count(org_id, oid)
    if mf > 0:
        raise HTTPException(409, f"G4 submission blocked: {mf} open Must-fix review comment(s) must be resolved first.")

    receipt_sha = ""
    ref_val = _s(receipt_ref, 200)
    if receipt_file is not None and receipt_file.filename:
        raw = await sec.read_upload_limited(receipt_file, max_bytes=20 * 1024 * 1024)
        if raw:
            receipt_sha = hashlib.sha256(raw).hexdigest()
            if not ref_val:
                ref_val = _safe_filename(receipt_file.filename)

    if not receipt_sha and not ref_val and not allow_without_receipt:
        return go(f"/proposals/{oid}/submit", "Warning: no submission receipt uploaded. Attach a receipt file or confirm submit without receipt.")

    ts = now()
    ex(
        """INSERT INTO bd_submission(opp_id, org_id, method, checklist, receipt_ref, receipt_sha256, submitted_by, ts, notes)
           VALUES(?,?,?,?,?,?,?,?,?)
           ON CONFLICT(opp_id) DO UPDATE SET method=excluded.method, checklist=excluded.checklist,
           receipt_ref=excluded.receipt_ref, receipt_sha256=excluded.receipt_sha256,
           submitted_by=excluded.submitted_by, ts=excluded.ts, notes=excluded.notes""",
        (oid, org_id, _s(method, 80), checklist_json[:10000], ref_val, receipt_sha, u["username"], ts, _s(notes, 1000)),
    )
    ex("UPDATE bd_opps SET stage='Submitted / BAFO', submitted_ts=COALESCE(submitted_ts, ?) WHERE id=?", (ts, oid))
    _act(oid, u["username"], "submit", f"Submitted via {method} (receipt_sha256={receipt_sha[:12] or 'none'})")
    audit(u, f"proposal #{oid} ({o.get('number')}) submitted via {method}, receipt={receipt_sha[:12] or 'none'}")
    msg = "Proposal marked Submitted." if receipt_sha else "Proposal marked Submitted (warning: no receipt file hash recorded)."
    return go(f"/proposals/{oid}/submit", msg)


# ---------------------------------------------------------------- REST API v1
class ShredRequestIn(BaseModel):
    kind: str = Field("RFP", description="Document kind: RFP, Amendment, Q&A response, or Attachment")
    version: Optional[str] = Field("1.0", max_length=40, description="Document version label")
    filename: Optional[str] = Field("rfp.txt", max_length=120, description="Source filename")
    text: str = Field(..., min_length=1, max_length=500000, description="RFP or amendment text to shred")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


class RequirementCreateIn(BaseModel):
    ref: Optional[str] = Field("", max_length=40, description="Requirement reference")
    section: str = Field("C", description="RFP section: C, L, M, H, K, or Other")
    page: int = Field(1, ge=1, description="Source page number")
    para_ref: Optional[str] = Field("", max_length=40, description="Paragraph reference")
    req_type: str = Field("shall", description="Modal verb: shall, must, will, should, or may")
    text: str = Field(..., min_length=1, max_length=2000, description="Requirement text")
    owner: Optional[str] = Field("", max_length=80, description="Assigned owner")
    compliance: Optional[str] = Field("Not started", description="Compliance status")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


class OutlineCreateIn(BaseModel):
    volume: str = Field("Volume I - Technical", max_length=120, description="Proposal volume")
    number: str = Field("1.0", max_length=40, description="Section number")
    title: str = Field(..., min_length=1, max_length=200, description="Section title")
    page_limit: int = Field(0, ge=0, description="Page limit")
    owner: Optional[str] = Field("", max_length=80, description="Section owner")
    writer: Optional[str] = Field("", max_length=80, description="Assigned writer")
    due: Optional[str] = Field("", max_length=20, description="Due date (YYYY-MM-DD)")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


class ReviewCreateIn(BaseModel):
    color: str = Field("Pink", description="Color team: Blue, Pink, Red, Gold, or White glove")
    scheduled: Optional[str] = Field("", max_length=20, description="Scheduled date (YYYY-MM-DD)")
    chair: Optional[str] = Field("", max_length=80, description="Review chair username")
    reviewers: list[str] = Field(default_factory=list, description="Assigned reviewer usernames")
    summary: Optional[str] = Field("", max_length=1000, description="Review summary")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


@router.get("/api/v1/proposals/{oid}/requirements")
def api_list_requirements(request: Request, oid: int):
    from . import apiq

    tok = ten.api_auth(request, "proposals:read")
    allowed = _allowed_set(tok)
    p = request.query_params
    rows = []
    for org_id in sorted(allowed):
        rows.extend(_matrix_rows(org_id, oid, section=p.get("section") or "", compliance=p.get("compliance") or "", owner=p.get("owner") or ""))
    return apiq.listing_py(request, tok, "Proposal requirements", rows, COLS_REQS, tuple(c[0] for c in COLS_REQS))


@router.post("/api/v1/proposals/{oid}/shred")
async def api_shred_rfp(request: Request, oid: int, body: ShredRequestIn):
    from . import apiq

    tok = ten.api_auth(request, "proposals:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    if not _rq("SELECT id FROM bd_opps WHERE id=?", (oid,), one=True):
        raise apiq.ApiError(404, "not_found", "Opportunity not found")
    payload = body.model_dump()

    def _run():
        res = ingest_document_and_shred(
            int(target_org), oid, kind=body.kind, version=body.version or "1.0",
            filename=body.filename or "rfp.txt", raw_bytes=b"", pasted_text=body.text,
            actor=f"api:{tok['client_id']}",
        )
        out = {k: res[k] for k in ("doc_id", "org_id", "opp_id", "kind", "sha256", "extracted_count", "changed_count", "ocr_used")}
        return 201, out, {}

    return apiq.idempotent(request, tok, payload, _run)


@router.post("/api/v1/proposals/{oid}/requirements")
async def api_create_requirement(request: Request, oid: int, body: RequirementCreateIn):
    from . import apiq

    tok = ten.api_auth(request, "proposals:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    if not _rq("SELECT id FROM bd_opps WHERE id=?", (oid,), one=True):
        raise apiq.ApiError(404, "not_found", "Opportunity not found")
    payload = body.model_dump()

    def _run():
        sec = body.section if body.section in SECTIONS else "Other"
        rt = body.req_type.lower() if body.req_type.lower() in REQ_TYPES else "shall"
        comp = body.compliance if body.compliance in COMPLIANCE_VALS else "Not started"
        base_n = (_rq("SELECT COUNT(*) n FROM bd_requirements WHERE org_id=? AND opp_id=?", (int(target_org), oid), one=True) or {}).get("n", 0)
        ref_val = _s(body.ref, 40) or _s(body.para_ref, 40) or f"R-{base_n + 1:03d}"
        with conn() as c:
            cur = c.execute(
                """INSERT INTO bd_requirements(
                    org_id, opp_id, ref, text, req_type, response_status, compliance, section, page, para_ref, owner, candidate_status, sort
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,'Accepted',?)""",
                (int(target_org), oid, ref_val, _s(body.text, 2000), rt, comp, comp, sec, body.page, _s(body.para_ref, 40), _s(body.owner, 80), base_n + 1),
            )
            rid = int(cur.lastrowid)
        row = _rq("SELECT * FROM bd_requirements WHERE id=?", (rid,), one=True)
        return 201, dict(row), {}

    return apiq.idempotent(request, tok, payload, _run)


@router.get("/api/v1/proposals/{oid}/outline")
def api_list_outline(request: Request, oid: int):
    from . import apiq

    tok = ten.api_auth(request, "proposals:read")
    allowed = _allowed_set(tok)
    rows = []
    for org_id in sorted(allowed):
        rows.extend([dict(x) for x in q("SELECT * FROM bd_outline WHERE org_id=? AND opp_id=? ORDER BY volume, number, id", (org_id, oid))])
    return apiq.listing_py(request, tok, "Proposal outline", rows, COLS_OUTLINE, tuple(c[0] for c in COLS_OUTLINE))


@router.post("/api/v1/proposals/{oid}/outline")
async def api_create_outline(request: Request, oid: int, body: OutlineCreateIn):
    from . import apiq

    tok = ten.api_auth(request, "proposals:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    if not _rq("SELECT id FROM bd_opps WHERE id=?", (oid,), one=True):
        raise apiq.ApiError(404, "not_found", "Opportunity not found")
    payload = body.model_dump()

    def _run():
        ts = now()
        with conn() as c:
            cur = c.execute(
                """INSERT INTO bd_outline(org_id, opp_id, volume, number, title, page_limit, owner, writer, status, due, updated_ts)
                   VALUES(?,?,?,?,?,?,?,?,'Not started',?,?)""",
                (int(target_org), oid, _s(body.volume, 120), _s(body.number, 40), _s(body.title, 200),
                 body.page_limit, _s(body.owner, 80), _s(body.writer, 80), _s(body.due, 20), ts),
            )
            sid = int(cur.lastrowid)
        row = q("SELECT * FROM bd_outline WHERE id=?", (sid,), one=True)
        return 201, dict(row), {}

    return apiq.idempotent(request, tok, payload, _run)


@router.get("/api/v1/proposals/{oid}/reviews")
def api_list_reviews(request: Request, oid: int):
    from . import apiq

    tok = ten.api_auth(request, "proposals:read")
    allowed = _allowed_set(tok)
    rows = []
    for org_id in sorted(allowed):
        for r in q("SELECT * FROM bd_reviews WHERE org_id=? AND opp_id=? ORDER BY id ASC", (org_id, oid)):
            d = dict(r)
            c_open = q(
                "SELECT COUNT(*) n FROM bd_review_comments WHERE org_id=? AND review_id=? AND severity='Must fix' AND disposition='Open'",
                (org_id, d["id"]),
                one=True,
            )
            d["open_must_fix"] = int((c_open or {}).get("n") or 0)
            rows.append(d)
    return apiq.listing_py(request, tok, "Proposal reviews", rows, COLS_REVIEWS, tuple(c[0] for c in COLS_REVIEWS))


@router.post("/api/v1/proposals/{oid}/reviews")
async def api_create_review(request: Request, oid: int, body: ReviewCreateIn):
    from . import apiq

    tok = ten.api_auth(request, "proposals:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    if not _rq("SELECT id FROM bd_opps WHERE id=?", (oid,), one=True):
        raise apiq.ApiError(404, "not_found", "Opportunity not found")
    payload = body.model_dump()

    def _run():
        col = body.color if body.color in REVIEW_COLORS else "Pink"
        ts = now()
        with conn() as c:
            cur = c.execute(
                """INSERT INTO bd_reviews(org_id, opp_id, color, scheduled, chair, status, summary, created_ts)
                   VALUES(?,?,?,?,?,'Scheduled',?,?)""",
                (int(target_org), oid, col, _s(body.scheduled, 20), _s(body.chair, 80) or f"api:{tok['client_id']}", _s(body.summary, 1000), ts),
            )
            rid = int(cur.lastrowid)
            for uname in body.reviewers:
                if _s(uname):
                    c.execute(
                        "INSERT OR IGNORE INTO bd_review_reviewers(review_id, opp_id, org_id, username) VALUES(?,?,?,?)",
                        (rid, oid, int(target_org), _s(uname, 80)),
                    )
        row = dict(q("SELECT * FROM bd_reviews WHERE id=?", (rid,), one=True))
        row["open_must_fix"] = 0
        return 201, row, {}

    return apiq.idempotent(request, tok, payload, _run)


@router.get("/api/v1/proposals/{oid}/readiness")
def api_get_readiness(request: Request, oid: int):
    from . import apiq

    tok = ten.api_auth(request, "proposals:read")
    allowed = _allowed_set(tok)
    if not _rq("SELECT id FROM bd_opps WHERE id=?", (oid,), one=True):
        raise apiq.ApiError(404, "not_found", "Opportunity not found")
    org_id = tok.get("org_id") if tok.get("org_id") is not None else min(allowed)
    if int(org_id) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    res = compute_readiness(int(org_id), oid)
    apiq.log_read(tok, f"proposal readiness #{oid}", 1)
    return res


# ── Pillar 178: RFP Shred, Color-Team Review & Submission Receipt Custody ────
def audit_rfp_shred_review_custody() -> dict:
    from ..db import q as _q

    findings = []
    try:
        docs = _q("SELECT id, opp_id, filename, sha256 FROM bd_documents")
    except Exception:
        docs = []
    try:
        reviews = _q("SELECT id, opp_id, color, status, signed_by FROM bd_reviews")
    except Exception:
        reviews = []
    try:
        comments = _q("SELECT id, review_id, severity, disposition FROM bd_review_comments")
    except Exception:
        comments = []
    try:
        subs = _q("SELECT opp_id, receipt_ref, receipt_sha256 FROM bd_submission")
    except Exception:
        subs = []

    unverified_subs = [
        s for s in subs
        if not str(s.get("receipt_ref") or "").strip() or not str(s.get("receipt_sha256") or "").strip()
    ]
    unhashed_docs = [d for d in docs if not str(d.get("sha256") or "").strip()]
    unsigned_reviews = [
        r for r in reviews
        if str(r.get("status") or "").strip().lower() in ("completed", "closed", "done")
        and not str(r.get("signed_by") or "").strip()
    ]
    open_major_comments = [
        c for c in comments
        if str(c.get("severity") or "").strip().lower() in ("critical", "major", "high")
        and str(c.get("disposition") or "open").strip().lower() == "open"
    ]

    if unverified_subs:
        findings.append({
            "id": "RFP-001", "severity": "critical",
            "title": f"{len(unverified_subs)} proposal submissions lack receipt_ref or SHA-256 receipt custody digest",
            "detail": f"Opp IDs: {', '.join(str(s.get('opp_id')) for s in unverified_subs[:5])}",
            "recommendation": "Capture portal/email submission receipt reference and SHA-256 hash to protect against late-proposal disputes (FAR 15.208).",
        })
    if unhashed_docs:
        findings.append({
            "id": "RFP-002", "severity": "high",
            "title": f"{len(unhashed_docs)} shredded RFP/amendment documents lack SHA-256 hashes",
            "detail": f"Files: {', '.join(str(d.get('filename') or d.get('id')) for d in unhashed_docs[:5])}",
            "recommendation": "Hash all solicitation documents and amendments upon upload.",
        })
    if unsigned_reviews:
        findings.append({
            "id": "RFP-003", "severity": "high",
            "title": f"{len(unsigned_reviews)} completed Pink/Red/Gold team reviews lack chair sign-off (signed_by)",
            "detail": f"Reviews: {', '.join(str(r.get('color') or r.get('id')) for r in unsigned_reviews[:5])}",
            "recommendation": "Require Review Chair sign-off before advancing proposal color-team gates.",
        })
    if open_major_comments:
        findings.append({
            "id": "RFP-004", "severity": "high",
            "title": f"{len(open_major_comments)} Critical/Major color-team review comments remain Open",
            "detail": f"Comment IDs: {', '.join(str(c.get('id')) for c in open_major_comments[:5])}",
            "recommendation": "Adjudicate all Critical/Major Red Team findings prior to final production.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "rfp_shred_review_custody",
        "title": "RFP Shred, Color-Team Review & Submission Receipt Custody",
        "framework": "FAR 15.208 / Shipley Color Teams / Proposal Custody",
        "score": score, "grade": grade,
        "summary": {
            "shredded_docs": len(docs),
            "unverified_submissions": len(unverified_subs),
            "unhashed_docs": len(unhashed_docs),
            "unsigned_reviews": len(unsigned_reviews),
            "open_major_comments": len(open_major_comments),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_rfp_shred_review_custody_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. RFP documents, color-team reviews, and submission receipts are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/rfp-shred-review-custody-audit")
def api_rfp_shred_review_custody_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_rfp_shred_review_custody()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_rfp_shred_review_custody_md(res), media_type="text/markdown")
    return JSONResponse(res)
