"""Import-only SCSEM & custom agency checklist importer.

MMIT does not bundle IRS Pub 1075 SCSEM, CIS, DISA STIG, ISO, or other licensed
agency checklist text. Organizations import their own customer-supplied files
in CSV, JSON, DISA STIG Viewer v3 CKLB, or XCCDF XML format, track item status
and assessor notes, map NIST 800-53 crosswalks, and export formula-safe results.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import re
from typing import Any, Optional
from xml.parsers import expat

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from .. import csvsafe, db, security as sec
from ..db import ex, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import apiq, tenancy as ten
from .apiq import ApiError

log = logging.getLogger("mmit.agency_checklists")
router = APIRouter()

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MiB hard cap (also respected in demo mode)
MAX_ITEMS = 5000

VALID_FORMATS = ("csv", "json", "cklb", "xccdf")
VALID_SOURCE_TYPES = ("scsem", "agency_custom", "cklb", "xccdf")
VALID_SEVERITIES = ("high", "medium", "low", "info")
VALID_STATUSES = ("pass", "fail", "not_applicable", "not_reviewed")

STATUS_LABELS = {
    "pass": "Pass",
    "fail": "Fail",
    "not_applicable": "N/A",
    "not_reviewed": "Not reviewed",
}

SOURCE_TYPE_LABELS = {
    "scsem": "SCSEM",
    "agency_custom": "Custom agency",
    "cklb": "CKLB (STIG Viewer v3)",
    "xccdf": "XCCDF XML",
}

_XXE_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SAFE_FNAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")
_CSV_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")

SCHEMA = """
CREATE TABLE IF NOT EXISTS agency_checklists(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    agency_label TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT 'agency_custom',
    source_format TEXT NOT NULL DEFAULT 'csv',
    version TEXT NOT NULL DEFAULT '',
    filename TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    imported_by TEXT NOT NULL DEFAULT '',
    imported_at TEXT NOT NULL DEFAULT '',
    item_count INTEGER NOT NULL DEFAULT 0,
    linked_checklist_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_agency_checklists_org ON agency_checklists(org_id, id);

CREATE TABLE IF NOT EXISTS agency_checklist_items(
    id INTEGER PRIMARY KEY,
    checklist_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL DEFAULT 1,
    control_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'not_reviewed',
    category TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    fix_text TEXT NOT NULL DEFAULT '',
    nist_controls TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agency_chk_items_chk ON agency_checklist_items(checklist_id, id);
CREATE INDEX IF NOT EXISTS idx_agency_chk_items_org ON agency_checklist_items(org_id, checklist_id);
"""

COLS_CHECKLIST = [
    ("id", "Checklist ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("name", "Checklist name", "text"),
    ("agency_label", "Agency or benchmark label", "text"),
    ("source_type", "Source type (scsem, agency_custom, cklb, xccdf)", "text"),
    ("source_format", "Uploaded format (csv, json, cklb, xccdf)", "text"),
    ("version", "Checklist version", "text"),
    ("filename", "Sanitized source filename", "text"),
    ("sha256", "SHA-256 digest of uploaded content", "text"),
    ("imported_by", "Importer username or API client", "text"),
    ("imported_at", "Import timestamp (UTC)", "datetime"),
    ("item_count", "Total checklist items", "int"),
    ("linked_checklist_id", "Linked control-engine anchor ID", "int"),
    ("pass_count", "Items marked pass", "int"),
    ("fail_count", "Items marked fail", "int"),
    ("na_count", "Items marked not_applicable", "int"),
    ("not_reviewed_count", "Items marked not_reviewed", "int"),
]
KEEP_CHECKLIST = tuple(c[0] for c in COLS_CHECKLIST)
COLS_CHECKLIST_DETAIL = COLS_CHECKLIST + [
    ("pct_pass", "Pass percentage across applicable items", "int"),
    ("items", "Imported checklist items with status, severity, NIST 800-53 crosswalks, and assessor notes"),
]


class AgencyChecklistImportIn(BaseModel):
    format: str = Field(..., description="Input format: csv, json, cklb, or xccdf")
    name: str = Field("", max_length=200, description="Checklist display name (required for CSV; optional override for JSON/CKLB/XCCDF)")
    agency_label: str = Field("", max_length=120, description="Agency or program label (e.g. 'Agency Baseline')")
    source_type: str = Field("agency_custom", description="Source classification: scsem, agency_custom, cklb, or xccdf")
    version: str = Field("", max_length=64, description="Checklist version string")
    filename: str = Field("", max_length=120, description="Optional source filename for provenance")
    content: str = Field(..., min_length=1, description="Raw UTF-8 checklist payload (CSV, JSON, CKLB JSON, or XCCDF XML; max 5 MiB)")
    org_id: Optional[int] = Field(None, description="Target organization ID within token scope")


def migrate():
    with db.conn() as c:
        c.executescript(SCHEMA)
    ten._tables.clear()


# ---------------------------------------------------------------- helpers

def _csv_safe(v: Any) -> str:
    s = "" if v is None else str(v)
    if s and s[0] in _CSV_DANGEROUS:
        return "'" + s
    return s


def sanitize_filename(name: str, fallback: str = "upload.txt") -> str:
    base = os.path.basename((name or "").replace("\\", "/")).strip()
    base = _SAFE_FNAME_RE.sub("_", base).strip(". ")
    return (base[:120] or fallback)


def normalize_severity(val: Any) -> str:
    s = str(val or "").strip().lower().replace("_", " ").replace("-", " ")
    if s in ("high", "critical", "cat i", "cat 1", "cat1", "sev1", "1"):
        return "high"
    if s in ("medium", "moderate", "med", "cat ii", "cat 2", "cat2", "sev2", "2"):
        return "medium"
    if s in ("low", "cat iii", "cat 3", "cat3", "sev3", "3"):
        return "low"
    if s in ("info", "informational", "none", "note", "0"):
        return "info"
    return "medium"


def normalize_status(val: Any) -> str:
    s = str(val or "").strip().lower().replace("-", "_").replace(" ", "_")
    if s in ("pass", "passed", "not_a_finding", "notafinding", "compliant", "closed"):
        return "pass"
    if s in ("fail", "failed", "open", "non_compliant", "noncompliant"):
        return "fail"
    if s in ("not_applicable", "notapplicable", "na", "n/a", "n_a"):
        return "not_applicable"
    if s in ("", "not_reviewed", "notreviewed", "pending", "unknown"):
        return "not_reviewed"
    raise ValueError(f"Unsupported item status {val!r}; expected one of: pass, fail, not_applicable, not_reviewed")


def normalize_source_type(val: Any, fmt: str) -> str:
    s = str(val or "").strip().lower()
    if s in VALID_SOURCE_TYPES:
        return s
    if fmt in ("cklb", "xccdf"):
        return fmt
    return "agency_custom"


def normalize_nist_list(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (list, tuple)):
        parts = [str(x).strip() for x in val if str(x).strip()]
    else:
        parts = [p.strip() for p in re.split(r"[,;\n]+", str(val)) if p.strip()]
    seen: list[str] = []
    for p in parts:
        clean = p[:48]
        if clean not in seen:
            seen.append(clean)
    return ", ".join(seen[:40])


def _decode_utf8(raw: bytes | str) -> tuple[str, str]:
    if isinstance(raw, str):
        raw_bytes = raw.encode("utf-8")
    else:
        raw_bytes = bytes(raw)
    if len(raw_bytes) == 0:
        raise ValueError("Uploaded file is empty")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"Upload exceeds maximum size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB ({len(raw_bytes)} bytes)")
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"File must be valid UTF-8 text: {exc}") from exc
    if text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")
    return text, sha256


def detect_format(filename: str, text: str, declared: str = "") -> str:
    d = (declared or "").strip().lower()
    if d and d != "auto":
        if d not in VALID_FORMATS:
            raise ValueError(f"Unsupported format {declared!r}; expected one of: {', '.join(VALID_FORMATS)}")
        return d
    ext = os.path.splitext((filename or "").lower())[1]
    stripped = text.lstrip()
    if ext == ".cklb":
        return "cklb"
    if ext in (".xml", ".xccdf"):
        return "xccdf"
    if ext == ".csv":
        return "csv"
    if stripped.startswith("<"):
        return "xccdf"
    if stripped.startswith("{") or ext == ".json":
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and isinstance(obj.get("stigs"), list):
                return "cklb"
        except Exception:
            pass
        return "json"
    return "csv"


def _make_item(control_id: Any, title: Any, severity: Any = "medium", status: Any = "not_reviewed",
               category: Any = "", description: Any = "", fix_text: Any = "", nist_controls: Any = "") -> dict:
    cid = str(control_id or "").strip()
    ttl = str(title or "").strip()
    if not cid:
        raise ValueError("Every checklist item must include a non-empty control_id")
    if not ttl:
        raise ValueError(f"Checklist item {cid!r} is missing a title")
    return {
        "control_id": cid[:120],
        "title": ttl[:300],
        "severity": normalize_severity(severity),
        "status": normalize_status(status),
        "category": str(category or "").strip()[:160],
        "description": str(description or "").strip()[:8000],
        "fix_text": str(fix_text or "").strip()[:8000],
        "nist_controls": normalize_nist_list(nist_controls),
    }


# ---------------------------------------------------------------- parsers

def parse_csv(text: str) -> tuple[dict, list[dict]]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV file has no header row")

    def _norm_key(k: str) -> str:
        return re.sub(r"[\s-]+", "_", (k or "").lstrip("\ufeff").strip().lower())

    norm_headers = [_norm_key(h) for h in reader.fieldnames if h is not None]
    id_keys = ("control_id", "id", "rule_id", "check_id", "vuln_id", "group_id")
    title_keys = ("title", "rule_title", "name", "summary")
    if not any(k in norm_headers for k in id_keys):
        raise ValueError("CSV header must include a control_id (or id / rule_id) column")
    if not any(k in norm_headers for k in title_keys):
        raise ValueError("CSV header must include a title (or rule_title / name) column")

    def _pick(row: dict, keys: tuple[str, ...]) -> str:
        for k in keys:
            v = row.get(k)
            if v is not None and str(v).strip():
                return str(v).strip()
        return ""

    items: list[dict] = []
    for idx, raw_row in enumerate(reader, start=2):
        row = {_norm_key(k): v for k, v in raw_row.items() if k is not None}
        if not any(str(v or "").strip() for v in row.values()):
            continue
        if len(items) >= MAX_ITEMS:
            raise ValueError(f"Checklist exceeds maximum of {MAX_ITEMS} items")
        cid = _pick(row, id_keys)
        title = _pick(row, title_keys)
        if not cid or not title:
            raise ValueError(f"CSV row {idx}: missing required control_id or title")
        items.append(_make_item(
            control_id=cid,
            title=title,
            severity=_pick(row, ("severity", "cat", "risk")) or "medium",
            status=_pick(row, ("status", "result", "state")) or "not_reviewed",
            category=_pick(row, ("category", "family", "group", "domain")),
            description=_pick(row, ("description", "check_text", "check_content", "discussion", "details")),
            fix_text=_pick(row, ("fix_text", "remediation", "fix")),
            nist_controls=_pick(row, ("nist_controls", "crosswalk", "nist", "ccis", "references")),
        ))
    if not items:
        raise ValueError("CSV file contains zero checklist items")
    return {}, items


def parse_json(text: str) -> tuple[dict, list[dict]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON syntax: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON checklist root must be an object with an 'items' array")
    raw_items = data.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError("JSON checklist must contain a non-empty 'items' array")
    if len(raw_items) > MAX_ITEMS:
        raise ValueError(f"Checklist exceeds maximum of {MAX_ITEMS} items")

    meta = {
        "name": str(data.get("name") or "").strip()[:200],
        "agency_label": str(data.get("agency") or data.get("agency_label") or "").strip()[:120],
        "version": str(data.get("version") or "").strip()[:64],
        "source_type": str(data.get("source_type") or "").strip().lower(),
    }
    items: list[dict] = []
    for idx, entry in enumerate(raw_items, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"JSON item #{idx} must be an object")
        cid = entry.get("control_id") or entry.get("id") or entry.get("rule_id")
        title = entry.get("title") or entry.get("rule_title") or entry.get("name")
        if not cid or not title:
            raise ValueError(f"JSON item #{idx} must include non-empty 'control_id' and 'title'")
        items.append(_make_item(
            control_id=cid,
            title=title,
            severity=entry.get("severity", "medium"),
            status=entry.get("status", "not_reviewed"),
            category=entry.get("category") or entry.get("family") or "",
            description=entry.get("description") or entry.get("check_text") or "",
            fix_text=entry.get("fix_text") or entry.get("remediation") or "",
            nist_controls=entry.get("nist_controls") or entry.get("crosswalk") or "",
        ))
    return meta, items


def parse_cklb(text: str) -> tuple[dict, list[dict]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid CKLB JSON syntax: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("stigs"), list) or not data["stigs"]:
        raise ValueError("CKLB file must be a JSON object with a non-empty 'stigs' array")

    first = data["stigs"][0] if isinstance(data["stigs"][0], dict) else {}
    meta = {
        "name": str(data.get("title") or first.get("display_name") or first.get("stig_name") or "").strip()[:200],
        "agency_label": str(first.get("stig_id") or "DISA STIG").strip()[:120],
        "version": str(first.get("version") or first.get("release_info") or "").strip()[:64],
        "source_type": "cklb",
    }
    items: list[dict] = []
    for stig in data["stigs"]:
        if not isinstance(stig, dict):
            continue
        cat = str(stig.get("display_name") or stig.get("stig_id") or "").strip()
        rules = stig.get("rules")
        if not isinstance(rules, list):
            continue
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            if len(items) >= MAX_ITEMS:
                raise ValueError(f"CKLB checklist exceeds maximum of {MAX_ITEMS} rules")
            cid = rule.get("group_id") or rule.get("rule_id") or rule.get("rule_id_src") or ""
            title = rule.get("rule_title") or rule.get("group_title") or cid
            if not cid:
                continue
            disc = str(rule.get("discussion") or "").strip()
            chk = str(rule.get("check_content") or "").strip()
            desc = "\n\n".join(p for p in (disc, chk) if p)
            items.append(_make_item(
                control_id=cid,
                title=title,
                severity=rule.get("severity", "medium"),
                status=rule.get("status", "not_reviewed"),
                category=cat or str(rule.get("group_id") or ""),
                description=desc,
                fix_text=rule.get("fix_text") or "",
                nist_controls=rule.get("ccis") or [],
            ))
    if not items:
        raise ValueError("CKLB file contains zero rules under stigs[].rules[]")
    return meta, items


def parse_xccdf(text: str) -> tuple[dict, list[dict]]:
    if _XXE_RE.search(text):
        raise ValueError("XML DOCTYPE and ENTITY declarations are rejected for XXE protection")

    parser = expat.ParserCreate(namespace_separator="|")

    def _forbid_xxe(*_args, **_kwargs):
        raise ValueError("XML DOCTYPE and ENTITY declarations are rejected for XXE protection")

    parser.StartDoctypeDeclHandler = _forbid_xxe
    parser.EntityDeclHandler = _forbid_xxe
    parser.UnparsedEntityDeclHandler = _forbid_xxe
    parser.ExternalEntityRefHandler = _forbid_xxe

    stack: list[str] = []
    bench_meta = {"name": "", "version": ""}
    current_group = ""
    current_rule: Optional[dict] = None
    capture_target: Optional[str] = None
    buf: list[str] = []
    items: list[dict] = []

    def _local(tag: str) -> str:
        return tag.rsplit("|", 1)[-1].lower()

    def _start(name: str, attrs: dict):
        nonlocal current_group, current_rule, capture_target, buf
        loc = _local(name)
        stack.append(loc)
        if loc == "group":
            current_group = str(attrs.get("id") or "").strip()
        elif loc == "rule":
            if len(items) >= MAX_ITEMS:
                raise ValueError(f"XCCDF checklist exceeds maximum of {MAX_ITEMS} rules")
            current_rule = {
                "control_id": str(attrs.get("id") or "").strip(),
                "severity": str(attrs.get("severity") or "medium").strip(),
                "title": "",
                "category": current_group,
                "description": "",
                "check_content": "",
                "fix_text": "",
                "idents": [],
            }
        elif current_rule is not None and loc in ("title", "description", "check-content", "fixtext", "ident"):
            capture_target = loc
            buf = []
        elif current_rule is None and len(stack) == 2 and stack[0] == "benchmark" and loc in ("title", "version"):
            capture_target = f"bench:{loc}"
            buf = []

    def _char(data: str):
        if capture_target is not None:
            buf.append(data)

    def _end(name: str):
        nonlocal current_group, current_rule, capture_target, buf
        loc = _local(name)
        if capture_target is not None:
            val = "".join(buf).strip()
            if capture_target == "bench:title" and loc == "title":
                if not bench_meta["name"]:
                    bench_meta["name"] = val[:200]
                capture_target = None
                buf = []
            elif capture_target == "bench:version" and loc == "version":
                if not bench_meta["version"]:
                    bench_meta["version"] = val[:64]
                capture_target = None
                buf = []
            elif current_rule is not None and capture_target == loc:
                if loc == "title" and not current_rule["title"]:
                    current_rule["title"] = val
                elif loc == "description" and val:
                    current_rule["description"] = val
                elif loc == "check-content" and val:
                    current_rule["check_content"] = val
                elif loc == "fixtext" and val:
                    current_rule["fix_text"] = val
                elif loc == "ident" and val:
                    current_rule["idents"].append(val)
                capture_target = None
                buf = []
        if loc == "rule" and current_rule is not None:
            desc = "\n\n".join(p for p in (current_rule["description"], current_rule["check_content"]) if p)
            cid = current_rule["control_id"]
            ttl = current_rule["title"] or cid
            if cid:
                items.append(_make_item(
                    control_id=cid,
                    title=ttl,
                    severity=current_rule["severity"],
                    status="not_reviewed",
                    category=current_rule["category"],
                    description=desc,
                    fix_text=current_rule["fix_text"],
                    nist_controls=current_rule["idents"],
                ))
            current_rule = None
        elif loc == "group":
            current_group = ""
        if stack:
            stack.pop()

    parser.StartElementHandler = _start
    parser.CharacterDataHandler = _char
    parser.EndElementHandler = _end

    try:
        parser.Parse(text, True)
    except ValueError:
        raise
    except expat.ExpatError as exc:
        raise ValueError(f"Malformed XCCDF XML: {exc}") from exc

    if not items:
        raise ValueError("XCCDF XML contains zero <Rule> elements")
    meta = {
        "name": bench_meta["name"],
        "agency_label": "XCCDF Benchmark",
        "version": bench_meta["version"],
        "source_type": "xccdf",
    }
    return meta, items


def parse_checklist_payload(raw: bytes | str, fmt: str = "", filename: str = "") -> tuple[str, str, dict, list[dict]]:
    text, sha256 = _decode_utf8(raw)
    resolved_fmt = detect_format(filename, text, fmt)
    if resolved_fmt == "csv":
        meta, items = parse_csv(text)
    elif resolved_fmt == "json":
        meta, items = parse_json(text)
    elif resolved_fmt == "cklb":
        meta, items = parse_cklb(text)
    elif resolved_fmt == "xccdf":
        meta, items = parse_xccdf(text)
    else:
        raise ValueError(f"Unsupported format {resolved_fmt!r}")
    return resolved_fmt, sha256, meta, items


# ---------------------------------------------------------------- persistence & rollups

def _rollup_map(org_ids: list[int] | set[int]) -> dict[int, dict]:
    if not org_ids:
        return {}
    rows = []
    for oid in sorted({int(o) for o in org_ids}):
        rows.extend(ten.q_raw(
            "SELECT checklist_id, status, COUNT(*) AS n FROM agency_checklist_items "
            "WHERE org_id=? GROUP BY checklist_id, status",
            (oid,),
        ))
    out: dict[int, dict] = {}
    for r in rows:
        cid = int(r["checklist_id"])
        d = out.setdefault(cid, {"pass_count": 0, "fail_count": 0, "na_count": 0, "not_reviewed_count": 0})
        st = r["status"]
        if st == "pass":
            d["pass_count"] = int(r["n"])
        elif st == "fail":
            d["fail_count"] = int(r["n"])
        elif st == "not_applicable":
            d["na_count"] = int(r["n"])
        else:
            d["not_reviewed_count"] += int(r["n"])
    return out


def _enrich_checklist(row: dict, roll: Optional[dict] = None) -> dict:
    r = dict(row)
    d = roll or {"pass_count": 0, "fail_count": 0, "na_count": 0, "not_reviewed_count": 0}
    r.update(d)
    applicable = max(0, int(r.get("item_count") or 0) - d["na_count"])
    r["pct_pass"] = round((d["pass_count"] / applicable) * 100) if applicable else 0
    return r


def import_checklist(
    org_id: int,
    raw: bytes | str,
    *,
    fmt: str = "",
    name: str = "",
    agency_label: str = "",
    source_type: str = "",
    version: str = "",
    filename: str = "",
    actor: str = "system",
) -> dict:
    resolved_fmt, sha256, meta, items = parse_checklist_payload(raw, fmt=fmt, filename=filename)
    final_name = (name or meta.get("name") or os.path.splitext(sanitize_filename(filename, "Imported Checklist"))[0]).strip()[:200]
    if not final_name:
        raise ValueError("Checklist name is required")
    final_agency = (agency_label or meta.get("agency_label") or "Custom Agency").strip()[:120]
    final_version = (version or meta.get("version") or "1.0").strip()[:64]
    final_source_type = normalize_source_type(source_type or meta.get("source_type"), resolved_fmt)
    safe_fname = sanitize_filename(filename, f"checklist.{resolved_fmt if resolved_fmt != 'xccdf' else 'xml'}")
    ts = now()

    with db.conn() as c:
        cur = c.execute(
            """INSERT INTO agency_checklists
               (org_id, name, agency_label, source_type, source_format, version, filename, sha256, imported_by, imported_at, item_count)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (int(org_id), final_name, final_agency, final_source_type, resolved_fmt, final_version,
             safe_fname, sha256, actor, ts, len(items)),
        )
        cid = int(cur.lastrowid)
        # Link into MMIT's control library engine under an org-scoped framework key
        fw_key = f"agency:{int(org_id)}:{cid}"
        first_ctrl_id = None
        for it in items:
            c.execute(
                """INSERT INTO agency_checklist_items
                   (checklist_id, org_id, control_id, title, severity, status, category, description, fix_text, nist_controls, notes, updated_by, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (cid, int(org_id), it["control_id"], it["title"], it["severity"], it["status"],
                 it["category"], it["description"], it["fix_text"], it["nist_controls"], "", actor, ts),
            )
            ccur = c.execute(
                """INSERT INTO controls(framework, control_id, title, device_type, severity, check_text, ansible_hook)
                   VALUES(?,?,?,?,?,?,?)""",
                (fw_key, it["control_id"], it["title"], "Any", it["severity"].title(),
                 (it["description"] or it["fix_text"])[:500], ""),
            )
            if first_ctrl_id is None:
                first_ctrl_id = int(ccur.lastrowid)
        c.execute("UPDATE agency_checklists SET linked_checklist_id=? WHERE id=?", (first_ctrl_id, cid))

    row = ten.q_raw("SELECT * FROM agency_checklists WHERE id=?", (cid,))[0]
    rolls = _rollup_map({int(org_id)})
    return _enrich_checklist(row, rolls.get(cid))


def list_checklists(org_ids: list[int] | set[int]) -> list[dict]:
    if not org_ids:
        return []
    allowed = {int(o) for o in org_ids}
    rows = [r for r in ten.q_raw("SELECT * FROM agency_checklists ORDER BY id DESC") if int(r["org_id"]) in allowed]
    rolls = _rollup_map(allowed)
    return [_enrich_checklist(r, rolls.get(int(r["id"]))) for r in rows]


def get_checklist(cid: int, allowed_orgs: set[int]) -> Optional[dict]:
    rows = ten.q_raw("SELECT * FROM agency_checklists WHERE id=?", (int(cid),))
    if not rows:
        return None
    row = rows[0]
    if int(row["org_id"]) not in allowed_orgs:
        return None
    rolls = _rollup_map({int(row["org_id"])})
    return _enrich_checklist(row, rolls.get(int(cid)))


def list_items(cid: int, org_id: int, status_filter: str = "") -> list[dict]:
    if status_filter and status_filter in VALID_STATUSES:
        return ten.q_raw(
            "SELECT * FROM agency_checklist_items WHERE checklist_id=? AND org_id=? AND status=? ORDER BY id",
            (int(cid), int(org_id), status_filter),
        )
    return ten.q_raw(
        "SELECT * FROM agency_checklist_items WHERE checklist_id=? AND org_id=? ORDER BY id",
        (int(cid), int(org_id)),
    )


def update_item(cid: int, iid: int, org_id: int, status: str, notes: str, actor: str) -> dict:
    norm_status = normalize_status(status)
    rows = ten.q_raw(
        "SELECT * FROM agency_checklist_items WHERE id=? AND checklist_id=? AND org_id=?",
        (int(iid), int(cid), int(org_id)),
    )
    if not rows:
        raise KeyError("Checklist item not found")
    clean_notes = (notes or "").strip()[:4000]
    ts = now()
    with db.conn() as c:
        c.execute(
            "UPDATE agency_checklist_items SET status=?, notes=?, updated_by=?, updated_at=? WHERE id=? AND checklist_id=? AND org_id=?",
            (norm_status, clean_notes, actor, ts, int(iid), int(cid), int(org_id)),
        )
    return ten.q_raw("SELECT * FROM agency_checklist_items WHERE id=?", (int(iid),))[0]


def delete_checklist(cid: int, org_id: int) -> None:
    fw_key = f"agency:{int(org_id)}:{int(cid)}"
    with db.conn() as c:
        c.execute("DELETE FROM agency_checklist_items WHERE checklist_id=? AND org_id=?", (int(cid), int(org_id)))
        c.execute("DELETE FROM agency_checklists WHERE id=? AND org_id=?", (int(cid), int(org_id)))
        c.execute("DELETE FROM controls WHERE framework=?", (fw_key,))


def export_csv_bytes(chk: dict, items: list[dict]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "control_id", "title", "severity", "status", "category",
        "nist_controls", "description", "fix_text", "notes", "updated_by", "updated_at",
    ])
    for it in items:
        w.writerow([
            _csv_safe(it["control_id"]),
            _csv_safe(it["title"]),
            _csv_safe(it["severity"]),
            _csv_safe(it["status"]),
            _csv_safe(it["category"]),
            _csv_safe(it["nist_controls"]),
            _csv_safe(it["description"]),
            _csv_safe(it["fix_text"]),
            _csv_safe(it["notes"]),
            _csv_safe(it["updated_by"]),
            _csv_safe(it["updated_at"]),
        ])
    return buf.getvalue().encode("utf-8")


# ---------------------------------------------------------------- synthetic format templates (zero licensed text)

EXAMPLE_CSV = (
    "control_id,title,severity,status,category,description,fix_text,nist_controls\n"
    "EX-01,Example baseline check for administrative session timeout,medium,not_reviewed,Access Control,"
    "Verify interactive administrative sessions lock after inactivity.,Configure idle session timeout policy.,AC-11\n"
    "EX-02,Example baseline check for audit log retention,high,not_reviewed,Audit and Accountability,"
    "Verify security audit logs are retained per local policy.,Enable centralized log forwarding and retention.,AU-11; AU-6\n"
)

EXAMPLE_JSON = {
    "name": "Example Custom Agency Baseline",
    "agency": "Example Agency",
    "version": "1.0",
    "source_type": "agency_custom",
    "items": [
        {
            "control_id": "EX-01",
            "title": "Example baseline check for administrative session timeout",
            "severity": "medium",
            "status": "not_reviewed",
            "category": "Access Control",
            "description": "Verify interactive administrative sessions lock after inactivity.",
            "fix_text": "Configure idle session timeout policy.",
            "nist_controls": ["AC-11"],
        },
        {
            "control_id": "EX-02",
            "title": "Example baseline check for audit log retention",
            "severity": "high",
            "status": "not_reviewed",
            "category": "Audit and Accountability",
            "description": "Verify security audit logs are retained per local policy.",
            "fix_text": "Enable centralized log forwarding and retention.",
            "nist_controls": ["AU-11", "AU-6"],
        },
    ],
}


# ---------------------------------------------------------------- RBAC helpers

def _allowed_orgs(u: dict) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    return {int(o) for o in (ten.view_orgs(u) or ())}


def _can_write(u: dict, org_id: int) -> bool:
    if u.get("is_platform_admin"):
        return True
    groups = set(u.get("groups") or ())
    if groups and groups.issubset({"Auditor", "Viewer"}):
        return False
    return bool(ten.can_write_tenant(u, int(org_id)))


def _active_org(u: dict) -> int:
    allowed = sorted(_allowed_orgs(u))
    if not allowed:
        raise HTTPException(403, "No organization access")
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


def _guard_read(u: dict, cid: int) -> dict:
    allowed = _allowed_orgs(u)
    chk = get_checklist(cid, allowed)
    if not chk:
        raise HTTPException(404, "Imported checklist not found")
    return chk


def _guard_write(u: dict, cid: int) -> dict:
    chk = _guard_read(u, cid)
    if not _can_write(u, int(chk["org_id"])):
        raise HTTPException(403, "Write role required to modify or delete imported checklists")
    return chk


# ---------------------------------------------------------------- UI routes

@router.get("/compliance/agency-checklists", response_class=HTMLResponse)
def ui_list(request: Request, u=Depends(user)):
    allowed = _allowed_orgs(u)
    if not allowed:
        raise HTTPException(403, "No organization access")
    org_id = _active_org(u)
    rows = list_checklists(allowed)
    return render(
        request,
        "agency_checklists.html",
        u,
        checklists=rows,
        can_write=_can_write(u, org_id),
        source_types=SOURCE_TYPE_LABELS,
        max_mb=MAX_UPLOAD_BYTES // (1024 * 1024),
        max_items=MAX_ITEMS,
    )


@router.get("/compliance/agency-checklists/template.csv")
def ui_template_csv(u=Depends(user)):
    return Response(
        EXAMPLE_CSV.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=mmit-agency-checklist-example.csv"},
    )


@router.get("/compliance/agency-checklists/template.json")
def ui_template_json(u=Depends(user)):
    return JSONResponse(
        EXAMPLE_JSON,
        headers={"Content-Disposition": "attachment; filename=mmit-agency-checklist-example.json"},
    )


@router.post("/compliance/agency-checklists/import")
async def ui_import(request: Request, u=Depends(user)):
    org_id = _active_org(u)
    if not _can_write(u, org_id):
        raise HTTPException(403, "Write role required to import agency checklists")
    form = await request.form()
    fmt = str(form.get("format") or "auto").strip()
    name = str(form.get("name") or "").strip()
    agency_label = str(form.get("agency_label") or "").strip()
    source_type = str(form.get("source_type") or "agency_custom").strip()
    version = str(form.get("version") or "").strip()
    upload = form.get("file")
    pasted = str(form.get("content") or "")

    raw: bytes
    filename = ""
    if upload is not None and hasattr(upload, "read"):
        raw = await upload.read(MAX_UPLOAD_BYTES + 1)
        filename = getattr(upload, "filename", "") or ""
        if not raw and pasted.strip():
            raw = pasted.encode("utf-8")
    else:
        raw = pasted.encode("utf-8")

    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(422, f"Upload exceeds maximum size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB")
    try:
        chk = import_checklist(
            org_id,
            raw,
            fmt=fmt,
            name=name,
            agency_label=agency_label,
            source_type=source_type,
            version=version,
            filename=filename,
            actor=u["username"],
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

    audit(u, f"agency_checklists: import id={chk['id']} org={org_id} fmt={chk['source_format']} items={chk['item_count']} sha256={chk['sha256'][:12]}")
    return go(f"/compliance/agency-checklists/{chk['id']}", f"Imported {chk['item_count']} checklist items ({chk['name']}).")


@router.get("/compliance/agency-checklists/{cid}", response_class=HTMLResponse)
def ui_detail(request: Request, cid: int, status: str = "", u=Depends(user)):
    chk = _guard_read(u, cid)
    status_filter = status if status in VALID_STATUSES else ""
    items = list_items(cid, int(chk["org_id"]), status_filter=status_filter)
    return render(
        request,
        "agency_checklist_detail.html",
        u,
        chk=chk,
        items=items,
        status_filter=status_filter,
        statuses=VALID_STATUSES,
        status_labels=STATUS_LABELS,
        source_types=SOURCE_TYPE_LABELS,
        can_write=_can_write(u, int(chk["org_id"])),
    )


@router.post("/compliance/agency-checklists/{cid}/items/{iid}")
async def ui_item_update(request: Request, cid: int, iid: int, u=Depends(user)):
    chk = _guard_write(u, cid)
    form = await request.form()
    status = str(form.get("status") or "not_reviewed")
    notes = str(form.get("notes") or "")
    try:
        it = update_item(cid, iid, int(chk["org_id"]), status, notes, u["username"])
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    audit(u, f"agency_checklists: item_update checklist={cid} item={iid} status={it['status']}")
    return go(f"/compliance/agency-checklists/{cid}", f"Updated {it['control_id']} to {STATUS_LABELS.get(it['status'], it['status'])}.")


@router.get("/compliance/agency-checklists/{cid}/export.csv")
def ui_export_csv(cid: int, u=Depends(user)):
    chk = _guard_read(u, cid)
    items = list_items(cid, int(chk["org_id"]))
    data = export_csv_bytes(chk, items)
    fname = sanitize_filename(f"{chk['name']}-results.csv", f"agency-checklist-{cid}.csv")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/compliance/agency-checklists/{cid}/export.json")
def ui_export_json(cid: int, u=Depends(user)):
    chk = _guard_read(u, cid)
    items = list_items(cid, int(chk["org_id"]))
    fname = sanitize_filename(f"{chk['name']}-results.json", f"agency-checklist-{cid}.json")
    return JSONResponse(
        {"checklist": chk, "items": items},
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.post("/compliance/agency-checklists/{cid}/delete")
def ui_delete(cid: int, u=Depends(user)):
    chk = _guard_write(u, cid)
    delete_checklist(cid, int(chk["org_id"]))
    audit(u, f"agency_checklists: delete id={cid} org={chk['org_id']} name={chk['name']}")
    return go("/compliance/agency-checklists", f"Deleted checklist '{chk['name']}'.")


# ---------------------------------------------------------------- REST API (/api/v1/compliance/checklists/...)

@router.post("/api/v1/compliance/checklists/import")
async def api_import_checklist(request: Request):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = {int(o) for o in tok["allowed"]}
    ctype = (request.headers.get("content-type") or "").lower()

    if "multipart/form-data" in ctype:
        form = await request.form()
        fmt = str(form.get("format") or "auto").strip()
        name = str(form.get("name") or "").strip()
        agency_label = str(form.get("agency_label") or "").strip()
        source_type = str(form.get("source_type") or "agency_custom").strip()
        version = str(form.get("version") or "").strip()
        org_raw = form.get("org_id")
        target_org = int(org_raw) if org_raw not in (None, "") else int(tok["org_id"])
        upload = form.get("file")
        if upload is not None and hasattr(upload, "read"):
            raw = await upload.read(MAX_UPLOAD_BYTES + 1)
            filename = getattr(upload, "filename", "") or ""
        else:
            raw = str(form.get("content") or "").encode("utf-8")
            filename = str(form.get("filename") or "")
        if len(raw) > MAX_UPLOAD_BYTES:
            raise ApiError(422, "payload_too_large", f"Upload exceeds maximum size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB")
        payload_hash = hashlib.sha256(raw).hexdigest()
        idem_payload = {
            "format": fmt, "name": name, "agency_label": agency_label,
            "source_type": source_type, "version": version, "org_id": target_org,
            "filename": filename, "sha256": payload_hash,
        }
    else:
        try:
            raw_body = await sec.read_body_limited(request, max_bytes=MAX_UPLOAD_BYTES + 65536)
        except HTTPException as exc:
            raise ApiError(413, "payload_too_large", f"Upload exceeds maximum size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB") from exc
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise ApiError(400, "invalid_json", f"Invalid JSON request body: {exc}") from exc
        try:
            body = AgencyChecklistImportIn.model_validate(data)
        except Exception as exc:
            raise ApiError(422, "validation_error", str(exc)) from exc
        fmt = body.format
        name = body.name
        agency_label = body.agency_label
        source_type = body.source_type
        version = body.version
        filename = body.filename
        raw = body.content.encode("utf-8")
        if len(raw) > MAX_UPLOAD_BYTES:
            raise ApiError(422, "payload_too_large", f"Upload exceeds maximum size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB")
        target_org = int(body.org_id) if body.org_id is not None else int(tok["org_id"])
        idem_payload = {
            "format": fmt, "name": name, "agency_label": agency_label,
            "source_type": source_type, "version": version, "org_id": target_org,
            "filename": filename, "sha256": hashlib.sha256(raw).hexdigest(),
        }

    if target_org not in allowed:
        raise ApiError(403, "forbidden", "Requested organization is outside token scope")

    def _run():
        try:
            chk = import_checklist(
                target_org,
                raw,
                fmt=fmt,
                name=name,
                agency_label=agency_label,
                source_type=source_type,
                version=version,
                filename=filename,
                actor=f"api:{tok['client_id']}",
            )
        except ValueError as exc:
            raise ApiError(422, "invalid_checklist", str(exc)) from exc
        apiq.log_write(tok, f"agency_checklists: import id={chk['id']} items={chk['item_count']}", target_org)
        out = {k: chk.get(k) for k in KEEP_CHECKLIST}
        return 201, out, {"Location": f"/api/v1/compliance/checklists/imported/{chk['id']}"}

    return apiq.idempotent(request, tok, idem_payload, _run)


@router.get("/api/v1/compliance/checklists/imported")
def api_list_imported(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(o) for o in tok["allowed"]}
    rows = list_checklists(allowed)
    return apiq.listing_py(request, tok, "compliance/checklists/imported", rows, COLS_CHECKLIST, KEEP_CHECKLIST)


@router.get("/api/v1/compliance/checklists/imported/{cid}")
def api_get_imported(request: Request, cid: int):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(o) for o in tok["allowed"]}
    chk = get_checklist(cid, allowed)
    if not chk:
        raise ApiError(404, "not_found", "Imported checklist not found")
    items = list_items(cid, int(chk["org_id"]))
    out = {k: chk.get(k) for k in KEEP_CHECKLIST}
    out["pct_pass"] = chk["pct_pass"]
    out["items"] = [
        {
            "id": it["id"],
            "control_id": it["control_id"],
            "title": it["title"],
            "severity": it["severity"],
            "status": it["status"],
            "category": it["category"],
            "description": it["description"],
            "fix_text": it["fix_text"],
            "nist_controls": it["nist_controls"],
            "notes": it["notes"],
            "updated_by": it["updated_by"],
            "updated_at": it["updated_at"],
        }
        for it in items
    ]
    apiq.log_read(tok, f"agency_checklists: view id={cid}", len(items))
    return JSONResponse(out)


# ── Enterprise Agency Checklist & Custom Benchmark Compliance Auditor (v7.0.0) ──

def audit_agency_checklist_compliance() -> dict:
    """Audit State/Federal agency custom compliance checklists for open critical/high findings
    and imported checklist SHA-256 provenance."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    try:
        lists = [dict(r) for r in _db.q(
            "SELECT id, name, agency_label, version, sha256, item_count FROM agency_checklists ORDER BY id ASC"
        )]
    except Exception:
        lists = []
    try:
        items = [dict(r) for r in _db.q(
            "SELECT id, checklist_id, control_id, title, severity, status FROM agency_checklist_items ORDER BY id ASC"
        )]
    except Exception:
        items = []

    findings = []
    for cl in lists:
        cid = cl.get("id")
        if not (cl.get("sha256") or "").strip():
            findings.append({
                "check_id": "AGCHK-UNHASHED-IMPORT",
                "severity": "medium",
                "control": "NIST CM-2 / AU-9",
                "target": f"checklist:{cid}",
                "detail": f"Agency checklist '{cl.get('name')}' (#{cid}) has no recorded SHA-256 source file digest.",
                "remediation": "Re-import checklist from verified source with SHA-256 integrity hashing enabled.",
            })

    for it in items:
        sev = (it.get("severity") or "").strip().lower()
        st = (it.get("status") or "").strip().lower()
        ctrl = (it.get("control_id") or f"item-{it.get('id')}").strip()
        if sev in ("critical", "cat1") and st in ("open", "fail", "failed", "not_reviewed"):
            findings.append({
                "check_id": "AGCHK-CRITICAL-OPEN",
                "severity": "critical",
                "control": "NIST CA-2 / Agency Mandate",
                "target": f"checklist_item:{ctrl}",
                "detail": f"Critical agency checklist control {ctrl} ('{it.get('title')}') is in status '{st}'.",
                "remediation": "Remediate critical agency control failure and record verified evidence before ATO review.",
            })
        elif sev in ("high", "cat2") and st in ("open", "fail", "failed"):
            findings.append({
                "check_id": "AGCHK-HIGH-OPEN",
                "severity": "high",
                "control": "NIST CA-2 / Agency Mandate",
                "target": f"checklist_item:{ctrl}",
                "detail": f"High-severity agency checklist control {ctrl} ('{it.get('title')}') is failing ({st}).",
                "remediation": "Assign remediation owner or document approved POA&M milestone with compensating controls.",
            })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-53 CA-2/CM-2", "State/Federal Agency Mandates", "FedRAMP", "ISO 27001 A.5.36"],
        "summary": {
            "checklists_total": len(lists),
            "checklist_items": len(items),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/agency-checklist-audit")
def api_v1_agency_checklist_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_agency_checklist_compliance()
    _apiq.log_read(tok, "agency-checklist-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# Agency Checklist & Custom Benchmark Compliance Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- Checklists: {res['summary']['checklists_total']} | Items: {res['summary']['checklist_items']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
