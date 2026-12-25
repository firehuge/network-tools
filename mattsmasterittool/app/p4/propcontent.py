"""Proposal content library: boilerplate, past performance, resumes, LCAT matching, and key personnel.

Offline-first, tenant-scoped reusable proposal content:
* Versioned boilerplate, security questionnaire answers, graphics, and narratives (lib_items + append-only lib_versions).
  Editing an Approved item creates a new Draft version while preserving all prior versions.
* One-click insertion into proposal outline sections with lib_usage tracking.
* Past performance register (pp_refs) with NAICS / customer type / value band / recency (3 or 5 yr) relevance
  search ranked by tag overlap, plus DOCX and formula-safe CSV export.
* Work-only resume builder over people (pii_guard enforced on every write), LCAT match gap reporting,
  expiring certification tracking, and overlapping key-personnel allocation conflict detection.
"""
from __future__ import annotations

import datetime as dt
import html
import io
import json
import logging
import os
import re
import zipfile
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from .. import csvsafe
from ..db import conn, ex, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import entroles as R
from . import pii_guard
from . import tenancy as ten

log = logging.getLogger("mmit.propcontent")
router = APIRouter()

ten.SCOPES.update({
    "library:read": "Proposal content library: boilerplate, past performance, resumes, LCAT matches, and key personnel",
    "library:write": "Proposal content library: create/update content items, past performance, and key personnel",
})

ITEM_KINDS = ("Boilerplate", "Past performance", "Resume", "Graphic", "Questionnaire answer")
ITEM_STATUSES = ("Draft", "Approved", "Retired")
CUSTOMER_TYPES = ("Federal", "State", "Local", "Commercial")
ROLES_PP = ("Prime", "Sub")
RATING_SOURCES = ("CPARS", "Customer survey", "Other")
KP_STATUSES = ("Proposed", "Committed", "Active", "Substitution pending", "Released")
RESUME_LAYOUTS = ("standard", "federal", "executive")
DEGREE_RANK = {
    "": 0, "none": 0, "high school": 1, "hs": 1, "ged": 1,
    "associate": 2, "aa": 2, "as": 2,
    "bachelor": 3, "bachelors": 3, "bs": 3, "ba": 3, "b.s.": 3, "b.a.": 3,
    "master": 4, "masters": 4, "ms": 4, "ma": 4, "mba": 4, "m.s.": 4, "m.a.": 4,
    "doctorate": 5, "phd": 5, "ph.d.": 5, "jd": 5,
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS lib_items(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    kind TEXT NOT NULL DEFAULT 'Boilerplate',
    title TEXT NOT NULL,
    body TEXT DEFAULT '',
    tags TEXT DEFAULT '[]',
    owner TEXT DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'Draft',
    corporate INTEGER NOT NULL DEFAULT 0,
    review_due TEXT DEFAULT '',
    approved_by TEXT DEFAULT '',
    esign_id INTEGER,
    ts TEXT DEFAULT '',
    updated_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_lib_items_org_kind ON lib_items(org_id, kind, status);

CREATE TABLE IF NOT EXISTS lib_versions(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    item_id INTEGER NOT NULL,
    version INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT DEFAULT '',
    tags TEXT DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'Draft',
    edited_by TEXT DEFAULT '',
    ts TEXT DEFAULT '',
    UNIQUE(item_id, version)
);
CREATE INDEX IF NOT EXISTS idx_lib_versions_item ON lib_versions(org_id, item_id, version);

CREATE TABLE IF NOT EXISTS lib_usage(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    item_id INTEGER NOT NULL,
    version INTEGER NOT NULL,
    opp_id INTEGER NOT NULL,
    outline_id INTEGER,
    inserted_by TEXT DEFAULT '',
    ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_lib_usage_item ON lib_usage(org_id, item_id);
CREATE INDEX IF NOT EXISTS idx_lib_usage_opp ON lib_usage(org_id, opp_id);

CREATE TABLE IF NOT EXISTS pp_refs(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    contract_ref TEXT DEFAULT '',
    title TEXT NOT NULL,
    customer_name TEXT DEFAULT '',
    customer_type TEXT NOT NULL DEFAULT 'Federal',
    role TEXT NOT NULL DEFAULT 'Prime',
    value REAL DEFAULT 0,
    pop_start TEXT DEFAULT '',
    pop_end TEXT DEFAULT '',
    scope_summary TEXT DEFAULT '',
    relevance_tags TEXT DEFAULT '[]',
    naics_codes TEXT DEFAULT '[]',
    poc_name TEXT DEFAULT '',
    poc_email TEXT DEFAULT '',
    poc_phone TEXT DEFAULT '',
    poc_verified_ts TEXT DEFAULT '',
    latest_rating TEXT DEFAULT '{}',
    rating_source TEXT DEFAULT 'CPARS',
    rating_date TEXT DEFAULT '',
    owner TEXT DEFAULT '',
    ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_pp_refs_org_type ON pp_refs(org_id, customer_type, pop_end);

CREATE TABLE IF NOT EXISTS key_personnel(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    opp_id INTEGER,
    contract_id INTEGER,
    person_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    allocation_pct INTEGER NOT NULL DEFAULT 100,
    pop_start TEXT DEFAULT '',
    pop_end TEXT DEFAULT '',
    commitment_letter_ref TEXT DEFAULT '',
    substitution_notice_days INTEGER DEFAULT 15,
    status TEXT NOT NULL DEFAULT 'Proposed',
    created_by TEXT DEFAULT '',
    ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_key_personnel_org_person ON key_personnel(org_id, person_id);
CREATE INDEX IF NOT EXISTS idx_key_personnel_org_opp ON key_personnel(org_id, opp_id);

CREATE TABLE IF NOT EXISTS lcat_requirements(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    opp_id INTEGER,
    contract_id INTEGER,
    lcat TEXT NOT NULL,
    min_years INTEGER NOT NULL DEFAULT 0,
    min_degree TEXT DEFAULT '',
    required_certs TEXT DEFAULT '[]',
    ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_lcat_req_org_opp ON lcat_requirements(org_id, opp_id);
"""

PEOPLE_EXTRA_COLS = (
    ("degrees_summary", "TEXT DEFAULT ''"),
    ("years_experience", "INTEGER DEFAULT 0"),
    ("certifications", "TEXT DEFAULT '[]'"),
    ("clearance_ref", "TEXT DEFAULT ''"),
    ("lcat_ids", "TEXT DEFAULT '[]'"),
    ("resume_summary", "TEXT DEFAULT ''"),
)


def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        have = {r[1] for r in c.execute("PRAGMA table_info(people)").fetchall()}
        if have:
            for col, decl in PEOPLE_EXTRA_COLS:
                if col not in have:
                    c.execute(f"ALTER TABLE people ADD COLUMN {col} {decl}")
        c.execute("CREATE TRIGGER IF NOT EXISTS lib_versions_no_del BEFORE DELETE ON lib_versions BEGIN SELECT RAISE(ABORT, 'lib_versions is append-only'); END")


# ---------------------------------------------------------------- API column specs
COLS_LIB_ITEMS = [
    ("id", "Library item ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("kind", "Item kind (Boilerplate, Past performance, Resume, Graphic, Questionnaire answer)"),
    ("title", "Item title"),
    ("owner", "Owner username"),
    ("version", "Current version number", "int"),
    ("status", "Status (Draft, Approved, Retired)"),
    ("corporate", "Requires Executive approval", "bool"),
    ("review_due", "Next review due date", "date"),
    ("approved_by", "Approver username"),
    ("updated_ts", "Last updated timestamp", "datetime"),
]

COLS_PP_REFS = [
    ("id", "Past performance reference ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("contract_ref", "Contract reference"),
    ("title", "Project or contract title"),
    ("customer_name", "Customer agency or organization"),
    ("customer_type", "Customer type (Federal, State, Local, Commercial)"),
    ("role", "Role (Prime or Sub)"),
    ("value", "Contract value", "num"),
    ("pop_start", "Period of performance start", "date"),
    ("pop_end", "Period of performance end", "date"),
    ("rating_source", "Rating source (CPARS, Customer survey, Other)"),
    ("rating_date", "Rating date", "date"),
    ("relevance_score", "Tag overlap relevance score", "int"),
]

COLS_LCAT_MATCH = [
    ("person_id", "Person ID", "int"),
    ("name", "Person name"),
    ("title", "Current job title"),
    ("lcat", "Target LCAT"),
    ("meets", "Whether person meets all LCAT requirements", "bool"),
    ("years_experience", "Years of experience", "int"),
    ("degrees_summary", "Degrees summary"),
    ("gap_count", "Number of gaps", "int"),
]

COLS_KEY_PERSONNEL = [
    ("id", "Key personnel assignment ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("opp_id", "Opportunity ID", "int"),
    ("contract_id", "Contract ID", "int"),
    ("person_id", "Person ID", "int"),
    ("role", "Proposed role"),
    ("allocation_pct", "Allocation percentage", "int"),
    ("pop_start", "Start date", "date"),
    ("pop_end", "End date", "date"),
    ("commitment_letter_ref", "Commitment letter reference"),
    ("substitution_notice_days", "Substitution notice days", "int"),
    ("status", "Status"),
]


# ---------------------------------------------------------------- helpers
def _s(v: Any, maxlen: int = 0) -> str:
    txt = ("" if v is None else str(v)).strip()
    return txt[:maxlen] if maxlen and len(txt) > maxlen else txt


def _safe_filename(name: str, default: str = "export.docx") -> str:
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


def _parse_json_list(raw: Any) -> list:
    if isinstance(raw, list):
        return raw
    if not raw:
        return []
    if isinstance(raw, str):
        s = raw.strip()
        if s.startswith("["):
            try:
                val = json.loads(s)
                return val if isinstance(val, list) else []
            except ValueError:
                pass
        return [x.strip() for x in re.split(r"[,;\n]+", s) if x.strip()]
    return []


def _gate_read(u: dict):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Proposal content library is internal-only and unavailable to customer accounts.")
    if R.is_admin(u) or R.has_role(u, "Proposal", "BD", "PM", "Executive", "HR"):
        return
    raise HTTPException(403, "Proposal content library requires Proposal, BD, PM, or Executive access.")


def _gate_write(u: dict, allow_propose: bool = False):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Proposal content library is internal-only and unavailable to customer accounts.")
    if R.is_admin(u) or R.has_role(u, "Proposal"):
        return
    if allow_propose and R.has_role(u, "BD", "PM"):
        return
    raise HTTPException(403, "This action requires Proposal write access.")


def _can_write(u: dict) -> bool:
    return bool(u and not R.is_customer(u) and R.staff(u) and (R.is_admin(u) or R.has_role(u, "Proposal")))


# ---------------------------------------------------------------- Minimal OOXML DOCX generator
def build_docx_bytes(title: str, sections: list[tuple[str, list[str]]]) -> bytes:
    """Build a valid, standards-compliant .docx archive with zero external XML parser dependencies."""
    def _p(text: str, bold: bool = False, size_half_pt: int = 22) -> str:
        esc = html.escape(str(text or ""), quote=True)
        rpr = f'<w:rPr>{"<w:b/>" if bold else ""}<w:sz w:val="{size_half_pt}"/></w:rPr>'
        return f'<w:p><w:r>{rpr}<w:t xml:space="preserve">{esc}</w:t></w:r></w:p>'

    body_parts = [_p(title, bold=True, size_half_pt=32)]
    for heading, paragraphs in sections:
        if heading:
            body_parts.append(_p(heading, bold=True, size_half_pt=26))
        for para in paragraphs:
            for line in str(para or "").splitlines():
                if line.strip():
                    body_parts.append(_p(line.strip(), bold=False, size_half_pt=22))

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>" + "".join(body_parts) + "<w:sectPr/></w:body></w:document>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("_rels/.rels", rels.encode("utf-8"))
        zf.writestr("word/document.xml", doc_xml.encode("utf-8"))
    return buf.getvalue()


# ---------------------------------------------------------------- Core domain logic
def create_lib_item(
    org_id: int,
    *,
    kind: str,
    title: str,
    body: str,
    tags: list[str],
    owner: str,
    corporate: bool = False,
    review_due: str = "",
    status: str = "Draft",
) -> dict:
    k = kind if kind in ITEM_KINDS else "Boilerplate"
    st = status if status in ITEM_STATUSES else "Draft"
    tags_json = json.dumps(tags)
    ts = now()
    with conn() as c:
        cur = c.execute(
            """INSERT INTO lib_items(org_id, kind, title, body, tags, owner, version, status, corporate, review_due, ts, updated_ts)
               VALUES(?,?,?,?,?,?,1,?,?,?,?,?)""",
            (org_id, k, _s(title, 200), _s(body, 50000), tags_json, _s(owner, 80), st, 1 if corporate else 0, _s(review_due, 20), ts, ts),
        )
        iid = int(cur.lastrowid)
        c.execute(
            """INSERT INTO lib_versions(org_id, item_id, version, title, body, tags, status, edited_by, ts)
               VALUES(?,?,1,?,?,?,?,?,?)""",
            (org_id, iid, _s(title, 200), _s(body, 50000), tags_json, st, _s(owner, 80), ts),
        )
    return dict(q("SELECT * FROM lib_items WHERE id=?", (iid,), one=True))


def update_lib_item(
    org_id: int,
    item_id: int,
    *,
    title: str,
    body: str,
    tags: list[str],
    review_due: str,
    corporate: bool,
    actor: str,
) -> dict:
    """Update a library item. Editing an Approved item bumps version and sets status to Draft; old version stays in lib_versions."""
    cur_item = q("SELECT * FROM lib_items WHERE id=? AND org_id=?", (item_id, org_id), one=True)
    if not cur_item:
        raise HTTPException(404, "Library item not found")
    new_ver = int(cur_item["version"] or 1) + 1
    new_status = "Draft" if cur_item["status"] == "Approved" else cur_item["status"]
    tags_json = json.dumps(tags)
    ts = now()
    with conn() as c:
        c.execute(
            """UPDATE lib_items
               SET title=?, body=?, tags=?, version=?, status=?, corporate=?, review_due=?, updated_ts=?
               WHERE id=? AND org_id=?""",
            (_s(title, 200), _s(body, 50000), tags_json, new_ver, new_status, 1 if corporate else 0, _s(review_due, 20), ts, item_id, org_id),
        )
        c.execute(
            """INSERT INTO lib_versions(org_id, item_id, version, title, body, tags, status, edited_by, ts)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (org_id, item_id, new_ver, _s(title, 200), _s(body, 50000), tags_json, new_status, _s(actor, 80), ts),
        )
    return dict(q("SELECT * FROM lib_items WHERE id=?", (item_id,), one=True))


def insert_item_into_outline(org_id: int, item_id: int, opp_id: int, outline_id: int, actor: str) -> dict:
    item = q("SELECT * FROM lib_items WHERE id=? AND org_id=?", (item_id, org_id), one=True)
    if not item:
        raise HTTPException(404, "Library item not found")
    sec = q("SELECT * FROM bd_outline WHERE id=? AND org_id=? AND opp_id=?", (outline_id, org_id, opp_id), one=True)
    if not sec:
        raise HTTPException(404, "Outline section not found")
    existing_body = (sec.get("content") or "").strip()
    addition = (item.get("body") or "").strip()
    merged = f"{existing_body}\n\n{addition}".strip() if existing_body else addition
    ts = now()
    with conn() as c:
        c.execute("UPDATE bd_outline SET content=?, updated_ts=? WHERE id=? AND org_id=?", (merged[:50000], ts, outline_id, org_id))
        cur = c.execute(
            """INSERT INTO lib_usage(org_id, item_id, version, opp_id, outline_id, inserted_by, ts)
               VALUES(?,?,?,?,?,?,?)""",
            (org_id, item_id, int(item["version"] or 1), opp_id, outline_id, _s(actor, 80), ts),
        )
        uid = int(cur.lastrowid)
    return dict(q("SELECT * FROM lib_usage WHERE id=?", (uid,), one=True))


def search_past_performance(
    org_id: int,
    *,
    naics: str = "",
    customer_type: str = "",
    min_value: Optional[float] = None,
    max_value: Optional[float] = None,
    recency_years: Optional[int] = None,
    tags: Optional[list[str]] = None,
    ref_date: Optional[dt.date] = None,
) -> list[dict]:
    """Search past-performance references by NAICS, customer type, value band, recency, and rank by tag overlap."""
    rows = q("SELECT * FROM pp_refs WHERE org_id=? ORDER BY pop_end DESC, id DESC", (org_id,))
    today = ref_date or dt.date.today()
    naics_clean = re.sub(r"[^0-9]", "", _s(naics))
    want_tags = {t.strip().lower() for t in (tags or []) if t.strip()}
    if naics_clean:
        want_tags.add(naics_clean)

    matched: list[dict] = []
    for r in rows:
        d = dict(r)
        if customer_type and customer_type in CUSTOMER_TYPES and d.get("customer_type") != customer_type:
            continue
        val = float(d.get("value") or 0)
        if min_value is not None and val < min_value:
            continue
        if max_value is not None and val > max_value:
            continue
        if recency_years is not None and recency_years > 0:
            pop_end = _s(d.get("pop_end"))[:10]
            if not pop_end:
                continue
            try:
                end_dt = dt.date.fromisoformat(pop_end)
            except ValueError:
                continue
            cutoff = today - dt.timedelta(days=int(recency_years) * 365)
            if end_dt < cutoff:
                continue

        r_naics = [re.sub(r"[^0-9]", "", str(x)) for x in _parse_json_list(d.get("naics_codes"))]
        r_tags = {str(x).strip().lower() for x in _parse_json_list(d.get("relevance_tags"))} | {n for n in r_naics if n}
        if naics_clean and naics_clean not in r_naics and naics_clean not in r_tags:
            continue

        overlap = len(want_tags & r_tags) if want_tags else len(r_tags)
        d["relevance_score"] = overlap
        d["tags_list"] = sorted(r_tags)
        d["naics_list"] = [n for n in r_naics if n]
        matched.append(d)

    matched.sort(key=lambda x: (-int(x.get("relevance_score") or 0), -(float(x.get("value") or 0)), x.get("id") or 0))
    return matched


def _degree_level(text: str) -> int:
    t = (text or "").strip().lower()
    best = 0
    for k, v in DEGREE_RANK.items():
        if k and re.search(rf"\b{re.escape(k)}\b", t):
            best = max(best, v)
    return best


def match_lcat(org_id: int, lcat: str, min_years: int = 0, min_degree: str = "", required_certs: Optional[list[str]] = None) -> list[dict]:
    """Evaluate people in the tenant (or internal org) against an LCAT requirement; return meets + named gaps."""
    req_certs = [c.strip() for c in (required_certs or []) if c.strip()]
    min_deg_lvl = _degree_level(min_degree)
    people = q(
        "SELECT * FROM people WHERE COALESCE(org_id, 1)=? ORDER BY full_name ASC, id ASC",
        (org_id,),
    )
    out = []
    for p in people:
        yrs = int(p.get("years_experience") or 0)
        deg = _s(p.get("degrees_summary"))
        certs_raw = _parse_json_list(p.get("certifications"))
        cert_names = set()
        for c in certs_raw:
            if isinstance(c, dict):
                if c.get("name"):
                    cert_names.add(str(c["name"]).strip().lower())
            elif isinstance(c, str) and c.strip():
                cert_names.add(c.strip().lower())

        gaps: list[str] = []
        if yrs < int(min_years or 0):
            gaps.append(f"Needs {min_years}+ years experience (has {yrs})")
        if min_deg_lvl > 0 and _degree_level(deg) < min_deg_lvl:
            gaps.append(f"Needs {min_degree} degree (has {deg or 'none'})")
        for rc in req_certs:
            if rc.lower() not in cert_names:
                gaps.append(f"Missing required certification: {rc}")

        out.append({
            "person_id": int(p["id"]),
            "name": p.get("full_name") or "",
            "title": p.get("title") or "",
            "lcat": lcat,
            "meets": len(gaps) == 0,
            "years_experience": yrs,
            "degrees_summary": deg,
            "gap_count": len(gaps),
            "gaps": gaps,
        })
    out.sort(key=lambda x: (0 if x["meets"] else 1, x["gap_count"], -x["years_experience"], x["name"]))
    return out


def expiring_certifications(org_id: int, within_days: int = 90, ref_date: Optional[dt.date] = None) -> list[dict]:
    today = ref_date or dt.date.today()
    horizon = today + dt.timedelta(days=within_days)
    people = q("SELECT id, full_name, title, certifications FROM people WHERE COALESCE(org_id, 1)=?", (org_id,))
    out = []
    for p in people:
        for c in _parse_json_list(p.get("certifications")):
            if not isinstance(c, dict):
                continue
            exp = _s(c.get("expires"))[:10]
            if not exp:
                continue
            try:
                exp_dt = dt.date.fromisoformat(exp)
            except ValueError:
                continue
            if exp_dt <= horizon:
                out.append({
                    "person_id": int(p["id"]),
                    "name": p.get("full_name") or "",
                    "cert_name": _s(c.get("name")),
                    "cert_number": _s(c.get("number")),
                    "expires": exp,
                    "expired": exp_dt < today,
                    "days_left": (exp_dt - today).days,
                })
    out.sort(key=lambda x: x["expires"])
    return out


def _dates_overlap(s1: str, e1: str, s2: str, e2: str) -> bool:
    """True when two YYYY-MM-DD ranges overlap (missing bounds treated as open/overlapping)."""
    try:
        d_s1 = dt.date.fromisoformat(s1[:10]) if s1 else dt.date(1900, 1, 1)
        d_e1 = dt.date.fromisoformat(e1[:10]) if e1 else dt.date(2999, 12, 31)
        d_s2 = dt.date.fromisoformat(s2[:10]) if s2 else dt.date(1900, 1, 1)
        d_e2 = dt.date.fromisoformat(e2[:10]) if e2 else dt.date(2999, 12, 31)
        return d_s1 <= d_e2 and d_s2 <= d_e1
    except ValueError:
        return True


def detect_key_personnel_conflicts(org_id: int) -> list[dict]:
    """Detect when the same person is proposed/committed >100% across overlapping bids or contracts."""
    rows = q(
        """SELECT kp.*, p.full_name AS person_name
           FROM key_personnel kp
           LEFT JOIN people p ON p.id = kp.person_id
           WHERE kp.org_id=? AND kp.status IN ('Proposed','Committed','Active')
           ORDER BY kp.person_id, kp.id""",
        (org_id,),
    )
    by_person: dict[int, list[dict]] = {}
    for r in rows:
        by_person.setdefault(int(r["person_id"]), []).append(dict(r))

    conflicts: list[dict] = []
    for pid, items in by_person.items():
        for i in range(len(items)):
            for j in range(i + 1, len(items)):
                a, b = items[i], items[j]
                if a.get("opp_id") and b.get("opp_id") and a["opp_id"] == b["opp_id"]:
                    continue
                if _dates_overlap(a.get("pop_start") or "", a.get("pop_end") or "", b.get("pop_start") or "", b.get("pop_end") or ""):
                    total_alloc = int(a.get("allocation_pct") or 100) + int(b.get("allocation_pct") or 100)
                    if total_alloc > 100:
                        conflicts.append({
                            "person_id": pid,
                            "person_name": a.get("person_name") or f"Person #{pid}",
                            "assignment_a": a["id"],
                            "assignment_b": b["id"],
                            "opp_a": a.get("opp_id"),
                            "opp_b": b.get("opp_id"),
                            "total_allocation_pct": total_alloc,
                            "detail": f"{a.get('person_name') or pid}: {a.get('allocation_pct')}% on opp #{a.get('opp_id')} + {b.get('allocation_pct')}% on opp #{b.get('opp_id')} ({total_alloc}% total)",
                        })
    return conflicts


# ---------------------------------------------------------------- Web UI routes
@router.get("/proposals/content", response_class=HTMLResponse)
def library_page(request: Request, u=Depends(user), kind: str = "", status: str = "", tag: str = "", search: str = ""):
    _gate_read(u)
    org_id = _web_org_id(u)
    rows = q("SELECT * FROM lib_items WHERE org_id=? ORDER BY updated_ts DESC, id DESC", (org_id,))
    items = []
    today = dt.date.today().isoformat()
    review_due_list = []
    for r in rows:
        d = dict(r)
        tlist = _parse_json_list(d.get("tags"))
        d["tags_list"] = tlist
        if d.get("review_due") and d["review_due"] <= today and d.get("status") != "Retired":
            review_due_list.append(d)
        if kind and d.get("kind") != kind:
            continue
        if status and d.get("status") != status:
            continue
        if tag and tag.lower() not in [str(x).lower() for x in tlist]:
            continue
        if search:
            hay = f"{d.get('title') or ''} {d.get('body') or ''} {' '.join(str(x) for x in tlist)}".lower()
            if search.lower() not in hay:
                continue
        items.append(d)
    opps = q("SELECT id, number, name FROM bd_opps ORDER BY id DESC LIMIT 50")
    outlines = q("SELECT id, opp_id, number, title FROM bd_outline WHERE org_id=? ORDER BY opp_id, number", (org_id,))
    return render(
        request, "library_items.html", u=u, items=items, review_due_list=review_due_list,
        kinds=ITEM_KINDS, statuses=ITEM_STATUSES, opps=opps, outlines=outlines,
        filters={"kind": kind, "status": status, "tag": tag, "search": search},
        can_write=_can_write(u) or R.has_role(u, "BD", "PM"),
    )


@router.post("/library/items")
def library_create_route(
    u=Depends(user),
    kind: str = Form("Boilerplate"),
    title: str = Form(...),
    body: str = Form(""),
    tags: str = Form(""),
    corporate: int = Form(0),
    review_due: str = Form(""),
):
    _gate_write(u, allow_propose=True)
    org_id = _web_org_id(u)
    item = create_lib_item(
        org_id, kind=kind, title=title, body=body,
        tags=_parse_json_list(tags), owner=u["username"],
        corporate=bool(corporate), review_due=review_due,
    )
    audit(u, f"library item #{item['id']} created ({item['kind']}: {item['title']})")
    return go(f"/library/items/{item['id']}", "Library item created.")


@router.get("/library/items/{iid:int}", response_class=HTMLResponse)
def library_item_detail(request: Request, iid: int, u=Depends(user)):
    _gate_read(u)
    org_id = _web_org_id(u)
    item = q("SELECT * FROM lib_items WHERE id=? AND org_id=?", (iid, org_id), one=True)
    if not item:
        raise HTTPException(404, "Library item not found")
    versions = q("SELECT * FROM lib_versions WHERE org_id=? AND item_id=? ORDER BY version DESC", (org_id, iid))
    usage = q(
        """SELECT u.*, o.number AS opp_number, o.name AS opp_name, o.stage AS opp_stage, s.number AS sec_number, s.title AS sec_title
           FROM lib_usage u
           LEFT JOIN bd_opps o ON o.id = u.opp_id
           LEFT JOIN bd_outline s ON s.id = u.outline_id
           WHERE u.org_id=? AND u.item_id=? ORDER BY u.id DESC""",
        (org_id, iid),
    )
    outlines = q("SELECT id, opp_id, number, title FROM bd_outline WHERE org_id=? ORDER BY opp_id, number", (org_id,))
    d = dict(item)
    d["tags_str"] = ", ".join(str(x) for x in _parse_json_list(d.get("tags")))
    can_approve = R.is_admin(u) or (R.has_role(u, "Executive") if d.get("corporate") else R.has_role(u, "Proposal"))
    return render(
        request, "library_item_detail.html", u=u, item=d, versions=versions, usage=usage,
        outlines=outlines, can_write=_can_write(u), can_approve=can_approve,
    )


@router.post("/library/items/{iid:int}")
def library_item_update_route(
    iid: int,
    u=Depends(user),
    title: str = Form(...),
    body: str = Form(""),
    tags: str = Form(""),
    corporate: int = Form(0),
    review_due: str = Form(""),
):
    _gate_write(u)
    org_id = _web_org_id(u)
    item = update_lib_item(
        org_id, iid, title=title, body=body, tags=_parse_json_list(tags),
        review_due=review_due, corporate=bool(corporate), actor=u["username"],
    )
    return go(f"/library/items/{iid}", f"Saved as version {item['version']} ({item['status']}).")


@router.post("/library/items/{iid:int}/approve")
def library_item_approve_route(iid: int, u=Depends(user)):
    org_id = _web_org_id(u)
    item = q("SELECT * FROM lib_items WHERE id=? AND org_id=?", (iid, org_id), one=True)
    if not item:
        raise HTTPException(404, "Library item not found")
    if item.get("corporate"):
        if not (R.is_admin(u) or R.has_role(u, "Executive")):
            raise HTTPException(403, "Corporate boilerplate approval requires Executive access.")
    else:
        _gate_write(u)
    ts = now()
    with conn() as c:
        c.execute("UPDATE lib_items SET status='Approved', approved_by=?, updated_ts=? WHERE id=? AND org_id=?", (u["username"], ts, iid, org_id))
        c.execute("UPDATE lib_versions SET status='Approved' WHERE item_id=? AND version=? AND org_id=?", (iid, item["version"], org_id))
    audit(u, f"library item #{iid} v{item['version']} approved")
    return go(f"/library/items/{iid}", f"Version {item['version']} approved.")


@router.post("/library/items/{iid:int}/insert")
def library_item_insert_route(iid: int, u=Depends(user), opp_id: int = Form(...), outline_id: int = Form(...)):
    _gate_write(u, allow_propose=True)
    org_id = _web_org_id(u)
    rec = insert_item_into_outline(org_id, iid, opp_id, outline_id, u["username"])
    audit(u, f"library item #{iid} v{rec['version']} inserted into opp #{opp_id} outline #{outline_id}")
    return go(f"/proposals/{opp_id}/outline", "Library content inserted into outline section.")


@router.get("/library/past-performance", response_class=HTMLResponse)
def past_performance_page(
    request: Request,
    u=Depends(user),
    naics: str = "",
    customer_type: str = "",
    min_value: str = "",
    max_value: str = "",
    recency_years: str = "",
    tags: str = "",
):
    _gate_read(u)
    org_id = _web_org_id(u)
    min_v = float(min_value) if min_value.strip() else None
    max_v = float(max_value) if max_value.strip() else None
    rec_y = int(recency_years) if recency_years.strip().isdigit() else None
    refs = search_past_performance(
        org_id, naics=naics, customer_type=customer_type,
        min_value=min_v, max_value=max_v, recency_years=rec_y,
        tags=_parse_json_list(tags),
    )
    return render(
        request, "library_pp.html", u=u, refs=refs,
        customer_types=CUSTOMER_TYPES, roles_pp=ROLES_PP, rating_sources=RATING_SOURCES,
        filters={"naics": naics, "customer_type": customer_type, "min_value": min_value, "max_value": max_value, "recency_years": recency_years, "tags": tags},
        can_write=_can_write(u) or R.has_role(u, "BD", "PM"),
    )


@router.post("/library/past-performance")
def past_performance_create(
    u=Depends(user),
    contract_ref: str = Form(""),
    title: str = Form(...),
    customer_name: str = Form(""),
    customer_type: str = Form("Federal"),
    role: str = Form("Prime"),
    value: float = Form(0.0),
    pop_start: str = Form(""),
    pop_end: str = Form(""),
    scope_summary: str = Form(""),
    relevance_tags: str = Form(""),
    naics_codes: str = Form(""),
    poc_name: str = Form(""),
    poc_email: str = Form(""),
    poc_phone: str = Form(""),
    rating_source: str = Form("CPARS"),
    rating_date: str = Form(""),
):
    _gate_write(u, allow_propose=True)
    org_id = _web_org_id(u)
    ctype = customer_type if customer_type in CUSTOMER_TYPES else "Federal"
    rl = role if role in ROLES_PP else "Prime"
    rsrc = rating_source if rating_source in RATING_SOURCES else "Other"
    ex(
        """INSERT INTO pp_refs(
            org_id, contract_ref, title, customer_name, customer_type, role, value, pop_start, pop_end,
            scope_summary, relevance_tags, naics_codes, poc_name, poc_email, poc_phone, rating_source, rating_date, owner, ts
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            org_id, _s(contract_ref, 80), _s(title, 200), _s(customer_name, 160), ctype, rl, float(value or 0),
            _s(pop_start, 20), _s(pop_end, 20), _s(scope_summary, 4000),
            json.dumps(_parse_json_list(relevance_tags)), json.dumps(_parse_json_list(naics_codes)),
            _s(poc_name, 120), _s(poc_email, 160), _s(poc_phone, 40), rsrc, _s(rating_date, 20), u["username"], now(),
        ),
    )
    audit(u, f"past performance ref created: {_s(title, 80)}")
    return go("/library/past-performance", "Past performance reference saved.")


@router.post("/library/past-performance/export.docx")
async def past_performance_export_docx(request: Request, u=Depends(user)):
    _gate_read(u)
    org_id = _web_org_id(u)
    form = await request.form()
    raw_ids = form.getlist("ref_ids")
    ids = [int(x) for x in raw_ids if str(x).isdigit()]
    rows = q("SELECT * FROM pp_refs WHERE org_id=? ORDER BY pop_end DESC", (org_id,))
    if ids:
        id_set = set(ids)
        rows = [r for r in rows if int(r["id"]) in id_set]
    sections = []
    for r in rows:
        heading = f"{r['title']} ({r.get('contract_ref') or 'Ref #' + str(r['id'])})"
        val_str = f"{float(r.get('value') or 0):,.0f}"
        lines = [
            f"Customer: {r.get('customer_name') or '-'} ({r.get('customer_type')}) | Role: {r.get('role')} | Value: USD {val_str}",
            f"Period of Performance: {r.get('pop_start') or '-'} to {r.get('pop_end') or '-'}",
            f"NAICS: {', '.join(str(x) for x in _parse_json_list(r.get('naics_codes')))} | Tags: {', '.join(str(x) for x in _parse_json_list(r.get('relevance_tags')))}",
            f"POC: {r.get('poc_name') or '-'} ({r.get('poc_email') or '-'}) | Rating: {r.get('rating_source') or '-'} ({r.get('rating_date') or '-'})",
            f"Scope Summary: {r.get('scope_summary') or ''}",
        ]
        sections.append((heading, lines))
    data = build_docx_bytes("Past Performance Volume Draft", sections)
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": 'attachment; filename="past_performance_volume.docx"'},
    )


@router.get("/library/past-performance/export.csv")
def past_performance_export_csv(u=Depends(user)):
    _gate_read(u)
    org_id = _web_org_id(u)
    rows = q("SELECT * FROM pp_refs WHERE org_id=? ORDER BY pop_end DESC, id DESC", (org_id,))
    buf = io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow(["Contract Ref", "Title", "Customer", "Type", "Role", "Value", "PoP Start", "PoP End", "NAICS", "Tags", "POC", "Rating Source"])
    for r in rows:
        w.writerow([
            r.get("contract_ref") or "", r.get("title") or "", r.get("customer_name") or "",
            r.get("customer_type") or "", r.get("role") or "", float(r.get("value") or 0),
            r.get("pop_start") or "", r.get("pop_end") or "",
            ", ".join(str(x) for x in _parse_json_list(r.get("naics_codes"))),
            ", ".join(str(x) for x in _parse_json_list(r.get("relevance_tags"))),
            r.get("poc_name") or "", r.get("rating_source") or "",
        ])
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="past_performance.csv"'},
    )


@router.get("/library/resumes", response_class=HTMLResponse)
def resumes_page(
    request: Request,
    u=Depends(user),
    lcat: str = "",
    min_years: int = 0,
    min_degree: str = "",
    required_certs: str = "",
):
    _gate_read(u)
    org_id = _web_org_id(u)
    people = q("SELECT * FROM people WHERE COALESCE(org_id, 1)=? ORDER BY full_name ASC, id ASC", (org_id,))
    expiring = expiring_certifications(org_id, within_days=90)
    matches = []
    if lcat.strip():
        matches = match_lcat(org_id, lcat.strip(), min_years=min_years, min_degree=min_degree, required_certs=_parse_json_list(required_certs))
    return render(
        request, "library_resumes.html", u=u, people=people, expiring=expiring, matches=matches,
        layouts=RESUME_LAYOUTS,
        filters={"lcat": lcat, "min_years": min_years, "min_degree": min_degree, "required_certs": required_certs},
        can_write=_can_write(u),
    )


@router.post("/library/resumes/person/{pid:int}")
def resume_update_person(
    pid: int,
    u=Depends(user),
    degrees_summary: str = Form(""),
    years_experience: int = Form(0),
    certifications: Optional[str] = Form(None),
    clearance_ref: str = Form(""),
    lcat_ids: Optional[str] = Form(None),
    resume_summary: str = Form(""),
):
    if not u or R.is_customer(u) or not R.staff(u):
        raise HTTPException(403, "Resumes are internal-only.")
    org_id = _web_org_id(u)
    person = q("SELECT * FROM people WHERE id=? AND COALESCE(org_id, 1)=?", (pid, org_id), one=True)
    if not person:
        raise HTTPException(404, "Person not found")
    is_self = bool(person.get("username") and str(person["username"]).lower() == str(u.get("username") or "").lower())
    if not (is_self or R.is_admin(u) or R.has_role(u, "Proposal", "HR")):
        raise HTTPException(403, "Only Proposal staff, HR, or the employee themselves can update resume data.")

    # Hard-enforce pii_guard on every resume field
    pii_guard.reject(
        "proposal_resume",
        degrees_summary, certifications, clearance_ref, lcat_ids, resume_summary,
        who=u.get("username"),
    )

    certs_list = _parse_json_list(certifications) if certifications is not None else _parse_json_list(person.get("certifications"))
    lcats_list = _parse_json_list(lcat_ids) if lcat_ids is not None else _parse_json_list(person.get("lcat_ids"))
    ex(
        """UPDATE people
           SET degrees_summary=?, years_experience=?, certifications=?, clearance_ref=?, lcat_ids=?, resume_summary=?
           WHERE id=?""",
        (
            _s(degrees_summary, 300), max(0, int(years_experience or 0)),
            json.dumps(certs_list), _s(clearance_ref, 120), json.dumps(lcats_list),
            _s(resume_summary, 10000), pid,
        ),
    )
    audit(u, f"resume profile updated for person #{pid}")
    return go("/library/resumes", "Resume profile saved.")


@router.get("/library/resumes/person/{pid:int}/export.docx")
def resume_export_docx(pid: int, u=Depends(user), layout: str = "standard"):
    _gate_read(u)
    org_id = _web_org_id(u)
    person = q("SELECT * FROM people WHERE id=? AND COALESCE(org_id, 1)=?", (pid, org_id), one=True)
    if not person:
        raise HTTPException(404, "Person not found")
    lay = layout if layout in RESUME_LAYOUTS else "standard"
    certs = _parse_json_list(person.get("certifications"))
    cert_lines = [
        f"- {c.get('name')} (Expires: {c.get('expires') or 'N/A'})" if isinstance(c, dict) else f"- {c}"
        for c in certs
    ] or ["None listed"]
    sections = [
        (f"Profile ({lay.title()} Layout)", [
            f"Name: {person.get('full_name') or ''}",
            f"Title: {person.get('title') or ''} | Department: {person.get('department') or ''}",
            f"Years of Experience: {person.get('years_experience') or 0}",
            f"Education: {person.get('degrees_summary') or 'Not specified'}",
            f"Clearance Reference: {person.get('clearance_ref') or 'N/A'}",
        ]),
        ("Certifications", cert_lines),
        ("Experience Summary", [person.get("resume_summary") or "No summary recorded."]),
    ]
    data = build_docx_bytes(f"Resume - {person.get('full_name') or pid}", sections)
    fname = _safe_filename(f"resume_{person.get('full_name') or pid}_{lay}.docx")
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/library/resumes/person/{pid:int}/export.md")
def resume_export_md(pid: int, u=Depends(user), layout: str = "standard"):
    _gate_read(u)
    org_id = _web_org_id(u)
    person = q("SELECT * FROM people WHERE id=? AND COALESCE(org_id, 1)=?", (pid, org_id), one=True)
    if not person:
        raise HTTPException(404, "Person not found")
    certs = _parse_json_list(person.get("certifications"))
    cert_md = "\n".join(
        f"- {c.get('name')} (Expires: {c.get('expires') or 'N/A'})" if isinstance(c, dict) else f"- {c}"
        for c in certs
    ) or "- None listed"
    md = (
        f"# {person.get('full_name') or ''}\n\n"
        f"**Title:** {person.get('title') or ''}  \n"
        f"**Years of Experience:** {person.get('years_experience') or 0}  \n"
        f"**Education:** {person.get('degrees_summary') or 'Not specified'}  \n"
        f"**Clearance Ref:** {person.get('clearance_ref') or 'N/A'}  \n\n"
        f"## Certifications\n{cert_md}\n\n"
        f"## Experience Summary\n{person.get('resume_summary') or ''}\n"
    )
    fname = _safe_filename(f"resume_{person.get('full_name') or pid}.md")
    return Response(
        content=md.encode("utf-8"),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/proposals/{oid:int}/key-personnel", response_class=HTMLResponse)
def opp_key_personnel_page(request: Request, oid: int, u=Depends(user)):
    _gate_read(u)
    o = q("SELECT * FROM bd_opps WHERE id=?", (oid,), one=True)
    if not o:
        raise HTTPException(404, "Opportunity not found")
    org_id = _web_org_id(u)
    assigned = q(
        """SELECT kp.*, p.full_name AS person_name, p.title AS person_title, p.years_experience, p.degrees_summary
           FROM key_personnel kp
           LEFT JOIN people p ON p.id = kp.person_id
           WHERE kp.org_id=? AND kp.opp_id=? ORDER BY kp.id ASC""",
        (org_id, oid),
    )
    people = q("SELECT id, full_name, title, years_experience FROM people WHERE COALESCE(org_id, 1)=? ORDER BY full_name ASC", (org_id,))
    lcats = q("SELECT * FROM lcat_requirements WHERE org_id=? AND opp_id=? ORDER BY id ASC", (org_id, oid))
    all_conflicts = detect_key_personnel_conflicts(org_id)
    opp_conflicts = [c for c in all_conflicts if c.get("opp_a") == oid or c.get("opp_b") == oid]
    return render(
        request, "proposal_key_personnel.html", u=u, o=dict(o), assigned=assigned,
        people=people, lcats=lcats, conflicts=opp_conflicts, kp_statuses=KP_STATUSES,
        can_write=_can_write(u) or R.has_role(u, "BD", "PM"), active_sub="key_personnel",
    )


@router.post("/proposals/{oid:int}/key-personnel")
def opp_key_personnel_add(
    oid: int,
    u=Depends(user),
    person_id: int = Form(...),
    role: str = Form(...),
    allocation_pct: int = Form(100),
    pop_start: str = Form(""),
    pop_end: str = Form(""),
    commitment_letter_ref: str = Form(""),
    substitution_notice_days: int = Form(15),
    status: str = Form("Proposed"),
):
    _gate_write(u, allow_propose=True)
    if not q("SELECT id FROM bd_opps WHERE id=?", (oid,), one=True):
        raise HTTPException(404, "Opportunity not found")
    org_id = _web_org_id(u)
    st = status if status in KP_STATUSES else "Proposed"
    alloc = max(1, min(100, int(allocation_pct or 100)))
    ex(
        """INSERT INTO key_personnel(
            org_id, opp_id, person_id, role, allocation_pct, pop_start, pop_end,
            commitment_letter_ref, substitution_notice_days, status, created_by, ts
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (org_id, oid, person_id, _s(role, 120), alloc, _s(pop_start, 20), _s(pop_end, 20),
         _s(commitment_letter_ref, 120), max(0, int(substitution_notice_days or 15)), st, u["username"], now()),
    )
    audit(u, f"proposal #{oid} proposed key person #{person_id} as {_s(role, 80)} ({alloc}%)")
    return go(f"/proposals/{oid}/key-personnel", "Key personnel assignment saved.")


@router.post("/proposals/{oid:int}/lcat")
def opp_lcat_add(
    oid: int,
    u=Depends(user),
    lcat: str = Form(...),
    min_years: int = Form(0),
    min_degree: str = Form(""),
    required_certs: str = Form(""),
):
    _gate_write(u, allow_propose=True)
    if not q("SELECT id FROM bd_opps WHERE id=?", (oid,), one=True):
        raise HTTPException(404, "Opportunity not found")
    org_id = _web_org_id(u)
    ex(
        "INSERT INTO lcat_requirements(org_id, opp_id, lcat, min_years, min_degree, required_certs, ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, oid, _s(lcat, 120), max(0, int(min_years or 0)), _s(min_degree, 80), json.dumps(_parse_json_list(required_certs)), now()),
    )
    return go(f"/proposals/{oid}/key-personnel", "LCAT requirement added.")


# ---------------------------------------------------------------- REST API v1
class LibItemIn(BaseModel):
    kind: str = Field("Boilerplate", description="Boilerplate, Past performance, Resume, Graphic, or Questionnaire answer")
    title: str = Field(..., min_length=1, max_length=200, description="Item title")
    body: Optional[str] = Field("", max_length=50000, description="Markdown content body")
    tags: list[str] = Field(default_factory=list, description="Search tags (NAICS, capability, agency type)")
    corporate: bool = Field(False, description="Requires Executive approval")
    review_due: Optional[str] = Field("", max_length=20, description="Next review due date (YYYY-MM-DD)")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


class PastPerfIn(BaseModel):
    contract_ref: Optional[str] = Field("", max_length=80, description="Contract reference number")
    title: str = Field(..., min_length=1, max_length=200, description="Project title")
    customer_name: Optional[str] = Field("", max_length=160, description="Customer agency or company")
    customer_type: str = Field("Federal", description="Federal, State, Local, or Commercial")
    role: str = Field("Prime", description="Prime or Sub")
    value: float = Field(0.0, ge=0, description="Contract value")
    pop_start: Optional[str] = Field("", max_length=20, description="Period of performance start (YYYY-MM-DD)")
    pop_end: Optional[str] = Field("", max_length=20, description="Period of performance end (YYYY-MM-DD)")
    scope_summary: Optional[str] = Field("", max_length=4000, description="Scope summary")
    relevance_tags: list[str] = Field(default_factory=list, description="Relevance tags")
    naics_codes: list[str] = Field(default_factory=list, description="NAICS codes")
    poc_name: Optional[str] = Field("", max_length=120, description="Customer POC name")
    poc_email: Optional[str] = Field("", max_length=160, description="Customer POC email")
    rating_source: Optional[str] = Field("CPARS", description="CPARS, Customer survey, or Other")
    rating_date: Optional[str] = Field("", max_length=20, description="Rating date (YYYY-MM-DD)")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


class KeyPersonnelIn(BaseModel):
    opp_id: Optional[int] = Field(None, ge=1, description="Opportunity ID")
    contract_id: Optional[int] = Field(None, ge=1, description="Contract ID")
    person_id: int = Field(..., ge=1, description="Person ID")
    role: str = Field(..., min_length=1, max_length=120, description="Proposed role")
    allocation_pct: int = Field(100, ge=1, le=100, description="Allocation percentage (1-100)")
    pop_start: Optional[str] = Field("", max_length=20, description="Start date (YYYY-MM-DD)")
    pop_end: Optional[str] = Field("", max_length=20, description="End date (YYYY-MM-DD)")
    commitment_letter_ref: Optional[str] = Field("", max_length=120, description="Commitment letter reference")
    substitution_notice_days: int = Field(15, ge=0, description="Substitution notice period in days")
    org_id: Optional[int] = Field(None, ge=1, description="Organization ID (defaults to token customer)")


@router.get("/api/v1/library/items")
def api_list_library_items(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "library:read")
    allowed = _allowed_set(tok)
    p = request.query_params
    kind = p.get("kind") or ""
    status = p.get("status") or ""
    tag = (p.get("tag") or "").lower()
    rows = []
    for oid in sorted(allowed):
        for r in q("SELECT * FROM lib_items WHERE org_id=? ORDER BY id ASC", (oid,)):
            d = dict(r)
            if kind and d.get("kind") != kind:
                continue
            if status and d.get("status") != status:
                continue
            if tag and tag not in [str(x).lower() for x in _parse_json_list(d.get("tags"))]:
                continue
            rows.append(d)
    return apiq.listing_py(request, tok, "Library items", rows, COLS_LIB_ITEMS, tuple(c[0] for c in COLS_LIB_ITEMS))


@router.post("/api/v1/library/items")
async def api_create_library_item(request: Request, body: LibItemIn):
    from . import apiq

    tok = ten.api_auth(request, "library:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    payload = body.model_dump()

    def _run():
        item = create_lib_item(
            int(target_org), kind=body.kind, title=body.title, body=body.body or "",
            tags=body.tags, owner=f"api:{tok['client_id']}",
            corporate=body.corporate, review_due=body.review_due or "",
        )
        return 201, item, {}

    return apiq.idempotent(request, tok, payload, _run)


@router.get("/api/v1/library/items/{iid}")
def api_get_library_item(request: Request, iid: int):
    from . import apiq

    tok = ten.api_auth(request, "library:read")
    allowed = _allowed_set(tok)
    item = q("SELECT * FROM lib_items WHERE id=?", (iid,), one=True)
    if not item or int(item["org_id"]) not in allowed:
        raise apiq.ApiError(404, "not_found", "Library item not found")
    versions = [dict(v) for v in q("SELECT version, title, status, edited_by, ts FROM lib_versions WHERE item_id=? AND org_id=? ORDER BY version ASC", (iid, int(item["org_id"])))]
    out = dict(item)
    out["tags"] = _parse_json_list(out.get("tags"))
    out["versions"] = versions
    apiq.log_read(tok, f"library item #{iid}", 1)
    return out


@router.get("/api/v1/library/past-performance")
def api_list_past_performance(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "library:read")
    allowed = _allowed_set(tok)
    p = request.query_params
    rec = int(p["recency_years"]) if (p.get("recency_years") or "").isdigit() else None
    rows = []
    for oid in sorted(allowed):
        rows.extend(search_past_performance(
            oid, naics=p.get("naics") or "", customer_type=p.get("customer_type") or "",
            recency_years=rec, tags=_parse_json_list(p.get("tags") or ""),
        ))
    return apiq.listing_py(request, tok, "Past performance", rows, COLS_PP_REFS, tuple(c[0] for c in COLS_PP_REFS))


@router.post("/api/v1/library/past-performance")
async def api_create_past_performance(request: Request, body: PastPerfIn):
    from . import apiq

    tok = ten.api_auth(request, "library:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    payload = body.model_dump()

    def _run():
        ctype = body.customer_type if body.customer_type in CUSTOMER_TYPES else "Federal"
        rl = body.role if body.role in ROLES_PP else "Prime"
        rsrc = body.rating_source if body.rating_source in RATING_SOURCES else "Other"
        with conn() as c:
            cur = c.execute(
                """INSERT INTO pp_refs(
                    org_id, contract_ref, title, customer_name, customer_type, role, value, pop_start, pop_end,
                    scope_summary, relevance_tags, naics_codes, poc_name, poc_email, rating_source, rating_date, owner, ts
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    int(target_org), _s(body.contract_ref, 80), _s(body.title, 200), _s(body.customer_name, 160),
                    ctype, rl, body.value, _s(body.pop_start, 20), _s(body.pop_end, 20), _s(body.scope_summary, 4000),
                    json.dumps(body.relevance_tags), json.dumps(body.naics_codes), _s(body.poc_name, 120),
                    _s(body.poc_email, 160), rsrc, _s(body.rating_date, 20), f"api:{tok['client_id']}", now(),
                ),
            )
            pid = int(cur.lastrowid)
        row = dict(q("SELECT * FROM pp_refs WHERE id=?", (pid,), one=True))
        row["relevance_score"] = 0
        return 201, row, {}

    return apiq.idempotent(request, tok, payload, _run)


@router.get("/api/v1/library/lcat-match")
def api_lcat_match(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "library:read")
    allowed = _allowed_set(tok)
    p = request.query_params
    lcat = _s(p.get("lcat") or "General", 120)
    min_years = int(p["min_years"]) if (p.get("min_years") or "").isdigit() else 0
    min_degree = _s(p.get("min_degree") or "", 80)
    req_certs = _parse_json_list(p.get("required_certs") or "")
    rows = []
    for oid in sorted(allowed):
        rows.extend(match_lcat(oid, lcat, min_years=min_years, min_degree=min_degree, required_certs=req_certs))
    return apiq.listing_py(request, tok, "LCAT match", rows, COLS_LCAT_MATCH, tuple(c[0] for c in COLS_LCAT_MATCH))


@router.get("/api/v1/library/key-personnel")
def api_list_key_personnel(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "library:read")
    allowed = _allowed_set(tok)
    opp_f = request.query_params.get("opp_id")
    rows = []
    for oid in sorted(allowed):
        if opp_f and opp_f.isdigit():
            rows.extend([dict(x) for x in q("SELECT * FROM key_personnel WHERE org_id=? AND opp_id=? ORDER BY id ASC", (oid, int(opp_f)))])
        else:
            rows.extend([dict(x) for x in q("SELECT * FROM key_personnel WHERE org_id=? ORDER BY id ASC", (oid,))])
    return apiq.listing_py(request, tok, "Key personnel", rows, COLS_KEY_PERSONNEL, tuple(c[0] for c in COLS_KEY_PERSONNEL))


@router.post("/api/v1/library/key-personnel")
async def api_create_key_personnel(request: Request, body: KeyPersonnelIn):
    from . import apiq

    tok = ten.api_auth(request, "library:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None or int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested organization is outside token scope")
    payload = body.model_dump()

    def _run():
        with conn() as c:
            cur = c.execute(
                """INSERT INTO key_personnel(
                    org_id, opp_id, contract_id, person_id, role, allocation_pct, pop_start, pop_end,
                    commitment_letter_ref, substitution_notice_days, status, created_by, ts
                ) VALUES(?,?,?,?,?,?,?,?,?,?,'Proposed',?,?)""",
                (
                    int(target_org), body.opp_id, body.contract_id, body.person_id, _s(body.role, 120),
                    body.allocation_pct, _s(body.pop_start, 20), _s(body.pop_end, 20),
                    _s(body.commitment_letter_ref, 120), body.substitution_notice_days,
                    f"api:{tok['client_id']}", now(),
                ),
            )
            kid = int(cur.lastrowid)
        row = dict(q("SELECT * FROM key_personnel WHERE id=?", (kid,), one=True))
        return 201, row, {}

    return apiq.idempotent(request, tok, payload, _run)


# ── Pillar 175: Proposal Content Library, Past Performance & Key Personnel ────
def audit_proposal_content_key_personnel() -> dict:
    from ..db import q as _q

    findings = []
    try:
        kp = _q("SELECT id, person_id, role, allocation_pct, commitment_letter_ref FROM key_personnel")
    except Exception:
        kp = []
    try:
        items = _q("SELECT id, title, owner, status FROM lib_items")
    except Exception:
        items = []
    try:
        pp = _q("SELECT id, contract_ref, title, customer_name FROM pp_refs")
    except Exception:
        pp = []

    over_alloc = [k for k in kp if int(k.get("allocation_pct") or 0) > 100]
    missing_loc = [k for k in kp if not str(k.get("commitment_letter_ref") or "").strip()]
    unowned_lib = [i for i in items if not str(i.get("owner") or "").strip()]
    incomplete_pp = [p for p in pp if not str(p.get("contract_ref") or "").strip() or not str(p.get("customer_name") or "").strip()]

    if over_alloc:
        findings.append({
            "id": "PCON-001", "severity": "critical",
            "title": f"{len(over_alloc)} key personnel entries exceed 100% allocation",
            "detail": f"Roles: {', '.join(str(k.get('role') or k.get('id')) for k in over_alloc[:5])}",
            "recommendation": "Resolve key personnel over-commitment before proposal submission to avoid bait-and-switch protest risk.",
        })
    if missing_loc:
        findings.append({
            "id": "PCON-002", "severity": "high",
            "title": f"{len(missing_loc)} key personnel lack signed letters of commitment (commitment_letter_ref)",
            "detail": f"Roles: {', '.join(str(k.get('role') or k.get('id')) for k in missing_loc[:5])}",
            "recommendation": "Attach signed letters of commitment for all proposed key personnel.",
        })
    if unowned_lib:
        findings.append({
            "id": "PCON-003", "severity": "medium",
            "title": f"{len(unowned_lib)} proposal boilerplate library items have no owner",
            "detail": f"Items: {', '.join(str(i.get('title') or i.get('id')) for i in unowned_lib[:5])}",
            "recommendation": "Assign SME owners to keep proposal boilerplate technically accurate.",
        })
    if incomplete_pp:
        findings.append({
            "id": "PCON-004", "severity": "medium",
            "title": f"{len(incomplete_pp)} past performance references lack contract_ref or customer_name",
            "detail": f"Titles: {', '.join(str(p.get('title') or p.get('id')) for p in incomplete_pp[:5])}",
            "recommendation": "Complete contract number and customer agency fields for CPARS verification.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "proposal_content_key_personnel",
        "title": "Proposal Content Library, Past Performance & Key Personnel",
        "framework": "FAR 15.305 / GAO Key Personnel / Past Performance",
        "score": score, "grade": grade,
        "summary": {
            "key_personnel_total": len(kp),
            "over_allocated_key_personnel": len(over_alloc),
            "missing_commitment_letters": len(missing_loc),
            "unowned_library_items": len(unowned_lib),
            "incomplete_past_performance": len(incomplete_pp),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_proposal_content_key_personnel_md(res: dict) -> str:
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
        lines.append("- None. Key personnel commitments, boilerplate library, and past performance are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/proposal-content-key-personnel-audit")
def api_proposal_content_key_personnel_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_proposal_content_key_personnel()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_proposal_content_key_personnel_md(res), media_type="text/markdown")
    return JSONResponse(res)
