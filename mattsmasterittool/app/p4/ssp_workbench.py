"""System Security Plan (SSP) Control Narrative & Inheritance Workbench (NIST PL-2 / FedRAMP).

Org-scoped SSP workbench featuring:
  - System profile metadata (system name, acronym, FIPS 199 impact level, authorization boundary,
    system owner, ISSO owner, cloud / inherited service providers)
  - Versioned control implementation statements across NIST 800-53, FedRAMP Moderate/High, and CMMC L2
    (control IDs only; never ships copyrighted control catalogs)
  - Atomic revision history: every narrative create/update increments version (1 -> 2 -> ...) and
    appends an immutable snapshot into ssp_narrative_revisions
  - Org-scoped validation of linked Evidence Vault artifacts and POA&M items (zero cross-tenant leakage)
  - Live per-control counts of matching evidence_vault_links and poam_items
  - Human-in-UI NIST PL-2 evidence publication into evidence_vault_artifacts, evidence_vault_links,
    and auto_evidence_events with deterministic OSCAL 1.2.3 payload & SHA-256 digest
  - Deterministic offline exports: OSCAL 1.2.3 system-security-plan JSON, Markdown narrative package,
    ReportLab PDF report, and formula-safe CSV
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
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
from . import tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("ISSO", "Auditor")
WRITE_ROLES = ("ISSO",)

VALID_IMPACT_LEVELS = ("high", "low", "moderate")
VALID_FRAMEWORKS = ("cmmc-l2", "fedramp-high", "fedramp-moderate", "nist-800-53")
VALID_IMPL_STATUSES = (
    "implemented",
    "inherited",
    "not_applicable",
    "partially_implemented",
    "planned",
)
VALID_ORIGINATIONS = ("hybrid", "inherited", "organization", "shared")

_OSCAL_STATUS_MAP = {
    "implemented": "implemented",
    "partially_implemented": "partial",
    "planned": "planned",
    "inherited": "implemented",
    "not_applicable": "not-applicable",
}

_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_CTRL_RE = re.compile(r"^[A-Z0-9][A-Z0-9._()\-]{1,39}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS ssp_system_profiles(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL UNIQUE,
    system_name TEXT NOT NULL DEFAULT '',
    system_acronym TEXT NOT NULL DEFAULT '',
    impact_level TEXT NOT NULL DEFAULT 'moderate',
    authorization_boundary TEXT NOT NULL DEFAULT '',
    system_owner TEXT NOT NULL DEFAULT '',
    isso_owner TEXT NOT NULL DEFAULT '',
    cloud_providers TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ssp_prof_org ON ssp_system_profiles(org_id);

CREATE TABLE IF NOT EXISTS ssp_control_narratives(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    control_id TEXT NOT NULL,
    framework TEXT NOT NULL DEFAULT 'nist-800-53',
    implementation_status TEXT NOT NULL DEFAULT 'planned',
    origination TEXT NOT NULL DEFAULT 'organization',
    responsible_roles TEXT NOT NULL DEFAULT '',
    inherited_provider TEXT NOT NULL DEFAULT '',
    inheritance_reference TEXT NOT NULL DEFAULT '',
    narrative_text TEXT NOT NULL DEFAULT '',
    linked_evidence_ids TEXT NOT NULL DEFAULT '[]',
    linked_poam_ids TEXT NOT NULL DEFAULT '[]',
    version INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL,
    idem_key TEXT NOT NULL DEFAULT '',
    UNIQUE(org_id, framework, control_id)
);
CREATE INDEX IF NOT EXISTS ix_ssp_narr_org ON ssp_control_narratives(org_id, framework, control_id);
CREATE INDEX IF NOT EXISTS ix_ssp_narr_status ON ssp_control_narratives(org_id, implementation_status);
CREATE INDEX IF NOT EXISTS ix_ssp_narr_idem ON ssp_control_narratives(org_id, idem_key);

CREATE TABLE IF NOT EXISTS ssp_narrative_revisions(
    id INTEGER PRIMARY KEY,
    narrative_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL,
    control_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    implementation_status TEXT NOT NULL,
    origination TEXT NOT NULL,
    responsible_roles TEXT NOT NULL DEFAULT '',
    inherited_provider TEXT NOT NULL DEFAULT '',
    narrative_text TEXT NOT NULL DEFAULT '',
    edited_by TEXT NOT NULL DEFAULT 'system',
    edited_at TEXT NOT NULL,
    change_summary TEXT NOT NULL DEFAULT '',
    idem_key TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_ssp_rev_narr ON ssp_narrative_revisions(narrative_id, version DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_ssp_rev_org ON ssp_narrative_revisions(org_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_ssp_rev_idem ON ssp_narrative_revisions(org_id, idem_key);
"""


def migrate() -> None:
    with db.conn() as c:
        c.executescript(SCHEMA)


COLS_SSP_NARRATIVES = (
    ("id", "integer"),
    ("org_id", "integer"),
    ("control_id", "string"),
    ("framework", "string"),
    ("implementation_status", "string"),
    ("origination", "string"),
    ("responsible_roles", "string"),
    ("inherited_provider", "string"),
    ("inheritance_reference", "string"),
    ("narrative_text", "string"),
    ("linked_evidence_ids", "array"),
    ("linked_poam_ids", "array"),
    ("live_evidence_count", "integer"),
    ("live_poam_count", "integer"),
    ("version", "integer"),
    ("updated_by", "string"),
    ("updated_at", "string"),
)
KEEP_SSP_NARRATIVES = frozenset(c[0] for c in COLS_SSP_NARRATIVES)


class SspNarrativeUpsertIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID within token scope")
    control_id: str = Field(default="", max_length=40, description="Control identifier (e.g. AC-2, PL-2, SC-7)")
    framework: str = Field(default="nist-800-53", max_length=32, description="Framework key: nist-800-53, fedramp-moderate, fedramp-high, or cmmc-l2")
    implementation_status: str = Field(default="planned", max_length=32, description="Status: implemented, partially_implemented, planned, inherited, or not_applicable")
    origination: str = Field(default="organization", max_length=32, description="Control origination: organization, shared, inherited, or hybrid")
    responsible_roles: str = Field(default="", max_length=300, description="Comma-separated responsible roles (e.g. ISSO, System Administrator)")
    inherited_provider: str = Field(default="", max_length=200, description="Inherited cloud or common control provider (e.g. AWS GovCloud)")
    inheritance_reference: str = Field(default="", max_length=200, description="Inherited package / CRM / FedRAMP ID reference")
    narrative_text: str = Field(default="", max_length=8000, description="Control implementation statement narrative")
    linked_evidence_ids: list[int] | str = Field(default_factory=list, description="Org-scoped evidence_vault_artifacts IDs")
    linked_poam_ids: list[int] | str = Field(default_factory=list, description="Org-scoped poam_items IDs")
    change_summary: str = Field(default="", max_length=500, description="Summary of changes for the immutable revision history")
    action: Optional[str] = Field(default=None, max_length=40, description="Final PL-2 evidence publication must be triggered by a human in the web UI")
    publish_evidence: bool = Field(default=False, description="Must remain false via API; PL-2 evidence attestation is human-in-UI only")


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


def _det_uuid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://mmit.local/oscal/ssp/{seed}"))


def _normalize_control_id(raw: str) -> str:
    cid = str(raw or "").strip().upper()
    if not cid or not _CTRL_RE.match(cid):
        raise ValueError("Valid control_id is required (e.g. AC-2, PL-2, SC-7, AC-2(3))")
    return cid


def _parse_id_list(raw: Any, field_name: str) -> list[int]:
    if raw is None or raw == "":
        return []
    items: list[Any]
    if isinstance(raw, (list, tuple, set)):
        items = list(raw)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            return []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
            except Exception:
                raise ValueError(f"Invalid JSON list for {field_name}")
            if not isinstance(parsed, list):
                raise ValueError(f"{field_name} must be a list of integer IDs")
            items = parsed
        else:
            items = [p.strip() for p in s.split(",") if p.strip()]
    else:
        raise ValueError(f"{field_name} must be a list or comma-separated string of integer IDs")

    out: list[int] = []
    seen: set[int] = set()
    for it in items:
        try:
            n = int(str(it).strip())
        except (TypeError, ValueError):
            raise ValueError(f"Invalid integer ID {it!r} in {field_name}")
        if n <= 0:
            raise ValueError(f"IDs in {field_name} must be positive integers")
        if n not in seen:
            seen.add(n)
            out.append(n)
    return sorted(out)


def _validate_org_evidence_ids(org_id: int, ids: list[int]) -> list[int]:
    if not ids:
        return []
    rows = ten.q_raw(
        "SELECT id FROM evidence_vault_artifacts WHERE org_id=?",
        (int(org_id),),
    )
    found = {int(r["id"]) for r in rows}
    missing = [i for i in ids if i not in found]
    if missing:
        raise ValueError(
            f"Evidence artifact ID(s) {missing} not found in organization {org_id}"
        )
    return ids


def _validate_org_poam_ids(org_id: int, ids: list[int]) -> list[int]:
    if not ids:
        return []
    rows = ten.q_raw(
        "SELECT id FROM poam_items WHERE org_id=?",
        (int(org_id),),
    )
    found = {int(r["id"]) for r in rows}
    missing = [i for i in ids if i not in found]
    if missing:
        raise ValueError(
            f"POA&M item ID(s) {missing} not found in organization {org_id}"
        )
    return ids


def _decode_id_json(raw: Any) -> list[int]:
    if isinstance(raw, list):
        return sorted({int(x) for x in raw if str(x).isdigit()})
    try:
        arr = json.loads(str(raw or "[]"))
        if isinstance(arr, list):
            return sorted({int(x) for x in arr if str(x).isdigit()})
    except Exception:
        pass
    return []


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
        raise HTTPException(status_code=403, detail="Insufficient permissions for security plan workbench")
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
        orgs = [{"id": active, "name": f"Org #{active}"}]
    return active, orgs


def _live_counts_for_orgs(org_ids: Iterable[int]) -> tuple[dict[tuple[int, str], int], dict[tuple[int, str], int]]:
    oids = sorted({int(o) for o in org_ids})
    if not oids:
        return {}, {}
    ev_counts: dict[tuple[int, str], int] = {}
    poam_counts: dict[tuple[int, str], int] = {}
    for oid in oids:
        try:
            ev_rows = ten.q_raw(
                "SELECT UPPER(TRIM(control_id)) AS cid, COUNT(DISTINCT artifact_id) AS c "
                "FROM evidence_vault_links WHERE org_id=? AND TRIM(COALESCE(control_id,'')) != '' "
                "GROUP BY UPPER(TRIM(control_id))",
                (oid,),
            )
            for r in ev_rows:
                ev_counts[(oid, str(r["cid"]))] = int(r["c"] or 0)
        except Exception:
            pass
        try:
            poam_rows = ten.q_raw(
                "SELECT UPPER(TRIM(security_control)) AS cid, COUNT(*) AS c "
                "FROM poam_items WHERE org_id=? AND TRIM(COALESCE(security_control,'')) != '' "
                "GROUP BY UPPER(TRIM(security_control))",
                (oid,),
            )
            for r in poam_rows:
                poam_counts[(oid, str(r["cid"]))] = int(r["c"] or 0)
        except Exception:
            pass
    return ev_counts, poam_counts


def _format_profile(row: Optional[dict[str, Any]], org_id: int) -> dict[str, Any]:
    if not row:
        org_row = _q_one("SELECT name FROM orgs WHERE id=?", (int(org_id),))
        org_name = str(org_row["name"]) if org_row and org_row.get("name") else f"Organization {org_id}"
        return {
            "id": None,
            "org_id": int(org_id),
            "system_name": f"{org_name} Information System",
            "system_acronym": f"ORG{int(org_id)}",
            "impact_level": "moderate",
            "authorization_boundary": "",
            "system_owner": "",
            "isso_owner": "",
            "cloud_providers": "",
            "updated_by": "",
            "updated_at": "",
        }
    return {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "system_name": str(row.get("system_name") or ""),
        "system_acronym": str(row.get("system_acronym") or ""),
        "impact_level": str(row.get("impact_level") or "moderate"),
        "authorization_boundary": str(row.get("authorization_boundary") or ""),
        "system_owner": str(row.get("system_owner") or ""),
        "isso_owner": str(row.get("isso_owner") or ""),
        "cloud_providers": str(row.get("cloud_providers") or ""),
        "updated_by": str(row.get("updated_by") or ""),
        "updated_at": str(row.get("updated_at") or ""),
    }


def _format_narrative(
    row: dict[str, Any],
    ev_counts: dict[tuple[int, str], int],
    poam_counts: dict[tuple[int, str], int],
) -> dict[str, Any]:
    oid = int(row["org_id"])
    cid = str(row.get("control_id") or "").upper()
    ev_ids = _decode_id_json(row.get("linked_evidence_ids"))
    poam_ids = _decode_id_json(row.get("linked_poam_ids"))
    return {
        "id": int(row["id"]),
        "org_id": oid,
        "control_id": cid,
        "framework": str(row.get("framework") or "nist-800-53"),
        "implementation_status": str(row.get("implementation_status") or "planned"),
        "origination": str(row.get("origination") or "organization"),
        "responsible_roles": str(row.get("responsible_roles") or ""),
        "inherited_provider": str(row.get("inherited_provider") or ""),
        "inheritance_reference": str(row.get("inheritance_reference") or ""),
        "narrative_text": str(row.get("narrative_text") or ""),
        "linked_evidence_ids": ev_ids,
        "linked_poam_ids": poam_ids,
        "live_evidence_count": int(ev_counts.get((oid, cid), 0)),
        "live_poam_count": int(poam_counts.get((oid, cid), 0)),
        "version": int(row.get("version") or 1),
        "updated_by": str(row.get("updated_by") or ""),
        "updated_at": str(row.get("updated_at") or ""),
    }


def _format_revision(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "narrative_id": int(row["narrative_id"]),
        "org_id": int(row["org_id"]),
        "control_id": str(row.get("control_id") or ""),
        "version": int(row.get("version") or 1),
        "implementation_status": str(row.get("implementation_status") or "planned"),
        "origination": str(row.get("origination") or "organization"),
        "responsible_roles": str(row.get("responsible_roles") or ""),
        "inherited_provider": str(row.get("inherited_provider") or ""),
        "narrative_text": str(row.get("narrative_text") or ""),
        "edited_by": str(row.get("edited_by") or ""),
        "edited_at": str(row.get("edited_at") or ""),
        "change_summary": str(row.get("change_summary") or ""),
    }


# ---------------------------------------------------------------- Core Engine

def get_system_profile(org_id: int) -> dict[str, Any]:
    migrate()
    row = _q_one("SELECT * FROM ssp_system_profiles WHERE org_id=?", (int(org_id),))
    return _format_profile(row, int(org_id))


def save_system_profile(
    org_id: int,
    *,
    system_name: str,
    system_acronym: str = "",
    impact_level: str = "moderate",
    authorization_boundary: str = "",
    system_owner: str = "",
    isso_owner: str = "",
    cloud_providers: str = "",
    updated_by: str = "system",
) -> dict[str, Any]:
    migrate()
    oid = int(org_id)
    clean_name = auto_evidence._scrub_str(str(system_name or "").strip(), max_len=200)
    if not clean_name:
        raise ValueError("System name is required")
    clean_acr = auto_evidence._scrub_str(str(system_acronym or "").strip().upper(), max_len=40)
    imp = str(impact_level or "moderate").strip().lower()
    if imp not in VALID_IMPACT_LEVELS:
        raise ValueError(f"Invalid impact_level: {imp!r}; expected one of {', '.join(VALID_IMPACT_LEVELS)}")
    clean_boundary = auto_evidence._scrub_str(str(authorization_boundary or "").strip(), max_len=4000)
    clean_owner = auto_evidence._scrub_str(str(system_owner or "").strip(), max_len=200)
    clean_isso = auto_evidence._scrub_str(str(isso_owner or "").strip(), max_len=200)
    clean_cloud = auto_evidence._scrub_str(str(cloud_providers or "").strip(), max_len=500)
    clean_actor = auto_evidence._scrub_str(str(updated_by or "system").strip() or "system", max_len=120)
    ts = now()

    with db.conn() as c:
        existing = c.execute("SELECT id FROM ssp_system_profiles WHERE org_id=?", (oid,)).fetchone()
        if existing:
            c.execute(
                "UPDATE ssp_system_profiles SET system_name=?, system_acronym=?, impact_level=?, "
                "authorization_boundary=?, system_owner=?, isso_owner=?, cloud_providers=?, "
                "updated_by=?, updated_at=? WHERE org_id=?",
                (
                    clean_name,
                    clean_acr,
                    imp,
                    clean_boundary,
                    clean_owner,
                    clean_isso,
                    clean_cloud,
                    clean_actor,
                    ts,
                    oid,
                ),
            )
        else:
            c.execute(
                "INSERT INTO ssp_system_profiles("
                "org_id, system_name, system_acronym, impact_level, authorization_boundary, "
                "system_owner, isso_owner, cloud_providers, updated_by, updated_at"
                ") VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    oid,
                    clean_name,
                    clean_acr,
                    imp,
                    clean_boundary,
                    clean_owner,
                    clean_isso,
                    clean_cloud,
                    clean_actor,
                    ts,
                ),
            )
    return get_system_profile(oid)


def upsert_narrative(
    org_id: int,
    *,
    control_id: str,
    framework: str = "nist-800-53",
    implementation_status: str = "planned",
    origination: str = "organization",
    responsible_roles: str = "",
    inherited_provider: str = "",
    inheritance_reference: str = "",
    narrative_text: str = "",
    linked_evidence_ids: Any = None,
    linked_poam_ids: Any = None,
    change_summary: str = "",
    actor: str = "system",
    idem_key: str = "",
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Create or update a versioned org-scoped control narrative and record an immutable revision."""
    migrate()
    oid = int(org_id)
    ik = str(idem_key or "").strip()[:120]
    if ik:
        rev_hit = _q_one(
            "SELECT * FROM ssp_narrative_revisions WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
            (oid, ik),
        )
        if rev_hit:
            narr_row = _q_one(
                "SELECT * FROM ssp_control_narratives WHERE org_id=? AND id=?",
                (oid, int(rev_hit["narrative_id"])),
            )
            if narr_row:
                ev_c, poam_c = _live_counts_for_orgs({oid})
                return _format_narrative(narr_row, ev_c, poam_c), _format_revision(rev_hit), True

    cid = _normalize_control_id(control_id)
    fw = str(framework or "nist-800-53").strip().lower()
    if fw not in VALID_FRAMEWORKS:
        raise ValueError(f"Invalid framework: {fw!r}; expected one of {', '.join(VALID_FRAMEWORKS)}")

    impl_st = str(implementation_status or "planned").strip().lower()
    if impl_st not in VALID_IMPL_STATUSES:
        raise ValueError(
            f"Invalid implementation_status: {impl_st!r}; expected one of {', '.join(VALID_IMPL_STATUSES)}"
        )

    orig = str(origination or "organization").strip().lower()
    if orig not in VALID_ORIGINATIONS:
        raise ValueError(f"Invalid origination: {orig!r}; expected one of {', '.join(VALID_ORIGINATIONS)}")

    clean_roles = auto_evidence._scrub_str(str(responsible_roles or "").strip(), max_len=300)
    clean_prov = auto_evidence._scrub_str(str(inherited_provider or "").strip(), max_len=200)
    clean_ref = auto_evidence._scrub_str(str(inheritance_reference or "").strip(), max_len=200)
    clean_text = auto_evidence._scrub_str(str(narrative_text or "").strip(), max_len=8000)
    if not clean_text:
        raise ValueError("Control implementation narrative text is required")

    if (impl_st == "inherited" or orig == "inherited") and not clean_prov:
        raise ValueError("Inherited provider is required when status or origination is inherited")

    ev_ids = _validate_org_evidence_ids(oid, _parse_id_list(linked_evidence_ids, "linked_evidence_ids"))
    poam_ids = _validate_org_poam_ids(oid, _parse_id_list(linked_poam_ids, "linked_poam_ids"))
    clean_actor = auto_evidence._scrub_str(str(actor or "system").strip() or "system", max_len=120)
    clean_sum = auto_evidence._scrub_str(str(change_summary or "").strip(), max_len=500)
    ts = now()

    with db.conn() as c:
        existing = c.execute(
            "SELECT * FROM ssp_control_narratives WHERE org_id=? AND framework=? AND control_id=?",
            (oid, fw, cid),
        ).fetchone()
        if existing:
            nid = int(existing["id"])
            new_ver = int(existing["version"] or 1) + 1
            summary_note = clean_sum or f"Updated {cid} ({fw}) to v{new_ver} ({impl_st})"
            c.execute(
                "UPDATE ssp_control_narratives SET implementation_status=?, origination=?, "
                "responsible_roles=?, inherited_provider=?, inheritance_reference=?, narrative_text=?, "
                "linked_evidence_ids=?, linked_poam_ids=?, version=?, updated_by=?, updated_at=?, idem_key=? "
                "WHERE org_id=? AND id=?",
                (
                    impl_st,
                    orig,
                    clean_roles,
                    clean_prov,
                    clean_ref,
                    clean_text,
                    json.dumps(ev_ids),
                    json.dumps(poam_ids),
                    new_ver,
                    clean_actor,
                    ts,
                    ik,
                    oid,
                    nid,
                ),
            )
        else:
            new_ver = 1
            summary_note = clean_sum or f"Initial {cid} ({fw}) narrative (v1, {impl_st})"
            cur = c.execute(
                "INSERT INTO ssp_control_narratives("
                "org_id, control_id, framework, implementation_status, origination, responsible_roles, "
                "inherited_provider, inheritance_reference, narrative_text, linked_evidence_ids, "
                "linked_poam_ids, version, updated_by, updated_at, idem_key"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    oid,
                    cid,
                    fw,
                    impl_st,
                    orig,
                    clean_roles,
                    clean_prov,
                    clean_ref,
                    clean_text,
                    json.dumps(ev_ids),
                    json.dumps(poam_ids),
                    new_ver,
                    clean_actor,
                    ts,
                    ik,
                ),
            )
            nid = int(cur.lastrowid)

        rev_cur = c.execute(
            "INSERT INTO ssp_narrative_revisions("
            "narrative_id, org_id, control_id, version, implementation_status, origination, "
            "responsible_roles, inherited_provider, narrative_text, edited_by, edited_at, "
            "change_summary, idem_key"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                nid,
                oid,
                cid,
                new_ver,
                impl_st,
                orig,
                clean_roles,
                clean_prov,
                clean_text,
                clean_actor,
                ts,
                summary_note,
                ik,
            ),
        )
        rev_id = int(rev_cur.lastrowid)

    narr_row = _q_one("SELECT * FROM ssp_control_narratives WHERE org_id=? AND id=?", (oid, nid))
    rev_row = _q_one("SELECT * FROM ssp_narrative_revisions WHERE org_id=? AND id=?", (oid, rev_id))
    ev_c, poam_c = _live_counts_for_orgs({oid})
    return _format_narrative(narr_row, ev_c, poam_c), _format_revision(rev_row), False


def list_org_narratives(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    framework: str = "",
    implementation_status: str = "",
    origination: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    migrate()
    allowed = sorted({int(o) for o in allowed_orgs})
    if not allowed:
        return {"narratives": [], "summary": _summarize_narratives([], 0)}
    if target_org is not None:
        if int(target_org) not in set(allowed):
            return {"narratives": [], "summary": _summarize_narratives([], 0)}
        orgs = [int(target_org)]
    else:
        orgs = allowed

    rows: list[dict[str, Any]] = []
    rev_total = 0
    for oid in orgs:
        rows.extend(
            ten.q_raw(
                "SELECT * FROM ssp_control_narratives WHERE org_id=? "
                "ORDER BY LOWER(framework) ASC, LOWER(control_id) ASC, id ASC",
                (oid,),
            )
        )
        rr = _q_one(
            "SELECT COUNT(*) AS c FROM ssp_narrative_revisions WHERE org_id=?",
            (oid,),
        )
        rev_total += int(rr["c"] if rr else 0)
    rows.sort(key=lambda r: (int(r["org_id"]), str(r.get("framework") or "").lower(), str(r.get("control_id") or "").lower(), int(r["id"])))
    ev_c, poam_c = _live_counts_for_orgs(orgs)

    all_items = [_format_narrative(r, ev_c, poam_c) for r in rows]
    summary = _summarize_narratives(all_items, rev_total)

    fw_f = framework.strip().lower()
    st_f = implementation_status.strip().lower()
    orig_f = origination.strip().lower()
    q_f = q_text.strip().lower()

    filtered = []
    for it in all_items:
        if fw_f and it["framework"] != fw_f:
            continue
        if st_f and it["implementation_status"] != st_f:
            continue
        if orig_f and it["origination"] != orig_f:
            continue
        if q_f:
            hay = " ".join([
                it["control_id"],
                it["framework"],
                it["responsible_roles"],
                it["inherited_provider"],
                it["inheritance_reference"],
                it["narrative_text"],
                it["updated_by"],
            ]).lower()
            if q_f not in hay:
                continue
        filtered.append(it)

    return {"narratives": filtered, "summary": summary}


def _summarize_narratives(items: list[dict[str, Any]], revision_count: int) -> dict[str, int]:
    s = {
        "total": len(items),
        "implemented": 0,
        "partially_implemented": 0,
        "planned": 0,
        "inherited": 0,
        "not_applicable": 0,
        "revisions": int(revision_count),
        "with_evidence": 0,
        "with_poam": 0,
    }
    for it in items:
        st = it["implementation_status"]
        if st in s:
            s[st] += 1
        if it["linked_evidence_ids"] or it["live_evidence_count"] > 0:
            s["with_evidence"] += 1
        if it["linked_poam_ids"] or it["live_poam_count"] > 0:
            s["with_poam"] += 1
    return s


def load_narrative_for_orgs(narrative_id: int, allowed_orgs: Iterable[int]) -> Optional[dict[str, Any]]:
    migrate()
    allowed = {int(o) for o in allowed_orgs}
    if not allowed:
        return None
    row = _q_one(
        "SELECT * FROM ssp_control_narratives WHERE id=?",
        (int(narrative_id),),
    )
    if not row or int(row["org_id"]) not in allowed:
        return None
    ev_c, poam_c = _live_counts_for_orgs({int(row["org_id"])})
    item = _format_narrative(row, ev_c, poam_c)
    rev_rows = ten.q_raw(
        "SELECT * FROM ssp_narrative_revisions WHERE org_id=? AND narrative_id=? "
        "ORDER BY version DESC, id DESC",
        (int(row["org_id"]), int(row["id"])),
    )
    item["revisions"] = [_format_revision(r) for r in rev_rows]
    return item


def list_recent_revisions(org_id: int, limit: int = 25) -> list[dict[str, Any]]:
    migrate()
    rows = ten.q_raw(
        "SELECT * FROM ssp_narrative_revisions WHERE org_id=? ORDER BY id DESC LIMIT ?",
        (int(org_id), max(1, min(int(limit), 200))),
    )
    return [_format_revision(r) for r in rows]


# ---------------------------------------------------------------- OSCAL 1.2.3 & Exports

def build_oscal_ssp(
    org_id: int,
    profile: dict[str, Any],
    narratives: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a deterministic, offline OSCAL 1.2.3 system-security-plan JSON document with SHA-256 stamp."""
    oid = int(org_id)
    sorted_narrs = sorted(narratives, key=lambda n: (n["framework"], n["control_id"], n["id"]))

    timestamps = [t for t in [profile.get("updated_at") or ""] + [n.get("updated_at") or "" for n in sorted_narrs] if t]
    last_mod = max(timestamps) if timestamps else "1970-01-01T00:00:00Z"
    if "T" not in last_mod and len(last_mod) >= 19:
        last_mod = last_mod[:10] + "T" + last_mod[11:19] + "Z"
    elif not last_mod.endswith("Z") and "+" not in last_mod[10:]:
        last_mod = last_mod + "Z"

    role_names: set[str] = {"ISSO", "System Owner"}
    for n in sorted_narrs:
        for r in str(n.get("responsible_roles") or "").split(","):
            rr = r.strip()
            if rr:
                role_names.add(rr)
    roles = [
        {"id": re.sub(r"[^a-z0-9]+", "-", rn.lower()).strip("-") or "role", "title": rn}
        for rn in sorted(role_names, key=lambda x: x.lower())
    ]

    primary_comp_uuid = _det_uuid(f"org:{oid}:component:primary")
    components: list[dict[str, Any]] = [
        {
            "uuid": primary_comp_uuid,
            "type": "this-system",
            "title": profile.get("system_name") or f"Organization {oid} System",
            "description": profile.get("authorization_boundary") or "Primary system authorization boundary.",
            "status": {"state": "operational"},
        }
    ]

    provider_uuids: dict[str, str] = {}
    providers: set[str] = set()
    for p in str(profile.get("cloud_providers") or "").split(","):
        if p.strip():
            providers.add(p.strip())
    for n in sorted_narrs:
        if n.get("inherited_provider"):
            providers.add(str(n["inherited_provider"]).strip())

    for prov in sorted(providers, key=lambda x: x.lower()):
        puuid = _det_uuid(f"org:{oid}:provider:{prov.lower()}")
        provider_uuids[prov] = puuid
        components.append({
            "uuid": puuid,
            "type": "service",
            "title": prov,
            "description": f"Inherited / shared control provider: {prov}",
            "status": {"state": "operational"},
        })

    impact = str(profile.get("impact_level") or "moderate").lower()
    if impact not in VALID_IMPACT_LEVELS:
        impact = "moderate"

    implemented_reqs: list[dict[str, Any]] = []
    for n in sorted_narrs:
        cid_upper = n["control_id"]
        cid_lower = cid_upper.lower()
        oscal_state = _OSCAL_STATUS_MAP.get(n["implementation_status"], "planned")
        comp_uuid = provider_uuids.get(n.get("inherited_provider") or "", primary_comp_uuid)
        req_props: list[dict[str, str]] = [
            {"name": "control-id-display", "value": cid_upper},
            {"name": "framework", "value": n["framework"]},
            {"name": "implementation-status", "value": n["implementation_status"]},
            {"name": "control-origination", "value": n["origination"]},
            {"name": "narrative-version", "value": str(n["version"])},
        ]
        if n.get("responsible_roles"):
            req_props.append({"name": "responsible-roles", "value": n["responsible_roles"]})
        if n.get("inherited_provider"):
            req_props.append({"name": "inherited-provider", "value": n["inherited_provider"]})
        if n.get("inheritance_reference"):
            req_props.append({"name": "inheritance-reference", "value": n["inheritance_reference"]})

        by_comp_entry = {
            "component-uuid": comp_uuid,
            "uuid": _det_uuid(f"org:{oid}:bycomp:{n['framework']}:{cid_lower}"),
            "description": n["narrative_text"],
            "implementation-status": {"state": oscal_state},
            "props": [
                {"name": "control-origination", "value": n["origination"]},
            ],
        }
        req_links: list[dict[str, str]] = []
        for eid in n.get("linked_evidence_ids") or []:
            req_links.append({"href": f"#evidence-artifact-{eid}", "rel": "evidence"})
        for pid in n.get("linked_poam_ids") or []:
            req_links.append({"href": f"#poam-item-{pid}", "rel": "poam"})

        req_obj: dict[str, Any] = {
            "uuid": _det_uuid(f"org:{oid}:req:{n['framework']}:{cid_lower}"),
            "control-id": cid_lower,
            "props": req_props,
            "statements": [
                {
                    "statement-id": f"{cid_lower}_smt",
                    "uuid": _det_uuid(f"org:{oid}:smt:{n['framework']}:{cid_lower}"),
                    "by-components": [by_comp_entry],
                }
            ],
            "by-components": [by_comp_entry],
        }
        if req_links:
            req_obj["links"] = req_links
        implemented_reqs.append(req_obj)

    primary_fw = sorted_narrs[0]["framework"] if sorted_narrs else "nist-800-53"
    ssp_body: dict[str, Any] = {
        "uuid": _det_uuid(f"org:{oid}:ssp"),
        "metadata": {
            "title": f"{profile.get('system_name') or f'Org {oid} System'} System Security Plan",
            "last-modified": last_mod,
            "version": f"1.0.{sum(int(n['version']) for n in sorted_narrs)}",
            "oscal-version": "1.2.3",
            "roles": roles,
            "props": [
                {"name": "org-id", "value": str(oid)},
                {"name": "impact-level", "value": impact},
            ],
        },
        "import-profile": {
            "href": f"#profile-{primary_fw}",
        },
        "system-characteristics": {
            "system-ids": [
                {
                    "identifier-type": "https://mmit.local/ns/system-id",
                    "id": profile.get("system_acronym") or f"ORG{oid}",
                }
            ],
            "system-name": profile.get("system_name") or f"Organization {oid} Information System",
            "system-name-short": profile.get("system_acronym") or f"ORG{oid}",
            "description": profile.get("authorization_boundary") or "System authorization boundary.",
            "security-sensitivity-level": impact,
            "system-information": {
                "information-types": [
                    {
                        "uuid": _det_uuid(f"org:{oid}:infotype:primary"),
                        "title": "System Operational Information",
                        "description": "Primary system operational data within the authorization boundary.",
                        "confidentiality-impact": {"base": impact},
                        "integrity-impact": {"base": impact},
                        "availability-impact": {"base": impact},
                    }
                ]
            },
            "security-impact-level": {
                "security-objective-confidentiality": impact,
                "security-objective-integrity": impact,
                "security-objective-availability": impact,
            },
            "status": {"state": "operational"},
            "authorization-boundary": {
                "description": profile.get("authorization_boundary") or "Defined per organization SSP profile.",
            },
        },
        "system-implementation": {
            "users": [
                {
                    "uuid": _det_uuid(f"org:{oid}:user:system-owner"),
                    "title": profile.get("system_owner") or "Unassigned System Owner",
                    "role-ids": ["system-owner"],
                },
                {
                    "uuid": _det_uuid(f"org:{oid}:user:isso"),
                    "title": profile.get("isso_owner") or "Unassigned ISSO",
                    "role-ids": ["isso"],
                },
            ],
            "components": components,
        },
        "control-implementation": {
            "description": (
                f"Control implementation statements for {profile.get('system_name') or f'Org {oid} System'} "
                f"({len(implemented_reqs)} control narratives)."
            ),
            "implemented-requirements": implemented_reqs,
        },
    }

    canonical_bytes = json.dumps(ssp_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    ssp_body["metadata"]["props"].append({"name": "report-sha256", "value": digest})
    return {
        "system-security-plan": ssp_body,
        "report_sha256": digest,
    }


def build_markdown_export(
    org_id: int,
    profile: dict[str, Any],
    narratives: list[dict[str, Any]],
    summary: dict[str, int],
    oscal_doc: dict[str, Any],
) -> str:
    bt = chr(96)
    digest = str(oscal_doc.get("report_sha256") or "")
    lines = [
        f"# System Security Plan (SSP) Control Narrative Package — {profile['system_name']}",
        "",
        "## System Profile",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Organization ID | {int(org_id)} |",
        f"| System Name | {profile['system_name']} |",
        f"| System Acronym | {profile['system_acronym'] or '-'} |",
        f"| FIPS 199 Impact Level | {profile['impact_level'].upper()} |",
        f"| System Owner | {profile['system_owner'] or '-'} |",
        f"| ISSO Owner | {profile['isso_owner'] or '-'} |",
        f"| Cloud / Inherited Providers | {profile['cloud_providers'] or '-'} |",
        f"| Authorization Boundary | {profile['authorization_boundary'] or '-'} |",
        "",
        "## Narrative Coverage Summary",
        "",
        f"- **Total Narratives:** {summary['total']}",
        f"- **Implemented:** {summary['implemented']}",
        f"- **Partially Implemented:** {summary['partially_implemented']}",
        f"- **Planned:** {summary['planned']}",
        f"- **Inherited:** {summary['inherited']}",
        f"- **Not Applicable:** {summary['not_applicable']}",
        f"- **Revision History Entries:** {summary['revisions']}",
        "",
        "## Control Implementation Statements",
        "",
    ]
    sorted_narrs = sorted(narratives, key=lambda n: (n["framework"], n["control_id"], n["id"]))
    if not sorted_narrs:
        lines.append("_No control narratives recorded yet._")
        lines.append("")
    for n in sorted_narrs:
        lines.append(f"### {n['control_id']} ({n['framework']}) — v{n['version']}")
        lines.append("")
        lines.append(f"- **Implementation Status:** {bt}{n['implementation_status']}{bt}")
        lines.append(f"- **Control Origination:** {bt}{n['origination']}{bt}")
        lines.append(f"- **Responsible Roles:** {n['responsible_roles'] or '-'}")
        if n["inherited_provider"]:
            lines.append(f"- **Inherited Provider:** {n['inherited_provider']}")
        if n["inheritance_reference"]:
            lines.append(f"- **Inheritance Reference:** {n['inheritance_reference']}")
        lines.append(
            f"- **Linked Evidence IDs:** {', '.join(str(i) for i in n['linked_evidence_ids']) or 'none'} "
            f"(live vault links: {n['live_evidence_count']})"
        )
        lines.append(
            f"- **Linked POA&M IDs:** {', '.join(str(i) for i in n['linked_poam_ids']) or 'none'} "
            f"(live control POA&Ms: {n['live_poam_count']})"
        )
        lines.append(f"- **Last Updated:** {n['updated_at']} by {n['updated_by']}")
        lines.append("")
        lines.append(n["narrative_text"])
        lines.append("")

    lines.extend([
        "---",
        f"OSCAL Version: {bt}1.2.3{bt} | Canonical SHA-256: {bt}{digest}{bt}",
        "",
    ])
    return "\n".join(lines)


def build_csv_export(narratives: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "org_id",
        "framework",
        "control_id",
        "version",
        "implementation_status",
        "origination",
        "responsible_roles",
        "inherited_provider",
        "inheritance_reference",
        "linked_evidence_ids",
        "live_evidence_count",
        "linked_poam_ids",
        "live_poam_count",
        "updated_by",
        "updated_at",
        "narrative_text",
    ])
    for n in narratives:
        writer.writerow([
            _csv_safe(n["org_id"]),
            _csv_safe(n["framework"]),
            _csv_safe(n["control_id"]),
            _csv_safe(n["version"]),
            _csv_safe(n["implementation_status"]),
            _csv_safe(n["origination"]),
            _csv_safe(n["responsible_roles"]),
            _csv_safe(n["inherited_provider"]),
            _csv_safe(n["inheritance_reference"]),
            _csv_safe(",".join(str(i) for i in n["linked_evidence_ids"])),
            _csv_safe(n["live_evidence_count"]),
            _csv_safe(",".join(str(i) for i in n["linked_poam_ids"])),
            _csv_safe(n["live_poam_count"]),
            _csv_safe(n["updated_by"]),
            _csv_safe(n["updated_at"]),
            _csv_safe(n["narrative_text"]),
        ])
    return buf.getvalue()


def build_pdf_export(
    org_id: int,
    profile: dict[str, Any],
    narratives: list[dict[str, Any]],
    oscal_doc: dict[str, Any],
    *,
    actor: str = "system",
) -> bytes:
    cols = [
        SimpleNamespace(key="control_id", label="Control", type="text", width=65),
        SimpleNamespace(key="framework", label="Framework", type="text", width=85),
        SimpleNamespace(key="implementation_status", label="Status", type="text", width=85),
        SimpleNamespace(key="origination", label="Origination", type="text", width=70),
        SimpleNamespace(key="provider_roles", label="Provider / Roles", type="text", width=115),
        SimpleNamespace(key="version", label="Ver", type="text", width=35),
        SimpleNamespace(key="narrative_text", label="Narrative Statement", type="text", width=245),
    ]
    rows = []
    for n in sorted(narratives, key=lambda x: (x["framework"], x["control_id"], x["id"])):
        pr_parts = []
        if n["inherited_provider"]:
            pr_parts.append(f"Provider: {n['inherited_provider']}")
        if n["responsible_roles"]:
            pr_parts.append(f"Roles: {n['responsible_roles']}")
        rows.append({
            "control_id": n["control_id"],
            "framework": n["framework"],
            "implementation_status": n["implementation_status"].replace("_", " "),
            "origination": n["origination"],
            "provider_roles": "; ".join(pr_parts) or "-",
            "version": f"v{n['version']}",
            "narrative_text": n["narrative_text"][:450],
        })
    ts = now()
    meta = {
        "title": f"System Security Plan Control Narratives — {profile['system_name']}",
        "key": f"ssp-narratives-org-{int(org_id)}",
        "version": getattr(_main, "VERSION", "0.61.0-beta.1"),
        "build": getattr(_main, "BUILD", "dev"),
        "user": actor,
        "generated_utc": ts,
        "generated_local": ts,
        "filters": [
            f"org_id={int(org_id)}",
            f"impact={profile['impact_level'].upper()}",
            "oscal=1.2.3",
            f"controls={len(rows)}",
        ],
        "count": len(rows),
        "truncated": False,
        "marking": "",
        "digest": str(oscal_doc.get("report_sha256") or ""),
    }
    return exports_pdf.build(cols, rows, meta)


def publish_pl2_evidence(org_id: int, *, actor: str) -> dict[str, Any]:
    """Human-in-UI action: seal canonical OSCAL 1.2.3 SSP package as NIST PL-2 evidence."""
    migrate()
    oid = int(org_id)
    profile = get_system_profile(oid)
    data = list_org_narratives({oid}, target_org=oid)
    narratives = data["narratives"]
    summary = data["summary"]
    oscal_doc = build_oscal_ssp(oid, profile, narratives)
    digest = str(oscal_doc.get("report_sha256") or "")
    clean_actor = auto_evidence._scrub_str(str(actor or "user").strip() or "user", max_len=120)

    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="ssp_control_narrative",
        source_id=f"ssp-pl2-org-{oid}-{digest[:16]}",
        title=f"System Security Plan (OSCAL 1.2.3) — {profile['system_name']}"[:240],
        summary=(
            f"SSP control narrative package for {profile['system_name']} "
            f"(impact={profile['impact_level']}, narratives={summary['total']}, "
            f"implemented={summary['implemented']}, inherited={summary['inherited']}, "
            f"revisions={summary['revisions']}); OSCAL 1.2.3 SHA-256={digest[:16]}."
        ),
        actor=clean_actor,
        controls=["PL-2"],
        payload=oscal_doc,
    )
    return {
        "evidence_artifact_id": ev.get("evidence_artifact_id"),
        "sha256": str(ev.get("sha256") or digest),
        "oscal_sha256": digest,
        "controls": ["PL-2"],
        "narratives_count": summary["total"],
        "replayed": bool(ev.get("replayed", False)),
    }


# ---------------------------------------------------------------- Web UI Routes

@router.get("/compliance/ssp-workbench", response_class=HTMLResponse)
def ui_ssp_workbench(
    request: Request,
    org_id: str = "",
    narrative_id: str = "",
    framework: str = "",
    implementation_status: str = "",
    origination: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, org_choices = _resolve_web_org(u, req_oid)

    fw_clean = framework.strip().lower() if framework.strip().lower() in VALID_FRAMEWORKS else ""
    st_clean = implementation_status.strip().lower() if implementation_status.strip().lower() in VALID_IMPL_STATUSES else ""
    orig_clean = origination.strip().lower() if origination.strip().lower() in VALID_ORIGINATIONS else ""
    q_clean = q.strip()[:120]

    profile = get_system_profile(active_org)
    data = list_org_narratives(
        {active_org},
        target_org=active_org,
        framework=fw_clean,
        implementation_status=st_clean,
        origination=orig_clean,
        q_text=q_clean,
    )

    selected = None
    if str(narrative_id or "").isdigit():
        selected = load_narrative_for_orgs(int(narrative_id), {active_org})
    if selected is None and data["narratives"]:
        selected = load_narrative_for_orgs(data["narratives"][0]["id"], {active_org})

    recent_revisions = list_recent_revisions(active_org, limit=20)
    org_evidence = ten.q_raw(
        "SELECT id, title, control_id FROM evidence_vault_artifacts WHERE org_id=? ORDER BY id DESC LIMIT 100",
        (active_org,),
    )
    org_poams = ten.q_raw(
        "SELECT id, item_key, security_control, weakness FROM poam_items WHERE org_id=? ORDER BY LOWER(item_key), id LIMIT 100",
        (active_org,),
    )

    return render(
        request,
        "ssp_workbench.html",
        u,
        active_org=active_org,
        org_choices=org_choices,
        can_write=_can_write(u),
        profile=profile,
        narratives=data["narratives"],
        summary=data["summary"],
        selected=selected,
        recent_revisions=recent_revisions,
        org_evidence=org_evidence,
        org_poams=org_poams,
        framework=fw_clean,
        implementation_status=st_clean,
        origination=orig_clean,
        q=q_clean,
        frameworks=VALID_FRAMEWORKS,
        impl_statuses=VALID_IMPL_STATUSES,
        originations=VALID_ORIGINATIONS,
        impact_levels=VALID_IMPACT_LEVELS,
        msg=msg,
        err=err,
    )


@router.post("/compliance/ssp-workbench/profile")
def ui_save_profile(
    request: Request,
    org_id: str = Form(default=""),
    system_name: str = Form(default=""),
    system_acronym: str = Form(default=""),
    impact_level: str = Form(default="moderate"),
    authorization_boundary: str = Form(default=""),
    system_owner: str = Form(default=""),
    isso_owner: str = Form(default=""),
    cloud_providers: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")
    try:
        prof = save_system_profile(
            active_org,
            system_name=system_name,
            system_acronym=system_acronym,
            impact_level=impact_level,
            authorization_boundary=authorization_boundary,
            system_owner=system_owner,
            isso_owner=isso_owner,
            cloud_providers=cloud_providers,
            updated_by=actor,
        )
        audit(
            u,
            "compliance.ssp_workbench.profile_save",
            target=f"profile={prof['system_name']} impact={prof['impact_level']} org={active_org}",
        )
        return RedirectResponse(
            f"/compliance/ssp-workbench?org_id={active_org}&msg=System+profile+saved",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/ssp-workbench?org_id={active_org}&err={str(exc).replace(' ', '+')}",
            status_code=303,
        )


@router.post("/compliance/ssp-workbench/narratives")
def ui_upsert_narrative(
    request: Request,
    org_id: str = Form(default=""),
    control_id: str = Form(default=""),
    framework: str = Form(default="nist-800-53"),
    implementation_status: str = Form(default="planned"),
    origination: str = Form(default="organization"),
    responsible_roles: str = Form(default=""),
    inherited_provider: str = Form(default=""),
    inheritance_reference: str = Form(default=""),
    narrative_text: str = Form(default=""),
    linked_evidence_ids: str = Form(default=""),
    linked_poam_ids: str = Form(default=""),
    change_summary: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")
    try:
        narr, rev, _ = upsert_narrative(
            active_org,
            control_id=control_id,
            framework=framework,
            implementation_status=implementation_status,
            origination=origination,
            responsible_roles=responsible_roles,
            inherited_provider=inherited_provider,
            inheritance_reference=inheritance_reference,
            narrative_text=narrative_text,
            linked_evidence_ids=linked_evidence_ids,
            linked_poam_ids=linked_poam_ids,
            change_summary=change_summary,
            actor=actor,
        )
        audit(
            u,
            "compliance.ssp_workbench.narrative_upsert",
            target=f"control={narr['control_id']} fw={narr['framework']} v={narr['version']} org={active_org}",
        )
        return RedirectResponse(
            f"/compliance/ssp-workbench?org_id={active_org}&narrative_id={narr['id']}&msg=Saved+{narr['control_id']}+v{narr['version']}",
            status_code=303,
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/compliance/ssp-workbench?org_id={active_org}&err={str(exc).replace(' ', '+')}",
            status_code=303,
        )


@router.post("/compliance/ssp-workbench/publish-evidence")
def ui_publish_evidence(
    request: Request,
    org_id: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")
    res = publish_pl2_evidence(active_org, actor=actor)
    audit(
        u,
        "compliance.ssp_workbench.publish_evidence",
        target=f"artifact={res.get('evidence_artifact_id') or ''} sha256={str(res.get('oscal_sha256') or '')[:16]} org={active_org}",
    )
    return RedirectResponse(
        f"/compliance/ssp-workbench?org_id={active_org}&msg=Published+PL-2+evidence+artifact+%23{res.get('evidence_artifact_id')}",
        status_code=303,
    )


@router.get("/compliance/ssp-workbench/export.oscal.json")
def ui_export_oscal(
    org_id: str = "",
    framework: str = "",
    implementation_status: str = "",
    origination: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    profile = get_system_profile(active_org)
    data = list_org_narratives(
        {active_org},
        target_org=active_org,
        framework=framework.strip().lower() if framework.strip().lower() in VALID_FRAMEWORKS else "",
        implementation_status=implementation_status.strip().lower() if implementation_status.strip().lower() in VALID_IMPL_STATUSES else "",
        origination=origination.strip().lower() if origination.strip().lower() in VALID_ORIGINATIONS else "",
        q_text=q.strip()[:120],
    )
    oscal_doc = build_oscal_ssp(active_org, profile, data["narratives"])
    return JSONResponse(
        oscal_doc,
        headers={"Content-Disposition": f'attachment; filename="ssp-oscal-1.2.3-org-{active_org}.json"'},
    )


@router.get("/compliance/ssp-workbench/export.md")
def ui_export_markdown(
    org_id: str = "",
    framework: str = "",
    implementation_status: str = "",
    origination: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    profile = get_system_profile(active_org)
    data = list_org_narratives(
        {active_org},
        target_org=active_org,
        framework=framework.strip().lower() if framework.strip().lower() in VALID_FRAMEWORKS else "",
        implementation_status=implementation_status.strip().lower() if implementation_status.strip().lower() in VALID_IMPL_STATUSES else "",
        origination=origination.strip().lower() if origination.strip().lower() in VALID_ORIGINATIONS else "",
        q_text=q.strip()[:120],
    )
    oscal_doc = build_oscal_ssp(active_org, profile, data["narratives"])
    md_body = build_markdown_export(active_org, profile, data["narratives"], data["summary"], oscal_doc)
    return Response(
        content=md_body,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="ssp-narratives-org-{active_org}.md"'},
    )


@router.get("/compliance/ssp-workbench/export.csv")
def ui_export_csv(
    org_id: str = "",
    framework: str = "",
    implementation_status: str = "",
    origination: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    data = list_org_narratives(
        {active_org},
        target_org=active_org,
        framework=framework.strip().lower() if framework.strip().lower() in VALID_FRAMEWORKS else "",
        implementation_status=implementation_status.strip().lower() if implementation_status.strip().lower() in VALID_IMPL_STATUSES else "",
        origination=origination.strip().lower() if origination.strip().lower() in VALID_ORIGINATIONS else "",
        q_text=q.strip()[:120],
    )
    csv_body = build_csv_export(data["narratives"])
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="ssp-narratives-org-{active_org}.csv"'},
    )


@router.get("/compliance/ssp-workbench/export.pdf")
def ui_export_pdf(
    org_id: str = "",
    framework: str = "",
    implementation_status: str = "",
    origination: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    profile = get_system_profile(active_org)
    data = list_org_narratives(
        {active_org},
        target_org=active_org,
        framework=framework.strip().lower() if framework.strip().lower() in VALID_FRAMEWORKS else "",
        implementation_status=implementation_status.strip().lower() if implementation_status.strip().lower() in VALID_IMPL_STATUSES else "",
        origination=origination.strip().lower() if origination.strip().lower() in VALID_ORIGINATIONS else "",
        q_text=q.strip()[:120],
    )
    oscal_doc = build_oscal_ssp(active_org, profile, data["narratives"])
    pdf_bytes = build_pdf_export(
        active_org,
        profile,
        data["narratives"],
        oscal_doc,
        actor=str(u.get("username") or "user"),
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="ssp-narratives-org-{active_org}.pdf"'},
    )


# ---------------------------------------------------------------- REST API v1

@router.get("/api/v1/compliance/ssp-workbench")
def api_list_ssp_workbench(
    request: Request,
    org_id: Optional[int] = None,
    framework: str = "",
    implementation_status: str = "",
    origination: str = "",
    format: str = "",
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    fw_clean = framework.strip().lower() if framework.strip().lower() in VALID_FRAMEWORKS else ""
    st_clean = implementation_status.strip().lower() if implementation_status.strip().lower() in VALID_IMPL_STATUSES else ""
    orig_clean = origination.strip().lower() if origination.strip().lower() in VALID_ORIGINATIONS else ""

    target_org = int(org_id) if org_id is not None else None
    profile_org = target_org if target_org is not None else (
        int(tok["org_id"]) if (tok.get("org_id") is not None and int(tok["org_id"]) in allowed) else min(allowed)
    )

    data = list_org_narratives(
        allowed,
        target_org=target_org,
        framework=fw_clean,
        implementation_status=st_clean,
        origination=orig_clean,
        q_text=q.strip()[:120],
    )
    profile = get_system_profile(profile_org)

    resp = apiq.listing_py(
        request,
        tok,
        "ssp_control_narratives",
        data["narratives"],
        COLS_SSP_NARRATIVES,
        KEEP_SSP_NARRATIVES,
    )
    payload = json.loads(resp.body)
    payload["summary"] = data["summary"]
    payload["system_profile"] = profile
    if format.strip().lower() == "oscal":
        org_narrs = [n for n in data["narratives"] if int(n["org_id"]) == profile_org]
        payload["oscal_preview"] = build_oscal_ssp(profile_org, profile, org_narrs)

    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/compliance/ssp-workbench")
def api_upsert_ssp_narrative(
    request: Request,
    body: SspNarrativeUpsertIn,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")

    if body.publish_evidence or (body.action and body.action.strip().lower() in ("publish", "publish_evidence", "attest")):
        raise ApiError(
            403,
            "human_approval_required",
            "Final PL-2 SSP compliance evidence publication must be performed by a human reviewer in the web UI.",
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
        narr, rev, replayed = upsert_narrative(
            target_org,
            control_id=body.control_id,
            framework=body.framework,
            implementation_status=body.implementation_status,
            origination=body.origination,
            responsible_roles=body.responsible_roles,
            inherited_provider=body.inherited_provider,
            inheritance_reference=body.inheritance_reference,
            narrative_text=body.narrative_text,
            linked_evidence_ids=body.linked_evidence_ids,
            linked_poam_ids=body.linked_poam_ids,
            change_summary=body.change_summary,
            actor=actor,
            idem_key=idem_key,
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))

    apiq.log_read(tok, "compliance/ssp-workbench", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotency-Replayed"] = "true"
    return JSONResponse(
        {
            "item": narr,
            "revision": rev,
            "replayed": replayed,
        },
        status_code=200 if replayed else 201,
        headers=hdrs,
    )


migrate()


def audit_ssp_ato_freshness() -> dict:
    """NIST SP 800-53 PL-2 / CA-6 & FedRAMP System Security Plan (SSP) Control Narrative & ATO Readiness Auditor."""
    from datetime import datetime, timezone
    from ..db import q as _q

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    try:
        profiles = _q("SELECT id, org_id, system_name, authorization_boundary, isso_owner FROM ssp_system_profiles")
    except Exception:
        profiles = []
    try:
        narratives = _q("SELECT id, control_id, implementation_status, narrative_text, linked_poam_ids FROM ssp_control_narratives")
    except Exception:
        narratives = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append({"severity": severity, "control": control, "code": code, "resource": resource, "detail": detail, "remediation": remediation})

    for pr in profiles:
        sname = str(pr.get("system_name") or f"org-{pr.get('org_id')}")
        if not str(pr.get("authorization_boundary") or "").strip() or not str(pr.get("isso_owner") or "").strip():
            _add("high", "NIST PL-2 / CA-6", "SSP_PROFILE_INCOMPLETE", f"ssp_profile:{pr.get('id')}:{sname}",
                 f"SSP profile '{sname}' is missing authorization_boundary or isso_owner.",
                 "Define the system authorization boundary and assign a named ISSO owner.")

    for n in narratives:
        cid = str(n.get("control_id") or f"ctrl-{n.get('id')}")
        st = str(n.get("implementation_status") or "planned").strip().lower()
        txt = str(n.get("narrative_text") or "").strip()
        poams = str(n.get("linked_poam_ids") or "[]").strip()
        if st == "implemented" and len(txt) < 20:
            _add("high", "FedRAMP SSP / NIST PL-2", "SSP_NARRATIVE_STUB", f"ssp_narrative:{n.get('id')}:{cid}",
                 f"Control '{cid}' is marked implemented but has an empty or stub narrative ({len(txt)} chars).",
                 "Author a complete implementation narrative describing how the control is satisfied and evidenced.")
        if st in ("planned", "partial", "partially_implemented") and poams in ("", "[]", "null"):
            _add("medium", "NIST CA-5 / FedRAMP POA&M", "SSP_GAP_UNLINKED_POAM", f"ssp_narrative:{n.get('id')}:{cid}",
                 f"Non-implemented control '{cid}' ({st}) has no linked POA&M item.",
                 "Link an active POA&M milestone with scheduled completion date for every planned/partial control.")

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    return {
        "audited_at": now_iso,
        "frameworks": ["NIST SP 800-53 PL-2 / CA-5 / CA-6", "FedRAMP System Security Plan (SSP) & OSCAL", "RMF ATO Package Readiness"],
        "summary": {"score": score, "grade": grade, "profiles_audited": len(profiles), "narratives_audited": len(narratives), "findings_total": len(findings), "severity_counts": sev_counts},
        "findings": findings,
    }


def _ssp_ato_freshness_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# System Security Plan (SSP) & ATO Package Readiness Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** profiles={s['profiles_audited']}, narratives={s['narratives_audited']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "", "| Severity | Control | Code | Resource | Detail |", "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | NIST PL-2 / CA-6 | CLEAN | ssp_workbench | All SSP profiles, control narratives, and POA&M links are complete |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/ssp-ato-freshness-audit")
def api_ssp_ato_freshness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        require(user(request), "Admin", "ISSO", "Auditor", "Server", "Network")
    report = audit_ssp_ato_freshness()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_ssp_ato_freshness_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
