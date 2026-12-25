"""ITIL 4 Practice Mapping & ISO/IEC 20000-1:2018 Clause Drill-Down.

Strictly IDs, short factual topic labels, and crosswalk references to MMIT's
live modules and NIST SP 800-53 control families — zero copyrighted or licensed
ITIL 4 or ISO/IEC 20000-1 clause prose is bundled.

Provides:
- Org-scoped readiness rollup combining live MMIT operational counts, linked
  controls/evidence, and optional org-scoped auditor notes/status overrides.
- Interactive UI (/compliance/itil-iso20k) + drill-down (/compliance/itil-iso20k/clause/{code}).
- Formula-safe auditor exports: XLSX (/export.xlsx), PDF (/export.pdf), CSV (/export.csv).
- Integrator read API: GET /api/v1/compliance/itil-iso20k (scope: compliance:read).
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import csvsafe, db, exports_pdf
from ..db import now
from ..listquery import Col
from ..main import audit, render, user
from ..main_p2 import go
from . import apiq, tenancy as ten
from .apiq import ApiError

log = logging.getLogger("mmit.itil_iso20k")
router = APIRouter()

csvsafe.install()
csvsafe.install_xlsx()

LICENSING_NOTICE = (
    "Crosswalk identifiers, short factual topic labels, and MMIT module links only. "
    "No copyrighted ITIL 4 or ISO/IEC 20000-1:2018 clause prose is bundled."
)

VALID_FRAMEWORKS = ("itil4", "iso20000-1")
VALID_STATUSES = ("evidenced", "partial", "gap")
_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_CODE_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS itil_iso20k_assessments(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    framework TEXT NOT NULL,
    item_code TEXT NOT NULL,
    status_override TEXT NOT NULL DEFAULT '',
    auditor_notes TEXT NOT NULL DEFAULT '',
    owner_group TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    UNIQUE(org_id, framework, item_code)
);
CREATE INDEX IF NOT EXISTS idx_itil_iso20k_org ON itil_iso20k_assessments(org_id, framework, item_code);
"""

# ---------------------------------------------------------------- Crosswalk Catalog (IDs & labels ONLY)

ITIL4_PRACTICES: tuple[dict[str, Any], ...] = (
    # Service Management Practices
    {
        "code": "ITIL4-INC",
        "title": "Incident Management",
        "category": "Service Management",
        "iso_clauses": ("8.6.1",),
        "mmit_modules": ("/tickets", "/alerts", "/noc"),
        "nist_controls": ("IR-4", "IR-5", "IR-6"),
        "metric_key": "tickets",
    },
    {
        "code": "ITIL4-PRB",
        "title": "Problem Management",
        "category": "Service Management",
        "iso_clauses": ("8.6.2",),
        "mmit_modules": ("/problems", "/kb", "/tickets"),
        "nist_controls": ("IR-4", "SI-2", "CM-3"),
        "metric_key": "problems",
    },
    {
        "code": "ITIL4-CHG",
        "title": "Change Enablement",
        "category": "Service Management",
        "iso_clauses": ("8.5.1",),
        "mmit_modules": ("/changes", "/change/cab", "/approvals"),
        "nist_controls": ("CM-3", "CM-4", "CM-5"),
        "metric_key": "changes",
    },
    {
        "code": "ITIL4-SRM",
        "title": "Service Request Management",
        "category": "Service Management",
        "iso_clauses": ("8.6.1",),
        "mmit_modules": ("/catalog", "/portal", "/tickets"),
        "nist_controls": ("AC-2", "CM-3"),
        "metric_key": "catalog_fulfillments",
    },
    {
        "code": "ITIL4-DESK",
        "title": "Service Desk",
        "category": "Service Management",
        "iso_clauses": ("8.3.2", "8.6.1"),
        "mmit_modules": ("/tickets", "/portal", "/oncall"),
        "nist_controls": ("IR-6", "IR-7"),
        "metric_key": "tickets",
    },
    {
        "code": "ITIL4-SACM",
        "title": "Service Configuration Management",
        "category": "Service Management",
        "iso_clauses": ("8.2.5", "8.2.6"),
        "mmit_modules": ("/assets", "/cmdb/sync", "/topology", "/dcim"),
        "nist_controls": ("CM-8", "CM-2", "PM-5"),
        "metric_key": "assets",
    },
    {
        "code": "ITIL4-SLM",
        "title": "Service Level Management",
        "category": "Service Management",
        "iso_clauses": ("8.3.3",),
        "mmit_modules": ("/itsm/sla", "/statuspage", "/reports"),
        "nist_controls": ("SA-9", "PM-9"),
        "metric_key": "tickets",
    },
    {
        "code": "ITIL4-AVM",
        "title": "Availability Management",
        "category": "Service Management",
        "iso_clauses": ("8.7.1",),
        "mmit_modules": ("/monitoring", "/statuspage", "/noc", "/services"),
        "nist_controls": ("CP-2", "SC-5", "SI-4"),
        "metric_key": "alerts",
    },
    {
        "code": "ITIL4-CAP",
        "title": "Capacity and Performance Management",
        "category": "Service Management",
        "iso_clauses": ("8.4.3",),
        "mmit_modules": ("/monitoring", "/assets", "/cloud"),
        "nist_controls": ("AU-4", "SC-5", "CP-2"),
        "metric_key": "assets",
    },
    {
        "code": "ITIL4-CONT",
        "title": "Service Continuity Management",
        "category": "Service Management",
        "iso_clauses": ("8.7.2",),
        "mmit_modules": ("/backups", "/compliance/dr", "/settings/backup"),
        "nist_controls": ("CP-2", "CP-4", "CP-9", "CP-10"),
        "metric_key": "backups",
    },
    {
        "code": "ITIL4-MON",
        "title": "Monitoring and Event Management",
        "category": "Service Management",
        "iso_clauses": ("8.7.1", "9.1"),
        "mmit_modules": ("/monitoring", "/alerts", "/logs", "/monitoring/traps"),
        "nist_controls": ("AU-6", "SI-4", "CA-7"),
        "metric_key": "alerts",
    },
    {
        "code": "ITIL4-REL",
        "title": "Release Management",
        "category": "Service Management",
        "iso_clauses": ("8.5.3",),
        "mmit_modules": ("/changes", "/patching", "/netpatch"),
        "nist_controls": ("CM-3", "SI-2", "SA-10"),
        "metric_key": "changes",
    },
    {
        "code": "ITIL4-CAT",
        "title": "Service Catalogue Management",
        "category": "Service Management",
        "iso_clauses": ("8.2.4",),
        "mmit_modules": ("/catalog", "/services", "/portal"),
        "nist_controls": ("CM-8", "SA-9"),
        "metric_key": "catalog",
    },
    # General Management Practices
    {
        "code": "ITIL4-ISM",
        "title": "Information Security Management",
        "category": "General Management",
        "iso_clauses": ("8.7.3",),
        "mmit_modules": ("/compliance/hub", "/findings", "/vulns", "/pam"),
        "nist_controls": ("AC-1", "CA-7", "RA-5", "SI-2"),
        "metric_key": "controls",
    },
    {
        "code": "ITIL4-CON",
        "title": "Continual Improvement",
        "category": "General Management",
        "iso_clauses": ("10.1", "10.2"),
        "mmit_modules": ("/compliance/poam", "/compliance/capa", "/reports/qbr"),
        "nist_controls": ("CA-5", "PM-4", "CA-7"),
        "metric_key": "poam_items",
    },
    {
        "code": "ITIL4-SUP",
        "title": "Supplier Management",
        "category": "General Management",
        "iso_clauses": ("8.3.4",),
        "mmit_modules": ("/vendors", "/finance/procurement", "/compliance/cdrl"),
        "nist_controls": ("SR-1", "SR-3", "SA-9"),
        "metric_key": "vendors",
    },
    {
        "code": "ITIL4-RISK",
        "title": "Risk Management",
        "category": "General Management",
        "iso_clauses": ("6.1",),
        "mmit_modules": ("/grc", "/compliance/exceptions", "/compliance/poam"),
        "nist_controls": ("RA-3", "PM-9", "CA-5"),
        "metric_key": "findings",
    },
    {
        "code": "ITIL4-KNW",
        "title": "Knowledge Management",
        "category": "General Management",
        "iso_clauses": ("7.5", "7.6"),
        "mmit_modules": ("/kb", "/library", "/compliance/policies"),
        "nist_controls": ("AT-2", "PL-2", "CM-2"),
        "metric_key": "kb_articles",
    },
    # Technical Management Practices
    {
        "code": "ITIL4-DEP",
        "title": "Deployment Management",
        "category": "Technical Management",
        "iso_clauses": ("8.5.3",),
        "mmit_modules": ("/patching", "/netcfg", "/jobs", "/integrations/enterprise"),
        "nist_controls": ("CM-3", "CM-6", "SI-2"),
        "metric_key": "ansible_jobs",
    },
    {
        "code": "ITIL4-INF",
        "title": "Infrastructure and Platform Management",
        "category": "Technical Management",
        "iso_clauses": ("8.2.5", "8.2.6"),
        "mmit_modules": ("/assets", "/cloud", "/dcim", "/containers"),
        "nist_controls": ("CM-8", "SC-7", "SI-4"),
        "metric_key": "assets",
    },
)

ISO20K_CLAUSES: tuple[dict[str, Any], ...] = (
    # Clause 4: Context of the Organization
    {"code": "4.1", "title": "Clause 4.1 — Context of the Organization", "category": "4. Context", "itil_practices": ("ITIL4-RISK",), "mmit_modules": ("/orgs", "/grc", "/compliance/hub"), "nist_controls": ("PM-1", "PM-9"), "metric_key": "orgs"},
    {"code": "4.2", "title": "Clause 4.2 — Interested Parties", "category": "4. Context", "itil_practices": ("ITIL4-SUP", "ITIL4-SLM"), "mmit_modules": ("/contacts", "/vendors", "/orgs"), "nist_controls": ("PM-1", "SA-9"), "metric_key": "vendors"},
    {"code": "4.3", "title": "Clause 4.3 — Scope of the Service Management System", "category": "4. Context", "itil_practices": ("ITIL4-SACM", "ITIL4-CAT"), "mmit_modules": ("/assets", "/services", "/compliance/workspace"), "nist_controls": ("PL-2", "CM-8"), "metric_key": "assets"},
    # Clause 5: Leadership
    {"code": "5.1", "title": "Clause 5.1 — Leadership and Commitment", "category": "5. Leadership", "itil_practices": ("ITIL4-CON", "ITIL4-ISM"), "mmit_modules": ("/compliance/hub", "/reports/qbr"), "nist_controls": ("PM-1", "PM-2"), "metric_key": "audit_window"},
    {"code": "5.2", "title": "Clause 5.2 — Service Management Policy", "category": "5. Leadership", "itil_practices": ("ITIL4-KNW", "ITIL4-ISM"), "mmit_modules": ("/compliance/policies", "/kb"), "nist_controls": ("PL-1", "AC-1"), "metric_key": "kb_articles"},
    {"code": "5.3", "title": "Clause 5.3 — Roles, Responsibilities, and Authorities", "category": "5. Leadership", "itil_practices": ("ITIL4-DESK", "ITIL4-ISM"), "mmit_modules": ("/admin/users", "/people/org-chart", "/compliance/access-reviews"), "nist_controls": ("AC-2", "PS-2", "PM-2"), "metric_key": "users"},
    # Clause 6: Planning
    {"code": "6.1", "title": "Clause 6.1 — Risks and Opportunities", "category": "6. Planning", "itil_practices": ("ITIL4-RISK",), "mmit_modules": ("/grc", "/compliance/exceptions", "/compliance/poam"), "nist_controls": ("RA-3", "PM-9"), "metric_key": "findings"},
    {"code": "6.2", "title": "Clause 6.2 — Service Management Objectives", "category": "6. Planning", "itil_practices": ("ITIL4-SLM", "ITIL4-CON"), "mmit_modules": ("/itsm/sla", "/projects", "/reports"), "nist_controls": ("PM-4", "CA-7"), "metric_key": "poam_items"},
    {"code": "6.3", "title": "Clause 6.3 — Plan the Service Management System", "category": "6. Planning", "itil_practices": ("ITIL4-CHG", "ITIL4-CON"), "mmit_modules": ("/projects", "/compliance/calendar", "/changes"), "nist_controls": ("PL-2", "PM-3"), "metric_key": "changes"},
    # Clause 7: Support
    {"code": "7.1", "title": "Clause 7.1 — Resources", "category": "7. Support", "itil_practices": ("ITIL4-CAP", "ITIL4-INF"), "mmit_modules": ("/people", "/finance", "/assets"), "nist_controls": ("PM-3", "SA-2"), "metric_key": "assets"},
    {"code": "7.2", "title": "Clause 7.2 — Competence and Awareness", "category": "7. Support", "itil_practices": ("ITIL4-KNW",), "mmit_modules": ("/compliance/policies", "/hr", "/people"), "nist_controls": ("AT-2", "AT-3"), "metric_key": "users"},
    {"code": "7.5", "title": "Clause 7.5 — Documented Information", "category": "7. Support", "itil_practices": ("ITIL4-KNW",), "mmit_modules": ("/evidence/vault", "/kb", "/compliance/policies"), "nist_controls": ("AU-11", "PL-2", "CM-2"), "metric_key": "evidence_vault_artifacts"},
    {"code": "7.6", "title": "Clause 7.6 — Knowledge", "category": "7. Support", "itil_practices": ("ITIL4-KNW",), "mmit_modules": ("/kb", "/library", "/problems"), "nist_controls": ("AT-2", "CM-2"), "metric_key": "kb_articles"},
    # Clause 8: Operation of the SMS (8.1 - 8.7)
    {"code": "8.1", "title": "Clause 8.1 — Operational Planning and Control", "category": "8. Operation", "itil_practices": ("ITIL4-CHG", "ITIL4-MON"), "mmit_modules": ("/changes", "/jobs", "/monitoring"), "nist_controls": ("CM-3", "CA-7"), "metric_key": "changes"},
    {"code": "8.2.4", "title": "Clause 8.2.4 — Service Catalogue", "category": "8.2 Service Portfolio", "itil_practices": ("ITIL4-CAT",), "mmit_modules": ("/catalog", "/services", "/portal"), "nist_controls": ("CM-8", "SA-9"), "metric_key": "catalog"},
    {"code": "8.2.5", "title": "Clause 8.2.5 — Asset Management", "category": "8.2 Service Portfolio", "itil_practices": ("ITIL4-SACM", "ITIL4-INF"), "mmit_modules": ("/assets", "/assets/lifecycle/property", "/licenses"), "nist_controls": ("CM-8", "PM-5"), "metric_key": "assets"},
    {"code": "8.2.6", "title": "Clause 8.2.6 — Configuration Management", "category": "8.2 Service Portfolio", "itil_practices": ("ITIL4-SACM", "ITIL4-INF"), "mmit_modules": ("/cmdb/sync", "/netcfg", "/topology"), "nist_controls": ("CM-2", "CM-6", "CM-8"), "metric_key": "assets"},
    {"code": "8.3.2", "title": "Clause 8.3.2 — Business Relationship Management", "category": "8.3 Relationship & Agreement", "itil_practices": ("ITIL4-DESK", "ITIL4-SLM"), "mmit_modules": ("/portal", "/reports/customer", "/reports/qbr"), "nist_controls": ("IR-7", "SA-9"), "metric_key": "tickets"},
    {"code": "8.3.3", "title": "Clause 8.3.3 — Service Level Management", "category": "8.3 Relationship & Agreement", "itil_practices": ("ITIL4-SLM",), "mmit_modules": ("/itsm/sla", "/statuspage", "/reports"), "nist_controls": ("SA-9", "CA-7"), "metric_key": "tickets"},
    {"code": "8.3.4", "title": "Clause 8.3.4 — Supplier Management", "category": "8.3 Relationship & Agreement", "itil_practices": ("ITIL4-SUP",), "mmit_modules": ("/vendors", "/finance/procurement", "/compliance/cdrl"), "nist_controls": ("SR-1", "SR-3", "SA-9"), "metric_key": "vendors"},
    {"code": "8.4.3", "title": "Clause 8.4.3 — Capacity Management", "category": "8.4 Supply & Demand", "itil_practices": ("ITIL4-CAP",), "mmit_modules": ("/monitoring", "/assets", "/cloud"), "nist_controls": ("AU-4", "SC-5"), "metric_key": "assets"},
    {"code": "8.5.1", "title": "Clause 8.5.1 — Change Management", "category": "8.5 Service Design & Transition", "itil_practices": ("ITIL4-CHG",), "mmit_modules": ("/changes", "/change/cab", "/approvals"), "nist_controls": ("CM-3", "CM-4", "CM-5"), "metric_key": "changes"},
    {"code": "8.5.3", "title": "Clause 8.5.3 — Release and Deployment Management", "category": "8.5 Service Design & Transition", "itil_practices": ("ITIL4-REL", "ITIL4-DEP"), "mmit_modules": ("/patching", "/netpatch", "/jobs"), "nist_controls": ("CM-3", "SI-2", "SA-10"), "metric_key": "ansible_jobs"},
    {"code": "8.6.1", "title": "Clause 8.6.1 — Incident Management", "category": "8.6 Resolution & Fulfilment", "itil_practices": ("ITIL4-INC", "ITIL4-SRM", "ITIL4-DESK"), "mmit_modules": ("/tickets", "/alerts", "/noc"), "nist_controls": ("IR-4", "IR-5", "IR-6"), "metric_key": "tickets"},
    {"code": "8.6.2", "title": "Clause 8.6.2 — Problem Management", "category": "8.6 Resolution & Fulfilment", "itil_practices": ("ITIL4-PRB",), "mmit_modules": ("/problems", "/kb", "/tickets"), "nist_controls": ("IR-4", "SI-2"), "metric_key": "problems"},
    {"code": "8.7.1", "title": "Clause 8.7.1 — Service Availability Management", "category": "8.7 Service Assurance", "itil_practices": ("ITIL4-AVM", "ITIL4-MON"), "mmit_modules": ("/monitoring", "/statuspage", "/services"), "nist_controls": ("CP-2", "SC-5", "SI-4"), "metric_key": "alerts"},
    {"code": "8.7.2", "title": "Clause 8.7.2 — Service Continuity Management", "category": "8.7 Service Assurance", "itil_practices": ("ITIL4-CONT",), "mmit_modules": ("/backups", "/compliance/dr", "/settings/backup"), "nist_controls": ("CP-2", "CP-4", "CP-9", "CP-10"), "metric_key": "backups"},
    {"code": "8.7.3", "title": "Clause 8.7.3 — Information Security Management", "category": "8.7 Service Assurance", "itil_practices": ("ITIL4-ISM",), "mmit_modules": ("/compliance/hub", "/findings", "/vulns", "/pam"), "nist_controls": ("AC-1", "CA-7", "RA-5", "SI-2"), "metric_key": "controls"},
    # Clause 9: Performance Evaluation
    {"code": "9.1", "title": "Clause 9.1 — Monitoring, Measurement, Analysis, and Evaluation", "category": "9. Performance Evaluation", "itil_practices": ("ITIL4-MON", "ITIL4-SLM"), "mmit_modules": ("/monitoring", "/reports", "/compliance/coverage"), "nist_controls": ("CA-7", "AU-6", "SI-4"), "metric_key": "alerts"},
    {"code": "9.2", "title": "Clause 9.2 — Internal Audit", "category": "9. Performance Evaluation", "itil_practices": ("ITIL4-ISM", "ITIL4-CON"), "mmit_modules": ("/compliance/audit-windows", "/audit", "/evidence/vault"), "nist_controls": ("CA-2", "AU-6"), "metric_key": "audit_window"},
    {"code": "9.3", "title": "Clause 9.3 — Management Review", "category": "9. Performance Evaluation", "itil_practices": ("ITIL4-CON", "ITIL4-SLM"), "mmit_modules": ("/reports/qbr", "/compliance/hub"), "nist_controls": ("PM-4", "CA-7"), "metric_key": "audit_window"},
    # Clause 10: Improvement
    {"code": "10.1", "title": "Clause 10.1 — Nonconformity and Corrective Action", "category": "10. Improvement", "itil_practices": ("ITIL4-CON", "ITIL4-PRB"), "mmit_modules": ("/compliance/capa", "/compliance/poam", "/findings"), "nist_controls": ("CA-5", "SI-2"), "metric_key": "poam_items"},
    {"code": "10.2", "title": "Clause 10.2 — Continual Improvement", "category": "10. Improvement", "itil_practices": ("ITIL4-CON",), "mmit_modules": ("/compliance/poam", "/reports/qbr", "/compliance/hub"), "nist_controls": ("CA-7", "PM-4"), "metric_key": "poam_items"},
)

_ITIL_BY_CODE = {item["code"]: item for item in ITIL4_PRACTICES}
_ISO_BY_CODE = {item["code"]: item for item in ISO20K_CLAUSES}

# Column metadata for /api/v1/compliance/itil-iso20k and OpenAPI spec
COLS_ITIL_ISO20K = [
    ("framework", "Framework key (itil4 or iso20000-1)", "text"),
    ("code", "Practice or clause identifier", "text"),
    ("title", "Short factual practice or clause topic label", "text"),
    ("category", "Practice group or ISO/IEC 20000-1 clause section", "text"),
    ("crosswalk_refs", "Linked ISO 20000-1 clauses or ITIL 4 practices", "text"),
    ("mmit_modules", "Mapped MMIT application routes", "text"),
    ("nist_controls", "Mapped NIST SP 800-53 control family tags", "text"),
    ("org_id", "Organization ID", "int"),
    ("live_records", "Live operational record count for this organization", "int"),
    ("linked_controls", "Matching controls count in compliance catalog", "int"),
    ("evidence_count", "Attached or vaulted evidence count for this organization", "int"),
    ("last_evidence_at", "Most recent evidence or assessment timestamp (UTC)", "text"),
    ("status", "Readiness status (evidenced, partial, gap)", "text"),
    ("status_source", "Status origin (auto or manual_override)", "text"),
    ("owner_group", "Assigned owner group for this organization", "text"),
    ("auditor_notes", "Org-scoped auditor assessment notes", "text"),
    ("updated_by", "Last user who updated the org assessment", "text"),
    ("updated_at", "Last org assessment update timestamp (UTC)", "text"),
]
KEEP_ITIL_ISO20K = tuple(c[0] for c in COLS_ITIL_ISO20K)


# ---------------------------------------------------------------- Helpers

def _formula_safe(v: Any) -> str:
    s = "" if v is None else str(v)
    if s and s[0] in _DANGEROUS_PREFIXES:
        return "'" + s
    return s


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


def _org_name(org_id: int) -> str:
    try:
        rows = ten.q_raw("SELECT name FROM orgs WHERE id=?", (int(org_id),))
        if rows and rows[0].get("name"):
            return str(rows[0]["name"])
    except Exception:
        pass
    return f"Organization {int(org_id)}"


# Static SQL probes per table (static allowlist, no dynamic SQL interpolation)
_STATIC_COUNT_SQL: dict[str, tuple[str, str, str]] = {
    # table: (org_scoped_sql, asset_join_sql, global_sql)
    "assets": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(last_seen), '') AS latest FROM assets WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, COALESCE(MAX(last_seen), '') AS latest FROM assets",
    ),
    "tickets": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(created), '') AS latest FROM tickets WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, COALESCE(MAX(created), '') AS latest FROM tickets",
    ),
    "changes": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(start), '') AS latest FROM changes WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, COALESCE(MAX(start), '') AS latest FROM changes",
    ),
    "problems": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(created), '') AS latest FROM problems WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, COALESCE(MAX(created), '') AS latest FROM problems",
    ),
    "kb_articles": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(updated_at), '') AS latest FROM kb_articles WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, COALESCE(MAX(updated_at), '') AS latest FROM kb_articles",
    ),
    "vendors": (
        "SELECT COUNT(*) AS n, '' AS latest FROM vendors WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM vendors",
    ),
    "findings": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(ts), '') AS latest FROM findings WHERE org_id=?",
        "SELECT COUNT(*) AS n, COALESCE(MAX(t.ts), '') AS latest FROM findings t JOIN assets a ON a.id = t.asset_id WHERE a.org_id=?",
        "SELECT COUNT(*) AS n, COALESCE(MAX(ts), '') AS latest FROM findings",
    ),
    "poam_items": (
        "SELECT COUNT(*) AS n, '' AS latest FROM poam_items WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM poam_items",
    ),
    "catalog": (
        "SELECT COUNT(*) AS n, '' AS latest FROM catalog WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM catalog",
    ),
    "catalog_fulfillments": (
        "SELECT COUNT(*) AS n, '' AS latest FROM catalog_fulfillments WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM catalog_fulfillments",
    ),
    "alerts": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(ts), '') AS latest FROM alerts WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, COALESCE(MAX(ts), '') AS latest FROM alerts",
    ),
    "ansible_jobs": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(ts), '') AS latest FROM ansible_jobs WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, COALESCE(MAX(ts), '') AS latest FROM ansible_jobs",
    ),
    "evidence_vault_artifacts": (
        "SELECT COUNT(*) AS n, COALESCE(MAX(created_at), '') AS latest FROM evidence_vault_artifacts WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, COALESCE(MAX(created_at), '') AS latest FROM evidence_vault_artifacts",
    ),
    "audit_window": (
        "SELECT COUNT(*) AS n, '' AS latest FROM audit_window WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM audit_window",
    ),
    "controls": (
        "",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM controls",
    ),
    "orgs": (
        "SELECT COUNT(*) AS n, '' AS latest FROM orgs WHERE id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM orgs",
    ),
    "users": (
        "",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM users",
    ),
    "backups": (
        "SELECT COUNT(*) AS n, '' AS latest FROM backups WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM backups",
    ),
    "junos_backups": (
        "SELECT COUNT(*) AS n, '' AS latest FROM junos_backups WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM junos_backups",
    ),
    "finding_evidence": (
        "SELECT COUNT(*) AS n, '' AS latest FROM finding_evidence WHERE org_id=?",
        "",
        "SELECT COUNT(*) AS n, '' AS latest FROM finding_evidence",
    ),
}


def _safe_org_count(table: str, org_id: int) -> tuple[int, str]:
    spec = _STATIC_COUNT_SQL.get(table)
    if not spec:
        return 0, ""
    org_sql, join_sql, global_sql = spec
    for sql, params in (
        (org_sql, (int(org_id),)),
        (join_sql, (int(org_id),)),
        (global_sql, ()),
    ):
        if not sql:
            continue
        try:
            r = ten.q_raw(sql, params)
            if r:
                return int(r[0].get("n") or 0), str(r[0].get("latest") or "")
        except Exception:
            continue
    return 0, ""


def _collect_org_metrics(org_id: int) -> dict[str, tuple[int, str]]:
    out: dict[str, tuple[int, str]] = {}
    for t in _STATIC_COUNT_SQL:
        out[t] = _safe_org_count(t, org_id)
    b_cnt, b_ts = out.get("backups", (0, ""))
    jb_cnt, jb_ts = out.get("junos_backups", (0, ""))
    out["backups"] = (b_cnt + jb_cnt, max(b_ts, jb_ts))
    return out


def _control_counts_by_prefix(prefixes: tuple[str, ...]) -> tuple[int, list[dict[str, Any]]]:
    if not prefixes:
        return 0, []
    try:
        rows = ten.q_raw("SELECT id, framework, control_id, title, severity FROM controls ORDER BY id")
    except Exception:
        return 0, []
    matched: list[dict[str, Any]] = []
    upper_prefixes = tuple(p.upper() for p in prefixes)
    for r in rows:
        cid = str(r.get("control_id") or "").upper()
        title = str(r.get("title") or "").upper()
        if any(cid.startswith(p) or p in cid or p in title for p in upper_prefixes):
            matched.append(dict(r))
    return len(matched), matched


def _load_org_assessments(org_id: int) -> dict[tuple[str, str], dict[str, Any]]:
    rows = ten.q_raw(
        "SELECT framework, item_code, status_override, auditor_notes, owner_group, updated_by, updated_at "
        "FROM itil_iso20k_assessments WHERE org_id=?",
        (int(org_id),),
    )
    return {(str(r["framework"]), str(r["item_code"])): dict(r) for r in rows}


def _evaluate_catalog(
    org_id: int,
    *,
    framework: str = "",
    status: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    metrics = _collect_org_metrics(org_id)
    assessments = _load_org_assessments(org_id)
    ev_vault_cnt, ev_vault_ts = metrics.get("evidence_vault_artifacts", (0, ""))
    fe_cnt, fe_ts = metrics.get("finding_evidence", (0, ""))
    org_evidence_total = ev_vault_cnt + fe_cnt
    org_evidence_ts = max(ev_vault_ts, fe_ts)

    all_rows: list[dict[str, Any]] = []

    def _build_rows(fw: str, catalog: tuple[dict[str, Any], ...], ref_field: str) -> None:
        for entry in catalog:
            code = entry["code"]
            live_cnt, live_ts = metrics.get(entry["metric_key"], (0, ""))
            ctrl_cnt, _ = _control_counts_by_prefix(entry["nist_controls"])
            ass = assessments.get((fw, code)) or {}
            override = str(ass.get("status_override") or "").strip().lower()
            if override in VALID_STATUSES:
                eff_status = override
                status_src = "manual_override"
            else:
                status_src = "auto"
                if live_cnt > 0 and (ctrl_cnt > 0 or org_evidence_total > 0):
                    eff_status = "evidenced"
                elif live_cnt > 0 or ctrl_cnt > 0 or org_evidence_total > 0:
                    eff_status = "partial"
                else:
                    eff_status = "gap"
            latest_ts = max(live_ts, org_evidence_ts, str(ass.get("updated_at") or ""))
            all_rows.append(
                {
                    "framework": fw,
                    "code": code,
                    "title": entry["title"],
                    "category": entry["category"],
                    "crosswalk_refs": ", ".join(entry[ref_field]),
                    "crosswalk_list": list(entry[ref_field]),
                    "mmit_modules": ", ".join(entry["mmit_modules"]),
                    "mmit_module_list": list(entry["mmit_modules"]),
                    "nist_controls": ", ".join(entry["nist_controls"]),
                    "org_id": int(org_id),
                    "live_records": int(live_cnt),
                    "linked_controls": int(ctrl_cnt),
                    "evidence_count": int(org_evidence_total),
                    "last_evidence_at": latest_ts,
                    "status": eff_status,
                    "status_source": status_src,
                    "owner_group": str(ass.get("owner_group") or ""),
                    "auditor_notes": str(ass.get("auditor_notes") or ""),
                    "updated_by": str(ass.get("updated_by") or ""),
                    "updated_at": str(ass.get("updated_at") or ""),
                }
            )

    _build_rows("itil4", ITIL4_PRACTICES, "iso_clauses")
    _build_rows("iso20000-1", ISO20K_CLAUSES, "itil_practices")

    def _summarize(subset: list[dict[str, Any]]) -> dict[str, Any]:
        counts = {"evidenced": 0, "partial": 0, "gap": 0}
        for r in subset:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        total = len(subset)
        pct = round(100 * counts["evidenced"] / total) if total else 0
        return {"total": total, **counts, "readiness_pct": pct}

    summary = {
        "org_id": int(org_id),
        "org_name": _org_name(org_id),
        "licensing_notice": LICENSING_NOTICE,
        "overall": _summarize(all_rows),
        "itil4": _summarize([r for r in all_rows if r["framework"] == "itil4"]),
        "iso20000_1": _summarize([r for r in all_rows if r["framework"] == "iso20000-1"]),
    }

    filtered = all_rows
    if framework:
        filtered = [r for r in filtered if r["framework"] == framework]
    if status:
        filtered = [r for r in filtered if r["status"] == status]
    if q_text:
        needle = q_text.lower()
        filtered = [
            r for r in filtered
            if needle in r["code"].lower()
            or needle in r["title"].lower()
            or needle in r["category"].lower()
            or needle in r["mmit_modules"].lower()
            or needle in r["nist_controls"].lower()
            or needle in r["crosswalk_refs"].lower()
            or needle in r["auditor_notes"].lower()
        ]
    return filtered, summary


def save_assessment(
    org_id: int,
    framework: str,
    item_code: str,
    status_override: str,
    owner_group: str,
    auditor_notes: str,
    actor: str,
) -> dict[str, Any]:
    fw = (framework or "").strip().lower()
    if fw not in VALID_FRAMEWORKS:
        raise ValueError(f"Invalid framework: {framework!r}")
    code = (item_code or "").strip()
    valid_map = _ITIL_BY_CODE if fw == "itil4" else _ISO_BY_CODE
    if code not in valid_map:
        raise ValueError(f"Unknown {fw} item code: {item_code!r}")
    ov = (status_override or "").strip().lower()
    if ov and ov not in VALID_STATUSES:
        raise ValueError(f"Invalid status override: {status_override!r}")
    owner = (owner_group or "").strip()[:80]
    notes = (auditor_notes or "").strip()[:2000]
    ts = now()
    with db.conn() as c:
        c.execute(
            """
            INSERT INTO itil_iso20k_assessments
                (org_id, framework, item_code, status_override, auditor_notes, owner_group, updated_by, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(org_id, framework, item_code) DO UPDATE SET
                status_override=excluded.status_override,
                auditor_notes=excluded.auditor_notes,
                owner_group=excluded.owner_group,
                updated_by=excluded.updated_by,
                updated_at=excluded.updated_at
            """,
            (int(org_id), fw, code, ov, notes, owner, actor, ts),
        )
    return {
        "org_id": int(org_id),
        "framework": fw,
        "item_code": code,
        "status_override": ov,
        "owner_group": owner,
        "auditor_notes": notes,
        "updated_by": actor,
        "updated_at": ts,
    }


# ---------------------------------------------------------------- Formula-safe exports (XLSX / PDF / CSV)

def build_auditor_xlsx(org_id: int, actor: str) -> bytes:
    import openpyxl
    from openpyxl.styles import Font

    rows, summary = _evaluate_catalog(org_id)
    wb = openpyxl.Workbook()
    bold = Font(bold=True)

    ws_sum = wb.active
    ws_sum.title = "Summary"
    ws_sum.append(["ITIL 4 & ISO/IEC 20000-1:2018 Auditor Crosswalk Pack", _formula_safe(summary["org_name"])])
    ws_sum.append(["Organization ID", int(org_id)])
    ws_sum.append(["Generated By", _formula_safe(actor)])
    ws_sum.append(["Generated UTC", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")])
    ws_sum.append(["Licensing Notice", _formula_safe(LICENSING_NOTICE)])
    ws_sum.append([])
    ws_sum.append(["Framework", "Total", "Evidenced", "Partial", "Gap", "Readiness %"])
    for cell in ws_sum[7]:
        cell.font = bold
    for label, key in (("Overall", "overall"), ("ITIL 4 Practices", "itil4"), ("ISO/IEC 20000-1:2018 Clauses", "iso20000_1")):
        s = summary[key]
        ws_sum.append([label, s["total"], s["evidenced"], s["partial"], s["gap"], s["readiness_pct"]])

    def _fill_sheet(title: str, subset: list[dict[str, Any]], ref_col: str) -> None:
        ws = wb.create_sheet(title=title)
        headers = [
            "Code", "Topic", "Category", ref_col, "MMIT Modules", "NIST 800-53 Tags",
            "Live Records", "Linked Controls", "Evidence Count", "Status",
            "Status Source", "Owner Group", "Auditor Notes", "Updated By", "Updated At",
        ]
        ws.append(headers)
        for cell in ws[1]:
            cell.font = bold
        for r in subset:
            ws.append([
                _formula_safe(r["code"]),
                _formula_safe(r["title"]),
                _formula_safe(r["category"]),
                _formula_safe(r["crosswalk_refs"]),
                _formula_safe(r["mmit_modules"]),
                _formula_safe(r["nist_controls"]),
                int(r["live_records"]),
                int(r["linked_controls"]),
                int(r["evidence_count"]),
                _formula_safe(r["status"]),
                _formula_safe(r["status_source"]),
                _formula_safe(r["owner_group"]),
                _formula_safe(r["auditor_notes"]),
                _formula_safe(r["updated_by"]),
                _formula_safe(r["updated_at"]),
            ])

    _fill_sheet("ITIL4_Practices", [r for r in rows if r["framework"] == "itil4"], "ISO/IEC 20000-1 Clauses")
    _fill_sheet("ISO20000_1_Clauses", [r for r in rows if r["framework"] == "iso20000-1"], "ITIL 4 Practices")

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def build_auditor_csv(org_id: int) -> bytes:
    rows, _ = _evaluate_catalog(org_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "framework", "code", "title", "category", "crosswalk_refs", "mmit_modules",
        "nist_controls", "live_records", "linked_controls", "evidence_count",
        "status", "status_source", "owner_group", "auditor_notes", "updated_by", "updated_at",
    ])
    for r in rows:
        w.writerow([
            _formula_safe(r["framework"]),
            _formula_safe(r["code"]),
            _formula_safe(r["title"]),
            _formula_safe(r["category"]),
            _formula_safe(r["crosswalk_refs"]),
            _formula_safe(r["mmit_modules"]),
            _formula_safe(r["nist_controls"]),
            int(r["live_records"]),
            int(r["linked_controls"]),
            int(r["evidence_count"]),
            _formula_safe(r["status"]),
            _formula_safe(r["status_source"]),
            _formula_safe(r["owner_group"]),
            _formula_safe(r["auditor_notes"]),
            _formula_safe(r["updated_by"]),
            _formula_safe(r["updated_at"]),
        ])
    return buf.getvalue().encode("utf-8")


def build_auditor_pdf(org_id: int, actor: str) -> bytes:
    from .. import main as _main

    rows, summary = _evaluate_catalog(org_id)
    csv_bytes = build_auditor_csv(org_id)
    digest = hashlib.sha256(csv_bytes).hexdigest()
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    cols = [
        Col("framework", "Framework", "text", width=58),
        Col("code", "Code", "text", width=58),
        Col("title", "Topic", "text", width=135),
        Col("crosswalk_refs", "Crosswalk", "text", width=75),
        Col("mmit_modules", "MMIT Modules", "text", width=110),
        Col("nist_controls", "NIST Tags", "text", width=70),
        Col("live_records", "Records", "int", width=44),
        Col("status", "Status", "text", width=52),
        Col("auditor_notes", "Auditor Notes", "text", width=110),
    ]
    meta = {
        "title": f"ITIL 4 & ISO/IEC 20000-1 Crosswalk — {summary['org_name']}",
        "key": "compliance/itil-iso20k",
        "version": getattr(_main, "APP_VERSION", "0.54.0"),
        "build": getattr(_main, "APP_BUILD", ""),
        "filters": [
            f"Organization: {summary['org_name']} (ID {org_id})",
            f"ITIL 4: {summary['itil4']['evidenced']}/{summary['itil4']['total']} evidenced ({summary['itil4']['readiness_pct']}%)",
            f"ISO/IEC 20000-1: {summary['iso20000_1']['evidenced']}/{summary['iso20000_1']['total']} evidenced ({summary['iso20000_1']['readiness_pct']}%)",
            "IDs & crosswalks only (zero licensed text)",
        ],
        "user": actor,
        "generated_utc": now_utc,
        "generated_local": now_utc,
        "count": len(rows),
        "truncated": False,
        "marking": "",
        "digest": digest,
    }
    return exports_pdf.build(cols, rows, meta)


# ---------------------------------------------------------------- UI routes (exports BEFORE parameterized clause route!)

@router.get("/compliance/itil-iso20k", response_class=HTMLResponse)
def ui_itil_iso20k(
    request: Request,
    framework: str = "",
    status: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u)
    fw_clean = framework.strip().lower() if framework.strip().lower() in VALID_FRAMEWORKS else ""
    st_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    q_clean = (q or "").strip()[:120]
    rows, summary = _evaluate_catalog(org_id, framework=fw_clean, status=st_clean, q_text=q_clean)
    itil_rows = [r for r in rows if r["framework"] == "itil4"]
    iso_rows = [r for r in rows if r["framework"] == "iso20000-1"]
    return render(
        request,
        "itil_iso20k.html",
        u,
        summary=summary,
        itil_rows=itil_rows,
        iso_rows=iso_rows,
        selected_item=None,
        linked_controls_sample=[],
        linked_peers=[],
        can_write=_can_write(u, org_id),
        filter_framework=fw_clean,
        filter_status=st_clean,
        filter_q=q_clean,
        licensing_notice=LICENSING_NOTICE,
    )


@router.get("/compliance/itil-iso20k/export.xlsx")
def ui_export_xlsx(u=Depends(user)):
    org_id = _active_org(u)
    data = build_auditor_xlsx(org_id, u.get("username") or "unknown")
    audit(u, f"Exported ITIL 4 / ISO 20000-1 auditor XLSX (org {org_id})")
    return Response(
        data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="mmit-itil-iso20k-org{org_id}.xlsx"'},
    )


@router.get("/compliance/itil-iso20k/export.pdf")
def ui_export_pdf(u=Depends(user)):
    org_id = _active_org(u)
    data = build_auditor_pdf(org_id, u.get("username") or "unknown")
    audit(u, f"Exported ITIL 4 / ISO 20000-1 auditor PDF (org {org_id})")
    return Response(
        data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="mmit-itil-iso20k-org{org_id}.pdf"'},
    )


@router.get("/compliance/itil-iso20k/export.csv")
def ui_export_csv(u=Depends(user)):
    org_id = _active_org(u)
    data = build_auditor_csv(org_id)
    audit(u, f"Exported ITIL 4 / ISO 20000-1 auditor CSV (org {org_id})")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-itil-iso20k-org{org_id}.csv"'},
    )


@router.post("/compliance/itil-iso20k/assess")
async def ui_save_assessment(request: Request, u=Depends(user)):
    org_id = _active_org(u)
    if not _can_write(u, org_id):
        raise HTTPException(403, "Write role required to update ITIL 4 / ISO 20000-1 assessments")
    form = await request.form()
    fw = str(form.get("framework") or "").strip().lower()
    code = str(form.get("item_code") or "").strip()
    status_override = str(form.get("status_override") or "").strip().lower()
    owner_group = str(form.get("owner_group") or "").strip()
    auditor_notes = str(form.get("auditor_notes") or "").strip()
    try:
        save_assessment(org_id, fw, code, status_override, owner_group, auditor_notes, u.get("username") or "unknown")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    audit(u, f"Updated {fw} {code} assessment (org {org_id})")
    return go(f"/compliance/itil-iso20k/clause/{code}", f"Saved assessment for {code}.")


@router.get("/compliance/itil-iso20k/clause/{clause_id}", response_class=HTMLResponse)
def ui_clause_detail(request: Request, clause_id: str, u=Depends(user)):
    code = (clause_id or "").strip()
    if not _CODE_RE.fullmatch(code):
        raise HTTPException(404, "Clause or practice not found")
    org_id = _active_org(u)
    all_rows, summary = _evaluate_catalog(org_id)
    selected = next((r for r in all_rows if r["code"] == code), None)
    if not selected:
        raise HTTPException(404, "Clause or practice not found")

    raw_entry = _ITIL_BY_CODE.get(code) or _ISO_BY_CODE.get(code)
    _, matched_controls = _control_counts_by_prefix(raw_entry["nist_controls"] if raw_entry else ())
    peer_codes = set(selected.get("crosswalk_list") or ())
    linked_peers = [r for r in all_rows if r["code"] in peer_codes]

    return render(
        request,
        "itil_iso20k.html",
        u,
        summary=summary,
        itil_rows=[r for r in all_rows if r["framework"] == "itil4"],
        iso_rows=[r for r in all_rows if r["framework"] == "iso20000-1"],
        selected_item=selected,
        linked_controls_sample=matched_controls[:25],
        linked_peers=linked_peers,
        can_write=_can_write(u, org_id),
        filter_framework="",
        filter_status="",
        filter_q="",
        licensing_notice=LICENSING_NOTICE,
    )


# ---------------------------------------------------------------- REST API (/api/v1/compliance/itil-iso20k)

@router.get("/api/v1/compliance/itil-iso20k")
def api_list_itil_iso20k(
    request: Request,
    framework: Optional[str] = None,
    status: Optional[str] = None,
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

    fw_clean = (framework or "").strip().lower()
    if fw_clean and fw_clean not in VALID_FRAMEWORKS:
        raise ApiError(400, "invalid_parameter", "framework must be 'itil4' or 'iso20000-1'")
    st_clean = (status or "").strip().lower()
    if st_clean and st_clean not in VALID_STATUSES:
        raise ApiError(400, "invalid_parameter", "status must be 'evidenced', 'partial', or 'gap'")

    rows, summary = _evaluate_catalog(target_org, framework=fw_clean, status=st_clean)
    resp = apiq.listing_py(request, tok, "itil_iso20k", rows, COLS_ITIL_ISO20K, KEEP_ITIL_ISO20K)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


# ── Pillar 113: ISO/IEC 20000-1 & ITIL v4 Service Management Readiness ────────

def audit_iso20k_service_readiness(*, top_n: int = 25) -> dict:
    """Audit itil_iso20k_assessments for non-compliant/gap overrides, unowned clauses, and undocumented overrides."""
    from datetime import datetime, timezone
    from ..db import q as _q
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in _q("SELECT id, framework, item_code, status_override, auditor_notes, owner_group FROM itil_iso20k_assessments ORDER BY id DESC LIMIT 500")]
    except Exception:
        rows = []
    gaps = [r for r in rows if (r.get("status_override") or "").lower() in ("gap", "fail", "non_compliant", "missing")]
    unowned = [r for r in rows if not (r.get("owner_group") or "").strip()]
    no_notes = [r for r in rows if (r.get("status_override") or "").strip() and not (r.get("auditor_notes") or "").strip()]
    findings = []
    for r in gaps[:top_n]:
        findings.append({
            "severity": "high",
            "category": "iso20k_control_gap",
            "assessment_id": r.get("id"),
            "detail": f"{r.get('framework')} item '{r.get('item_code')}' is marked '{r.get('status_override')}'.",
        })
    for r in unowned[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "iso20k_item_unowned",
            "assessment_id": r.get("id"),
            "detail": f"{r.get('framework')} item '{r.get('item_code')}' has no owner_group assigned.",
        })
    for r in no_notes[:top_n]:
        findings.append({
            "severity": "low",
            "category": "iso20k_override_missing_rationale",
            "assessment_id": r.get("id"),
            "detail": f"{r.get('framework')} item '{r.get('item_code')}' has status_override without auditor_notes.",
        })
    score = 100
    score -= min(45, len(gaps) * 15)
    score -= min(35, len(unowned) * 10)
    score -= min(20, len(no_notes) * 5)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.iso20k_service_readiness.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_assessments": len(rows),
            "control_gaps": len(gaps),
            "unowned_items": len(unowned),
            "undocumented_overrides": len(no_notes),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/iso20k-service-readiness-audit")
def api_iso20k_service_readiness_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_iso20k_service_readiness(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# ISO/IEC 20000-1 & ITIL v4 Service Management Readiness ({data['grade']} / {data['score']})",
            f"- Assessments: {sm['total_assessments']} | Gaps: {sm['control_gaps']} | Unowned: {sm['unowned_items']} | Undocumented Overrides: {sm['undocumented_overrides']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
