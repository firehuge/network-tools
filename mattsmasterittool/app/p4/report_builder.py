"""Custom Report Builder: allowlisted ad-hoc tabular query builder, safe joins,
calculated columns, per-role/tenant saved views, formula-safe CSV/XLSX/JSON/PDF
exports, and report schedule integration.

Security invariants:
- Zero raw user SQL: every entity, join, column, operator, sort direction, and
  calculated function resolves strictly through hardcoded allowlists.
- Every filter literal is bound as a SQLite parameter (?), never interpolated.
- Mandatory tenant scoping (org_id / tenant_id) on base and joined tables.
- Sensitive/PII columns require privileged roles or pii:read API scope.
- Formula-injection prefixes (=, +, -, @, tab, CR) neutralized via app.csvsafe.
- Bounded row caps (100 UI preview, 10,000 export) and SQLite progress timeout.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import re
import time
from types import SimpleNamespace
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db as _db
from .. import nav
from ..csvsafe import safe_cell
from ..db import GROUPS, conn, ex, now, q
from ..main import audit, render, user
from . import apiq, tenancy as ten

router = APIRouter()

# Register write scope for saved custom reports
ten.SCOPES.update({
    "reports:write": "Create, update, and delete saved custom reports",
})

VIEW_ROLES = tuple(g for g in GROUPS if g != "Customer")
SENSITIVE_ROLES = frozenset({"Admin", "Auditor", "ISSO", "HR"})
ADMIN_ROLES = frozenset({"Admin"})

MAX_PREVIEW_ROWS = 100
MAX_EXPORT_ROWS = 10_000
MAX_COLUMNS = 40
MAX_JOINS = 4
MAX_FILTERS = 20
MAX_CALC_COLUMNS = 10
MAX_SORT_KEYS = 3
MAX_IN_ITEMS = 50
QUERY_TIMEOUT_SECS = 5.0

ALLOWED_VISIBILITIES = frozenset({"private", "role", "org"})
ALLOWED_FORMATS = frozenset({"csv", "xlsx", "json", "pdf"})
ALLOWED_OPERATORS = ("=", "!=", "contains", ">", "<", ">=", "<=", "in", "is_null", "is_not_null")
ALLOWED_CALC_FNS = ("days_until", "pct", "diff", "coalesce")
CALC_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,47}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS custom_reports(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  base_entity TEXT NOT NULL,
  joins_json TEXT NOT NULL DEFAULT '[]',
  columns_json TEXT NOT NULL DEFAULT '[]',
  calc_columns_json TEXT NOT NULL DEFAULT '[]',
  filters_json TEXT NOT NULL DEFAULT '[]',
  sort_json TEXT NOT NULL DEFAULT '[]',
  visibility TEXT NOT NULL DEFAULT 'private',
  allowed_roles_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_reports_org ON custom_reports(org_id, updated_at);
"""


class ReportBuilderError(ValueError):
    """Validation or schema error raised by the report compiler."""


def _col(key: str, expr: str, label: str, col_type: str = "text", sensitive: bool = False) -> dict[str, Any]:
    return {
        "key": key,
        "expr": expr,
        "label": label,
        "type": col_type,
        "sensitive": sensitive,
    }


# ---------------- Allowlisted Primary Entities ----------------
ENTITIES: dict[str, dict[str, Any]] = {
    "assets": {
        "label": "Assets",
        "description": "Managed servers, network devices, endpoints, and infrastructure inventory.",
        "from_clause": "assets a",
        "tenant_expr": "a.org_id",
        "default_sort": ("a.id", "ASC"),
        "columns": {
            "assets.id": _col("assets.id", "a.id", "Asset ID", "int"),
            "assets.name": _col("assets.name", "a.name", "Asset Name", "text"),
            "assets.type": _col("assets.type", "a.type", "Type", "text"),
            "assets.vendor": _col("assets.vendor", "a.vendor", "Vendor", "text"),
            "assets.model": _col("assets.model", "a.model", "Model", "text"),
            "assets.os_version": _col("assets.os_version", "a.os_version", "OS Version", "text"),
            "assets.serial": _col("assets.serial", "a.serial", "Serial Number", "text"),
            "assets.ip": _col("assets.ip", "a.ip", "IP Address", "text"),
            "assets.site": _col("assets.site", "a.site", "Site", "text"),
            "assets.owner_group": _col("assets.owner_group", "a.owner_group", "Owner Group", "text"),
            "assets.eol_date": _col("assets.eol_date", "a.eol_date", "EOL Date", "date"),
            "assets.cost": _col("assets.cost", "a.cost", "Cost", "money"),
            "assets.status": _col("assets.status", "a.status", "Status", "text"),
            "assets.last_seen": _col("assets.last_seen", "a.last_seen", "Last Seen", "date"),
            "assets.cpu": _col("assets.cpu", "a.cpu", "CPU %", "number"),
            "assets.mem": _col("assets.mem", "a.mem", "Memory %", "number"),
            "assets.disk": _col("assets.disk", "a.disk", "Disk %", "number"),
            "assets.criticality": _col("assets.criticality", "a.criticality", "Criticality", "text"),
            "assets.public_exposed": _col("assets.public_exposed", "a.public_exposed", "Public Exposed", "int"),
            "assets.lifecycle_state": _col("assets.lifecycle_state", "a.lifecycle_state", "Lifecycle State", "text"),
            "assets.warranty_end": _col("assets.warranty_end", "a.warranty_end", "Warranty End", "date"),
            "assets.support_end": _col("assets.support_end", "a.support_end", "Support End", "date"),
            "assets.tbm_tower": _col("assets.tbm_tower", "a.tbm_tower", "TBM Tower", "text"),
            "assets.assigned_to": _col("assets.assigned_to", "a.assigned_to", "Assigned To", "text", sensitive=True),
            "assets.org_id": _col("assets.org_id", "a.org_id", "Organization ID", "int"),
        },
    },
    "vulnerabilities": {
        "label": "Vulnerabilities",
        "description": "CVE findings mapped to managed assets with CVSS, KEV, and remediation dates.",
        "from_clause": "asset_cves ac JOIN cves cv ON cv.cve_id = ac.cve_id JOIN assets va ON va.id = ac.asset_id",
        "tenant_expr": "va.org_id",
        "default_sort": ("cv.cvss", "DESC"),
        "columns": {
            "vulnerabilities.asset_id": _col("vulnerabilities.asset_id", "ac.asset_id", "Asset ID", "int"),
            "vulnerabilities.asset_name": _col("vulnerabilities.asset_name", "va.name", "Asset Name", "text"),
            "vulnerabilities.cve_id": _col("vulnerabilities.cve_id", "ac.cve_id", "CVE ID", "text"),
            "vulnerabilities.severity": _col("vulnerabilities.severity", "cv.severity", "Severity", "text"),
            "vulnerabilities.cvss": _col("vulnerabilities.cvss", "cv.cvss", "CVSS", "number"),
            "vulnerabilities.kev": _col("vulnerabilities.kev", "cv.kev", "KEV", "int"),
            "vulnerabilities.kev_due": _col("vulnerabilities.kev_due", "cv.kev_due", "KEV Due Date", "date"),
            "vulnerabilities.status": _col("vulnerabilities.status", "ac.status", "Status", "text"),
            "vulnerabilities.first_seen": _col("vulnerabilities.first_seen", "ac.first_seen", "First Seen", "date"),
            "vulnerabilities.bod_due": _col("vulnerabilities.bod_due", "ac.bod_due", "BOD Due Date", "date"),
            "vulnerabilities.bod_rule": _col("vulnerabilities.bod_rule", "ac.bod_rule", "BOD Rule", "text"),
            "vulnerabilities.patch_date": _col("vulnerabilities.patch_date", "ac.patch_date", "Patch Date", "date"),
            "vulnerabilities.summary": _col("vulnerabilities.summary", "cv.summary", "Summary", "text"),
            "vulnerabilities.org_id": _col("vulnerabilities.org_id", "va.org_id", "Organization ID", "int"),
        },
    },
    "poams": {
        "label": "POA&M Items",
        "description": "Plan of Action and Milestones items tracking compliance weaknesses and completion dates.",
        "from_clause": "poam_items pm",
        "tenant_expr": "pm.org_id",
        "default_sort": ("pm.id", "ASC"),
        "columns": {
            "poams.id": _col("poams.id", "pm.id", "POA&M ID", "int"),
            "poams.item_key": _col("poams.item_key", "pm.item_key", "Item Key", "text"),
            "poams.weakness": _col("poams.weakness", "pm.weakness", "Weakness", "text"),
            "poams.security_control": _col("poams.security_control", "pm.security_control", "Security Control", "text"),
            "poams.risk_level": _col("poams.risk_level", "pm.risk_level", "Risk Level", "text"),
            "poams.status": _col("poams.status", "pm.status", "Status", "text"),
            "poams.scheduled_completion": _col("poams.scheduled_completion", "pm.scheduled_completion", "Scheduled Completion", "date"),
            "poams.est_cost": _col("poams.est_cost", "pm.est_cost", "Estimated Cost", "money"),
            "poams.asset_id": _col("poams.asset_id", "pm.asset_id", "Asset ID", "int"),
            "poams.finding_id": _col("poams.finding_id", "pm.finding_id", "Finding ID", "int"),
            "poams.poc": _col("poams.poc", "pm.poc", "Point of Contact", "text", sensitive=True),
            "poams.created": _col("poams.created", "pm.created", "Created", "date"),
            "poams.updated": _col("poams.updated", "pm.updated", "Updated", "date"),
            "poams.org_id": _col("poams.org_id", "pm.org_id", "Organization ID", "int"),
        },
    },
    "contracts": {
        "label": "Contracts",
        "description": "Vendor and support contracts with renewal dates, costs, and TBM classification.",
        "from_clause": "contracts ct",
        "tenant_expr": "ct.org_id",
        "default_sort": ("ct.id", "ASC"),
        "columns": {
            "contracts.id": _col("contracts.id", "ct.id", "Contract ID", "int"),
            "contracts.name": _col("contracts.name", "ct.name", "Contract Name", "text"),
            "contracts.vendor": _col("contracts.vendor", "ct.vendor", "Vendor", "text"),
            "contracts.kind": _col("contracts.kind", "ct.kind", "Kind", "text"),
            "contracts.category": _col("contracts.category", "ct.category", "Category", "text"),
            "contracts.cost": _col("contracts.cost", "ct.cost", "Contract Cost", "money"),
            "contracts.start": _col("contracts.start", "ct.start", "Start Date", "date"),
            "contracts.renewal_date": _col("contracts.renewal_date", "ct.renewal_date", "Renewal Date", "date"),
            "contracts.owner": _col("contracts.owner", "ct.owner", "Contract Owner", "text", sensitive=True),
            "contracts.asset_id": _col("contracts.asset_id", "ct.asset_id", "Asset ID", "int"),
            "contracts.tbm_tower": _col("contracts.tbm_tower", "ct.tbm_tower", "TBM Tower", "text"),
            "contracts.tbm_solution": _col("contracts.tbm_solution", "ct.tbm_solution", "TBM Solution", "text"),
            "contracts.fin_class": _col("contracts.fin_class", "ct.fin_class", "Finance Class", "text"),
            "contracts.org_id": _col("contracts.org_id", "ct.org_id", "Organization ID", "int"),
        },
    },
    "licenses": {
        "label": "Software Licenses",
        "description": "Software license entitlements, quantities, unit costs, and expiry dates.",
        "from_clause": "sam_entitlements se LEFT JOIN sam_products sp ON sp.id = se.product_id",
        "tenant_expr": "se.org_id",
        "default_sort": ("se.id", "ASC"),
        "columns": {
            "licenses.id": _col("licenses.id", "se.id", "Entitlement ID", "int"),
            "licenses.product_name": _col("licenses.product_name", "sp.name", "Product Name", "text"),
            "licenses.publisher": _col("licenses.publisher", "sp.publisher", "Publisher", "text"),
            "licenses.metric": _col("licenses.metric", "sp.metric", "License Metric", "text"),
            "licenses.qty": _col("licenses.qty", "se.qty", "Quantity", "int"),
            "licenses.unit_cost": _col("licenses.unit_cost", "se.unit_cost", "Unit Cost", "money"),
            "licenses.vendor": _col("licenses.vendor", "se.vendor", "Vendor", "text"),
            "licenses.po": _col("licenses.po", "se.po", "Purchase Order", "text"),
            "licenses.start": _col("licenses.start", "se.start", "Start Date", "date"),
            "licenses.end_date": _col("licenses.end_date", "se.end_date", "End Date", "date"),
            "licenses.contract_id": _col("licenses.contract_id", "se.contract_id", "Contract ID", "int"),
            "licenses.org_id": _col("licenses.org_id", "se.org_id", "Organization ID", "int"),
        },
    },
    "incidents": {
        "label": "Incidents & Tickets",
        "description": "Service desk incidents and tickets with priority, SLA dates, and status.",
        "from_clause": "tickets tk",
        "tenant_expr": "tk.org_id",
        "default_sort": ("tk.id", "DESC"),
        "columns": {
            "incidents.id": _col("incidents.id", "tk.id", "Ticket ID", "int"),
            "incidents.ticket_key": _col("incidents.ticket_key", "tk.ticket_key", "Ticket Key", "text"),
            "incidents.title": _col("incidents.title", "tk.title", "Title", "text"),
            "incidents.ticket_type": _col("incidents.ticket_type", "tk.ticket_type", "Ticket Type", "text"),
            "incidents.priority": _col("incidents.priority", "tk.priority", "Priority", "text"),
            "incidents.status": _col("incidents.status", "tk.status", "Status", "text"),
            "incidents.group_name": _col("incidents.group_name", "tk.group_name", "Group", "text"),
            "incidents.requester": _col("incidents.requester", "tk.requester", "Requester", "text", sensitive=True),
            "incidents.assignee": _col("incidents.assignee", "tk.assignee", "Assignee", "text", sensitive=True),
            "incidents.created": _col("incidents.created", "tk.created", "Created", "date"),
            "incidents.due": _col("incidents.due", "tk.due", "Due Date", "date"),
            "incidents.closed": _col("incidents.closed", "tk.closed", "Closed Date", "date"),
            "incidents.asset_id": _col("incidents.asset_id", "tk.asset_id", "Asset ID", "int"),
            "incidents.major": _col("incidents.major", "tk.major", "Major Incident", "int"),
            "incidents.org_id": _col("incidents.org_id", "tk.org_id", "Organization ID", "int"),
        },
    },
    "changes": {
        "label": "Change Requests",
        "description": "Change control requests with risk scores, schedule windows, and PIR status.",
        "from_clause": "changes ch",
        "tenant_expr": "ch.org_id",
        "default_sort": ("ch.id", "DESC"),
        "columns": {
            "changes.id": _col("changes.id", "ch.id", "Change ID", "int"),
            "changes.change_key": _col("changes.change_key", "ch.change_key", "Change Key", "text"),
            "changes.title": _col("changes.title", "ch.title", "Title", "text"),
            "changes.change_type": _col("changes.change_type", "ch.change_type", "Change Type", "text"),
            "changes.risk": _col("changes.risk", "ch.risk", "Risk", "text"),
            "changes.status": _col("changes.status", "ch.status", "Status", "text"),
            "changes.requester": _col("changes.requester", "ch.requester", "Requester", "text", sensitive=True),
            "changes.start": _col("changes.start", "ch.start", "Window Start", "date"),
            "changes.end": _col("changes.end", "ch.end", "Window End", "date"),
            "changes.risk_score": _col("changes.risk_score", "ch.risk_score", "Risk Score", "int"),
            "changes.pir_status": _col("changes.pir_status", "ch.pir_status", "PIR Status", "text"),
            "changes.created": _col("changes.created", "ch.created", "Created", "date"),
            "changes.org_id": _col("changes.org_id", "ch.org_id", "Organization ID", "int"),
        },
    },
    "certs": {
        "label": "Certificates",
        "description": "TLS and device certificates with issuers, key sizes, and expiration dates.",
        "from_clause": "certs cr",
        "tenant_expr": "cr.org_id",
        "default_sort": ("cr.not_after", "ASC"),
        "columns": {
            "certs.id": _col("certs.id", "cr.id", "Certificate ID", "int"),
            "certs.name": _col("certs.name", "cr.name", "Certificate Name", "text"),
            "certs.host": _col("certs.host", "cr.host", "Host", "text"),
            "certs.port": _col("certs.port", "cr.port", "Port", "int"),
            "certs.subject": _col("certs.subject", "cr.subject", "Subject", "text"),
            "certs.issuer": _col("certs.issuer", "cr.issuer", "Issuer", "text"),
            "certs.key_type": _col("certs.key_type", "cr.key_type", "Key Type", "text"),
            "certs.key_size": _col("certs.key_size", "cr.key_size", "Key Size", "int"),
            "certs.not_before": _col("certs.not_before", "cr.not_before", "Valid From", "date"),
            "certs.not_after": _col("certs.not_after", "cr.not_after", "Expires On", "date"),
            "certs.status": _col("certs.status", "cr.status", "Status", "text"),
            "certs.owner_group": _col("certs.owner_group", "cr.owner_group", "Owner Group", "text"),
            "certs.asset_id": _col("certs.asset_id", "cr.asset_id", "Asset ID", "int"),
            "certs.auto_renew": _col("certs.auto_renew", "cr.auto_renew", "Auto Renew", "int"),
            "certs.org_id": _col("certs.org_id", "cr.org_id", "Organization ID", "int"),
        },
    },
    "container_workloads": {
        "label": "Container Workloads",
        "description": "Kubernetes pods and container workloads with runtime posture and finding counts.",
        "from_clause": "container_workloads cw",
        "tenant_expr": "cw.tenant_id",
        "default_sort": ("cw.id", "ASC"),
        "columns": {
            "container_workloads.id": _col("container_workloads.id", "cw.id", "Workload ID", "int"),
            "container_workloads.cluster_name": _col("container_workloads.cluster_name", "cw.cluster_name", "Cluster", "text"),
            "container_workloads.mode": _col("container_workloads.mode", "cw.mode", "Agent Mode", "text"),
            "container_workloads.runtime": _col("container_workloads.runtime", "cw.runtime", "Runtime", "text"),
            "container_workloads.namespace": _col("container_workloads.namespace", "cw.namespace", "Namespace", "text"),
            "container_workloads.pod_name": _col("container_workloads.pod_name", "cw.pod_name", "Pod Name", "text"),
            "container_workloads.container_name": _col("container_workloads.container_name", "cw.container_name", "Container Name", "text"),
            "container_workloads.image": _col("container_workloads.image", "cw.image", "Image", "text"),
            "container_workloads.state": _col("container_workloads.state", "cw.state", "State", "text"),
            "container_workloads.restart_count": _col("container_workloads.restart_count", "cw.restart_count", "Restarts", "int"),
            "container_workloads.pod_ip": _col("container_workloads.pod_ip", "cw.pod_ip", "Pod IP", "text"),
            "container_workloads.privileged": _col("container_workloads.privileged", "cw.privileged", "Privileged", "int"),
            "container_workloads.run_as_root": _col("container_workloads.run_as_root", "cw.run_as_root", "Run As Root", "int"),
            "container_workloads.findings_count": _col("container_workloads.findings_count", "cw.findings_count", "Findings", "int"),
            "container_workloads.host_asset_id": _col("container_workloads.host_asset_id", "cw.host_asset_id", "Host Asset ID", "int"),
            "container_workloads.last_seen": _col("container_workloads.last_seen", "cw.last_seen", "Last Seen", "date"),
            "container_workloads.tenant_id": _col("container_workloads.tenant_id", "cw.tenant_id", "Organization ID", "int"),
        },
    },
    "agent_listeners": {
        "label": "Agent Listeners",
        "description": "Listening network sockets reported by host security telemetry agents.",
        "from_clause": "agent_listeners al",
        "tenant_expr": "al.org_id",
        "default_sort": ("al.id", "ASC"),
        "columns": {
            "agent_listeners.id": _col("agent_listeners.id", "al.id", "Listener ID", "int"),
            "agent_listeners.asset_id": _col("agent_listeners.asset_id", "al.asset_id", "Asset ID", "int"),
            "agent_listeners.proto": _col("agent_listeners.proto", "al.proto", "Protocol", "text"),
            "agent_listeners.bind_addr": _col("agent_listeners.bind_addr", "al.bind_addr", "Bind Address", "text"),
            "agent_listeners.port": _col("agent_listeners.port", "al.port", "Port", "int"),
            "agent_listeners.pid": _col("agent_listeners.pid", "al.pid", "PID", "int"),
            "agent_listeners.process_name": _col("agent_listeners.process_name", "al.process_name", "Process", "text"),
            "agent_listeners.unit_name": _col("agent_listeners.unit_name", "al.unit_name", "Service Unit", "text"),
            "agent_listeners.state": _col("agent_listeners.state", "al.state", "State", "text"),
            "agent_listeners.collected_ts": _col("agent_listeners.collected_ts", "al.collected_ts", "Collected At", "date"),
            "agent_listeners.org_id": _col("agent_listeners.org_id", "al.org_id", "Organization ID", "int"),
        },
    },
}


# ---------------- Predefined Safe Joins (explicitly whitelisted FK pairs, tenant-scoped) ----------------
SAFE_JOINS: dict[str, dict[str, Any]] = {
    "assets->contracts": {
        "base": "assets",
        "target": "contracts",
        "label": "Assets -> Contracts (via asset_id)",
        "join_sql": "LEFT JOIN contracts j_ct ON j_ct.asset_id = a.id AND j_ct.org_id = a.org_id",
        "columns": {
            "contracts.name": _col("contracts.name", "j_ct.name", "Contract Name", "text"),
            "contracts.vendor": _col("contracts.vendor", "j_ct.vendor", "Contract Vendor", "text"),
            "contracts.cost": _col("contracts.cost", "j_ct.cost", "Contract Cost", "money"),
            "contracts.renewal_date": _col("contracts.renewal_date", "j_ct.renewal_date", "Contract Renewal", "date"),
            "contracts.owner": _col("contracts.owner", "j_ct.owner", "Contract Owner", "text", sensitive=True),
        },
    },
    "assets->certs": {
        "base": "assets",
        "target": "certs",
        "label": "Assets -> Certificates (via asset_id)",
        "join_sql": "LEFT JOIN certs j_cr ON j_cr.asset_id = a.id AND j_cr.org_id = a.org_id",
        "columns": {
            "certs.name": _col("certs.name", "j_cr.name", "Certificate Name", "text"),
            "certs.subject": _col("certs.subject", "j_cr.subject", "Cert Subject", "text"),
            "certs.issuer": _col("certs.issuer", "j_cr.issuer", "Cert Issuer", "text"),
            "certs.not_after": _col("certs.not_after", "j_cr.not_after", "Cert Expires", "date"),
            "certs.status": _col("certs.status", "j_cr.status", "Cert Status", "text"),
        },
    },
    "assets->vulnerabilities": {
        "base": "assets",
        "target": "vulnerabilities",
        "label": "Assets -> Vulnerabilities (via asset_id)",
        "join_sql": "LEFT JOIN asset_cves j_ac ON j_ac.asset_id = a.id LEFT JOIN cves j_cv ON j_cv.cve_id = j_ac.cve_id",
        "columns": {
            "vulnerabilities.cve_id": _col("vulnerabilities.cve_id", "j_ac.cve_id", "CVE ID", "text"),
            "vulnerabilities.severity": _col("vulnerabilities.severity", "j_cv.severity", "CVE Severity", "text"),
            "vulnerabilities.cvss": _col("vulnerabilities.cvss", "j_cv.cvss", "CVSS", "number"),
            "vulnerabilities.kev": _col("vulnerabilities.kev", "j_cv.kev", "KEV", "int"),
            "vulnerabilities.status": _col("vulnerabilities.status", "j_ac.status", "Vuln Status", "text"),
            "vulnerabilities.bod_due": _col("vulnerabilities.bod_due", "j_ac.bod_due", "BOD Due Date", "date"),
        },
    },
    "assets->agent_listeners": {
        "base": "assets",
        "target": "agent_listeners",
        "label": "Assets -> Agent Listeners (via asset_id)",
        "join_sql": "LEFT JOIN agent_listeners j_al ON j_al.asset_id = a.id AND j_al.org_id = a.org_id",
        "columns": {
            "agent_listeners.proto": _col("agent_listeners.proto", "j_al.proto", "Listener Proto", "text"),
            "agent_listeners.bind_addr": _col("agent_listeners.bind_addr", "j_al.bind_addr", "Bind Addr", "text"),
            "agent_listeners.port": _col("agent_listeners.port", "j_al.port", "Listener Port", "int"),
            "agent_listeners.process_name": _col("agent_listeners.process_name", "j_al.process_name", "Listener Process", "text"),
            "agent_listeners.state": _col("agent_listeners.state", "j_al.state", "Listener State", "text"),
        },
    },
    "contracts->cost_rollups": {
        "base": "contracts",
        "target": "cost_rollups",
        "label": "Contracts -> Cost Rollups (budget vs. committed vs. actual)",
        "join_sql": (
            "LEFT JOIN ("
            "SELECT contract_id, org_id, COALESCE(SUM(amount), 0) AS budget_amount "
            "FROM fin_budget_lines WHERE contract_id IS NOT NULL GROUP BY contract_id, org_id"
            ") j_cb ON j_cb.contract_id = ct.id AND j_cb.org_id = ct.org_id "
            "LEFT JOIN ("
            "SELECT contract_id, COALESCE(SUM(qty * unit_cost), 0) AS committed_amount, "
            "COALESCE(SUM(received_qty * unit_cost), 0) AS actual_amount "
            "FROM fin_order_lines WHERE contract_id IS NOT NULL GROUP BY contract_id"
            ") j_co ON j_co.contract_id = ct.id"
        ),
        "columns": {
            "cost_rollups.budget_amount": _col("cost_rollups.budget_amount", "COALESCE(j_cb.budget_amount, 0)", "Budget Amount", "money"),
            "cost_rollups.committed_amount": _col("cost_rollups.committed_amount", "COALESCE(j_co.committed_amount, 0)", "Committed Amount", "money"),
            "cost_rollups.actual_amount": _col("cost_rollups.actual_amount", "COALESCE(j_co.actual_amount, 0)", "Actual Spend", "money"),
        },
    },
    "poams->assets": {
        "base": "poams",
        "target": "assets",
        "label": "POA&M Items -> Assets (via asset_id)",
        "join_sql": "LEFT JOIN assets j_pa ON j_pa.id = pm.asset_id AND j_pa.org_id = pm.org_id",
        "columns": {
            "assets.name": _col("assets.name", "j_pa.name", "Asset Name", "text"),
            "assets.site": _col("assets.site", "j_pa.site", "Asset Site", "text"),
            "assets.criticality": _col("assets.criticality", "j_pa.criticality", "Asset Criticality", "text"),
            "assets.eol_date": _col("assets.eol_date", "j_pa.eol_date", "Asset EOL Date", "date"),
        },
    },
    "poams->vulnerabilities": {
        "base": "poams",
        "target": "vulnerabilities",
        "label": "POA&M Items -> Vulnerabilities (via asset_id)",
        "join_sql": "LEFT JOIN asset_cves j_pac ON j_pac.asset_id = pm.asset_id LEFT JOIN cves j_pcv ON j_pcv.cve_id = j_pac.cve_id",
        "columns": {
            "vulnerabilities.cve_id": _col("vulnerabilities.cve_id", "j_pac.cve_id", "CVE ID", "text"),
            "vulnerabilities.severity": _col("vulnerabilities.severity", "j_pcv.severity", "CVE Severity", "text"),
            "vulnerabilities.cvss": _col("vulnerabilities.cvss", "j_pcv.cvss", "CVSS", "number"),
            "vulnerabilities.status": _col("vulnerabilities.status", "j_pac.status", "Vuln Status", "text"),
        },
    },
}


# ---------------- Schema Metadata Helpers ----------------
def get_schema_metadata(allow_sensitive: bool = False) -> dict[str, Any]:
    entities_out: dict[str, Any] = {}
    for ekey, edef in ENTITIES.items():
        cols_out = []
        for ckey, cdef in edef["columns"].items():
            if cdef["sensitive"] and not allow_sensitive:
                continue
            cols_out.append({
                "key": ckey,
                "label": cdef["label"],
                "type": cdef["type"],
                "sensitive": bool(cdef["sensitive"]),
            })
        entities_out[ekey] = {
            "key": ekey,
            "label": edef["label"],
            "description": edef["description"],
            "columns": cols_out,
        }

    joins_out: dict[str, Any] = {}
    for jkey, jdef in SAFE_JOINS.items():
        jcols = []
        for ckey, cdef in jdef["columns"].items():
            if cdef["sensitive"] and not allow_sensitive:
                continue
            jcols.append({
                "key": ckey,
                "label": cdef["label"],
                "type": cdef["type"],
                "sensitive": bool(cdef["sensitive"]),
            })
        joins_out[jkey] = {
            "key": jkey,
            "base": jdef["base"],
            "target": jdef["target"],
            "label": jdef["label"],
            "columns": jcols,
        }

    return {
        "entities": entities_out,
        "joins": joins_out,
        "operators": list(ALLOWED_OPERATORS),
        "calc_functions": [
            {"fn": "days_until", "args": 1, "description": "Days from today until date column"},
            {"fn": "pct", "args": 2, "description": "Percentage (numerator / denominator * 100)"},
            {"fn": "diff", "args": 2, "description": "Numeric difference (a - b)"},
            {"fn": "coalesce", "args": 2, "description": "First non-empty value or literal fallback"},
        ],
        "visibilities": sorted(ALLOWED_VISIBILITIES),
        "limits": {
            "preview_max_rows": MAX_PREVIEW_ROWS,
            "export_max_rows": MAX_EXPORT_ROWS,
            "max_columns": MAX_COLUMNS,
            "max_filters": MAX_FILTERS,
            "max_joins": MAX_JOINS,
            "max_calc_columns": MAX_CALC_COLUMNS,
            "query_timeout_secs": QUERY_TIMEOUT_SECS,
        },
    }


def _resolve_available_columns(base_entity: str, joins: list[str], allow_sensitive: bool) -> dict[str, dict[str, Any]]:
    if base_entity not in ENTITIES:
        raise ReportBuilderError(f"Unknown base entity: {base_entity!r}")
    if len(joins) > MAX_JOINS:
        raise ReportBuilderError(f"At most {MAX_JOINS} joins are permitted")

    avail: dict[str, dict[str, Any]] = {}
    for ckey, cdef in ENTITIES[base_entity]["columns"].items():
        if cdef["sensitive"] and not allow_sensitive:
            continue
        avail[ckey] = cdef

    seen_joins: set[str] = set()
    for jkey in joins:
        if not isinstance(jkey, str) or jkey not in SAFE_JOINS:
            raise ReportBuilderError(f"Unknown or disallowed join: {jkey!r}")
        if jkey in seen_joins:
            raise ReportBuilderError(f"Duplicate join: {jkey!r}")
        jdef = SAFE_JOINS[jkey]
        if jdef["base"] != base_entity:
            raise ReportBuilderError(f"Join {jkey!r} is not valid for base entity {base_entity!r}")
        seen_joins.add(jkey)
        for ckey, cdef in jdef["columns"].items():
            if cdef["sensitive"] and not allow_sensitive:
                continue
            avail[ckey] = cdef
    return avail


def _validate_and_normalize_spec(
    *,
    base_entity: str,
    joins: list[str] | None,
    columns: list[str] | None,
    calc_columns: list[dict[str, Any]] | None,
    filters: list[dict[str, Any]] | None,
    sort: list[dict[str, Any]] | None,
    allow_sensitive: bool = False,
) -> dict[str, Any]:
    joins_list = list(joins or [])
    avail = _resolve_available_columns(base_entity, joins_list, allow_sensitive=allow_sensitive)

    # Columns
    cols_list = list(columns or [])
    if not cols_list:
        # Default to first 6 non-sensitive columns of base entity
        cols_list = [k for k in ENTITIES[base_entity]["columns"] if k in avail][:6]
    if len(cols_list) > MAX_COLUMNS:
        raise ReportBuilderError(f"At most {MAX_COLUMNS} columns may be selected")
    norm_cols: list[str] = []
    for c in cols_list:
        if not isinstance(c, str) or c not in avail:
            raise ReportBuilderError(f"Unknown or unauthorized column: {c!r}")
        if c not in norm_cols:
            norm_cols.append(c)

    # Calculated columns
    calcs_in = list(calc_columns or [])
    if len(calcs_in) > MAX_CALC_COLUMNS:
        raise ReportBuilderError(f"At most {MAX_CALC_COLUMNS} calculated columns are permitted")
    norm_calcs: list[dict[str, Any]] = []
    calc_names: set[str] = set()
    needed_extra_cols: list[str] = []
    for item in calcs_in:
        if not isinstance(item, dict):
            raise ReportBuilderError("Calculated column entry must be an object")
        fn = str(item.get("fn") or "").strip()
        if fn not in ALLOWED_CALC_FNS:
            raise ReportBuilderError(f"Unknown calculated function: {fn!r}")
        name = str(item.get("name") or "").strip()
        if not CALC_NAME_RE.match(name):
            raise ReportBuilderError(f"Invalid calculated column name: {name!r}")
        if name in calc_names or name in avail:
            raise ReportBuilderError(f"Duplicate calculated column name: {name!r}")
        label = str(item.get("label") or name).strip()[:80]
        args = item.get("args")
        if not isinstance(args, list):
            raise ReportBuilderError(f"Calculated column {name!r} args must be a list")

        if fn == "days_until":
            if len(args) != 1 or not isinstance(args[0], str) or args[0] not in avail:
                raise ReportBuilderError(f"days_until requires 1 allowlisted column argument")
            if args[0] not in norm_cols and args[0] not in needed_extra_cols:
                needed_extra_cols.append(args[0])
            norm_args = [args[0]]
        elif fn in ("pct", "diff"):
            if len(args) != 2 or not isinstance(args[0], str) or not isinstance(args[1], str):
                raise ReportBuilderError(f"{fn} requires 2 allowlisted column arguments")
            if args[0] not in avail or args[1] not in avail:
                raise ReportBuilderError(f"{fn} column arguments must be allowlisted and authorized")
            for a in args:
                if a not in norm_cols and a not in needed_extra_cols:
                    needed_extra_cols.append(a)
            norm_args = [args[0], args[1]]
        else:  # coalesce
            if len(args) != 2 or not isinstance(args[0], str) or args[0] not in avail:
                raise ReportBuilderError("coalesce requires (allowlisted_column, literal)")
            lit = args[1]
            if lit is not None and not isinstance(lit, (str, int, float)):
                raise ReportBuilderError("coalesce fallback literal must be string, number, or null")
            if isinstance(lit, str) and len(lit) > 120:
                raise ReportBuilderError("coalesce fallback literal exceeds 120 characters")
            if args[0] not in norm_cols and args[0] not in needed_extra_cols:
                needed_extra_cols.append(args[0])
            norm_args = [args[0], lit]

        calc_names.add(name)
        norm_calcs.append({"name": name, "label": label, "fn": fn, "args": norm_args})

    # Filters
    filters_in = list(filters or [])
    if len(filters_in) > MAX_FILTERS:
        raise ReportBuilderError(f"At most {MAX_FILTERS} filters are permitted")
    norm_filters: list[dict[str, Any]] = []
    for f in filters_in:
        if not isinstance(f, dict):
            raise ReportBuilderError("Filter entry must be an object")
        col = str(f.get("column") or "").strip()
        op = str(f.get("op") or "").strip()
        val = f.get("value")
        if col not in avail:
            raise ReportBuilderError(f"Unknown or unauthorized filter column: {col!r}")
        if op not in ALLOWED_OPERATORS:
            raise ReportBuilderError(f"Unknown or disallowed filter operator: {op!r}")
        if op == "in":
            if isinstance(val, str):
                items = [x.strip() for x in val.split(",") if x.strip() != ""]
            elif isinstance(val, list):
                items = [str(x).strip() for x in val if str(x).strip() != ""]
            else:
                raise ReportBuilderError("Operator 'in' requires a list or comma-separated string")
            if not items:
                raise ReportBuilderError("Operator 'in' requires at least one value")
            if len(items) > MAX_IN_ITEMS:
                raise ReportBuilderError(f"Operator 'in' accepts at most {MAX_IN_ITEMS} items")
            val = items
        elif op in ("is_null", "is_not_null"):
            val = None
        else:
            if val is None or (isinstance(val, str) and len(val) > 500):
                raise ReportBuilderError("Filter value is missing or exceeds 500 characters")
            if isinstance(val, (list, dict)):
                raise ReportBuilderError(f"Scalar filter value required for operator {op!r}")
        norm_filters.append({"column": col, "op": op, "value": val})

    # Sort
    sort_in = list(sort or [])
    if len(sort_in) > MAX_SORT_KEYS:
        raise ReportBuilderError(f"At most {MAX_SORT_KEYS} sort keys are permitted")
    norm_sort: list[dict[str, str]] = []
    for s in sort_in:
        if not isinstance(s, dict):
            raise ReportBuilderError("Sort entry must be an object")
        scol = str(s.get("column") or "").strip()
        sdir = str(s.get("dir") or "asc").strip().lower()
        if sdir not in ("asc", "desc"):
            raise ReportBuilderError(f"Invalid sort direction: {sdir!r}")
        if scol not in avail and scol not in calc_names:
            raise ReportBuilderError(f"Unknown or unauthorized sort column: {scol!r}")
        norm_sort.append({"column": scol, "dir": sdir})

    return {
        "base_entity": base_entity,
        "joins": joins_list,
        "columns": norm_cols,
        "extra_columns": needed_extra_cols,
        "calc_columns": norm_calcs,
        "filters": norm_filters,
        "sort": norm_sort,
        "avail": avail,
    }


def _escape_like(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _compile_query(spec: dict[str, Any], allowed_orgs: set[int], limit: int) -> tuple[str, list[Any], list[str]]:
    """Compile a validated report spec into an allowlist-only parameterized SQLite query.

    Every identifier and SQL fragment is selected strictly from ENTITIES/SAFE_JOINS;
    user values are passed exclusively as bound ? parameters.
    """
    if not allowed_orgs:
        raise ReportBuilderError("No authorized organizations in scope")

    edef = ENTITIES[spec["base_entity"]]
    avail = spec["avail"]
    fetch_cols = list(spec["columns"]) + [c for c in spec["extra_columns"] if c not in spec["columns"]]

    select_parts: list[str] = []
    for idx, ckey in enumerate(fetch_cols):
        expr = avail[ckey]["expr"]
        select_parts.append(expr + " AS c_" + str(idx))

    from_parts: list[str] = [edef["from_clause"]]
    for jkey in spec["joins"]:
        from_parts.append(SAFE_JOINS[jkey]["join_sql"])

    params: list[Any] = []
    where_parts: list[str] = []

    # Mandatory tenant org_id scoping
    sorted_orgs = sorted(int(o) for o in allowed_orgs)
    org_placeholders = ", ".join("?" for _ in sorted_orgs)
    where_parts.append(edef["tenant_expr"] + " IN (" + org_placeholders + ")")
    params.extend(sorted_orgs)

    # Filter clauses (parameterized)
    for f in spec["filters"]:
        expr = avail[f["column"]]["expr"]
        op = f["op"]
        val = f["value"]
        if op == "=":
            where_parts.append(expr + " = ?")
            params.append(val)
        elif op == "!=":
            where_parts.append("(" + expr + " IS NULL OR " + expr + " != ?)")
            params.append(val)
        elif op == "contains":
            where_parts.append("LOWER(CAST(" + expr + " AS TEXT)) LIKE ? ESCAPE '\\'")
            params.append("%" + _escape_like(str(val).lower()) + "%")
        elif op in (">", "<", ">=", "<="):
            where_parts.append(expr + " " + op + " ?")
            params.append(val)
        elif op == "in":
            ph = ", ".join("?" for _ in val)
            where_parts.append(expr + " IN (" + ph + ")")
            params.extend(val)
        elif op == "is_null":
            where_parts.append("(" + expr + " IS NULL OR CAST(" + expr + " AS TEXT) = '')")
        elif op == "is_not_null":
            where_parts.append("(" + expr + " IS NOT NULL AND CAST(" + expr + " AS TEXT) != '')")

    # Sort clauses (SQL-side for DB columns; calculated columns sorted post-fetch in Python)
    order_parts: list[str] = []
    for s in spec["sort"]:
        if s["column"] in avail:
            direction = "DESC" if s["dir"] == "desc" else "ASC"
            order_parts.append(avail[s["column"]]["expr"] + " " + direction)
    if not order_parts:
        def_expr, def_dir = edef["default_sort"]
        order_parts.append(def_expr + " " + def_dir)

    # Fetch limit + 1 to detect truncation accurately
    sql_parts = [
        "SELECT ",
        ", ".join(select_parts),
        " FROM ",
        " ".join(from_parts),
        " WHERE ",
        " AND ".join(where_parts),
        " ORDER BY ",
        ", ".join(order_parts),
        " LIMIT ?",
    ]
    params.append(int(limit) + 1)
    return "".join(sql_parts), params, fetch_cols


def _parse_iso_date(val: Any) -> Optional[dt.date]:
    if val is None:
        return None
    s = str(val).strip()
    if len(s) < 10:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def _to_float(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _evaluate_calc_column(calc: dict[str, Any], row: dict[str, Any], today: dt.date) -> Any:
    fn = calc["fn"]
    args = calc["args"]
    if fn == "days_until":
        d = _parse_iso_date(row.get(args[0]))
        if d is None:
            return None
        return (d - today).days
    if fn == "pct":
        num = _to_float(row.get(args[0]))
        den = _to_float(row.get(args[1]))
        if num is None or den is None or den == 0.0:
            return None
        return round((num / den) * 100.0, 2)
    if fn == "diff":
        a = _to_float(row.get(args[0]))
        b = _to_float(row.get(args[1]))
        if a is None or b is None:
            return None
        return round(a - b, 4)
    if fn == "coalesce":
        v = row.get(args[0])
        if v is not None and str(v) != "":
            return v
        return args[1]
    return None


def execute_report(
    *,
    base_entity: str,
    joins: list[str] | None = None,
    columns: list[str] | None = None,
    calc_columns: list[dict[str, Any]] | None = None,
    filters: list[dict[str, Any]] | None = None,
    sort: list[dict[str, Any]] | None = None,
    allowed_orgs: set[int],
    allow_sensitive: bool = False,
    limit: int = MAX_PREVIEW_ROWS,
    max_cap: int = MAX_PREVIEW_ROWS,
    today: Optional[dt.date] = None,
) -> dict[str, Any]:
    effective_limit = max(1, min(int(limit), int(max_cap)))
    spec = _validate_and_normalize_spec(
        base_entity=base_entity,
        joins=joins,
        columns=columns,
        calc_columns=calc_columns,
        filters=filters,
        sort=sort,
        allow_sensitive=allow_sensitive,
    )
    sql, params, fetch_cols = _compile_query(spec, allowed_orgs=allowed_orgs, limit=effective_limit)

    deadline = time.monotonic() + QUERY_TIMEOUT_SECS

    def _check_timeout() -> int:
        return 1 if time.monotonic() > deadline else 0

    raw_rows: list[Any] = []
    with conn() as c:
        c.set_progress_handler(_check_timeout, 5000)
        try:
            cur = c.execute(sql, params)
            raw_rows = cur.fetchall()
        except Exception as exc:
            if "interrupted" in str(exc).lower():
                raise ReportBuilderError("Report query timed out; narrow your filters") from exc
            raise
        finally:
            c.set_progress_handler(None, 0)

    truncated = len(raw_rows) > effective_limit
    if truncated:
        raw_rows = raw_rows[:effective_limit]

    ref_today = today or dt.date.today()
    out_rows: list[dict[str, Any]] = []
    for rr in raw_rows:
        full_map = {fetch_cols[idx]: rr[idx] for idx in range(len(fetch_cols))}
        row_out = {ckey: full_map[ckey] for ckey in spec["columns"]}
        for calc in spec["calc_columns"]:
            row_out[calc["name"]] = _evaluate_calc_column(calc, full_map, ref_today)
        out_rows.append(row_out)

    # If user sorted on a calculated column, apply stable Python sort
    calc_sorts = [s for s in spec["sort"] if s["column"] not in spec["avail"]]
    for s in reversed(calc_sorts):
        col_name = s["column"]
        reverse = s["dir"] == "desc"
        out_rows.sort(
            key=lambda r: (r.get(col_name) is None, r.get(col_name) if r.get(col_name) is not None else ""),
            reverse=reverse,
        )

    avail = spec["avail"]
    col_meta: list[dict[str, Any]] = [
        {"key": ckey, "label": avail[ckey]["label"], "type": avail[ckey]["type"], "calculated": False}
        for ckey in spec["columns"]
    ]
    for calc in spec["calc_columns"]:
        ctype = "number" if calc["fn"] in ("days_until", "pct", "diff") else "text"
        col_meta.append({"key": calc["name"], "label": calc["label"], "type": ctype, "calculated": True})

    return {
        "base_entity": spec["base_entity"],
        "joins": spec["joins"],
        "columns": col_meta,
        "rows": out_rows,
        "count": len(out_rows),
        "truncated": truncated,
        "limit": effective_limit,
        "generated_utc": now(),
    }


# ---------------- Export Renderers (Formula-Injection Safe) ----------------
def render_export(
    result: dict[str, Any],
    fmt: str,
    title: str,
    actor: str,
) -> tuple[bytes, str, str]:
    fmt_l = (fmt or "csv").strip().lower()
    if fmt_l not in ALLOWED_FORMATS:
        raise ReportBuilderError(f"Unsupported export format: {fmt!r}")

    cols = result["columns"]
    rows = result["rows"]
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", (title or "custom_report").strip()).strip("_")[:48] or "custom_report"
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M")
    base = f"{safe_slug}_{stamp}"

    if fmt_l == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([safe_cell(c["label"]) for c in cols])
        for r in rows:
            writer.writerow([safe_cell(r.get(c["key"])) for c in cols])
        body = buf.getvalue().encode("utf-8")
        return body, "text/csv; charset=utf-8", base + ".csv"

    if fmt_l == "json":
        doc = {
            "report": safe_slug,
            "title": title,
            "base_entity": result["base_entity"],
            "joins": result["joins"],
            "generated_utc": result["generated_utc"],
            "columns": cols,
            "rows": rows,
            "count": result["count"],
            "truncated": result["truncated"],
        }
        return json.dumps(doc, default=str, ensure_ascii=False, indent=2).encode("utf-8"), "application/json", base + ".json"

    if fmt_l == "xlsx":
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill

        wb = Workbook()
        ws = wb.active
        ws.title = safe_slug[:30] or "Report"
        ws.append([safe_cell(c["label"]) for c in cols])
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F3A5F")
        for r in rows:
            out_row = []
            for c in cols:
                v = safe_cell(r.get(c["key"]))
                if isinstance(v, str) and len(v) > 32000:
                    v = v[:32000] + " ... (truncated)"
                out_row.append(v)
            ws.append(out_row)
        ws.auto_filter.ref = ws.dimensions
        ws.freeze_panes = "A2"
        about = wb.create_sheet("About")
        for k, v in (
            ("Report", safe_cell(title)),
            ("Base Entity", result["base_entity"]),
            ("Generated By", safe_cell(actor)),
            ("Generated (UTC)", result["generated_utc"]),
            ("Rows", result["count"]),
            ("Truncated", "yes" if result["truncated"] else "no"),
        ):
            about.append([k, v])
        bio = io.BytesIO()
        wb.save(bio)
        return (
            bio.getvalue(),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            base + ".xlsx",
        )

    # PDF via MMIT's offline reportlab builder
    from .. import exports_pdf

    pdf_cols = [SimpleNamespace(key=c["key"], label=c["label"], type=c.get("type", "text"), width=0) for c in cols]
    csv_digest = hashlib.sha256(
        json.dumps(rows, default=str, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]
    meta = {
        "title": title,
        "key": safe_slug,
        "filters": [],
        "user": actor,
        "who": actor,
        "generated_utc": result["generated_utc"],
        "generated_local": result["generated_utc"],
        "version": "custom-report",
        "build": "",
        "marking": "",
        "count": result["count"],
        "rows": result["count"],
        "truncated": result["truncated"],
        "digest": csv_digest,
    }
    return exports_pdf.build(pdf_cols, rows, meta), "application/pdf", base + ".pdf"


# ---------------- Saved Custom Reports CRUD & RBAC ----------------
def _json_loads_list(raw: Any) -> list[Any]:
    if not raw:
        return []
    try:
        v = json.loads(raw) if isinstance(raw, str) else raw
        return v if isinstance(v, list) else []
    except Exception:
        return []


def _deserialize_saved(row: Any) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "org_id": int(row["org_id"]),
        "name": row["name"],
        "description": row["description"] or "",
        "base_entity": row["base_entity"],
        "joins": _json_loads_list(row["joins_json"]),
        "columns": _json_loads_list(row["columns_json"]),
        "calc_columns": _json_loads_list(row["calc_columns_json"]),
        "filters": _json_loads_list(row["filters_json"]),
        "sort": _json_loads_list(row["sort_json"]),
        "visibility": row["visibility"],
        "allowed_roles": _json_loads_list(row["allowed_roles_json"]),
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _user_roles(u: dict[str, Any]) -> set[str]:
    g = u.get("groups") or ""
    if isinstance(g, str):
        return {x.strip() for x in g.split(",") if x.strip()}
    return {str(x).strip() for x in g if str(x).strip()}


def _user_can_view_sensitive(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    return bool(_user_roles(u) & SENSITIVE_ROLES)


def _user_allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs")
        orgs = {int(r["id"]) for r in rows}
        return orgs or {1}
    rows = ten.q_raw("SELECT org_id FROM org_members WHERE username=?", (u.get("username", ""),))
    if rows:
        return {int(r["org_id"]) for r in rows}
    if u.get("org_id") is not None:
        return {int(u["org_id"])}
    return {1}


def _user_can_see_report(rec: dict[str, Any], u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    if int(rec["org_id"]) not in _user_allowed_orgs(u):
        return False
    vis = rec["visibility"]
    if rec["created_by"] == u.get("username"):
        return True
    if vis == "org":
        return not nav.is_customer_only(u)
    if vis == "role":
        roles = _user_roles(u)
        if roles & ADMIN_ROLES:
            return True
        return bool(roles & set(rec.get("allowed_roles") or []))
    # private: creator or org admin
    return bool(_user_roles(u) & ADMIN_ROLES)


def _user_can_modify_report(rec: dict[str, Any], u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    if int(rec["org_id"]) not in _user_allowed_orgs(u):
        return False
    if rec["created_by"] == u.get("username"):
        return True
    return bool(_user_roles(u) & ADMIN_ROLES)


def save_custom_report(
    *,
    org_id: int,
    name: str,
    description: str = "",
    base_entity: str,
    joins: list[str] | None = None,
    columns: list[str] | None = None,
    calc_columns: list[dict[str, Any]] | None = None,
    filters: list[dict[str, Any]] | None = None,
    sort: list[dict[str, Any]] | None = None,
    visibility: str = "private",
    allowed_roles: list[str] | None = None,
    created_by: str,
    allow_sensitive: bool = False,
    report_id: Optional[int] = None,
) -> dict[str, Any]:
    clean_name = (name or "").strip()
    if not clean_name or len(clean_name) > 120:
        raise ReportBuilderError("Report name must be 1 to 120 characters")
    clean_desc = (description or "").strip()[:500]
    vis = (visibility or "private").strip().lower()
    if vis not in ALLOWED_VISIBILITIES:
        raise ReportBuilderError(f"Invalid visibility: {visibility!r}")

    roles_list = [r for r in (allowed_roles or []) if isinstance(r, str) and r in GROUPS]
    if vis == "role" and not roles_list:
        raise ReportBuilderError("Role-scoped reports must specify at least one valid role")

    norm = _validate_and_normalize_spec(
        base_entity=base_entity,
        joins=joins,
        columns=columns,
        calc_columns=calc_columns,
        filters=filters,
        sort=sort,
        allow_sensitive=allow_sensitive,
    )
    ts = now()
    if report_id is not None:
        ex(
            "UPDATE custom_reports SET name=?, description=?, base_entity=?, joins_json=?, "
            "columns_json=?, calc_columns_json=?, filters_json=?, sort_json=?, "
            "visibility=?, allowed_roles_json=?, updated_at=? WHERE id=? AND org_id=?",
            (
                clean_name,
                clean_desc,
                norm["base_entity"],
                json.dumps(norm["joins"]),
                json.dumps(norm["columns"]),
                json.dumps(norm["calc_columns"]),
                json.dumps(norm["filters"]),
                json.dumps(norm["sort"]),
                vis,
                json.dumps(roles_list),
                ts,
                int(report_id),
                int(org_id),
            ),
        )
        rid = int(report_id)
    else:
        with conn() as c:
            cur = c.execute(
                "INSERT INTO custom_reports(org_id, name, description, base_entity, joins_json, "
                "columns_json, calc_columns_json, filters_json, sort_json, visibility, "
                "allowed_roles_json, created_by, created_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    int(org_id),
                    clean_name,
                    clean_desc,
                    norm["base_entity"],
                    json.dumps(norm["joins"]),
                    json.dumps(norm["columns"]),
                    json.dumps(norm["calc_columns"]),
                    json.dumps(norm["filters"]),
                    json.dumps(norm["sort"]),
                    vis,
                    json.dumps(roles_list),
                    created_by,
                    ts,
                    ts,
                ),
            )
            rid = int(cur.lastrowid)
    row = q("SELECT * FROM custom_reports WHERE id=?", (rid,), one=True)
    return _deserialize_saved(row)


def list_saved_reports_for_user(u: dict[str, Any]) -> list[dict[str, Any]]:
    allowed = _user_allowed_orgs(u)
    if not allowed:
        return []
    rows = [
        r for r in ten.q_raw("SELECT * FROM custom_reports ORDER BY updated_at DESC, id DESC")
        if int(r["org_id"]) in allowed
    ]
    out = []
    for r in rows:
        rec = _deserialize_saved(r)
        if _user_can_see_report(rec, u):
            out.append(rec)
    return out


def get_saved_report_by_id(rid: int) -> Optional[dict[str, Any]]:
    row = ten.q_raw("SELECT * FROM custom_reports WHERE id=?", (int(rid),))
    if not row:
        return None
    return _deserialize_saved(row[0])


def delete_saved_report(rid: int, org_id: int) -> bool:
    with conn() as c:
        cur = c.execute("DELETE FROM custom_reports WHERE id=? AND org_id=?", (int(rid), int(org_id)))
        return cur.rowcount > 0


# ---------------- UI Auth & Form Parsing Helpers ----------------
def _require_builder_user(u: dict[str, Any]) -> None:
    if nav.is_customer_only(u):
        raise HTTPException(403, "Custom Report Builder is not available for customer-only accounts")


def _parse_json_field(raw: str, default: Any, label: str) -> Any:
    s = (raw or "").strip()
    if not s:
        return default
    try:
        return json.loads(s)
    except Exception as exc:
        raise ReportBuilderError(f"Invalid JSON in {label}") from exc


def _extract_builder_form(form: Any) -> dict[str, Any]:
    base_entity = str(form.get("base_entity") or "assets").strip()
    joins = [str(v).strip() for v in form.getlist("joins") if str(v).strip()]
    columns = [str(v).strip() for v in form.getlist("columns") if str(v).strip()]
    calc_columns = _parse_json_field(str(form.get("calc_columns_json") or ""), [], "calculated columns")
    filters = _parse_json_field(str(form.get("filters_json") or ""), [], "filters")
    sort = _parse_json_field(str(form.get("sort_json") or ""), [], "sort")

    # Also support single-row quick filter / calc / sort form fields from CSP-safe HTML form
    f_col = str(form.get("filter_column") or "").strip()
    f_op = str(form.get("filter_op") or "").strip()
    f_val = str(form.get("filter_value") or "").strip()
    if f_col and f_op:
        filters.append({"column": f_col, "op": f_op, "value": f_val if f_op not in ("is_null", "is_not_null") else None})

    c_name = str(form.get("calc_name") or "").strip()
    c_fn = str(form.get("calc_fn") or "").strip()
    c_arg1 = str(form.get("calc_arg1") or "").strip()
    c_arg2 = str(form.get("calc_arg2") or "").strip()
    if c_name and c_fn and c_arg1:
        c_args = [c_arg1] if c_fn == "days_until" else [c_arg1, c_arg2]
        calc_columns.append({"name": c_name, "label": c_name, "fn": c_fn, "args": c_args})

    s_col = str(form.get("sort_column") or "").strip()
    s_dir = str(form.get("sort_dir") or "asc").strip().lower()
    if s_col:
        sort.append({"column": s_col, "dir": s_dir})

    return {
        "base_entity": base_entity,
        "joins": joins,
        "columns": columns,
        "calc_columns": calc_columns,
        "filters": filters,
        "sort": sort,
    }


def _render_builder_page(
    request: Request,
    u: dict[str, Any],
    *,
    state: dict[str, Any],
    saved_report: Optional[dict[str, Any]] = None,
    preview: Optional[dict[str, Any]] = None,
    error: str = "",
    msg: str = "",
) -> HTMLResponse:
    allow_sens = _user_can_view_sensitive(u)
    schema = get_schema_metadata(allow_sensitive=allow_sens)
    base = state.get("base_entity") or "assets"
    if base not in schema["entities"]:
        base = "assets"
    avail_joins = [j for j in schema["joins"].values() if j["base"] == base]
    selected_joins = [j for j in (state.get("joins") or []) if j in schema["joins"] and schema["joins"][j]["base"] == base]

    avail_cols = list(schema["entities"][base]["columns"])
    for jkey in selected_joins:
        avail_cols.extend(schema["joins"][jkey]["columns"])

    saved_list = list_saved_reports_for_user(u)
    return render(
        request,
        "report_builder.html",
        u,
        schema=schema,
        base_entity=base,
        avail_joins=avail_joins,
        selected_joins=selected_joins,
        avail_cols=avail_cols,
        selected_cols=state.get("columns") or [],
        calc_columns=state.get("calc_columns") or [],
        filters=state.get("filters") or [],
        sort=state.get("sort") or [],
        saved_report=saved_report,
        saved_list=saved_list,
        preview=preview,
        roles=list(VIEW_ROLES),
        error=error,
        msg=msg,
    )


# ---------------- UI Routes ----------------
@router.get("/reports/builder", response_class=HTMLResponse)
def ui_report_builder(request: Request, entity: str = "assets", msg: str = "", u=Depends(user)):
    _require_builder_user(u)
    base = entity if entity in ENTITIES else "assets"
    state = {"base_entity": base, "joins": [], "columns": [], "calc_columns": [], "filters": [], "sort": []}
    return _render_builder_page(request, u, state=state, msg=msg)


@router.get("/reports/builder/{rid}", response_class=HTMLResponse)
def ui_report_builder_detail(request: Request, rid: int, msg: str = "", u=Depends(user)):
    _require_builder_user(u)
    rec = get_saved_report_by_id(rid)
    if not rec:
        raise HTTPException(404, "Saved custom report not found")
    if int(rec["org_id"]) not in _user_allowed_orgs(u) and not u.get("is_platform_admin"):
        raise HTTPException(404, "Saved custom report not found")
    if not _user_can_see_report(rec, u):
        raise HTTPException(403, "You do not have permission to view this saved report")

    preview = None
    error = ""
    try:
        preview = execute_report(
            base_entity=rec["base_entity"],
            joins=rec["joins"],
            columns=rec["columns"],
            calc_columns=rec["calc_columns"],
            filters=rec["filters"],
            sort=rec["sort"],
            allowed_orgs={int(rec["org_id"])},
            allow_sensitive=_user_can_view_sensitive(u),
            limit=MAX_PREVIEW_ROWS,
            max_cap=MAX_PREVIEW_ROWS,
        )
    except ReportBuilderError as exc:
        error = str(exc)

    return _render_builder_page(request, u, state=rec, saved_report=rec, preview=preview, error=error, msg=msg)


@router.post("/reports/builder/preview", response_class=HTMLResponse)
async def ui_report_builder_preview(request: Request, u=Depends(user)):
    _require_builder_user(u)
    form = await request.form()
    error = ""
    preview = None
    try:
        state = _extract_builder_form(form)
        preview = execute_report(
            base_entity=state["base_entity"],
            joins=state["joins"],
            columns=state["columns"],
            calc_columns=state["calc_columns"],
            filters=state["filters"],
            sort=state["sort"],
            allowed_orgs=_user_allowed_orgs(u),
            allow_sensitive=_user_can_view_sensitive(u),
            limit=MAX_PREVIEW_ROWS,
            max_cap=MAX_PREVIEW_ROWS,
        )
    except ReportBuilderError as exc:
        state = {
            "base_entity": str(form.get("base_entity") or "assets"),
            "joins": list(form.getlist("joins")),
            "columns": list(form.getlist("columns")),
            "calc_columns": [],
            "filters": [],
            "sort": [],
        }
        error = str(exc)
    return _render_builder_page(request, u, state=state, preview=preview, error=error)


@router.post("/reports/builder/save")
async def ui_report_builder_save(request: Request, u=Depends(user)):
    _require_builder_user(u)
    form = await request.form()
    rid_raw = str(form.get("report_id") or "").strip()
    report_id = int(rid_raw) if rid_raw.isdigit() else None
    target_org = int(u.get("current_org") or min(_user_allowed_orgs(u)))

    if report_id is not None:
        existing = get_saved_report_by_id(report_id)
        if not existing:
            raise HTTPException(404, "Saved report not found")
        if not _user_can_modify_report(existing, u):
            raise HTTPException(403, "Only the report owner or an Admin may update this report")
        target_org = int(existing["org_id"])

    try:
        state = _extract_builder_form(form)
        rec = save_custom_report(
            org_id=target_org,
            name=str(form.get("name") or ""),
            description=str(form.get("description") or ""),
            base_entity=state["base_entity"],
            joins=state["joins"],
            columns=state["columns"],
            calc_columns=state["calc_columns"],
            filters=state["filters"],
            sort=state["sort"],
            visibility=str(form.get("visibility") or "private"),
            allowed_roles=[str(r).strip() for r in form.getlist("allowed_roles") if str(r).strip()],
            created_by=u["username"],
            allow_sensitive=_user_can_view_sensitive(u),
            report_id=report_id,
        )
    except ReportBuilderError as exc:
        raise HTTPException(400, str(exc))

    audit(u, f"custom report {'updated' if report_id else 'saved'}: #{rec['id']} {rec['name']} ({rec['visibility']})")
    return RedirectResponse(f"/reports/builder/{rec['id']}?msg=Report+saved", 303)


@router.post("/reports/builder/{rid}/delete")
def ui_report_builder_delete(request: Request, rid: int, u=Depends(user)):
    _require_builder_user(u)
    rec = get_saved_report_by_id(rid)
    if not rec:
        raise HTTPException(404, "Saved custom report not found")
    if int(rec["org_id"]) not in _user_allowed_orgs(u) and not u.get("is_platform_admin"):
        raise HTTPException(404, "Saved custom report not found")
    if not _user_can_modify_report(rec, u):
        raise HTTPException(403, "Only the report owner or an Admin may delete this report")
    delete_saved_report(rid, int(rec["org_id"]))
    audit(u, f"custom report deleted: #{rid} {rec['name']}")
    return RedirectResponse("/reports/builder?msg=Report+deleted", 303)


@router.post("/reports/builder/export")
async def ui_report_builder_export(request: Request, u=Depends(user)):
    _require_builder_user(u)
    form = await request.form()
    fmt = str(form.get("fmt") or "csv").strip().lower()
    title = str(form.get("name") or "Custom Report").strip()
    try:
        state = _extract_builder_form(form)
        result = execute_report(
            base_entity=state["base_entity"],
            joins=state["joins"],
            columns=state["columns"],
            calc_columns=state["calc_columns"],
            filters=state["filters"],
            sort=state["sort"],
            allowed_orgs=_user_allowed_orgs(u),
            allow_sensitive=_user_can_view_sensitive(u),
            limit=MAX_EXPORT_ROWS,
            max_cap=MAX_EXPORT_ROWS,
        )
        data, media_type, filename = render_export(result, fmt, title, u["username"])
    except ReportBuilderError as exc:
        raise HTTPException(400, str(exc))
    audit(u, f"custom report exported ({fmt}, {result['count']} rows): {state['base_entity']}")
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/reports/builder/{rid}/export")
def ui_saved_report_export(request: Request, rid: int, fmt: str = "csv", u=Depends(user)):
    _require_builder_user(u)
    rec = get_saved_report_by_id(rid)
    if not rec:
        raise HTTPException(404, "Saved custom report not found")
    if int(rec["org_id"]) not in _user_allowed_orgs(u) and not u.get("is_platform_admin"):
        raise HTTPException(404, "Saved custom report not found")
    if not _user_can_see_report(rec, u):
        raise HTTPException(403, "You do not have permission to export this saved report")
    try:
        result = execute_report(
            base_entity=rec["base_entity"],
            joins=rec["joins"],
            columns=rec["columns"],
            calc_columns=rec["calc_columns"],
            filters=rec["filters"],
            sort=rec["sort"],
            allowed_orgs={int(rec["org_id"])},
            allow_sensitive=_user_can_view_sensitive(u),
            limit=MAX_EXPORT_ROWS,
            max_cap=MAX_EXPORT_ROWS,
        )
        data, media_type, filename = render_export(result, fmt, rec["name"], u["username"])
    except ReportBuilderError as exc:
        raise HTTPException(400, str(exc))
    audit(u, f"saved custom report #{rid} exported ({fmt}, {result['count']} rows)")
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/reports/builder/{rid}/schedule")
def ui_saved_report_schedule(
    request: Request,
    rid: int,
    fmt: str = Form("csv"),
    freq: str = Form("weekly"),
    at_time: str = Form("08:00"),
    u=Depends(user),
):
    _require_builder_user(u)
    rec = get_saved_report_by_id(rid)
    if not rec:
        raise HTTPException(404, "Saved custom report not found")
    if int(rec["org_id"]) not in _user_allowed_orgs(u) and not u.get("is_platform_admin"):
        raise HTTPException(404, "Saved custom report not found")
    if not _user_can_see_report(rec, u):
        raise HTTPException(403, "You do not have permission to schedule this saved report")

    fmt_l = fmt.strip().lower()
    if fmt_l not in ALLOWED_FORMATS:
        raise HTTPException(400, "Invalid export format")
    freq_l = freq.strip().lower()
    if freq_l not in ("daily", "weekly", "monthly"):
        raise HTTPException(400, "Frequency must be daily, weekly, or monthly")
    if not re.match(r"^\d{2}:\d{2}$", at_time.strip()):
        at_time = "08:00"
    hh, mm = at_time.strip().split(":")
    cron_map = {
        "daily": f"{int(mm)} {int(hh)} * * *",
        "weekly": f"{int(mm)} {int(hh)} * * 1",
        "monthly": f"{int(mm)} {int(hh)} 1 * *",
    }
    ts = now()
    ex(
        "INSERT INTO rs_schedules(name, owner, org_id, report_key, params, fmt, freq, at_time, "
        "cron, tz, to_email, recipients, to_archive, retention_days, keep_max, enabled, created, updated) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            f"Custom: {rec['name']}"[:120],
            u["username"],
            int(rec["org_id"]),
            f"custom_report:{rec['id']}",
            json.dumps({"custom_report_id": rec["id"]}),
            fmt_l,
            freq_l,
            at_time.strip(),
            cron_map[freq_l],
            "UTC",
            0,
            "",
            1,
            90,
            50,
            1,
            ts,
            ts,
        ),
    )
    audit(u, f"scheduled custom report #{rid} ({freq_l} {fmt_l})")
    return RedirectResponse(f"/reports/builder/{rid}?msg=Schedule+created", 303)


# ---------------- /api/v1/ Models & Columns ----------------
COLS_SAVED_REPORTS = [
    ("id", "Saved custom report ID"),
    ("org_id", "Organization ID"),
    ("name", "Report name"),
    ("description", "Report description"),
    ("base_entity", "Primary allowlisted entity"),
    ("visibility", "Visibility scope (private, role, org)"),
    ("created_by", "Creator username or API client"),
    ("updated_at", "Last updated timestamp (UTC)"),
]

COLS_PREVIEW = [
    ("base_entity", "Primary allowlisted entity"),
    ("count", "Number of rows returned"),
    ("truncated", "Whether additional rows exist beyond limit"),
    ("limit", "Applied row cap"),
    ("generated_utc", "Execution timestamp (UTC)"),
]


class ReportPreviewIn(BaseModel):
    base_entity: str = Field(..., description="Allowlisted base entity key")
    joins: list[str] = Field(default_factory=list, description="Allowlisted safe join keys")
    columns: list[str] = Field(default_factory=list, description="Allowlisted column keys")
    calc_columns: list[dict[str, Any]] = Field(default_factory=list, description="Bounded calculated column definitions")
    filters: list[dict[str, Any]] = Field(default_factory=list, description="Allowlisted filter rows")
    sort: list[dict[str, str]] = Field(default_factory=list, description="Allowlisted sort keys")
    limit: int = Field(default=MAX_PREVIEW_ROWS, ge=1, le=MAX_PREVIEW_ROWS)
    org_id: Optional[int] = Field(default=None, description="Optional customer organization ID within token scope")


class SavedReportIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    base_entity: str = Field(..., description="Allowlisted base entity key")
    joins: list[str] = Field(default_factory=list)
    columns: list[str] = Field(default_factory=list)
    calc_columns: list[dict[str, Any]] = Field(default_factory=list)
    filters: list[dict[str, Any]] = Field(default_factory=list)
    sort: list[dict[str, str]] = Field(default_factory=list)
    visibility: str = Field(default="private")
    allowed_roles: list[str] = Field(default_factory=list)
    org_id: Optional[int] = Field(default=None)


def _token_allowed_orgs(tok: dict[str, Any]) -> set[int]:
    if tok.get("org_id") is not None:
        return {int(tok["org_id"])}
    orgs = tok.get("orgs")
    if orgs:
        return {int(o) for o in orgs}
    rows = ten.q_raw("SELECT id FROM orgs")
    return {int(r["id"]) for r in rows} or {1}


def _token_scopes(tok: dict[str, Any]) -> set[str]:
    sc = tok.get("scopes") or ""
    if isinstance(sc, str):
        return set(sc.replace(",", " ").split())
    return set(sc)


def _token_has_pii(tok: dict[str, Any]) -> bool:
    return "pii:read" in _token_scopes(tok)


def _token_roles(tok: dict[str, Any]) -> set[str]:
    return set(tok.get("roles") or [])


def _token_can_see_saved(rec: dict[str, Any], tok: dict[str, Any]) -> bool:
    if int(rec["org_id"]) not in _token_allowed_orgs(tok):
        return False
    vis = rec["visibility"]
    if vis == "org":
        return True
    actor = f"api:{tok.get('client_id', '')}"
    if rec["created_by"] == actor:
        return True
    if vis == "role":
        roles = _token_roles(tok)
        if not roles:
            # Tokens without explicit role claims only see org-wide or own reports unless Admin
            return False
        return bool(roles & (set(rec.get("allowed_roles") or []) | ADMIN_ROLES))
    # private: owner only
    return False


# ---------------- /api/v1/ Endpoints ----------------
@router.get("/api/v1/report-builder/schema")
def api_report_builder_schema(request: Request):
    tok = ten.api_auth(request, "reports:read")
    meta = get_schema_metadata(allow_sensitive=_token_has_pii(tok))
    apiq.log_read(tok, "report-builder schema", len(meta["entities"]))
    return meta


@router.get("/api/v1/report-builder/saved")
def api_list_saved_reports(request: Request):
    tok = ten.api_auth(request, "reports:read")
    allowed = _token_allowed_orgs(tok)
    rows = [
        r for r in ten.q_raw("SELECT * FROM custom_reports ORDER BY updated_at DESC, id DESC")
        if int(r["org_id"]) in allowed
    ]
    visible = []
    for r in rows:
        rec = _deserialize_saved(r)
        if _token_can_see_saved(rec, tok):
            visible.append(rec)
    return apiq.listing_py(
        request,
        tok,
        "Saved custom reports",
        visible,
        COLS_SAVED_REPORTS,
        tuple(c[0] for c in COLS_SAVED_REPORTS),
    )


@router.get("/api/v1/report-builder/saved/{rid}")
def api_get_saved_report(request: Request, rid: int):
    tok = ten.api_auth(request, "reports:read")
    rec = get_saved_report_by_id(rid)
    if not rec:
        raise apiq.ApiError(404, "not_found", "Saved custom report not found")
    if int(rec["org_id"]) not in _token_allowed_orgs(tok):
        raise apiq.ApiError(404, "not_found", "Saved custom report not found")
    if not _token_can_see_saved(rec, tok):
        raise apiq.ApiError(403, "forbidden", "Token does not have access to this saved report")
    apiq.log_read(tok, f"saved custom report {rid}", 1)
    return rec


@router.post("/api/v1/report-builder/preview")
def api_preview_report(request: Request, body: ReportPreviewIn):
    tok = ten.api_auth(request, "reports:read")
    allowed = _token_allowed_orgs(tok)
    if body.org_id is not None:
        if int(body.org_id) not in allowed:
            raise apiq.ApiError(403, "forbidden", "Requested customer is outside token scope")
        scoped_orgs = {int(body.org_id)}
    else:
        scoped_orgs = allowed
    try:
        res = execute_report(
            base_entity=body.base_entity,
            joins=body.joins,
            columns=body.columns,
            calc_columns=body.calc_columns,
            filters=body.filters,
            sort=body.sort,
            allowed_orgs=scoped_orgs,
            allow_sensitive=_token_has_pii(tok),
            limit=body.limit,
            max_cap=MAX_PREVIEW_ROWS,
        )
    except ReportBuilderError as exc:
        raise apiq.ApiError(400, "invalid_report_query", str(exc))
    apiq.log_read(tok, f"report-builder preview {body.base_entity}", res["count"])
    return res


@router.post("/api/v1/report-builder/saved", status_code=201)
def api_create_saved_report(request: Request, body: SavedReportIn):
    tok = ten.api_auth(request, "reports:write")
    allowed = _token_allowed_orgs(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is None:
        target_org = min(allowed)
    if int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested customer is outside token scope")
    try:
        rec = save_custom_report(
            org_id=int(target_org),
            name=body.name,
            description=body.description,
            base_entity=body.base_entity,
            joins=body.joins,
            columns=body.columns,
            calc_columns=body.calc_columns,
            filters=body.filters,
            sort=body.sort,
            visibility=body.visibility,
            allowed_roles=body.allowed_roles,
            created_by=f"api:{tok['client_id']}",
            allow_sensitive=_token_has_pii(tok),
        )
    except ReportBuilderError as exc:
        raise apiq.ApiError(400, "invalid_report_spec", str(exc))
    return rec


@router.delete("/api/v1/report-builder/saved/{rid}")
def api_delete_saved_report(request: Request, rid: int):
    tok = ten.api_auth(request, "reports:write")
    allowed = _token_allowed_orgs(tok)
    rec = get_saved_report_by_id(rid)
    if not rec or int(rec["org_id"]) not in allowed:
        raise apiq.ApiError(404, "not_found", "Saved custom report not found")
    actor = f"api:{tok['client_id']}"
    is_owner = rec["created_by"] == actor
    is_admin = bool(_token_roles(tok) & ADMIN_ROLES) or "admin:read" in _token_scopes(tok)
    if not (is_owner or is_admin):
        raise apiq.ApiError(403, "forbidden", "Only the report creator or an Admin may delete this report")
    delete_saved_report(rid, int(rec["org_id"]))
    return {"deleted": True, "id": int(rid)}


# ── Pillar 162: Custom Report Builder Governance & PII Guardrails ──────────
def audit_custom_report_builder() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone, timedelta

    cutoff_180d = (datetime.now(timezone.utc) - timedelta(days=180)).strftime("%Y-%m-%d")
    findings = []
    try:
        reports = _q("SELECT id, name, base_entity, columns_json, visibility, allowed_roles_json, created_by, updated_at FROM custom_reports")
    except Exception:
        reports = []

    from . import hr as _hr_privacy
    sensitive_entities = {"users", "people", "credentials", "secrets", "pam_checkouts", "audit_log"} | _hr_privacy.SENSITIVE_REPORT_ENTITIES
    broad_vis = {"public", "org", "shared", "all", "everyone"}

    sensitive_broad = []
    unrestricted_shared = []
    stale_reports = []
    empty_cols = []
    for r in reports:
        vis = str(r.get("visibility") or "private").strip().lower()
        ent = str(r.get("base_entity") or "").strip().lower()
        roles = str(r.get("allowed_roles_json") or "[]").strip()
        cols = str(r.get("columns_json") or "[]").strip()
        upd = str(r.get("updated_at") or "")
        if vis in broad_vis and ent in sensitive_entities:
            sensitive_broad.append(r)
        if vis in broad_vis and roles in ("", "[]", "null"):
            unrestricted_shared.append(r)
        if upd and upd[:10] < cutoff_180d:
            stale_reports.append(r)
        if cols in ("", "[]", "null"):
            empty_cols.append(r)

    if sensitive_broad:
        findings.append({
            "id": "RBLD-001", "severity": "critical",
            "title": f"{len(sensitive_broad)} custom reports expose sensitive PII/credential entities with broad visibility",
            "detail": f"Reports: {', '.join(str(r.get('name') or r.get('id')) for r in sensitive_broad[:5])}",
            "recommendation": "Restrict sensitive-entity custom reports to private visibility or explicit least-privilege roles.",
        })
    if unrestricted_shared:
        findings.append({
            "id": "RBLD-002", "severity": "high",
            "title": f"{len(unrestricted_shared)} shared/public custom reports have no allowed_roles restriction",
            "detail": f"Reports: {', '.join(str(r.get('name') or r.get('id')) for r in unrestricted_shared[:5])}",
            "recommendation": "Define explicit allowed_roles_json on every non-private custom report.",
        })
    if stale_reports:
        findings.append({
            "id": "RBLD-003", "severity": "low",
            "title": f"{len(stale_reports)} custom reports have not been reviewed or updated in >180 days",
            "detail": f"Reports: {', '.join(str(r.get('name') or r.get('id')) for r in stale_reports[:5])}",
            "recommendation": "Archive or recertify stale custom reports semi-annually.",
        })
    if empty_cols:
        findings.append({
            "id": "RBLD-004", "severity": "low",
            "title": f"{len(empty_cols)} custom reports define zero explicit output columns",
            "detail": f"Reports: {', '.join(str(r.get('name') or r.get('id')) for r in empty_cols[:5])}",
            "recommendation": "Specify explicit column projections to prevent accidental field leakage.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "custom_report_builder",
        "title": "Custom Report Builder Governance & PII Guardrails",
        "framework": "NIST AC-3 / PT-2 / SOC 2 CC6.1",
        "score": score, "grade": grade,
        "summary": {
            "reports_total": len(reports),
            "sensitive_broad_reports": len(sensitive_broad),
            "unrestricted_shared_reports": len(unrestricted_shared),
            "stale_reports": len(stale_reports),
            "empty_column_reports": len(empty_cols),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_custom_report_builder_md(res: dict) -> str:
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
        lines.append("- None. Custom report access controls are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/custom-report-builder-audit")
def api_custom_report_builder_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_custom_report_builder()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_custom_report_builder_md(res), media_type="text/markdown")
    return JSONResponse(res)
