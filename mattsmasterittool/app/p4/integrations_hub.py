"""Unified Integrations Hub: status, health, last success/error, scope, owner, and 1-click test.

Unifies all 12 MMIT connectors in alphabetical order (all off by default):
  Ansible, Cloud Inventory (AWS / Azure / GCP), CrowdStrike Falcon, Itential,
  Jira, Meraki, Okta, PagerDuty, ServiceNow, Slack / Microsoft Teams, SMTP, Splunk.

Strict org tenancy, RBAC, CSRF on web mutations, zero secret leakage in UI/CSV/JSON/API,
and idempotent org-scoped health check history in integrations_hub_checks.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import smtplib
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote, urlparse

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import db
from ..db import conn, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import (
    apiq,
    chatops_itsm,
    enterprise_connectors,
    itential,
    jirapd,
    meraki,
    oidc,
    servicenow,
    tenancy as ten,
)
from .apiq import ApiError

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS integrations_hub_checks(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    connector_key TEXT NOT NULL,
    connector_name TEXT NOT NULL,
    health_state TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 0,
    http_status INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    tested_by TEXT NOT NULL DEFAULT '',
    tested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ihub_checks_org_conn ON integrations_hub_checks(org_id, connector_key, id DESC);
"""

if "integrations_hub_checks" not in ten.ORG_TABLES:
    ten.ORG_TABLES.append("integrations_hub_checks")

VALID_HEALTH_STATES = ("healthy", "degraded", "error", "unconfigured")
_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

# Strictly alphabetical by display name AND key
CONNECTOR_CATALOG: tuple[dict[str, str], ...] = (
    {
        "key": "ansible",
        "name": "Ansible",
        "category": "Automation",
        "config_url": "/integrations/enterprise",
        "scope_type": "org",
    },
    {
        "key": "cloud_inventory",
        "name": "Cloud Inventory (AWS / Azure / GCP)",
        "category": "Cloud",
        "config_url": "/integrations/enterprise",
        "scope_type": "org",
    },
    {
        "key": "crowdstrike",
        "name": "CrowdStrike Falcon",
        "category": "EDR",
        "config_url": "/integrations/enterprise",
        "scope_type": "org",
    },
    {
        "key": "itential",
        "name": "Itential",
        "category": "Automation",
        "config_url": "/integrations/itential",
        "scope_type": "org",
    },
    {
        "key": "jira",
        "name": "Jira",
        "category": "ITSM",
        "config_url": "/integrations/jira-pagerduty",
        "scope_type": "org",
    },
    {
        "key": "meraki",
        "name": "Meraki",
        "category": "Network",
        "config_url": "/integrations/device-sources",
        "scope_type": "org",
    },
    {
        "key": "okta",
        "name": "Okta",
        "category": "Identity",
        "config_url": "/settings/security",
        "scope_type": "platform",
    },
    {
        "key": "pagerduty",
        "name": "PagerDuty",
        "category": "Incident",
        "config_url": "/integrations/jira-pagerduty",
        "scope_type": "org",
    },
    {
        "key": "servicenow",
        "name": "ServiceNow",
        "category": "ITSM",
        "config_url": "/integrations/servicenow",
        "scope_type": "org",
    },
    {
        "key": "slack_teams",
        "name": "Slack / Microsoft Teams",
        "category": "ChatOps",
        "config_url": "/integrations/chatops-itsm",
        "scope_type": "org",
    },
    {
        "key": "smtp",
        "name": "SMTP",
        "category": "Email",
        "config_url": "/settings",
        "scope_type": "platform",
    },
    {
        "key": "splunk",
        "name": "Splunk",
        "category": "SIEM",
        "config_url": "/settings",
        "scope_type": "platform",
    },
)

CONNECTOR_MAP: dict[str, dict[str, str]] = {c["key"]: c for c in CONNECTOR_CATALOG}
CONNECTOR_KEYS: tuple[str, ...] = tuple(c["key"] for c in CONNECTOR_CATALOG)

COLS_INTEGRATION_HEALTH = (
    ("connector_key", "Stable connector identifier", "text"),
    ("connector_name", "Human-readable connector name", "text"),
    ("category", "Connector domain category", "text"),
    ("org_id", "Organization ID scope", "int"),
    ("scope_label", "Organization or platform scope label", "text"),
    ("owner", "Last operator or admin who updated or tested this connector", "text"),
    ("enabled", "Whether live egress or sync is enabled (off by default)", "bool"),
    ("configured", "Whether endpoint or credentials are saved", "bool"),
    ("health_state", "Health state: healthy, degraded, error, or unconfigured", "text"),
    ("last_success_at", "ISO timestamp of last successful check or sync", "text"),
    ("last_error", "Sanitized last error message (never contains secrets)", "text"),
    ("last_checked_at", "ISO timestamp of last health check", "text"),
    ("config_url", "Relative MMIT configuration page URL", "text"),
    ("target_count", "Number of configured targets or providers", "int"),
)
KEEP_INTEGRATION_HEALTH = {c[0] for c in COLS_INTEGRATION_HEALTH}

_SECRET_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{6,}"), r"\1[redacted]"),
    (re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]{6,}"), r"\1[redacted]"),
    (re.compile(r"(?i)(token\s+token=)[A-Za-z0-9._~+/=-]{6,}"), r"\1[redacted]"),
    (re.compile(r"(?i)(splunk\s+)[A-Za-z0-9._~+/=-]{6,}"), r"\1[redacted]"),
    (re.compile(r"gAAAAAB[A-Za-z0-9_-]{16,}"), "[redacted-secret]"),
    (re.compile(r"""(?i)\b(api[_-]?key|token|secret|password|passwd|routing[_-]?key|client[_-]?secret|webhook[_-]?secret)\s*[:=]\s*[^\s,;'"]+"""), r"\1=[redacted]"),
    (re.compile(r"(https?://)([^/@\s:]+):([^/@\s]+)@"), r"\1[redacted]@"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[redacted-email]"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "[redacted-hex]"),
)


def migrate() -> None:
    with conn() as c:
        c.executescript(SCHEMA)
    ten._tables.clear()


def sanitize_message(text: Any, max_len: int = 240) -> str:
    """Strip credentials, tokens, emails, and URLs with auth from any status/error text."""
    s = str(text or "").strip()
    if not s:
        return ""
    s = re.sub(r"[\r\n\t]+", " ", s)
    for rx, repl in _SECRET_PATTERNS:
        s = rx.sub(repl, s)
    s = re.sub(r"\s{2,}", " ", s).strip()
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _DANGEROUS_PREFIXES:
        return "'" + s
    return s


def _setting(key: str, default: str = "") -> str:
    row = q("SELECT v FROM settings WHERE k=?", (key,), one=True)
    return (row or {}).get("v") or default


def _org_name(org_id: int) -> str:
    row = q("SELECT name FROM orgs WHERE id=?", (int(org_id),), one=True)
    return (row or {}).get("name") or f"Org {int(org_id)}"


def _table_exists(name: str) -> bool:
    row = q("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,), one=True)
    return bool(row)


def _latest_hub_check(org_id: int, connector_key: str) -> Optional[dict[str, Any]]:
    if not _table_exists("integrations_hub_checks"):
        return None
    return q(
        "SELECT * FROM integrations_hub_checks WHERE org_id=? AND connector_key=? ORDER BY id DESC LIMIT 1",
        (int(org_id), connector_key),
        one=True,
    )


def _latest_hub_success(org_id: int, connector_key: str) -> str:
    if not _table_exists("integrations_hub_checks"):
        return ""
    row = q(
        "SELECT tested_at FROM integrations_hub_checks WHERE org_id=? AND connector_key=? AND ok=1 ORDER BY id DESC LIMIT 1",
        (int(org_id), connector_key),
        one=True,
    )
    return (row or {}).get("tested_at") or ""


def _record_hub_check(
    org_id: int,
    connector_key: str,
    health_state: str,
    enabled: bool,
    ok: bool,
    http_status: int,
    message: str,
    tested_by: str,
) -> dict[str, Any]:
    meta = CONNECTOR_MAP[connector_key]
    ts = now()
    clean_msg = sanitize_message(message)
    with conn() as c:
        cur = c.execute(
            "INSERT INTO integrations_hub_checks(org_id, connector_key, connector_name, health_state, enabled, ok, http_status, message, tested_by, tested_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                int(org_id),
                connector_key,
                meta["name"],
                health_state if health_state in VALID_HEALTH_STATES else "error",
                1 if enabled else 0,
                1 if ok else 0,
                int(http_status or 0),
                clean_msg,
                (tested_by or "system")[:80],
                ts,
            ),
        )
        check_id = int(cur.lastrowid)
    return {
        "id": check_id,
        "org_id": int(org_id),
        "connector_key": connector_key,
        "connector_name": meta["name"],
        "health_state": health_state,
        "enabled": bool(enabled),
        "ok": bool(ok),
        "http_status": int(http_status or 0),
        "message": clean_msg,
        "tested_by": (tested_by or "system")[:80],
        "tested_at": ts,
    }


def _max_ts(*values: str) -> str:
    cleaned = [v for v in values if v]
    return max(cleaned) if cleaned else ""


def _merge_hub_check(
    org_id: int,
    connector_key: str,
    configured: bool,
    enabled: bool,
    state: str,
    last_success: str,
    last_error: str,
    last_checked: str,
    owner: str,
) -> tuple[str, str, str, str, str]:
    """Fold the latest persisted hub check into the connector's live status."""
    hc = _latest_hub_check(org_id, connector_key)
    hub_ok_ts = _latest_hub_success(org_id, connector_key)
    if hub_ok_ts:
        last_success = _max_ts(last_success, hub_ok_ts)
    if hc:
        hc_ts = hc.get("tested_at") or ""
        if hc_ts >= (last_checked or ""):
            last_checked = hc_ts
            if not owner or owner in ("Unassigned", "Platform Admin"):
                owner = hc.get("tested_by") or owner
            if configured:
                if int(hc.get("ok") or 0) == 1:
                    last_success = _max_ts(last_success, hc_ts)
                    last_error = ""
                    state = "healthy" if enabled else "degraded"
                else:
                    last_error = sanitize_message(hc.get("message") or "Health check failed")
                    state = "error"
    if not configured:
        state = "unconfigured"
    return state, last_success, sanitize_message(last_error), last_checked, owner or "Unassigned"


def _inspect_ansible(org_id: int, org_label: str) -> dict[str, Any]:
    cfg = enterprise_connectors.get_ansible_config(org_id)
    raw_row = q("SELECT updated_by FROM ansible_runner_configs WHERE org_id=?", (int(org_id),), one=True) if _table_exists("ansible_runner_configs") else None
    has_row = bool(cfg.get("id") or raw_row)
    enabled = bool(has_row and cfg.get("enabled"))
    root = (cfg.get("playbook_root") or "").strip() if has_row else ""
    configured = bool(has_row and (root or enabled))
    last_run = q(
        "SELECT status, output_summary, actor, finished_at FROM ansible_runner_runs WHERE org_id=? ORDER BY id DESC LIMIT 1",
        (int(org_id),),
        one=True,
    ) if _table_exists("ansible_runner_runs") else None
    last_ok_row = q(
        "SELECT finished_at FROM ansible_runner_runs WHERE org_id=? AND status IN ('ok', 'passed', 'success') ORDER BY id DESC LIMIT 1",
        (int(org_id),),
        one=True,
    ) if _table_exists("ansible_runner_runs") else None
    last_success = (last_ok_row or {}).get("finished_at") or ""
    last_checked = (last_run or {}).get("finished_at") or ""
    last_error = ""
    owner = ((raw_row or {}).get("updated_by") or (last_run or {}).get("actor") or "").strip() or "Unassigned"
    if not configured:
        state = "unconfigured"
    elif last_run and (last_run.get("status") or "").lower() in ("failed", "error", "timeout"):
        state = "error"
        last_error = sanitize_message(last_run.get("output_summary") or "Last playbook run failed")
    elif enabled and root and Path(root).is_dir():
        state = "healthy"
    elif enabled and root and not Path(root).is_dir():
        state = "error"
        last_error = "Configured playbook root directory does not exist"
    else:
        state = "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "ansible", configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row("ansible", org_id, org_label, owner, enabled, configured, state, last_success, last_error, last_checked, 1 if configured else 0)


def _inspect_cloud_inventory(org_id: int, org_label: str) -> dict[str, Any]:
    rows = q(
        "SELECT provider, enabled, account_or_project, last_sync_at, last_status, last_message, updated_by "
        "FROM cloud_inv_connectors WHERE org_id=? ORDER BY provider",
        (int(org_id),),
    ) if _table_exists("cloud_inv_connectors") else []
    configured_rows = [r for r in rows if (r.get("account_or_project") or "").strip() or int(r.get("enabled") or 0) == 1]
    enabled_rows = [r for r in configured_rows if int(r.get("enabled") or 0) == 1]
    configured = len(configured_rows) > 0
    enabled = len(enabled_rows) > 0
    owner = next(((r.get("updated_by") or "").strip() for r in configured_rows if (r.get("updated_by") or "").strip()), "Unassigned")
    last_success = _max_ts(*[r.get("last_sync_at") or "" for r in configured_rows if (r.get("last_status") or "").lower() in ("ok", "synced", "healthy")])
    last_checked = _max_ts(*[r.get("last_sync_at") or "" for r in configured_rows])
    err_rows = [r for r in configured_rows if (r.get("last_status") or "").lower() in ("error", "failed")]
    last_error = sanitize_message(err_rows[0].get("last_message") or "Cloud inventory sync error") if err_rows else ""
    if not configured:
        state = "unconfigured"
    elif err_rows:
        state = "error"
    elif enabled and last_success:
        state = "healthy"
    else:
        state = "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "cloud_inventory", configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row("cloud_inventory", org_id, org_label, owner, enabled, configured, state, last_success, last_error, last_checked, len(configured_rows))


def _inspect_crowdstrike(org_id: int, org_label: str) -> dict[str, Any]:
    row = q("SELECT * FROM falcon_connectors WHERE org_id=?", (int(org_id),), one=True) if _table_exists("falcon_connectors") else None
    enabled = bool(row and int(row.get("enabled") or 0) == 1)
    configured = bool(row and ((row.get("client_id") or "").strip() or (row.get("secret_enc") or "").strip() or enabled))
    owner = ((row or {}).get("updated_by") or "").strip() or "Unassigned"
    last_status = ((row or {}).get("last_status") or "").lower()
    last_sync = (row or {}).get("last_sync_at") or ""
    last_success = last_sync if last_status in ("ok", "synced", "healthy") else ""
    last_checked = last_sync
    last_error = sanitize_message((row or {}).get("last_message") or "") if last_status in ("error", "failed") else ""
    if not configured:
        state = "unconfigured"
    elif last_status in ("error", "failed"):
        state = "error"
    elif enabled and last_success:
        state = "healthy"
    else:
        state = "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "crowdstrike", configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row("crowdstrike", org_id, org_label, owner, enabled, configured, state, last_success, last_error, last_checked, 1 if configured else 0)


def _inspect_itential(org_id: int, org_label: str) -> dict[str, Any]:
    row = q("SELECT * FROM itential_configs WHERE org_id=?", (int(org_id),), one=True) if _table_exists("itential_configs") else None
    enabled = bool(row and int(row.get("enabled") or 0) == 1)
    configured = bool(row and ((row.get("base_url") or "").strip() or enabled))
    owner = ((row or {}).get("updated_by") or "").strip() or "Unassigned"
    last_run = q(
        "SELECT status, summary, ts FROM itential_runs WHERE org_id=? ORDER BY id DESC LIMIT 1",
        (int(org_id),),
        one=True,
    ) if _table_exists("itential_runs") else None
    ok_run = q(
        "SELECT ts FROM itential_runs WHERE org_id=? AND status IN ('ok', 'dispatched', 'completed', 'succeeded', 'success') ORDER BY id DESC LIMIT 1",
        (int(org_id),),
        one=True,
    ) if _table_exists("itential_runs") else None
    last_success = (ok_run or {}).get("ts") or ""
    last_checked = (last_run or {}).get("ts") or ""
    last_error = ""
    if not configured:
        state = "unconfigured"
    elif last_run and (last_run.get("status") or "").lower() in ("failed", "error"):
        state = "error"
        last_error = sanitize_message(last_run.get("summary") or "Itential workflow run failed")
    elif enabled and last_success:
        state = "healthy"
    else:
        state = "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "itential", configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row("itential", org_id, org_label, owner, enabled, configured, state, last_success, last_error, last_checked, 1 if configured else 0)


def _jp_and_chatops_rows(kind: str, org_id: int, include_platform: bool = False) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    jp_rows: list[dict[str, Any]] = []
    if _table_exists("jp_connections"):
        if include_platform:
            jp_rows = q(
                "SELECT * FROM jp_connections WHERE kind=? AND (org_id=? OR org_id IS NULL) ORDER BY CASE WHEN org_id=? THEN 0 ELSE 1 END",
                (kind, int(org_id), int(org_id)),
            )
        else:
            jp_rows = q(
                "SELECT * FROM jp_connections WHERE kind=? AND org_id=?",
                (kind, int(org_id)),
            )
    co_rows: list[dict[str, Any]] = []
    if _table_exists("chatops_targets"):
        if include_platform:
            co_rows = q(
                "SELECT * FROM chatops_targets WHERE provider=? AND (org_id=? OR org_id IS NULL) ORDER BY id",
                (kind, int(org_id)),
            )
        else:
            co_rows = q(
                "SELECT * FROM chatops_targets WHERE provider=? AND org_id=? ORDER BY id",
                (kind, int(org_id)),
            )
    return jp_rows, co_rows


def _inspect_jira_or_pd(kind: str, org_id: int, org_label: str, include_platform: bool = False) -> dict[str, Any]:
    jp_rows, co_rows = _jp_and_chatops_rows(kind, org_id, include_platform=include_platform)
    configured_jp = [r for r in jp_rows if (r.get("base_url") or "").strip() or (r.get("secret_enc") or "").strip() or (r.get("routing_key_enc") or "").strip()]
    total_targets = len(configured_jp) + len(co_rows)
    configured = total_targets > 0
    enabled = any(int(r.get("enabled") or 0) == 1 for r in configured_jp) or any(int(r.get("enabled") or 0) == 1 for r in co_rows)
    owner = next(((r.get("updated_by") or "").strip() for r in configured_jp if (r.get("updated_by") or "").strip()), "Unassigned")

    ok_ts: list[str] = []
    checked_ts: list[str] = []
    errors: list[str] = []
    for r in configured_jp:
        ts = r.get("last_test_ts") or ""
        sync_ts = r.get("last_sync_ts") or ""
        if ts:
            checked_ts.append(ts)
            if r.get("last_test_ok") == 1:
                ok_ts.append(ts)
            elif r.get("last_test_ok") == 0:
                errors.append(sanitize_message(r.get("last_test_msg") or "Connection test failed"))
        if sync_ts:
            ok_ts.append(sync_ts)
    for r in co_rows:
        ts = r.get("last_test_ts") or ""
        if ts:
            checked_ts.append(ts)
            if r.get("last_test_ok") == 1:
                ok_ts.append(ts)
            elif r.get("last_test_ok") == 0:
                errors.append(sanitize_message(r.get("last_test_msg") or "Target test failed"))

    last_success = _max_ts(*ok_ts)
    last_checked = _max_ts(*checked_ts)
    last_error = errors[0] if errors else ""
    if not configured:
        state = "unconfigured"
    elif errors:
        state = "error"
    elif enabled and last_success:
        state = "healthy"
    else:
        state = "degraded"

    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, kind, configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row(kind, org_id, org_label, owner, enabled, configured, state, last_success, last_error, last_checked, total_targets)


def _inspect_meraki(org_id: int, org_label: str, include_platform: bool = False) -> dict[str, Any]:
    rows = []
    if _table_exists("mk_connections"):
        if include_platform:
            rows = q(
                "SELECT * FROM mk_connections WHERE org_id=? OR org_id IS NULL ORDER BY CASE WHEN org_id=? THEN 0 ELSE 1 END",
                (int(org_id), int(org_id)),
            )
        else:
            rows = q("SELECT * FROM mk_connections WHERE org_id=?", (int(org_id),))
    c = rows[0] if rows else None
    configured = bool(c and ((c.get("secret_enc") or "").strip() or (c.get("base_url") or "").strip()))
    enabled = bool(c and int(c.get("enabled") or 0) == 1)
    owner = ((c or {}).get("updated_by") or "").strip() or "Unassigned"
    last_checked = (c or {}).get("last_test_ts") or ""
    last_success = _max_ts(
        last_checked if (c and c.get("last_test_ok") == 1) else "",
        (c or {}).get("last_sync_ts") or "",
    )
    last_error = sanitize_message((c or {}).get("last_test_msg") or "") if (c and c.get("last_test_ok") == 0) else ""
    if not configured:
        state = "unconfigured"
    elif c and c.get("last_test_ok") == 0:
        state = "error"
    elif enabled and last_success:
        state = "healthy"
    else:
        state = "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "meraki", configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row("meraki", org_id, org_label, owner, enabled, configured, state, last_success, last_error, last_checked, 1 if configured else 0)


def _inspect_okta(org_id: int, org_label: str) -> dict[str, Any]:
    enabled = _setting("ent_oidc_enabled", "off") == "on"
    issuer = _setting("ent_oidc_issuer", "").strip()
    client_id = _setting("ent_oidc_client_id", "").strip()
    configured = bool(issuer and client_id)
    owner = "Platform Admin"
    state = "unconfigured" if not configured else ("degraded" if not enabled else "degraded")
    last_success = ""
    last_error = ""
    last_checked = ""
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "okta", configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row("okta", org_id, f"Platform ({org_label})", owner, enabled, configured, state, last_success, last_error, last_checked, 1 if configured else 0)


def _inspect_servicenow(org_id: int, org_label: str, include_platform: bool = False) -> dict[str, Any]:
    rows = []
    if _table_exists("sn_connections"):
        if include_platform:
            rows = q(
                "SELECT * FROM sn_connections WHERE org_id=? OR org_id IS NULL ORDER BY CASE WHEN org_id=? THEN 0 ELSE 1 END",
                (int(org_id), int(org_id)),
            )
        else:
            rows = q("SELECT * FROM sn_connections WHERE org_id=?", (int(org_id),))
    c = rows[0] if rows else None
    configured = bool(c and (c.get("instance_url") or "").strip())
    enabled = bool(c and int(c.get("enabled") or 0) == 1)
    owner = ((c or {}).get("updated_by") or "").strip() or "Unassigned"
    last_checked = (c or {}).get("last_test_ts") or ""
    last_success = _max_ts(
        last_checked if (c and c.get("last_test_ok") == 1) else "",
        (c or {}).get("last_sync_ts") or "",
    )
    last_error = sanitize_message((c or {}).get("last_test_msg") or "") if (c and c.get("last_test_ok") == 0) else ""
    if not configured:
        state = "unconfigured"
    elif c and c.get("last_test_ok") == 0:
        state = "error"
    elif enabled and last_success:
        state = "healthy"
    else:
        state = "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "servicenow", configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row("servicenow", org_id, org_label, owner, enabled, configured, state, last_success, last_error, last_checked, 1 if configured else 0)


def _inspect_slack_teams(org_id: int, org_label: str, include_platform: bool = False) -> dict[str, Any]:
    rows = []
    if _table_exists("chatops_targets"):
        if include_platform:
            rows = q(
                "SELECT * FROM chatops_targets WHERE provider IN ('slack', 'teams') AND (org_id=? OR org_id IS NULL) ORDER BY id",
                (int(org_id),),
            )
        else:
            rows = q(
                "SELECT * FROM chatops_targets WHERE provider IN ('slack', 'teams') AND org_id=? ORDER BY id",
                (int(org_id),),
            )
    legacy_webhook = _setting("webhook_url", "").strip() if include_platform else ""
    target_count = len(rows) + (1 if legacy_webhook else 0)
    configured = target_count > 0
    enabled = any(int(r.get("enabled") or 0) == 1 for r in rows) or bool(legacy_webhook)
    owner = "Unassigned"
    ok_ts = [r.get("last_test_ts") or "" for r in rows if r.get("last_test_ok") == 1 and r.get("last_test_ts")]
    checked_ts = [r.get("last_test_ts") or "" for r in rows if r.get("last_test_ts")]
    errs = [sanitize_message(r.get("last_test_msg") or "Target test failed") for r in rows if r.get("last_test_ok") == 0]
    last_success = _max_ts(*ok_ts)
    last_checked = _max_ts(*checked_ts)
    last_error = errs[0] if errs else ""
    if not configured:
        state = "unconfigured"
    elif errs:
        state = "error"
    elif enabled and last_success:
        state = "healthy"
    else:
        state = "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "slack_teams", configured, enabled, state, last_success, last_error, last_checked, owner
    )
    return _row("slack_teams", org_id, org_label, owner, enabled, configured, state, last_success, last_error, last_checked, target_count)


def _inspect_smtp(org_id: int, org_label: str) -> dict[str, Any]:
    host = _setting("smtp_host", "").strip()
    configured = bool(host)
    enabled = configured
    owner = "Platform Admin"
    state = "unconfigured" if not configured else "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "smtp", configured, enabled, state, "", "", "", owner
    )
    return _row("smtp", org_id, f"Platform ({org_label})", owner, enabled, configured, state, last_success, last_error, last_checked, 1 if configured else 0)


def _inspect_splunk(org_id: int, org_label: str) -> dict[str, Any]:
    hec_url = (_setting("splunk_hec_url", "") or _setting("syslog_fwd_hec_url", "")).strip()
    hec_tok = (_setting("splunk_hec_token", "") or _setting("syslog_fwd_hec_token", "")).strip()
    configured = bool(hec_url and hec_tok)
    enabled = bool(configured and (_setting("syslog_fwd_hec", "0") == "1" or bool(_setting("splunk_hec_url", "").strip())))
    owner = "Platform Admin"
    state = "unconfigured" if not configured else "degraded"
    state, last_success, last_error, last_checked, owner = _merge_hub_check(
        org_id, "splunk", configured, enabled, state, "", "", "", owner
    )
    return _row("splunk", org_id, f"Platform ({org_label})", owner, enabled, configured, state, last_success, last_error, last_checked, 1 if configured else 0)


def _row(
    key: str,
    org_id: int,
    scope_label: str,
    owner: str,
    enabled: bool,
    configured: bool,
    health_state: str,
    last_success_at: str,
    last_error: str,
    last_checked_at: str,
    target_count: int,
) -> dict[str, Any]:
    meta = CONNECTOR_MAP[key]
    return {
        "connector_key": key,
        "connector_name": meta["name"],
        "category": meta["category"],
        "org_id": int(org_id),
        "scope_label": scope_label,
        "owner": owner or "Unassigned",
        "enabled": bool(enabled),
        "configured": bool(configured),
        "health_state": health_state if health_state in VALID_HEALTH_STATES else "unconfigured",
        "last_success_at": last_success_at or "",
        "last_error": sanitize_message(last_error),
        "last_checked_at": last_checked_at or "",
        "config_url": meta["config_url"],
        "target_count": int(target_count or 0),
    }


def list_connector_health(
    org_id: int,
    *,
    include_platform: bool = False,
    state_filter: str = "",
    connector_filter: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Inspect all 12 connectors for org_id in strict alphabetical order and return (rows, summary)."""
    org_label = _org_name(org_id)
    all_rows = [
        _inspect_ansible(org_id, org_label),
        _inspect_cloud_inventory(org_id, org_label),
        _inspect_crowdstrike(org_id, org_label),
        _inspect_itential(org_id, org_label),
        _inspect_jira_or_pd("jira", org_id, org_label, include_platform=include_platform),
        _inspect_meraki(org_id, org_label, include_platform=include_platform),
        _inspect_okta(org_id, org_label),
        _inspect_jira_or_pd("pagerduty", org_id, org_label, include_platform=include_platform),
        _inspect_servicenow(org_id, org_label, include_platform=include_platform),
        _inspect_slack_teams(org_id, org_label, include_platform=include_platform),
        _inspect_smtp(org_id, org_label),
        _inspect_splunk(org_id, org_label),
    ]
    all_rows.sort(key=lambda r: r["connector_name"].lower())

    summary = {
        "org_id": int(org_id),
        "org_name": org_label,
        "total": len(all_rows),
        "healthy": sum(1 for r in all_rows if r["health_state"] == "healthy"),
        "degraded": sum(1 for r in all_rows if r["health_state"] == "degraded"),
        "error": sum(1 for r in all_rows if r["health_state"] == "error"),
        "unconfigured": sum(1 for r in all_rows if r["health_state"] == "unconfigured"),
        "enabled": sum(1 for r in all_rows if r["enabled"]),
        "configured": sum(1 for r in all_rows if r["configured"]),
    }

    st = (state_filter or "").strip().lower()
    cf = (connector_filter or "").strip().lower()
    qt = (q_text or "").strip().lower()

    filtered = []
    for r in all_rows:
        if st and r["health_state"] != st:
            continue
        if cf and r["connector_key"] != cf:
            continue
        if qt:
            hay = " ".join(
                [
                    r["connector_key"],
                    r["connector_name"],
                    r["category"],
                    r["owner"],
                    r["health_state"],
                    r["last_error"],
                ]
            ).lower()
            if qt not in hay:
                continue
        filtered.append(r)
    return filtered, summary


def list_recent_checks(org_id: int, limit: int = 25) -> list[dict[str, Any]]:
    if not _table_exists("integrations_hub_checks"):
        return []
    return q(
        "SELECT id, org_id, connector_key, connector_name, health_state, enabled, ok, http_status, message, tested_by, tested_at "
        "FROM integrations_hub_checks WHERE org_id=? ORDER BY id DESC LIMIT ?",
        (int(org_id), max(1, min(int(limit), 200))),
    )


def run_connector_test(
    org_id: int,
    connector_key: str,
    *,
    who: str = "system",
    include_platform: bool = False,
    transport=None,
) -> dict[str, Any]:
    """Run a safe 1-click health test for a single connector and persist the sanitized snapshot."""
    key = (connector_key or "").strip().lower()
    if key not in CONNECTOR_MAP:
        raise ValueError(f"Unknown connector: {connector_key}")

    ok = False
    http_status = 0
    enabled = False
    configured = False
    msg = ""

    try:
        if key == "ansible":
            cfg = enterprise_connectors.get_ansible_config(org_id)
            has_row = bool(cfg.get("id"))
            enabled = bool(has_row and cfg.get("enabled"))
            root = (cfg.get("playbook_root") or "").strip() if has_row else ""
            configured = bool(has_row and (root or enabled))
            if not configured:
                msg = "Ansible connector is not configured"
            elif not root or not Path(root).is_dir():
                msg = "Configured Ansible playbook root directory was not found"
            else:
                bin_path = shutil.which("ansible-playbook")
                ok = True
                http_status = 200
                msg = (
                    "Ansible playbook root verified; ansible-playbook binary available"
                    if bin_path
                    else "Ansible playbook root verified (ansible-playbook binary not installed on host)"
                )

        elif key == "cloud_inventory":
            rows = q("SELECT provider, enabled, auth_mode, account_or_project, secret_enc FROM cloud_inv_connectors WHERE org_id=?", (int(org_id),))
            configured_rows = [r for r in rows if (r.get("account_or_project") or "").strip() or int(r.get("enabled") or 0) == 1]
            configured = len(configured_rows) > 0
            enabled = any(int(r.get("enabled") or 0) == 1 for r in configured_rows)
            if not configured:
                msg = "No cloud inventory providers (AWS/Azure/GCP) are configured"
            else:
                missing_creds = [
                    r["provider"]
                    for r in configured_rows
                    if (r.get("auth_mode") or "") != "iam_role" and not (r.get("secret_enc") or "").strip()
                ]
                if missing_creds:
                    msg = f"Missing credentials for configured provider(s): {', '.join(sorted(missing_creds))}"
                else:
                    ok = True
                    http_status = 200
                    provs = ", ".join(sorted(r["provider"].upper() for r in configured_rows))
                    msg = f"Cloud inventory configuration validated for {provs}"

        elif key == "crowdstrike":
            row = q("SELECT * FROM falcon_connectors WHERE org_id=?", (int(org_id),), one=True)
            enabled = bool(row and int(row.get("enabled") or 0) == 1)
            client_id = ((row or {}).get("client_id") or "").strip()
            has_secret = bool((row or {}).get("secret_enc"))
            base_url = ((row or {}).get("base_url") or "https://api.crowdstrike.com").strip().rstrip("/")
            configured = bool(client_id or has_secret or enabled)
            if not configured:
                msg = "CrowdStrike Falcon connector is not configured"
            elif not client_id or not has_secret:
                msg = "CrowdStrike Falcon client ID or secret is missing"
            elif not enabled:
                ok = True
                http_status = 200
                msg = "CrowdStrike Falcon credentials stored (connector disabled; live egress skipped)"
            else:
                secret = enterprise_connectors._decrypt_secret(row.get("secret_enc") or "")
                with httpx.Client(timeout=8.0, verify=True, transport=transport) as cl:
                    r = cl.post(
                        f"{base_url}/oauth2/token",
                        data={"client_id": client_id, "client_secret": secret},
                    )
                http_status = r.status_code
                ok = r.status_code in (200, 201)
                msg = "CrowdStrike Falcon OAuth2 token endpoint reachable" if ok else f"CrowdStrike Falcon auth returned HTTP {r.status_code}"

        elif key == "itential":
            row = q("SELECT * FROM itential_configs WHERE org_id=?", (int(org_id),), one=True)
            enabled = bool(row and int(row.get("enabled") or 0) == 1)
            base_url = ((row or {}).get("base_url") or "").strip()
            configured = bool(base_url or enabled)
            if not configured:
                msg = "Itential connector is not configured"
            else:
                parsed = urlparse(base_url)
                if parsed.scheme not in ("https", "http") or not parsed.netloc:
                    msg = "Itential base URL is invalid"
                elif not enabled:
                    ok = True
                    http_status = 200
                    msg = "Itential base URL validated (connector disabled; live egress skipped)"
                else:
                    with httpx.Client(timeout=8.0, verify=True, transport=transport) as cl:
                        r = cl.head(base_url)
                    http_status = r.status_code
                    ok = r.status_code < 500
                    msg = f"Itential endpoint reachable (HTTP {r.status_code})" if ok else f"Itential endpoint returned HTTP {r.status_code}"

        elif key in ("jira", "pagerduty"):
            jp_rows, co_rows = _jp_and_chatops_rows(key, org_id, include_platform=include_platform)
            configured_jp = [
                r for r in jp_rows
                if (r.get("base_url") or "").strip() or (r.get("secret_enc") or "").strip() or (r.get("routing_key_enc") or "").strip()
            ]
            if configured_jp:
                c_row = configured_jp[0]
                configured = True
                enabled = int(c_row.get("enabled") or 0) == 1
                ok, http_status, msg = jirapd.test_connection(key, c_row.get("org_id"), who=who, transport=transport)
            elif co_rows:
                t_row = co_rows[0]
                configured = True
                enabled = int(t_row.get("enabled") or 0) == 1
                res = chatops_itsm.test_target(
                    int(t_row["id"]),
                    dry_run=not enabled,
                    who=who,
                    transport=transport,
                )
                ok = bool(res.get("ok"))
                http_status = int(res.get("http_status") or 0)
                msg = str(res.get("message") or "")
            else:
                msg = f"{CONNECTOR_MAP[key]['name']} connector is not configured"

        elif key == "meraki":
            rows = (
                q("SELECT * FROM mk_connections WHERE org_id=? OR org_id IS NULL ORDER BY CASE WHEN org_id=? THEN 0 ELSE 1 END", (int(org_id), int(org_id)))
                if include_platform
                else q("SELECT * FROM mk_connections WHERE org_id=?", (int(org_id),))
            )
            c_row = rows[0] if rows else None
            configured = bool(c_row and ((c_row.get("secret_enc") or "").strip() or (c_row.get("base_url") or "").strip()))
            enabled = bool(c_row and int(c_row.get("enabled") or 0) == 1)
            if not configured or not c_row:
                msg = "Meraki connector is not configured"
            elif not meraki.secrets_of(c_row).get("api_key"):
                msg = "Meraki API key is not saved"
            else:
                with meraki.client_for(c_row) as cl:
                    orgs = meraki.load_orgs(c_row, cl)
                ok = True
                http_status = 200
                msg = f"Meraki API key verified ({len(orgs)} organization(s) readable)"
                with conn() as cx:
                    cx.execute(
                        "UPDATE mk_connections SET last_test_ts=?, last_test_ok=1, last_test_msg=? WHERE id=?",
                        (now(), sanitize_message(msg), c_row["id"]),
                    )

        elif key == "okta":
            enabled = _setting("ent_oidc_enabled", "off") == "on"
            issuer = _setting("ent_oidc_issuer", "").strip()
            client_id = _setting("ent_oidc_client_id", "").strip()
            configured = bool(issuer and client_id)
            if not configured:
                msg = "Okta / OIDC SSO is not configured"
            else:
                oidc.validate_oidc_url(issuer, label="OIDC issuer")
                if not enabled:
                    ok = True
                    http_status = 200
                    msg = "Okta / OIDC issuer validated (SSO disabled; live discovery skipped)"
                else:
                    doc = oidc.discover_oidc_metadata()
                    ok = bool(doc and doc.get("authorization_endpoint"))
                    http_status = 200 if ok else 0
                    msg = "Okta / OIDC discovery metadata verified" if ok else "OIDC discovery document incomplete"

        elif key == "servicenow":
            rows = (
                q("SELECT * FROM sn_connections WHERE org_id=? OR org_id IS NULL ORDER BY CASE WHEN org_id=? THEN 0 ELSE 1 END", (int(org_id), int(org_id)))
                if include_platform
                else q("SELECT * FROM sn_connections WHERE org_id=?", (int(org_id),))
            )
            c_row = rows[0] if rows else None
            configured = bool(c_row and (c_row.get("instance_url") or "").strip())
            enabled = bool(c_row and int(c_row.get("enabled") or 0) == 1)
            if not configured or not c_row:
                msg = "ServiceNow connector is not configured"
            else:
                with servicenow.client_for(c_row, retries=1, timeout=(5.0, 15.0)) as cl:
                    r = cl.ping()
                ok = True
                http_status = 200
                sample = f" (sample {r['sample']})" if r.get("sample") else ""
                msg = f"ServiceNow incident table readable{sample}"
                with conn() as cx:
                    cx.execute(
                        "UPDATE sn_connections SET last_test_ts=?, last_test_ok=1, last_test_msg=? WHERE id=?",
                        (now(), sanitize_message(msg), c_row["id"]),
                    )

        elif key == "slack_teams":
            rows = (
                q("SELECT * FROM chatops_targets WHERE provider IN ('slack', 'teams') AND (org_id=? OR org_id IS NULL) ORDER BY id", (int(org_id),))
                if include_platform
                else q("SELECT * FROM chatops_targets WHERE provider IN ('slack', 'teams') AND org_id=? ORDER BY id", (int(org_id),))
            )
            legacy_webhook = _setting("webhook_url", "").strip() if include_platform else ""
            if rows:
                t_row = rows[0]
                configured = True
                enabled = any(int(r.get("enabled") or 0) == 1 for r in rows)
                res = chatops_itsm.test_target(int(t_row["id"]), dry_run=True, who=who, transport=transport)
                ok = bool(res.get("ok"))
                http_status = int(res.get("http_status") or 0)
                msg = str(res.get("message") or "")
            elif legacy_webhook:
                configured = True
                enabled = True
                p = urlparse(legacy_webhook)
                ok = p.scheme in ("https", "http") and bool(p.netloc)
                http_status = 200 if ok else 0
                msg = "Legacy webhook URL validated" if ok else "Legacy webhook URL is invalid"
            else:
                msg = "Slack / Microsoft Teams connector is not configured"

        elif key == "smtp":
            host = _setting("smtp_host", "").strip()
            port = int(_setting("smtp_port", "25") or 25)
            use_tls = _setting("smtp_tls", "off") == "on"
            configured = bool(host)
            enabled = configured
            if not configured:
                msg = "SMTP server is not configured"
            else:
                with smtplib.SMTP(host, port, timeout=5) as sm:
                    sm.ehlo()
                    if use_tls:
                        sm.starttls()
                ok = True
                http_status = 250
                msg = f"SMTP server handshake succeeded on port {port}"

        elif key == "splunk":
            hec_url = (_setting("splunk_hec_url", "") or _setting("syslog_fwd_hec_url", "")).strip()
            hec_tok = (_setting("splunk_hec_token", "") or _setting("syslog_fwd_hec_token", "")).strip()
            configured = bool(hec_url and hec_tok)
            enabled = bool(configured and (_setting("syslog_fwd_hec", "0") == "1" or bool(_setting("splunk_hec_url", "").strip())))
            if not configured:
                msg = "Splunk HEC URL or token is not configured"
            else:
                p = urlparse(hec_url)
                if p.scheme not in ("https", "http") or not p.netloc:
                    msg = "Splunk HEC URL is invalid"
                else:
                    health_url = f"{p.scheme}://{p.netloc}/services/collector/health"
                    with httpx.Client(timeout=8.0, verify=True, transport=transport) as cl:
                        r = cl.get(health_url, headers={"Authorization": f"Splunk {hec_tok}"})
                    http_status = r.status_code
                    ok = r.status_code == 200
                    msg = "Splunk HEC health endpoint returned 200 OK" if ok else f"Splunk HEC health endpoint returned HTTP {r.status_code}"

    except Exception as exc:
        ok = False
        msg = sanitize_message(f"Test failed: {exc}")

    if not configured:
        health_state = "unconfigured"
    elif ok:
        health_state = "healthy" if enabled else "degraded"
    else:
        health_state = "error"

    return _record_hub_check(
        org_id=org_id,
        connector_key=key,
        health_state=health_state,
        enabled=enabled,
        ok=ok,
        http_status=http_status,
        message=msg,
        tested_by=who,
    )


def build_health_csv(
    org_id: int,
    *,
    include_platform: bool = False,
    state_filter: str = "",
    q_text: str = "",
) -> str:
    rows, _summary = list_connector_health(
        org_id,
        include_platform=include_platform,
        state_filter=state_filter,
        q_text=q_text,
    )
    buf = io.StringIO()
    cols = [c[0] for c in COLS_INTEGRATION_HEALTH]
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([_csv_safe(r.get(k, "")) for k in cols])
    return buf.getvalue()


def build_health_json(
    org_id: int,
    *,
    include_platform: bool = False,
    state_filter: str = "",
    q_text: str = "",
) -> str:
    rows, summary = list_connector_health(
        org_id,
        include_platform=include_platform,
        state_filter=state_filter,
        q_text=q_text,
    )
    return json.dumps({"summary": summary, "items": rows}, indent=2)


# ---------------------------------------------------------------- Web RBAC & tenancy helpers

def _authorize_web(u: dict, org_id: Optional[int], *, write: bool = False) -> tuple[int, bool]:
    is_platform = bool(u.get("is_platform_admin") or u.get("is_admin"))
    is_tadmin = bool(u.get("is_tenant_admin"))
    groups = set(u.get("group_list") or [])
    if write:
        if not (is_platform or is_tadmin or "Admin" in groups):
            raise HTTPException(403, "Admin or tenant admin role required")
    else:
        if not (is_platform or is_tadmin or groups & {"Admin", "ISSO", "Auditor", "Server", "Network"}):
            raise HTTPException(403, "Insufficient role to view Integrations Hub")

    if is_platform:
        orgs = q("SELECT id FROM orgs ORDER BY id")
        allowed_ids = [int(r["id"]) for r in orgs] or [1]
    else:
        raw_allowed = ten.admin_orgs(u) if write else ten.view_orgs(u)
        allowed_ids = sorted({int(x) for x in (raw_allowed or [])})
        if not allowed_ids and u.get("org_id"):
            allowed_ids = [int(u["org_id"])]
    if not allowed_ids:
        raise HTTPException(403, "No organization scope assigned")

    if org_id is not None:
        if int(org_id) not in allowed_ids:
            raise HTTPException(403, "Organization outside your scope")
        eff_org = int(org_id)
    else:
        active = u.get("org_id")
        eff_org = int(active) if (active and int(active) in allowed_ids) else allowed_ids[0]
    return eff_org, is_platform


# ---------------------------------------------------------------- Web UI routes (/integrations/hub)

@router.get("/integrations/hub", response_class=HTMLResponse)
def ui_integrations_hub(
    request: Request,
    org_id: Optional[int] = None,
    state: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    eff_org, is_platform = _authorize_web(u, org_id, write=False)
    st_clean = (state or "").strip().lower()
    if st_clean and st_clean not in VALID_HEALTH_STATES:
        st_clean = ""
    q_clean = (q or "").strip()[:120]

    rows, summary = list_connector_health(
        eff_org,
        include_platform=is_platform,
        state_filter=st_clean,
        q_text=q_clean,
    )
    checks = list_recent_checks(eff_org, limit=20)
    can_write = bool(is_platform or u.get("is_tenant_admin") or "Admin" in set(u.get("group_list") or []))
    return render(
        request,
        "integrations_hub.html",
        u,
        connectors=rows,
        summary=summary,
        checks=checks,
        org_id=eff_org,
        can_write=can_write,
        filter_state=st_clean,
        filter_q=q_clean,
        valid_states=VALID_HEALTH_STATES,
        msg=sanitize_message(msg),
        err=sanitize_message(err),
    )


@router.post("/integrations/hub/test/{connector_key}")
def ui_integrations_hub_test(
    connector_key: str,
    org_id: Optional[int] = Form(None),
    u=Depends(user),
):
    eff_org, is_platform = _authorize_web(u, org_id, write=True)
    key = (connector_key or "").strip().lower()
    if key not in CONNECTOR_MAP:
        return go(f"/integrations/hub?org_id={eff_org}&err={quote('Unknown connector')}")
    res = run_connector_test(
        eff_org,
        key,
        who=u.get("username") or "admin",
        include_platform=is_platform,
    )
    audit(
        u,
        f"integrations_hub: 1-click test {key} for org {eff_org} -> {res['health_state']} (ok={res['ok']}, http={res['http_status']})",
    )
    param = "msg" if res["ok"] else "err"
    label = f"{res['connector_name']}: {res['message']}"
    return go(f"/integrations/hub?org_id={eff_org}&{param}={quote(label)}")


@router.get("/integrations/hub/export.csv")
def ui_integrations_hub_export_csv(
    org_id: Optional[int] = None,
    state: str = "",
    q: str = "",
    u=Depends(user),
):
    eff_org, is_platform = _authorize_web(u, org_id, write=False)
    data = build_health_csv(eff_org, include_platform=is_platform, state_filter=state, q_text=q)
    audit(u, f"Exported Integrations Hub health CSV (org {eff_org})")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-integrations-health-org{eff_org}.csv"'},
    )


@router.get("/integrations/hub/export.json")
def ui_integrations_hub_export_json(
    org_id: Optional[int] = None,
    state: str = "",
    q: str = "",
    u=Depends(user),
):
    eff_org, is_platform = _authorize_web(u, org_id, write=False)
    data = build_health_json(eff_org, include_platform=is_platform, state_filter=state, q_text=q)
    audit(u, f"Exported Integrations Hub health JSON (org {eff_org})")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-integrations-health-org{eff_org}.json"'},
    )


# ---------------------------------------------------------------- REST API (/api/v1/integrations/health)

@router.get("/api/v1/integrations/health")
def api_integrations_health(
    request: Request,
    org_id: Optional[int] = None,
    state: Optional[str] = None,
    connector: Optional[str] = None,
    q: Optional[str] = None,
):
    tok = apiq.authenticate(request, "alerts:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    st_clean = (state or "").strip().lower()
    if st_clean and st_clean not in VALID_HEALTH_STATES:
        raise ApiError(400, "invalid_parameter", "state must be healthy, degraded, error, or unconfigured")
    cf_clean = (connector or "").strip().lower()
    if cf_clean and cf_clean not in CONNECTOR_MAP:
        raise ApiError(400, "invalid_parameter", "Unknown connector key")
    q_clean = (q or "").strip()[:120]

    include_platform = tok.get("org_id") is None
    rows, summary = list_connector_health(
        target_org,
        include_platform=include_platform,
        state_filter=st_clean,
        connector_filter=cf_clean,
        q_text=q_clean,
    )
    resp = apiq.listing_py(
        request,
        tok,
        "integrations_health",
        rows,
        COLS_INTEGRATION_HEALTH,
        KEEP_INTEGRATION_HEALTH,
    )
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


# ── Pillar 99: Enterprise Integrations Hub Health & Connectivity Auditor ──────

def audit_integrations_hub_health(*, top_n: int = 25) -> dict:
    """Audit integrations_hub_checks for failing enabled connectors, degraded health states, and stale >7d connectivity checks."""
    from datetime import datetime, timezone, timedelta
    now_dt = datetime.now(timezone.utc)
    stale_cut = (now_dt - timedelta(days=7)).isoformat()
    try:
        checks = [dict(r) for r in q("SELECT id, org_id, connector_key, connector_name, health_state, enabled, ok, http_status, message, tested_at FROM integrations_hub_checks ORDER BY id DESC LIMIT 500")]
    except Exception:
        checks = []
    enabled_chk = [c for c in checks if int(c.get("enabled") or 0) == 1]
    failed_chk = [c for c in enabled_chk if int(c.get("ok") or 0) == 0 or (c.get("health_state") or "").lower() in ("error", "failed", "down")]
    degraded_chk = [c for c in enabled_chk if (c.get("health_state") or "").lower() in ("degraded", "warning") and c not in failed_chk]
    stale_chk = [c for c in enabled_chk if not (c.get("tested_at") or "").strip() or (c.get("tested_at") or "") < stale_cut]
    findings = []
    for c in failed_chk[:top_n]:
        findings.append({
            "severity": "high",
            "category": "integration_hub_check_failed",
            "connector_key": c.get("connector_key"),
            "detail": f"Integration '{c.get('connector_name') or c.get('connector_key')}' failed health check (state={c.get('health_state')}, http={c.get('http_status')}): {c.get('message')}.",
        })
    for c in degraded_chk[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "integration_hub_degraded",
            "connector_key": c.get("connector_key"),
            "detail": f"Integration '{c.get('connector_name') or c.get('connector_key')}' is degraded ({c.get('message')}).",
        })
    for c in stale_chk[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "stale_integration_hub_check",
            "connector_key": c.get("connector_key"),
            "detail": f"Enabled integration '{c.get('connector_name') or c.get('connector_key')}' has not been tested in >7 days (tested_at={c.get('tested_at') or 'never'}).",
        })
    score = 100
    score -= min(50, len(failed_chk) * 20)
    score -= min(25, len(degraded_chk) * 10)
    score -= min(25, len(stale_chk) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.integrations_hub_health.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "total_checks": len(checks),
            "enabled_checks": len(enabled_chk),
            "failed_checks": len(failed_chk),
            "degraded_checks": len(degraded_chk),
            "stale_checks": len(stale_chk),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/integrations-hub-health-audit")
def api_integrations_hub_health_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_integrations_hub_health(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Enterprise Integrations Hub Health & Connectivity ({data['grade']} / {data['score']})",
            f"- Enabled Checks: {sm['enabled_checks']} | Failed: {sm['failed_checks']} | Degraded: {sm['degraded_checks']} | Stale (>7d): {sm['stale_checks']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
