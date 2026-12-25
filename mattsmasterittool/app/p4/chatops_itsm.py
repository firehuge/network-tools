"""ChatOps alerting (Slack, Microsoft Teams) and live ITSM/incident sync (Jira, PagerDuty).
Off by default per target, org-scoped, SSRF-guarded, encrypted secret storage via keyvault,
and bounded HMAC-verified inbound PagerDuty webhooks."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import socket
import urllib.parse
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .. import keyvault, security as sec
from ..db import conn, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import apiq, tenancy

router = APIRouter()

tenancy.SCOPES["alerts:write"] = "Manage ChatOps/ITSM alerting targets and trigger outbound delivery or sync"

PROVIDERS = ("jira", "pagerduty", "slack", "teams")
PROVIDER_LABEL = {
    "jira": "Jira",
    "pagerduty": "PagerDuty",
    "slack": "Slack",
    "teams": "Microsoft Teams",
}
SEVERITIES = ("critical", "high", "warning", "info")
EVENTS = ("alert", "compliance", "incident", "poam")
MAX_WEBHOOK_BODY = 262144  # 256 KiB cap for inbound webhooks

COLS_TARGET = (
    ("id", "Target ID", "int"),
    ("org_id", "Organization ID (null for platform scope)", "int"),
    ("provider", "Connector provider (jira, pagerduty, slack, teams)", "text"),
    ("name", "Target display name", "text"),
    ("enabled", "Whether live egress is enabled (off by default)", "bool"),
    ("endpoint_masked", "Scheme and host only (secret paths redacted)", "text"),
    ("account_email", "Jira Cloud account email (optional)", "text"),
    ("project_key", "Jira project key (optional)", "text"),
    ("issue_type", "Jira issue type (default Task)", "text"),
    ("routing_severities", "Comma-separated severity filter", "text"),
    ("routing_events", "Comma-separated event filter", "text"),
    ("allow_private_egress", "Admin policy allowing private/RFC1918 egress", "bool"),
    ("secret_set", "Whether API token or routing key is stored", "bool"),
    ("webhook_secret_set", "Whether inbound HMAC webhook secret is stored", "bool"),
    ("last_test_ts", "Timestamp of last connection or dry-run test", "text"),
    ("last_test_ok", "Result of last test", "bool"),
    ("last_test_msg", "Summary of last test", "text"),
)

COLS_DELIVERY = (
    ("id", "Delivery audit row ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("target_id", "Target ID", "int"),
    ("provider", "Provider", "text"),
    ("direction", "outbound or inbound", "text"),
    ("event_type", "Event category", "text"),
    ("severity", "Event severity", "text"),
    ("local_kind", "Local entity kind (alert, incident, poam)", "text"),
    ("local_id", "Local entity ID", "int"),
    ("status", "sent, dry_run, failed, retried, or received", "text"),
    ("http_status", "HTTP status code (0 for dry-run or network error)", "int"),
    ("attempts", "Delivery attempt count", "int"),
    ("external_id", "External issue key or incident ID", "text"),
    ("message", "Delivery outcome summary", "text"),
    ("who", "Initiating actor", "text"),
    ("ts", "Timestamp", "text"),
)

COLS_LINK = (
    ("id", "Sync link ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("target_id", "Target ID", "int"),
    ("provider", "jira or pagerduty", "text"),
    ("local_kind", "alert, incident, or poam", "text"),
    ("local_id", "Local entity ID", "int"),
    ("external_key", "Jira issue key or PagerDuty dedup/incident key", "text"),
    ("external_url", "Remote issue or incident URL", "text"),
    ("remote_status", "Last synced remote status", "text"),
    ("last_sync_ts", "Timestamp of last sync", "text"),
)

COLS_ACTION_RESULT = (
    ("ok", "Whether the action succeeded", "bool"),
    ("status", "Outcome state", "text"),
    ("http_status", "HTTP status from remote or 0 for dry-run", "int"),
    ("message", "Human-readable result summary", "text"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS chatops_targets(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id INTEGER,
  provider TEXT NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  endpoint_url_enc TEXT NOT NULL DEFAULT '',
  endpoint_host TEXT NOT NULL DEFAULT '',
  secret_enc TEXT NOT NULL DEFAULT '',
  webhook_secret_enc TEXT NOT NULL DEFAULT '',
  account_email TEXT NOT NULL DEFAULT '',
  project_key TEXT NOT NULL DEFAULT '',
  issue_type TEXT NOT NULL DEFAULT 'Task',
  routing_severities TEXT NOT NULL DEFAULT 'critical,high',
  routing_events TEXT NOT NULL DEFAULT 'alert,incident,poam',
  allow_private_egress INTEGER NOT NULL DEFAULT 0,
  last_test_ts TEXT NOT NULL DEFAULT '',
  last_test_ok INTEGER,
  last_test_msg TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_chatops_targets_org ON chatops_targets(org_id, provider);

CREATE TABLE IF NOT EXISTS chatops_deliveries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id INTEGER,
  target_id INTEGER,
  provider TEXT NOT NULL,
  direction TEXT NOT NULL DEFAULT 'outbound',
  event_type TEXT NOT NULL DEFAULT 'alert',
  severity TEXT NOT NULL DEFAULT 'high',
  local_kind TEXT NOT NULL DEFAULT '',
  local_id INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  http_status INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 1,
  external_id TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '',
  payload_preview TEXT NOT NULL DEFAULT '',
  who TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_chatops_deliveries_org ON chatops_deliveries(org_id, ts);

CREATE TABLE IF NOT EXISTS itsm_sync_links(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id INTEGER,
  target_id INTEGER NOT NULL,
  provider TEXT NOT NULL,
  local_kind TEXT NOT NULL,
  local_id INTEGER NOT NULL,
  external_key TEXT NOT NULL,
  external_url TEXT NOT NULL DEFAULT '',
  remote_status TEXT NOT NULL DEFAULT 'open',
  last_comment_sync_ts TEXT NOT NULL DEFAULT '',
  last_sync_ts TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  UNIQUE(target_id, local_kind, local_id)
);
CREATE INDEX IF NOT EXISTS idx_itsm_sync_links_org ON itsm_sync_links(org_id, provider);
"""


# ---------------------------------------------------------------- Pydantic models (OpenAPI)
class ChatopsTargetIn(BaseModel):
    provider: str = Field(..., description="One of: jira, pagerduty, slack, teams")
    name: str = Field(..., min_length=1, max_length=120)
    endpoint_url: str = Field("", description="HTTPS webhook URL (Slack/Teams) or API base URL (Jira/PagerDuty)")
    secret: str = Field("", description="API token, bot token, or PagerDuty routing key (stored encrypted)")
    webhook_secret: str = Field("", description="Optional inbound HMAC secret for PagerDuty webhooks (stored encrypted)")
    account_email: str = Field("", max_length=200)
    project_key: str = Field("", max_length=40)
    issue_type: str = Field("Task", max_length=40)
    routing_severities: str = Field("critical,high", max_length=120)
    routing_events: str = Field("alert,incident,poam", max_length=120)
    enabled: bool = Field(False, description="Disabled by default; must be explicitly enabled for live egress")
    allow_private_egress: bool = Field(False, description="Admin policy override for private/RFC1918 hosts")


class ChatopsTestIn(BaseModel):
    dry_run: bool = Field(True, description="When true, validates config and builds sample payload without network I/O")


class ChatopsDeliverIn(BaseModel):
    event_type: str = Field("alert", max_length=40)
    severity: str = Field("high", max_length=20)
    title: str = Field(..., min_length=1, max_length=240)
    summary: str = Field("", max_length=2000)
    local_kind: str = Field("alert", max_length=32)
    local_id: int = Field(0, ge=0)
    action: str = Field("trigger", description="For PagerDuty: trigger, acknowledge, or resolve")
    dry_run: bool = Field(True)


class ChatopsSyncIn(BaseModel):
    comment: str = Field("", max_length=1000)
    dry_run: bool = Field(False)


# ---------------------------------------------------------------- crypto & SSRF helpers
def _enc(raw: str) -> str:
    s = (raw or "").strip()
    return keyvault.encrypt_bytes(s.encode("utf-8")) if s else ""


def _dec(tok: str) -> str:
    if not tok:
        return ""
    try:
        return keyvault.decrypt_bytes(tok).decode("utf-8")
    except Exception:
        return ""


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def validate_egress_url(url: str, *, provider: str = "", allow_private: bool = False, resolve_dns: bool = False) -> str:
    """Validate an outbound HTTPS endpoint against SSRF (scheme, localhost, metadata, private IPs)."""
    u = (url or "").strip()
    if not u:
        if provider == "pagerduty":
            return "https://api.pagerduty.com"
        raise ValueError("Endpoint URL is required")
    p = urllib.parse.urlparse(u)
    if p.scheme.lower() != "https" or not p.hostname:
        raise ValueError("Endpoint URL must use https:// with a valid hostname")
    host = p.hostname.lower().rstrip(".")
    blocked_names = {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
    if not allow_private:
        if host in blocked_names or host.endswith(".local") or host.endswith(".internal"):
            raise ValueError("Endpoint URL must not target localhost, .local, .internal, or metadata hosts")
        try:
            ip = ipaddress.ip_address(host)
            if _is_blocked_ip(ip):
                raise ValueError("Endpoint URL must not target private, loopback, or link-local IP addresses")
        except ValueError as exc:
            if "Endpoint URL" in str(exc):
                raise
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, p.port or 443, type=socket.SOCK_STREAM)
                for info in infos:
                    addr = info[4][0]
                    ip_res = ipaddress.ip_address(addr)
                    if _is_blocked_ip(ip_res):
                        raise ValueError("Endpoint hostname resolved to a private or link-local IP address")
            except socket.gaierror:
                pass
    return u.rstrip("/") if provider in ("jira", "pagerduty") else u


def _mask_endpoint(url: str) -> str:
    if not url:
        return ""
    p = urllib.parse.urlparse(url)
    if not p.scheme or not p.hostname:
        return ""
    host = f"{p.scheme}://{p.hostname}"
    if p.port:
        host += f":{p.port}"
    return f"{host}/..." if p.path and p.path != "/" else host


def _public_target(row: dict) -> dict:
    return {
        "id": int(row["id"]),
        "org_id": row["org_id"],
        "provider": row["provider"],
        "name": row["name"],
        "enabled": bool(row.get("enabled")),
        "endpoint_masked": row.get("endpoint_host") or "",
        "account_email": row.get("account_email") or "",
        "project_key": row.get("project_key") or "",
        "issue_type": row.get("issue_type") or "Task",
        "routing_severities": row.get("routing_severities") or "",
        "routing_events": row.get("routing_events") or "",
        "allow_private_egress": bool(row.get("allow_private_egress")),
        "secret_set": bool(row.get("secret_enc")),
        "webhook_secret_set": bool(row.get("webhook_secret_enc")),
        "last_test_ts": row.get("last_test_ts") or "",
        "last_test_ok": None if row.get("last_test_ok") is None else bool(row.get("last_test_ok")),
        "last_test_msg": row.get("last_test_msg") or "",
    }


def _record_delivery(
    *,
    org_id: int | None,
    target_id: int | None,
    provider: str,
    direction: str,
    event_type: str,
    severity: str,
    local_kind: str,
    local_id: int,
    status: str,
    http_status: int,
    attempts: int,
    external_id: str,
    message: str,
    payload_preview: str,
    who: str,
) -> int:
    with conn() as c:
        cur = c.execute(
            """INSERT INTO chatops_deliveries(
                 org_id,target_id,provider,direction,event_type,severity,
                 local_kind,local_id,status,http_status,attempts,external_id,
                 message,payload_preview,who,ts
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                org_id,
                target_id,
                provider,
                direction,
                (event_type or "alert")[:40],
                (severity or "high")[:20],
                (local_kind or "")[:32],
                int(local_id or 0),
                status[:24],
                int(http_status or 0),
                max(1, int(attempts or 1)),
                (external_id or "")[:120],
                (message or "")[:300],
                (payload_preview or "")[:600],
                (who or "")[:120],
                now(),
            ),
        )
        return int(cur.lastrowid or 0)


def _get_target(tid: int) -> dict | None:
    with conn() as c:
        r = c.execute("SELECT * FROM chatops_targets WHERE id=?", (int(tid),)).fetchone()
    return dict(r) if r else None


def _authorize_web(u: dict, org_id: int | None = None, write: bool = False) -> int | None:
    if not u:
        raise HTTPException(401, "Login required")
    is_global = bool(u.get("is_platform_admin"))
    groups = {g.strip().lower() for g in (u.get("groups") or "").split(",") if g.strip()}
    mem = q("SELECT org_id, role FROM org_members WHERE username=? ORDER BY org_id", (u.get("username") or "",))
    is_tenant_admin = "admin" in groups or (u.get("role") or "").lower() in ("admin", "tenant_admin") or any((m.get("role") or "").lower() in ("admin", "tenant_admin") for m in mem)
    if not (is_global or is_tenant_admin):
        raise HTTPException(403, "Administrator role required")
    if is_global:
        return org_id
    u_org = u.get("org_id")
    if u_org is None and mem:
        u_org = mem[0]["org_id"]
    if org_id is not None and org_id != u_org:
        raise HTTPException(403, "Cross-tenant access denied")
    return u_org


def _assert_target_scope(target: dict | None, org_id: int | None, is_global: bool) -> dict:
    if not target:
        raise HTTPException(404, "Integration target not found")
    if not is_global and target.get("org_id") != org_id:
        raise HTTPException(403, "Cross-tenant access denied")
    return target


# ---------------------------------------------------------------- payload builders & routing
def matches_routing(target: dict, severity: str, event_type: str) -> bool:
    sevs = {s.strip().lower() for s in (target.get("routing_severities") or "").split(",") if s.strip()}
    evts = {e.strip().lower() for e in (target.get("routing_events") or "").split(",") if e.strip()}
    sev_ok = (not sevs) or ((severity or "").strip().lower() in sevs)
    evt_ok = (not evts) or ((event_type or "").strip().lower() in evts)
    return sev_ok and evt_ok


def build_slack_block_kit(event: dict[str, Any]) -> dict[str, Any]:
    """Build an offline-safe Slack Block Kit payload for an MMIT alert or event."""
    title = str(event.get("title") or "MMIT notification")[:150]
    severity = str(event.get("severity") or "high").upper()
    event_type = str(event.get("event_type") or "alert")
    summary = str(event.get("summary") or "No additional details provided.")[:1800]
    ts = str(event.get("ts") or now())
    source = str(event.get("source") or "MMIT")
    return {
        "text": f"[{severity}] {title}",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": f"[{severity}] {title}"[:150]}},
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Severity:*\n{severity}"},
                    {"type": "mrkdwn", "text": f"*Event:*\n{event_type}"},
                    {"type": "mrkdwn", "text": f"*Source:*\n{source}"},
                    {"type": "mrkdwn", "text": f"*Timestamp:*\n{ts}"},
                ],
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": summary}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": "Sent by MMIT ChatOps alerting"}]},
        ],
    }


def build_teams_adaptive_card(event: dict[str, Any]) -> dict[str, Any]:
    """Build a Microsoft Teams Adaptive Card v1.4 payload for an MMIT alert or event."""
    title = str(event.get("title") or "MMIT notification")[:150]
    severity = str(event.get("severity") or "high").upper()
    event_type = str(event.get("event_type") or "alert")
    summary = str(event.get("summary") or "No additional details provided.")[:1800]
    ts = str(event.get("ts") or now())
    source = str(event.get("source") or "MMIT")
    color_map = {"CRITICAL": "Attention", "HIGH": "Attention", "WARNING": "Warning", "INFO": "Accent"}
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "color": color_map.get(severity, "Default"),
                            "text": f"[{severity}] {title}",
                            "wrap": True,
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                {"title": "Severity", "value": severity},
                                {"title": "Event", "value": event_type},
                                {"title": "Source", "value": source},
                                {"title": "Timestamp", "value": ts},
                            ],
                        },
                        {"type": "TextBlock", "text": summary, "wrap": True},
                    ],
                },
            }
        ],
    }


def _http_client(*, headers: dict[str, str] | None = None, base_url: str = "", transport=None) -> httpx.Client:
    kw: dict[str, Any] = {"timeout": 15.0, "headers": headers or {}}
    if base_url:
        kw["base_url"] = base_url
    if transport is not None:
        kw["transport"] = transport
    return httpx.Client(**kw)


def _jira_auth_headers(email: str, token: str) -> dict[str, str]:
    raw = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {raw}", "Accept": "application/json", "Content-Type": "application/json"}


def _pd_api_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Token token={token}",
        "Accept": "application/vnd.pagerduty+json;version=2",
        "Content-Type": "application/json",
    }


# ---------------------------------------------------------------- connector operations
def create_or_update_target(
    *,
    org_id: int | None,
    provider: str,
    name: str,
    endpoint_url: str = "",
    secret: str = "",
    webhook_secret: str = "",
    account_email: str = "",
    project_key: str = "",
    issue_type: str = "Task",
    routing_severities: str = "critical,high",
    routing_events: str = "alert,incident,poam",
    enabled: bool = False,
    allow_private_egress: bool = False,
    target_id: int | None = None,
    who: str = "",
) -> dict:
    prov = (provider or "").strip().lower()
    if prov not in PROVIDERS:
        raise ValueError(f"Unsupported provider: {provider!r}")
    nm = (name or "").strip()[:120]
    if not nm:
        raise ValueError("Target name is required")
    existing = _get_target(target_id) if target_id else None
    raw_url = (endpoint_url or "").strip()
    if not raw_url and existing:
        raw_url = _dec(existing.get("endpoint_url_enc") or "")
    validated_url = validate_egress_url(raw_url, provider=prov, allow_private=allow_private_egress, resolve_dns=False)
    masked = _mask_endpoint(validated_url)
    url_enc = _enc(validated_url)
    sec_enc = _enc(secret) if (secret or "").strip() else (existing["secret_enc"] if existing else "")
    wh_enc = _enc(webhook_secret) if (webhook_secret or "").strip() else (existing["webhook_secret_enc"] if existing else "")
    ts = now()
    with conn() as c:
        if existing:
            c.execute(
                """UPDATE chatops_targets
                   SET name=?, enabled=?, endpoint_url_enc=?, endpoint_host=?,
                       secret_enc=?, webhook_secret_enc=?, account_email=?, project_key=?,
                       issue_type=?, routing_severities=?, routing_events=?,
                       allow_private_egress=?, updated_at=?
                   WHERE id=?""",
                (
                    nm,
                    1 if enabled else 0,
                    url_enc,
                    masked,
                    sec_enc,
                    wh_enc,
                    (account_email or "").strip()[:200],
                    (project_key or "").strip().upper()[:40],
                    (issue_type or "Task").strip()[:40],
                    (routing_severities or "").strip()[:120],
                    (routing_events or "").strip()[:120],
                    1 if allow_private_egress else 0,
                    ts,
                    existing["id"],
                ),
            )
            tid = int(existing["id"])
        else:
            cur = c.execute(
                """INSERT INTO chatops_targets(
                     org_id,provider,name,enabled,endpoint_url_enc,endpoint_host,
                     secret_enc,webhook_secret_enc,account_email,project_key,issue_type,
                     routing_severities,routing_events,allow_private_egress,created_at,updated_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    org_id,
                    prov,
                    nm,
                    1 if enabled else 0,
                    url_enc,
                    masked,
                    sec_enc,
                    wh_enc,
                    (account_email or "").strip()[:200],
                    (project_key or "").strip().upper()[:40],
                    (issue_type or "Task").strip()[:40],
                    (routing_severities or "").strip()[:120],
                    (routing_events or "").strip()[:120],
                    1 if allow_private_egress else 0,
                    ts,
                    ts,
                ),
            )
            tid = int(cur.lastrowid or 0)
    if who:
        audit({"username": who}, f"chatops_itsm.target.save.{prov}: target={tid} enabled={int(bool(enabled))}")
    return _public_target(_get_target(tid) or {})


def send_chatops_alert(
    target_id: int,
    event: dict[str, Any],
    *,
    dry_run: bool = False,
    who: str = "system",
    transport=None,
) -> dict[str, Any]:
    """Send a Slack Block Kit or Teams Adaptive Card alert with bounded retry and delivery audit log."""
    target = _get_target(target_id)
    if not target:
        return {"ok": False, "status": "missing", "http_status": 0, "message": "Target not found"}
    prov = target["provider"]
    if prov not in ("slack", "teams"):
        return {"ok": False, "status": "invalid", "http_status": 0, "message": f"Target {target_id} is {prov}, not Slack/Teams"}
    if not dry_run and not target.get("enabled"):
        return {"ok": False, "status": "disabled", "http_status": 0, "message": "Connector target is disabled (off by default)"}
    sev = str(event.get("severity") or "high")
    evt_type = str(event.get("event_type") or "alert")
    if not dry_run and not matches_routing(target, sev, evt_type):
        return {"ok": False, "status": "filtered", "http_status": 0, "message": "Event did not match target severity/event routing"}

    payload = build_slack_block_kit(event) if prov == "slack" else build_teams_adaptive_card(event)
    preview = json.dumps(payload)[:550]
    url = _dec(target.get("endpoint_url_enc") or "")
    try:
        validate_egress_url(
            url,
            provider=prov,
            allow_private=bool(target.get("allow_private_egress")),
            resolve_dns=(transport is None and not dry_run),
        )
    except ValueError as exc:
        _record_delivery(
            org_id=target["org_id"], target_id=target["id"], provider=prov, direction="outbound",
            event_type=evt_type, severity=sev, local_kind=str(event.get("local_kind") or "alert"),
            local_id=int(event.get("local_id") or 0), status="failed", http_status=0, attempts=1,
            external_id="", message=str(exc), payload_preview=preview, who=who,
        )
        return {"ok": False, "status": "blocked", "http_status": 0, "message": str(exc)}

    if dry_run:
        _record_delivery(
            org_id=target["org_id"], target_id=target["id"], provider=prov, direction="outbound",
            event_type=evt_type, severity=sev, local_kind=str(event.get("local_kind") or "alert"),
            local_id=int(event.get("local_id") or 0), status="dry_run", http_status=0, attempts=1,
            external_id="", message="Dry-run payload built and validated (no network call)", payload_preview=preview, who=who,
        )
        return {"ok": True, "status": "dry_run", "http_status": 0, "message": "Dry-run validated", "payload": payload}

    headers = {"Content-Type": "application/json"}
    token = _dec(target.get("secret_enc") or "")
    if token and prov == "slack":
        headers["Authorization"] = f"Bearer {token}"

    attempts = 0
    last_code = 0
    last_msg = ""
    ok = False
    with _http_client(headers=headers, transport=transport) as cli:
        for attempt in range(1, 3):
            attempts = attempt
            try:
                r = cli.post(url, json=payload)
                last_code = r.status_code
                if 200 <= r.status_code < 300:
                    ok = True
                    last_msg = f"Delivered to {PROVIDER_LABEL[prov]} (HTTP {r.status_code})"
                    break
                last_msg = f"HTTP {r.status_code}"
                if r.status_code not in (429, 500, 502, 503, 504):
                    break
            except Exception as exc:
                last_msg = str(exc)[:200]
                break

    status = "sent" if (ok and attempts == 1) else ("retried" if ok else "failed")
    _record_delivery(
        org_id=target["org_id"], target_id=target["id"], provider=prov, direction="outbound",
        event_type=evt_type, severity=sev, local_kind=str(event.get("local_kind") or "alert"),
        local_id=int(event.get("local_id") or 0), status=status, http_status=last_code, attempts=attempts,
        external_id="", message=last_msg, payload_preview=preview, who=who,
    )
    return {"ok": ok, "status": status, "http_status": last_code, "attempts": attempts, "message": last_msg}


def jira_create_ticket(
    target_id: int,
    *,
    local_kind: str,
    local_id: int,
    summary: str,
    description: str,
    dry_run: bool = False,
    who: str = "system",
    transport=None,
) -> dict[str, Any]:
    """Create and link a Jira issue (REST API v3) idempotently for an MMIT alert/incident/POA&M."""
    target = _get_target(target_id)
    if not target or target["provider"] != "jira":
        return {"ok": False, "status": "missing", "http_status": 0, "message": "Jira target not found"}
    if not dry_run and not target.get("enabled"):
        return {"ok": False, "status": "disabled", "http_status": 0, "message": "Jira connector is disabled (off by default)"}

    with conn() as c:
        existing = c.execute(
            "SELECT * FROM itsm_sync_links WHERE target_id=? AND local_kind=? AND local_id=?",
            (target["id"], local_kind, int(local_id)),
        ).fetchone()
    if existing:
        return {
            "ok": True,
            "status": "existing",
            "http_status": 200,
            "external_key": existing["external_key"],
            "external_url": existing["external_url"],
            "message": f"Already linked to {existing['external_key']}",
        }

    base_url = _dec(target.get("endpoint_url_enc") or "")
    token = _dec(target.get("secret_enc") or "")
    project_key = (target.get("project_key") or "").strip()
    issue_type = (target.get("issue_type") or "Task").strip()
    payload = {
        "fields": {
            "project": {"key": project_key or "OPS"},
            "summary": (summary or "MMIT issue")[:240],
            "issuetype": {"name": issue_type},
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [{"type": "text", "text": (description or summary or "MMIT event")[:3000]}],
                    }
                ],
            },
        }
    }
    if dry_run:
        _record_delivery(
            org_id=target["org_id"], target_id=target["id"], provider="jira", direction="outbound",
            event_type=local_kind, severity="high", local_kind=local_kind, local_id=int(local_id),
            status="dry_run", http_status=0, attempts=1, external_id="",
            message="Dry-run Jira ticket payload built", payload_preview=json.dumps(payload)[:550], who=who,
        )
        return {"ok": True, "status": "dry_run", "http_status": 0, "message": "Dry-run validated", "payload": payload}

    try:
        validate_egress_url(
            base_url,
            provider="jira",
            allow_private=bool(target.get("allow_private_egress")),
            resolve_dns=(transport is None),
        )
    except ValueError as exc:
        return {"ok": False, "status": "blocked", "http_status": 0, "message": str(exc)}
    if not token or not project_key:
        return {"ok": False, "status": "invalid", "http_status": 0, "message": "Jira API token and project key are required"}

    headers = _jira_auth_headers(target.get("account_email") or "", token)
    with _http_client(base_url=base_url, headers=headers, transport=transport) as cli:
        r = cli.post("/rest/api/3/issue", json=payload)
        if r.status_code not in (200, 201):
            msg = f"Jira issue creation failed (HTTP {r.status_code})"
            _record_delivery(
                org_id=target["org_id"], target_id=target["id"], provider="jira", direction="outbound",
                event_type=local_kind, severity="high", local_kind=local_kind, local_id=int(local_id),
                status="failed", http_status=r.status_code, attempts=1, external_id="",
                message=msg, payload_preview=json.dumps(payload)[:550], who=who,
            )
            return {"ok": False, "status": "failed", "http_status": r.status_code, "message": msg}
        data = r.json() if r.content else {}
        key = str(data.get("key") or data.get("id") or "")
        ext_url = f"{base_url}/browse/{key}" if key else ""
        ts = now()
        with conn() as c:
            c.execute(
                """INSERT OR REPLACE INTO itsm_sync_links(
                     org_id,target_id,provider,local_kind,local_id,external_key,external_url,remote_status,last_sync_ts,created_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (target["org_id"], target["id"], "jira", local_kind, int(local_id), key, ext_url, "Open", ts, ts),
            )
        _record_delivery(
            org_id=target["org_id"], target_id=target["id"], provider="jira", direction="outbound",
            event_type=local_kind, severity="high", local_kind=local_kind, local_id=int(local_id),
            status="sent", http_status=r.status_code, attempts=1, external_id=key,
            message=f"Created Jira issue {key}", payload_preview=json.dumps(payload)[:550], who=who,
        )
        return {"ok": True, "status": "created", "http_status": r.status_code, "external_key": key, "external_url": ext_url, "message": f"Created Jira issue {key}"}


def jira_sync_links(target_id: int, *, comment: str = "", dry_run: bool = False, who: str = "system", transport=None) -> dict[str, Any]:
    """Pull remote Jira issue statuses for linked MMIT items and optionally push a bi-directional comment."""
    target = _get_target(target_id)
    if not target or target["provider"] != "jira":
        return {"ok": False, "status": "missing", "http_status": 0, "message": "Jira target not found"}
    if not dry_run and not target.get("enabled"):
        return {"ok": False, "status": "disabled", "http_status": 0, "message": "Jira connector is disabled (off by default)"}

    links = q("SELECT * FROM itsm_sync_links WHERE target_id=? AND provider='jira' ORDER BY id", (target["id"],))
    if dry_run:
        return {"ok": True, "status": "dry_run", "http_status": 0, "synced": len(links), "message": f"Dry-run: {len(links)} linked Jira issue(s) queued for sync"}

    base_url = _dec(target.get("endpoint_url_enc") or "")
    token = _dec(target.get("secret_enc") or "")
    validate_egress_url(base_url, provider="jira", allow_private=bool(target.get("allow_private_egress")), resolve_dns=(transport is None))
    headers = _jira_auth_headers(target.get("account_email") or "", token)
    synced = 0
    with _http_client(base_url=base_url, headers=headers, transport=transport) as cli:
        for lnk in links:
            key = lnk["external_key"]
            r = cli.get(f"/rest/api/3/issue/{urllib.parse.quote(key)}", params={"fields": "status"})
            if r.status_code == 200:
                st = (((r.json() or {}).get("fields") or {}).get("status") or {}).get("name") or lnk["remote_status"]
                ts = now()
                with conn() as c:
                    c.execute("UPDATE itsm_sync_links SET remote_status=?, last_sync_ts=? WHERE id=?", (str(st)[:80], ts, lnk["id"]))
                if comment.strip():
                    c_body = {
                        "body": {
                            "type": "doc",
                            "version": 1,
                            "content": [{"type": "paragraph", "content": [{"type": "text", "text": comment.strip()[:1000]}]}],
                        }
                    }
                    cr = cli.post(f"/rest/api/3/issue/{urllib.parse.quote(key)}/comment", json=c_body)
                    if cr.status_code in (200, 201):
                        with conn() as c:
                            c.execute("UPDATE itsm_sync_links SET last_comment_sync_ts=? WHERE id=?", (ts, lnk["id"]))
                synced += 1
    _record_delivery(
        org_id=target["org_id"], target_id=target["id"], provider="jira", direction="outbound",
        event_type="sync", severity="info", local_kind="sync", local_id=0, status="sent",
        http_status=200, attempts=1, external_id="", message=f"Synced {synced} Jira link(s)", payload_preview="", who=who,
    )
    return {"ok": True, "status": "synced", "http_status": 200, "synced": synced, "message": f"Synced {synced} Jira link(s)"}


def pagerduty_send_event(
    target_id: int,
    *,
    action: str,
    dedup_key: str,
    summary: str,
    severity: str = "error",
    local_kind: str = "alert",
    local_id: int = 0,
    dry_run: bool = False,
    who: str = "system",
    transport=None,
) -> dict[str, Any]:
    """Send a PagerDuty Events API v2 trigger, acknowledge, or resolve event."""
    target = _get_target(target_id)
    if not target or target["provider"] != "pagerduty":
        return {"ok": False, "status": "missing", "http_status": 0, "message": "PagerDuty target not found"}
    if not dry_run and not target.get("enabled"):
        return {"ok": False, "status": "disabled", "http_status": 0, "message": "PagerDuty connector is disabled (off by default)"}
    act = (action or "trigger").strip().lower()
    if act not in ("trigger", "acknowledge", "resolve"):
        return {"ok": False, "status": "invalid", "http_status": 0, "message": "Action must be trigger, acknowledge, or resolve"}

    sev_map = {"critical": "critical", "high": "error", "error": "error", "warning": "warning", "info": "info"}
    pd_sev = sev_map.get((severity or "error").lower(), "error")
    routing_key = _dec(target.get("secret_enc") or "")
    body: dict[str, Any] = {
        "routing_key": routing_key if not dry_run else "[REDACTED]",
        "event_action": act,
        "dedup_key": (dedup_key or f"mmit-{local_kind}-{local_id}")[:200],
    }
    if act == "trigger":
        body["payload"] = {
            "summary": (summary or "MMIT alert")[:1024],
            "source": "mmit",
            "severity": pd_sev,
        }

    preview_obj = dict(body)
    preview_obj["routing_key"] = "[REDACTED]"
    preview = json.dumps(preview_obj)[:550]

    if dry_run:
        _record_delivery(
            org_id=target["org_id"], target_id=target["id"], provider="pagerduty", direction="outbound",
            event_type=act, severity=pd_sev, local_kind=local_kind, local_id=int(local_id),
            status="dry_run", http_status=0, attempts=1, external_id=body["dedup_key"],
            message=f"Dry-run PagerDuty {act} payload built", payload_preview=preview, who=who,
        )
        return {"ok": True, "status": "dry_run", "http_status": 0, "dedup_key": body["dedup_key"], "message": f"Dry-run PagerDuty {act} validated", "payload": preview_obj}

    if not routing_key:
        return {"ok": False, "status": "invalid", "http_status": 0, "message": "PagerDuty routing key is required"}

    events_url = "https://events.pagerduty.com/v2/enqueue"
    validate_egress_url(events_url, provider="pagerduty", allow_private=False, resolve_dns=(transport is None))
    with _http_client(headers={"Content-Type": "application/json"}, transport=transport) as cli:
        r = cli.post(events_url, json=body)
        ok = r.status_code in (200, 202)
        status_label = {"trigger": "triggered", "acknowledge": "acknowledged", "resolve": "resolved"}[act]
        if ok and int(local_id or 0) > 0:
            ts = now()
            with conn() as c:
                c.execute(
                    """INSERT INTO itsm_sync_links(
                         org_id,target_id,provider,local_kind,local_id,external_key,external_url,remote_status,last_sync_ts,created_at
                       ) VALUES(?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(target_id,local_kind,local_id) DO UPDATE SET
                         remote_status=excluded.remote_status, last_sync_ts=excluded.last_sync_ts""",
                    (target["org_id"], target["id"], "pagerduty", local_kind, int(local_id), body["dedup_key"], "", status_label, ts, ts),
                )
        msg = f"PagerDuty {act} accepted (HTTP {r.status_code})" if ok else f"PagerDuty {act} failed (HTTP {r.status_code})"
        _record_delivery(
            org_id=target["org_id"], target_id=target["id"], provider="pagerduty", direction="outbound",
            event_type=act, severity=pd_sev, local_kind=local_kind, local_id=int(local_id),
            status="sent" if ok else "failed", http_status=r.status_code, attempts=1,
            external_id=body["dedup_key"], message=msg, payload_preview=preview, who=who,
        )
        return {"ok": ok, "status": status_label if ok else "failed", "http_status": r.status_code, "dedup_key": body["dedup_key"], "message": msg}


def pagerduty_sync_incidents(target_id: int, *, dry_run: bool = False, who: str = "system", transport=None) -> dict[str, Any]:
    """Sync incident statuses from PagerDuty REST API v2 into itsm_sync_links."""
    target = _get_target(target_id)
    if not target or target["provider"] != "pagerduty":
        return {"ok": False, "status": "missing", "http_status": 0, "message": "PagerDuty target not found"}
    if not dry_run and not target.get("enabled"):
        return {"ok": False, "status": "disabled", "http_status": 0, "message": "PagerDuty connector is disabled (off by default)"}
    if dry_run:
        return {"ok": True, "status": "dry_run", "http_status": 0, "synced": 0, "message": "Dry-run PagerDuty incident sync validated"}

    base_url = _dec(target.get("endpoint_url_enc") or "") or "https://api.pagerduty.com"
    token = _dec(target.get("secret_enc") or "")
    validate_egress_url(base_url, provider="pagerduty", allow_private=bool(target.get("allow_private_egress")), resolve_dns=(transport is None))
    if not token:
        return {"ok": False, "status": "invalid", "http_status": 0, "message": "PagerDuty API token is required"}

    with _http_client(base_url=base_url, headers=_pd_api_headers(token), transport=transport) as cli:
        r = cli.get("/incidents", params={"limit": 25})
        if r.status_code != 200:
            return {"ok": False, "status": "failed", "http_status": r.status_code, "synced": 0, "message": f"PagerDuty API returned HTTP {r.status_code}"}
        incidents = (r.json() or {}).get("incidents") or []
        ts = now()
        synced = 0
        with conn() as c:
            for inc in incidents:
                ext_key = str(inc.get("incident_key") or inc.get("id") or "")
                st = str(inc.get("status") or "triggered")[:40]
                url = str(inc.get("html_url") or "")[:300]
                if not ext_key:
                    continue
                cur = c.execute(
                    "UPDATE itsm_sync_links SET remote_status=?, external_url=COALESCE(NULLIF(?,''),external_url), last_sync_ts=? WHERE target_id=? AND external_key=?",
                    (st, url, ts, target["id"], ext_key),
                )
                synced += int(cur.rowcount or 0)
        _record_delivery(
            org_id=target["org_id"], target_id=target["id"], provider="pagerduty", direction="outbound",
            event_type="sync", severity="info", local_kind="sync", local_id=0, status="sent",
            http_status=200, attempts=1, external_id="", message=f"Checked {len(incidents)} PagerDuty incident(s), updated {synced} link(s)", payload_preview="", who=who,
        )
        return {"ok": True, "status": "synced", "http_status": 200, "incidents": len(incidents), "synced": synced, "message": f"Checked {len(incidents)} PagerDuty incident(s), updated {synced} link(s)"}


def test_target(target_id: int, *, dry_run: bool = True, who: str = "system", transport=None) -> dict[str, Any]:
    """Run a dry-run or live connection test for Slack, Teams, Jira, or PagerDuty."""
    target = _get_target(target_id)
    if not target:
        return {"ok": False, "status": "missing", "http_status": 0, "message": "Target not found"}
    prov = target["provider"]
    if prov in ("slack", "teams"):
        res = send_chatops_alert(
            target["id"],
            {
                "title": f"MMIT connectivity test ({PROVIDER_LABEL[prov]})",
                "severity": "info",
                "event_type": "alert",
                "summary": "Verification message from MMIT ChatOps connector.",
                "local_kind": "test",
                "local_id": 0,
            },
            dry_run=dry_run,
            who=who,
            transport=transport,
        )
    elif prov == "jira":
        if dry_run:
            res = {"ok": True, "status": "dry_run", "http_status": 0, "message": "Jira target configuration validated (dry-run)"}
        elif not target.get("enabled"):
            res = {"ok": False, "status": "disabled", "http_status": 0, "message": "Jira connector is disabled (off by default)"}
        else:
            base_url = _dec(target.get("endpoint_url_enc") or "")
            token = _dec(target.get("secret_enc") or "")
            validate_egress_url(base_url, provider="jira", allow_private=bool(target.get("allow_private_egress")), resolve_dns=(transport is None))
            with _http_client(base_url=base_url, headers=_jira_auth_headers(target.get("account_email") or "", token), transport=transport) as cli:
                r = cli.get("/rest/api/3/myself")
                if r.status_code == 200:
                    acct = (r.json() or {}).get("displayName") or "authenticated"
                    res = {"ok": True, "status": "connected", "http_status": 200, "message": f"Connected to Jira ({acct})"}
                else:
                    res = {"ok": False, "status": "failed", "http_status": r.status_code, "message": f"Jira test failed (HTTP {r.status_code})"}
    else:  # pagerduty
        if dry_run:
            res = {"ok": True, "status": "dry_run", "http_status": 0, "message": "PagerDuty target configuration validated (dry-run)"}
        elif not target.get("enabled"):
            res = {"ok": False, "status": "disabled", "http_status": 0, "message": "PagerDuty connector is disabled (off by default)"}
        else:
            base_url = _dec(target.get("endpoint_url_enc") or "") or "https://api.pagerduty.com"
            token = _dec(target.get("secret_enc") or "")
            validate_egress_url(base_url, provider="pagerduty", allow_private=bool(target.get("allow_private_egress")), resolve_dns=(transport is None))
            with _http_client(base_url=base_url, headers=_pd_api_headers(token), transport=transport) as cli:
                r = cli.get("/users", params={"limit": 1})
                if r.status_code == 200:
                    res = {"ok": True, "status": "connected", "http_status": 200, "message": "Connected to PagerDuty REST API v2"}
                else:
                    res = {"ok": False, "status": "failed", "http_status": r.status_code, "message": f"PagerDuty test failed (HTTP {r.status_code})"}

    with conn() as c:
        c.execute(
            "UPDATE chatops_targets SET last_test_ts=?, last_test_ok=?, last_test_msg=? WHERE id=?",
            (now(), 1 if res.get("ok") else 0, str(res.get("message") or "")[:240], target["id"]),
        )
    return res


def verify_pagerduty_signature(secret: str, raw_body: bytes, sig_header: str) -> bool:
    """Verify PagerDuty v3 X-PagerDuty-Signature (comma-separated list of v1=<hex-hmac-sha256>)."""
    if not secret or not sig_header:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    for part in sig_header.split(","):
        tok = part.strip()
        if tok.startswith("v1="):
            if hmac.compare_digest(tok[3:].lower(), expected.lower()):
                return True
    return False


# ---------------------------------------------------------------- Web UI routes (/integrations/chatops-itsm)
@router.get("/integrations/chatops-itsm", response_class=HTMLResponse)
def chatops_itsm_page(request: Request, org_id: int | None = None, u=Depends(user)):
    eff_org = _authorize_web(u, org_id, write=False)
    is_global = bool(u.get("is_platform_admin"))
    if is_global and eff_org is None:
        targets = [_public_target(r) for r in q("SELECT * FROM chatops_targets ORDER BY provider, name")]
        deliveries = q("SELECT * FROM chatops_deliveries ORDER BY id DESC LIMIT 40")
        links = q("SELECT * FROM itsm_sync_links ORDER BY id DESC LIMIT 40")
    else:
        targets = [_public_target(r) for r in q("SELECT * FROM chatops_targets WHERE org_id IS ? ORDER BY provider, name", (eff_org,))]
        deliveries = q("SELECT * FROM chatops_deliveries WHERE org_id IS ? ORDER BY id DESC LIMIT 40", (eff_org,))
        links = q("SELECT * FROM itsm_sync_links WHERE org_id IS ? ORDER BY id DESC LIMIT 40", (eff_org,))
    return render(
        request,
        "chatops_itsm.html",
        u,
        targets=targets,
        deliveries=deliveries,
        links=links,
        providers=PROVIDERS,
        provider_label=PROVIDER_LABEL,
        msg=request.query_params.get("msg", ""),
        err=request.query_params.get("err", ""),
    )


@router.post("/integrations/chatops-itsm/targets")
def chatops_itsm_save(
    request: Request,
    provider: str = Form(...),
    name: str = Form(...),
    endpoint_url: str = Form(""),
    secret: str = Form(""),
    webhook_secret: str = Form(""),
    account_email: str = Form(""),
    project_key: str = Form(""),
    issue_type: str = Form("Task"),
    routing_severities: str = Form("critical,high"),
    routing_events: str = Form("alert,incident,poam"),
    enabled: str = Form(""),
    allow_private_egress: str = Form(""),
    u=Depends(user),
):
    eff_org = _authorize_web(u, None, write=True)
    try:
        create_or_update_target(
            org_id=eff_org,
            provider=provider,
            name=name,
            endpoint_url=endpoint_url,
            secret=secret,
            webhook_secret=webhook_secret,
            account_email=account_email,
            project_key=project_key,
            issue_type=issue_type,
            routing_severities=routing_severities,
            routing_events=routing_events,
            enabled=enabled.lower() in ("1", "true", "on", "yes"),
            allow_private_egress=allow_private_egress.lower() in ("1", "true", "on", "yes"),
            who=u["username"],
        )
    except ValueError as exc:
        return go(f"/integrations/chatops-itsm?err={urllib.parse.quote(str(exc))}")
    return go("/integrations/chatops-itsm?msg=Integration+target+saved")


@router.post("/integrations/chatops-itsm/targets/{tid}/toggle")
def chatops_itsm_toggle(tid: int, u=Depends(user)):
    eff_org = _authorize_web(u, None, write=True)
    target = _assert_target_scope(_get_target(tid), eff_org, bool(u.get("is_platform_admin")))
    new_val = 0 if target.get("enabled") else 1
    with conn() as c:
        c.execute("UPDATE chatops_targets SET enabled=?, updated_at=? WHERE id=?", (new_val, now(), tid))
    audit(u, f"chatops_itsm.target.toggle: target={tid} enabled={new_val}")
    return go("/integrations/chatops-itsm?msg=Target+state+updated")


@router.post("/integrations/chatops-itsm/targets/{tid}/test")
def chatops_itsm_test(tid: int, dry_run: str = Form("1"), u=Depends(user)):
    eff_org = _authorize_web(u, None, write=True)
    _assert_target_scope(_get_target(tid), eff_org, bool(u.get("is_platform_admin")))
    res = test_target(tid, dry_run=dry_run.lower() in ("1", "true", "on", "yes"), who=u["username"])
    key = "msg" if res.get("ok") else "err"
    return go(f"/integrations/chatops-itsm?{key}={urllib.parse.quote(str(res.get('message') or ''))}")


@router.post("/integrations/chatops-itsm/targets/{tid}/delete")
def chatops_itsm_delete(tid: int, u=Depends(user)):
    eff_org = _authorize_web(u, None, write=True)
    _assert_target_scope(_get_target(tid), eff_org, bool(u.get("is_platform_admin")))
    with conn() as c:
        c.execute("DELETE FROM chatops_targets WHERE id=?", (tid,))
    audit(u, f"chatops_itsm.target.delete: target={tid}")
    return go("/integrations/chatops-itsm?msg=Target+removed")


# ---------------------------------------------------------------- REST API (/api/v1/integrations/chatops-itsm/*)
@router.get("/api/v1/integrations/chatops-itsm/targets")
def api_list_targets(request: Request, provider: str = ""):
    tok = apiq.authenticate(request, "alerts:read")
    oid = int(tok["org_id"]) if tok.get("org_id") is not None else None
    prov = provider if provider in PROVIDERS else ""
    rows = q(
        "SELECT * FROM chatops_targets WHERE (? IS NULL OR org_id = ?) AND (? = '' OR provider = ?) ORDER BY id",
        (oid, oid, prov, prov),
    )
    items = [_public_target(r) for r in rows]
    return apiq.listing_py(request, tok, "integrations/chatops-itsm/targets", items, COLS_TARGET, tuple(c[0] for c in COLS_TARGET))


@router.post("/api/v1/integrations/chatops-itsm/targets", status_code=201)
def api_create_target(request: Request, body: ChatopsTargetIn):
    tok = apiq.authenticate(request, "alerts:write")
    try:
        item = create_or_update_target(
            org_id=tok.get("org_id"),
            provider=body.provider,
            name=body.name,
            endpoint_url=body.endpoint_url,
            secret=body.secret,
            webhook_secret=body.webhook_secret,
            account_email=body.account_email,
            project_key=body.project_key,
            issue_type=body.issue_type,
            routing_severities=body.routing_severities,
            routing_events=body.routing_events,
            enabled=body.enabled,
            allow_private_egress=body.allow_private_egress,
            who=tok.get("name") or "api",
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return JSONResponse(item, status_code=201)


@router.post("/api/v1/integrations/chatops-itsm/targets/{tid}/test")
def api_test_target(request: Request, tid: int, body: ChatopsTestIn):
    tok = apiq.authenticate(request, "alerts:write")
    _assert_target_scope(_get_target(tid), tok.get("org_id"), tok.get("org_id") is None)
    res = test_target(tid, dry_run=body.dry_run, who=tok.get("name") or "api")
    return JSONResponse(res, status_code=200 if res.get("ok") else 422)


@router.post("/api/v1/integrations/chatops-itsm/targets/{tid}/deliver")
def api_deliver(request: Request, tid: int, body: ChatopsDeliverIn):
    tok = apiq.authenticate(request, "alerts:write")
    target = _assert_target_scope(_get_target(tid), tok.get("org_id"), tok.get("org_id") is None)
    prov = target["provider"]
    if prov in ("slack", "teams"):
        res = send_chatops_alert(
            tid,
            {
                "event_type": body.event_type,
                "severity": body.severity,
                "title": body.title,
                "summary": body.summary,
                "local_kind": body.local_kind,
                "local_id": body.local_id,
            },
            dry_run=body.dry_run,
            who=tok.get("name") or "api",
        )
    elif prov == "jira":
        res = jira_create_ticket(
            tid,
            local_kind=body.local_kind,
            local_id=body.local_id,
            summary=body.title,
            description=body.summary or body.title,
            dry_run=body.dry_run,
            who=tok.get("name") or "api",
        )
    else:
        res = pagerduty_send_event(
            tid,
            action=body.action,
            dedup_key=f"mmit-{body.local_kind}-{body.local_id}",
            summary=body.title,
            severity=body.severity,
            local_kind=body.local_kind,
            local_id=body.local_id,
            dry_run=body.dry_run,
            who=tok.get("name") or "api",
        )
    return JSONResponse(res, status_code=200 if res.get("ok") else 422)


@router.post("/api/v1/integrations/chatops-itsm/targets/{tid}/sync")
def api_sync_target(request: Request, tid: int, body: ChatopsSyncIn):
    tok = apiq.authenticate(request, "alerts:write")
    target = _assert_target_scope(_get_target(tid), tok.get("org_id"), tok.get("org_id") is None)
    if target["provider"] == "jira":
        res = jira_sync_links(tid, comment=body.comment, dry_run=body.dry_run, who=tok.get("name") or "api")
    elif target["provider"] == "pagerduty":
        res = pagerduty_sync_incidents(tid, dry_run=body.dry_run, who=tok.get("name") or "api")
    else:
        raise HTTPException(422, "Sync is only supported for Jira and PagerDuty targets")
    return JSONResponse(res, status_code=200 if res.get("ok") else 422)


@router.get("/api/v1/integrations/chatops-itsm/deliveries")
def api_list_deliveries(request: Request, provider: str = ""):
    tok = apiq.authenticate(request, "alerts:read")
    oid = int(tok["org_id"]) if tok.get("org_id") is not None else None
    prov = provider if provider in PROVIDERS else ""
    rows = q(
        "SELECT id,org_id,target_id,provider,direction,event_type,severity,local_kind,local_id,status,http_status,attempts,external_id,message,who,ts FROM chatops_deliveries WHERE (? IS NULL OR org_id = ?) AND (? = '' OR provider = ?) ORDER BY id DESC",
        (oid, oid, prov, prov),
    )
    return apiq.listing_py(request, tok, "integrations/chatops-itsm/deliveries", rows, COLS_DELIVERY, tuple(c[0] for c in COLS_DELIVERY))


@router.get("/api/v1/integrations/chatops-itsm/links")
def api_list_links(request: Request, provider: str = ""):
    tok = apiq.authenticate(request, "alerts:read")
    oid = int(tok["org_id"]) if tok.get("org_id") is not None else None
    prov = provider if provider in ("jira", "pagerduty") else ""
    rows = q(
        "SELECT id,org_id,target_id,provider,local_kind,local_id,external_key,external_url,remote_status,last_sync_ts FROM itsm_sync_links WHERE (? IS NULL OR org_id = ?) AND (? = '' OR provider = ?) ORDER BY id DESC",
        (oid, oid, prov, prov),
    )
    return apiq.listing_py(request, tok, "integrations/chatops-itsm/links", rows, COLS_LINK, tuple(c[0] for c in COLS_LINK))


@router.post("/api/v1/integrations/chatops-itsm/pagerduty/webhook/{tid}")
async def api_pagerduty_inbound_webhook(request: Request, tid: int):
    """HMAC-verified inbound PagerDuty v3 webhook with strict 256 KiB body cap."""
    raw = await sec.read_body_limited(request, max_bytes=MAX_WEBHOOK_BODY)
    target = _get_target(tid)
    if not target or target["provider"] != "pagerduty":
        raise HTTPException(404, "PagerDuty target not found")
    if not target.get("enabled"):
        raise HTTPException(403, "PagerDuty connector is disabled")
    wh_secret = _dec(target.get("webhook_secret_enc") or "")
    sig = request.headers.get("x-pagerduty-signature") or ""
    if not verify_pagerduty_signature(wh_secret, raw, sig):
        raise HTTPException(401, "Invalid PagerDuty webhook signature")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise HTTPException(400, "Invalid JSON payload")

    ev = data.get("event") if isinstance(data.get("event"), dict) else {}
    ev_type = str(ev.get("event_type") or "incident.updated")[:60]
    ev_data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    ext_key = str(ev_data.get("incident_key") or ev_data.get("id") or "")[:120]
    status = str(ev_data.get("status") or ev_type.split(".")[-1])[:40]
    updated = 0
    if ext_key:
        with conn() as c:
            cur = c.execute(
                "UPDATE itsm_sync_links SET remote_status=?, last_sync_ts=? WHERE target_id=? AND external_key=?",
                (status, now(), tid, ext_key),
            )
            updated = int(cur.rowcount or 0)
    _record_delivery(
        org_id=target["org_id"], target_id=tid, provider="pagerduty", direction="inbound",
        event_type=ev_type, severity="info", local_kind="incident", local_id=0, status="received",
        http_status=200, attempts=1, external_id=ext_key,
        message=f"Verified PagerDuty webhook ({ev_type}); updated {updated} link(s)",
        payload_preview=json.dumps({"event_type": ev_type, "external_key": ext_key, "status": status})[:400],
        who="pagerduty-webhook",
    )
    return JSONResponse({"ok": True, "status": "received", "http_status": 200, "message": f"Processed {ev_type}", "updated": updated})


# ── Enterprise ChatOps & ITSM Alert Delivery Reliability Auditor (v7.0.0) ──

def audit_chatops_itsm_delivery() -> dict:
    """Audit NIST IR-6 / ITIL ChatOps & ITSM incident alert target authentication,
    enabled routing coverage, and outbound delivery failures."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    try:
        targets = [dict(r) for r in _db.q(
            "SELECT id, provider, name, enabled, secret_enc, webhook_secret_enc FROM chatops_targets ORDER BY id ASC"
        )]
    except Exception:
        targets = []
    try:
        deliveries = [dict(r) for r in _db.q(
            "SELECT id, target_id, provider, event_type, status, http_status, attempts FROM chatops_deliveries ORDER BY id DESC LIMIT 100"
        )]
    except Exception:
        deliveries = []

    findings = []
    enabled_cnt = sum(1 for t in targets if int(t.get("enabled") or 0) == 1)
    if targets and enabled_cnt == 0:
        findings.append({
            "check_id": "CHATOPS-NO-ENABLED-TARGET",
            "severity": "medium",
            "control": "NIST IR-6 / SOC 2 CC7.4",
            "target": "chatops_targets",
            "detail": f"{len(targets)} ChatOps/ITSM target(s) configured but zero are enabled for live incident routing.",
            "remediation": "Enable at least one verified Slack/Teams/PagerDuty/Jira incident escalation target.",
        })

    for t in targets:
        if int(t.get("enabled") or 0) == 1:
            if not (t.get("secret_enc") or "").strip() and not (t.get("webhook_secret_enc") or "").strip():
                findings.append({
                    "check_id": "CHATOPS-UNSIGNED-TARGET",
                    "severity": "medium",
                    "control": "NIST SC-8 / IA-3",
                    "target": f"chatops_target:{t.get('id')}",
                    "detail": f"Enabled ChatOps/ITSM target '{t.get('name')}' ({t.get('provider')}) has no encrypted API or webhook secret.",
                    "remediation": "Configure HMAC webhook signing or API token authentication for this escalation target.",
                })

    failed_dels = [
        d for d in deliveries
        if (d.get("status") or "").strip().lower() in ("failed", "error", "dead_letter")
        or int(d.get("http_status") or 0) >= 400
    ]
    if failed_dels:
        findings.append({
            "check_id": "CHATOPS-DELIVERY-FAILURE",
            "severity": "high",
            "control": "NIST IR-6 / ITIL Incident Management",
            "target": "chatops_deliveries",
            "detail": f"{len(failed_dels)} recent ChatOps/ITSM alert delivery record(s) failed or returned HTTP >= 400.",
            "remediation": "Check webhook endpoint reachability, rotate expired tokens, and replay dead-letter incident alerts.",
        })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-53 IR-6/SC-8", "SOC 2 CC7.4", "ITIL 4 Incident Management", "ISO 27001 A.5.24"],
        "summary": {
            "targets_total": len(targets),
            "targets_enabled": enabled_cnt,
            "deliveries_checked": len(deliveries),
            "failed_deliveries": len(failed_dels),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/chatops-itsm-delivery-audit")
def api_v1_chatops_itsm_delivery_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_chatops_itsm_delivery()
    _apiq.log_read(tok, "chatops-itsm-delivery-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# ChatOps & ITSM Alert Delivery Reliability Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- Targets: {res['summary']['targets_enabled']}/{res['summary']['targets_total']} enabled | Failed deliveries: {res['summary']['failed_deliveries']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
